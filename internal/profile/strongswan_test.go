package profile

import (
	"archive/zip"
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func androidFiles(t *testing.T, f File) map[string][]byte {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(f.Data), int64(len(f.Data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, entry := range z.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name], err = io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func TestStrongSwanImportCertificateIdentityAndSplitRoutes(t *testing.T) {
	c, d, key, server, ca := fixture(t)
	d.Platform = "android"
	d.Name = "手机 <测试>"
	c.PublicRoutes = []string{"8.8.8.8/32"}
	f, err := Generate(c, d, key, server, ca)
	if err != nil {
		t.Fatal(err)
	}
	files := androidFiles(t, f)
	var profile struct {
		UUID, Name, Type string
		Remote           struct{ Addr, ID, Cert string }
		Local            struct{ ID, P12 string }
		Split            struct {
			Subnets []string
			Block4  bool `json:"block-ipv4"`
			Block6  bool `json:"block-ipv6"`
		} `json:"split-tunneling"`
		IPv6 bool `json:"ipv6-transport"`
	}
	if err = json.Unmarshal(files["SynoVPN-Android.sswan"], &profile); err != nil {
		t.Fatal(err)
	}
	if profile.Type != "ikev2-cert" || profile.Name != "SynoVPN · "+d.Name || profile.Remote.Addr != c.Domain || profile.Remote.ID != c.Domain {
		t.Fatal("incorrect server/certificate authentication")
	}
	var meta struct {
		Password string `json:"certificate_import_password"`
		Identity string `json:"local_identifier"`
	}
	if err = json.Unmarshal(files["certificate.json"], &meta); err != nil {
		t.Fatal(err)
	}
	if profile.Local.ID != meta.Identity {
		t.Fatal("wrong device identity")
	}
	der, err := base64.StdEncoding.DecodeString(profile.Remote.Cert)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil || !root.IsCA || !bytes.Equal(der, files["SynoVPN-Server-CA.cer"]) {
		t.Fatal("server trust anchor mismatch")
	}
	pfx, err := base64.StdEncoding.DecodeString(profile.Local.P12)
	if err != nil || !bytes.Equal(pfx, files["SynoVPN-Device.p12"]) {
		t.Fatal("embedded P12 mismatch")
	}
	private, cert, _, err := pkcs12.DecodeChain(pfx, meta.Password)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert.Raw, d.Certificate) || private.(*rsa.PrivateKey).N.Cmp(cert.PublicKey.(*rsa.PublicKey).N) != 0 {
		t.Fatal("wrong device private key")
	}
	if !slices.Equal(profile.Split.Subnets, c.TrafficRoutes()) || profile.Split.Block4 || profile.Split.Block6 || profile.IPv6 {
		t.Fatal("split tunneling captures unauthorized/default traffic")
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(profile.UUID) {
		t.Fatal("invalid UUID")
	}
	f, err = Generate(c, d, key, server, ca)
	if err != nil {
		t.Fatal(err)
	}
	var again map[string]any
	json.Unmarshal(androidFiles(t, f)["SynoVPN-Android.sswan"], &again)
	if again["uuid"] != profile.UUID {
		t.Fatal("re-export creates duplicate connection")
	}
	c.Routes = []string{"192.168.1.10/32"}
	c.PublicRoutes = nil
	f, err = Generate(c, d, key, server, ca)
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(androidFiles(t, f)["SynoVPN-Android.sswan"], &profile)
	if !slices.Equal(profile.Split.Subnets, c.Routes) {
		t.Fatal("custom rules retain old broad routes")
	}
	for _, field := range []string{"shared_secret", "eap_id", "password", "dns-servers"} {
		if bytes.Contains(files["SynoVPN-Android.sswan"], []byte(`"`+field+`"`)) {
			t.Fatalf("unexpected field %s", field)
		}
	}
	if !strings.Contains(string(files["使用说明.txt"]), meta.Password) || !strings.Contains(string(files["使用说明.txt"]), "重新下载并导入") {
		t.Fatal("missing import/update instructions")
	}
	c.Routes = nil
	if _, err = Generate(c, d, key, server, ca); err == nil {
		t.Fatal("empty rules could import as a full tunnel")
	}
}
