package profile

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// AndroidImport selects the generated Android import file and its KeyChain
// password from one already-authorized device bundle. It never issues a new key.
func AndroidImport(bundle File) (File, string, error) {
	z, err := zip.NewReader(bytes.NewReader(bundle.Data), int64(len(bundle.Data)))
	if err != nil {
		return File{}, "", fmt.Errorf("not an Android bundle")
	}
	var data, metadata []byte
	for _, entry := range z.File {
		if entry.Name != "SynoVPN-Android.sswan" && entry.Name != "certificate.json" {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			return File{}, "", err
		}
		b, err := io.ReadAll(io.LimitReader(r, 2<<20))
		r.Close()
		if err != nil {
			return File{}, "", err
		}
		if entry.Name == "SynoVPN-Android.sswan" {
			data = b
		} else {
			metadata = b
		}
	}
	var meta struct {
		Password string `json:"certificate_import_password"`
	}
	if len(data) == 0 || !json.Valid(data) || json.Unmarshal(metadata, &meta) != nil || meta.Password == "" {
		return File{}, "", fmt.Errorf("Android import unavailable")
	}
	return File{Name: "SynoVPN-Android.sswan", Type: "application/vnd.strongswan.profile", Data: data}, meta.Password, nil
}
