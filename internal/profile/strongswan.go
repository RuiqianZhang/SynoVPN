package profile

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"synovpn/internal/config"
	"synovpn/internal/pki"
	"synovpn/internal/store"
)

// strongSwanProfile follows the Android client's documented file-import schema:
// https://docs.strongswan.org/docs/latest/os/androidVpnClientProfiles.html
// Android KeyChain still prompts for the PKCS#12 password and user consent.
func strongSwanProfile(c config.Config, d store.Device, pfx []byte, serverCA *x509.Certificate) ([]byte, error) {
	if len(c.TrafficRoutes()) == 0 {
		return nil, fmt.Errorf("no permitted Android VPN routes")
	}
	// Device IDs are random. Namespace by server CA, so re-export updates the same
	// profile but another device or another authority cannot replace it on import.
	sum := sha256.Sum256(append(append([]byte("SynoVPN Android profile\x00"), serverCA.Raw...), []byte(d.ID)...))
	id := sum[:16]
	id[6] = (id[6] & 15) | 64
	id[8] = (id[8] & 63) | 128
	h := hex.EncodeToString(id)
	profileID := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	return json.MarshalIndent(map[string]any{
		"uuid":            profileID,
		"name":            "SynoVPN · " + d.Name,
		"type":            "ikev2-cert",
		"remote":          map[string]any{"addr": c.Domain, "id": c.Domain, "cert": base64.StdEncoding.EncodeToString(serverCA.Raw)},
		"local":           map[string]any{"id": pki.DNSIdentity(d.ID), "p12": base64.StdEncoding.EncodeToString(pfx)},
		"split-tunneling": map[string]any{"subnets": c.TrafficRoutes(), "block-ipv4": false, "block-ipv6": false},
		"ipv6-transport":  false,
	}, "", "  ")
}
