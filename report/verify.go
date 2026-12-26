// Verification of Ed25519-signed client reports. The verify path re-parses the
// signature block appended by SignatureBlock and checks it against the key in
// ARTEX_REPORT_VERIFY_KEY, so a customer can confirm a delivered report was
// neither forged nor modified. Standard library only, like the rest of report/.
package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// ErrNotSigned is returned by VerifyReport when the report carries no
// signature block: the caller decides whether that is acceptable.
var ErrNotSigned = errors.New("report has no ARTEX signature block")

// VerifyInfo reports the outcome of a verification attempt.
type VerifyInfo struct {
	Valid                bool   `json:"valid"`
	Reason               string `json:"reason,omitempty"`
	PublicKeyFingerprint string `json:"public_key_fingerprint,omitempty"`
	SignedAt             string `json:"signed_at,omitempty"`
	Algorithm            string `json:"algorithm,omitempty"`
}

// sigLineRE extracts one `key: value` pair from the delimited block.
var sigLineRE = regexp.MustCompile(`^([a-z_]+):\s*(.+)$`)

// VerifyReport parses the signature block from reportMarkdown and verifies it
// against the public key from ARTEX_REPORT_VERIFY_KEY (hex Ed25519 key or
// PKCS#8 PEM, mirroring the signing format). The signed bytes are the report
// with the entire integrity section removed and trailing newlines trimmed —
// the canonical form SignReport hashed — so verification succeeds regardless
// of how the block was re-rendered after delivery.
func VerifyReport(reportMarkdown []byte) (bool, VerifyInfo, error) {
	fields, err := parseSignatureBlock(reportMarkdown)
	if err != nil {
		return false, VerifyInfo{}, err
	}
	pub, err := loadVerifyKey()
	if err != nil {
		return false, VerifyInfo{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(fields["signature"])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false, VerifyInfo{}, errors.New("invalid signature encoding")
	}
	fingerprint := fingerprintHex(pub)
	if fp, ok := fields["public_key_fingerprint"]; ok && fp != "" && fp != fingerprint {
		return false, VerifyInfo{Reason: "signature was made with a different key than the one provided"},
			fmt.Errorf("key mismatch: block fingerprint %s, provided key %s", fp, fingerprint)
	}
	body, err := stripSignatureBlock(reportMarkdown)
	if err != nil {
		return false, VerifyInfo{}, err
	}
	ok := ed25519.Verify(pub, body, sig)
	info := VerifyInfo{
		Valid:                ok,
		PublicKeyFingerprint: fingerprint,
		SignedAt:             fields["signed_at"],
		Algorithm:            fields["algorithm"],
	}
	if !ok {
		info.Reason = "signature does not match the report content"
		return false, info, errors.New("signature does not match the report content")
	}
	return true, info, nil
}

// parseSignatureBlock extracts the delimited block fields. Values are taken
// verbatim from the last matching field so a re-signed block supersedes an
// older one appended before it.
func parseSignatureBlock(md []byte) (map[string]string, error) {
	idx := strings.LastIndex(string(md), sigBegin)
	if idx < 0 {
		return nil, ErrNotSigned
	}
	rest := md[idx:]
	end := strings.Index(string(rest), sigEnd)
	if end < 0 {
		return nil, errors.New("signature block is not terminated")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(rest[:end]), "\n") {
		line = strings.TrimSpace(line)
		if line == sigBegin {
			continue
		}
		m := sigLineRE.FindStringSubmatch(line)
		if m != nil {
			fields[m[1]] = strings.TrimSpace(m[2])
		}
	}
	if fields["signature"] == "" {
		return nil, errors.New("signature block is missing the signature field")
	}
	return fields, nil
}

// stripSignatureBlock removes everything from the last signature begin marker
// onward and trims trailing newlines, yielding the canonical signed bytes.
func stripSignatureBlock(md []byte) ([]byte, error) {
	idx := strings.LastIndex(string(md), sigBegin)
	if idx < 0 {
		return nil, ErrNotSigned
	}
	body := append([]byte(nil), md[:idx]...)
	body = bytes.TrimRight(body, "\n")
	// Drop the localized integrity heading: it sits between the report body
	// and the signature marker but is chrome, not signed content. Everything
	// before the LAST heading line preceding the marker belongs to the body.
	if i := bytes.LastIndex(body, []byte("\n## ")); i >= 0 {
		body = body[:i]
	}
	return bytes.TrimRight(body, "\n"), nil
}

// loadVerifyKey decodes ARTEX_REPORT_VERIFY_KEY: hex Ed25519 public key
// (preferred, matching the security/release keyring format) or PKCS#8 PEM.
func loadVerifyKey() (ed25519.PublicKey, error) {
	raw := strings.TrimSpace(os.Getenv(verifyKeyEnv))
	if raw == "" {
		return nil, fmt.Errorf("%s is not set", verifyKeyEnv)
	}
	if strings.HasPrefix(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return nil, fmt.Errorf("%s is not a valid PEM block", verifyKeyEnv)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s is not a parseable PKCS#8 key: %w", verifyKeyEnv, err)
		}
		if pub, ok := parsed.(ed25519.PublicKey); ok {
			return pub, nil
		}
		if priv, ok := parsed.(ed25519.PrivateKey); ok {
			return priv.Public().(ed25519.PublicKey), nil
		}
		return nil, fmt.Errorf("%s is not an Ed25519 key", verifyKeyEnv)
	}
	pub, err := hex.DecodeString(raw)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s is not a %d-byte hex public key", verifyKeyEnv, ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(pub), nil
}
