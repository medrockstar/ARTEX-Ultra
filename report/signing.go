// Ed25519 signing of client deliverable reports: every generated report can be
// cryptographically signed so a customer can verify authenticity and integrity
// offline. The key format and fingerprint scheme deliberately reuse the
// security/release pattern (32-byte hex seed, SHA-256 fingerprint) so operators
// manage one key format, not two.
package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	// signingKeyEnv holds the private signing key: a 64-char hex Ed25519 seed
	// (same format as security/release keys) or a PKCS#8 PEM block.
	signingKeyEnv = "ARTEX_REPORT_SIGNING_KEY"
	// verifyKeyEnv holds the hex Ed25519 public key used for verification.
	verifyKeyEnv = "ARTEX_REPORT_VERIFY_KEY"
	// sigBegin/sigEnd delimit the signature block appended to a report.
	sigBegin = "-----BEGIN ARTEX REPORT SIGNATURE-----"
	sigEnd   = "-----END ARTEX REPORT SIGNATURE-----"
	// sigAlgorithm is the algorithm identifier recorded in the block.
	sigAlgorithm = "ed25519"
)

// now is the clock hook for SignedAt; tests swap it for determinism.
var now = func() time.Time { return time.Now().UTC() }

// ReportSignature is the outcome of signing a report. Signed is false when the
// signing key is not configured: that is a configuration choice, not an error,
// so a missing key must never block report delivery.
type ReportSignature struct {
	Signed               bool   `json:"signed"`
	Reason               string `json:"reason,omitempty"`
	Signature            string `json:"signature,omitempty"`
	PublicKeyFingerprint string `json:"public_key_fingerprint,omitempty"`
	SignedAt             string `json:"signed_at,omitempty"`
	Algorithm            string `json:"algorithm,omitempty"`
}

// SignReport signs the canonical form of reportMarkdown with the key from
// ARTEX_REPORT_SIGNING_KEY. The canonical form is the report with trailing
// newlines trimmed, so the signature stays valid regardless of how many blank
// lines the renderer appends around the integrity block.
func SignReport(reportMarkdown []byte) ReportSignature {
	priv, err := loadSigningKey()
	if err != nil {
		return ReportSignature{Reason: err.Error()}
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return ReportSignature{Reason: "invalid Ed25519 private key"}
	}
	canonical := canonicalReport(reportMarkdown)
	return ReportSignature{
		Signed:               true,
		Signature:            base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical)),
		PublicKeyFingerprint: fingerprintHex(pub),
		SignedAt:             now().Format(time.RFC3339),
		Algorithm:            sigAlgorithm,
	}
}

// SignatureBlock renders the "Report Integrity" section to append to a finished
// report, or an empty string when the report is unsigned — the section is
// omitted cleanly rather than promising a signature that does not exist.
// Field names inside the block stay language-neutral so verify tooling parses
// any locale's report; only the section heading is localized. The block is
// plain Markdown (no code fence) so verification can strip it reliably by its
// BEGIN marker regardless of how a renderer reflows the document.
func SignatureBlock(sig ReportSignature) string {
	if !sig.Signed {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n", tr("section_integrity"))
	fmt.Fprintf(&b, "%s\n", sigBegin)
	fmt.Fprintf(&b, "algorithm: %s\n", sig.Algorithm)
	fmt.Fprintf(&b, "public_key_fingerprint: %s\n", sig.PublicKeyFingerprint)
	fmt.Fprintf(&b, "signed_at: %s\n", sig.SignedAt)
	fmt.Fprintf(&b, "signature: %s\n", sig.Signature)
	fmt.Fprintf(&b, "%s\n", sigEnd)
	return b.String()
}

// canonicalReport is the deterministic byte sequence that is signed: the report
// content with trailing newlines removed.
func canonicalReport(md []byte) []byte {
	return bytes.TrimRight(md, "\n")
}

// loadSigningKey reads ARTEX_REPORT_SIGNING_KEY and decodes it. An unset or
// empty variable returns an explanatory error the caller turns into an
// unsigned marker; a malformed configured key is a real error so a typo fails
// loudly instead of silently producing unsigned reports.
func loadSigningKey() (ed25519.PrivateKey, error) {
	raw := strings.TrimSpace(os.Getenv(signingKeyEnv))
	if raw == "" {
		return nil, fmt.Errorf("%s is not set; report is unsigned", signingKeyEnv)
	}
	if strings.HasPrefix(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return nil, fmt.Errorf("%s is not a valid PEM block", signingKeyEnv)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s is not a parseable PKCS#8 key: %w", signingKeyEnv, err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s is not an Ed25519 key", signingKeyEnv)
		}
		return priv, nil
	}
	seed, err := hex.DecodeString(raw)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a %d-byte hex seed", signingKeyEnv, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// fingerprintHex returns the short, stable public-key identifier used in
// signature blocks: SHA-256 of the key, first 8 bytes hex (same scheme as
// security/release.Fingerprint). Display only; verification uses the full key.
func fingerprintHex(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}
