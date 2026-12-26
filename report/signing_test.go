package report

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"
)

// setEnv installs an environment variable for a test and restores the process
// environment afterwards.
func setEnv(t *testing.T, key, val string) {
	t.Helper()
	prev, had := os.LookupEnv(key)
	if err := os.Setenv(key, val); err != nil {
		t.Fatalf("setenv %s: %v", key, err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, prev)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

// testKeyPair generates a fresh Ed25519 pair and installs the private seed in
// ARTEX_REPORT_SIGNING_KEY and the hex public key in ARTEX_REPORT_VERIFY_KEY.
func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	setEnv(t, signingKeyEnv, hex.EncodeToString(priv.Seed()))
	setEnv(t, verifyKeyEnv, hex.EncodeToString(pub))
	return pub, priv
}

// TestSignAndVerify covers the happy path: sign, append block, verify, and
// confirm the block records fingerprint, timestamp and algorithm.
func TestSignAndVerify(t *testing.T) {
	testKeyPair(t)
	md := []byte("# Report\n\nsome findings\n")
	sig := SignReport(md)
	if !sig.Signed {
		t.Fatalf("expected signed, reason: %s", sig.Reason)
	}
	if sig.Signature == "" || sig.PublicKeyFingerprint == "" || sig.SignedAt == "" || sig.Algorithm != "ed25519" {
		t.Fatalf("incomplete signature: %+v", sig)
	}
	block := SignatureBlock(sig)
	if !strings.Contains(block, sigBegin) || !strings.Contains(block, sigEnd) {
		t.Fatalf("block missing delimiters: %q", block)
	}
	if !strings.Contains(block, "signed_at: "+sig.SignedAt) {
		t.Fatalf("block missing signed_at: %q", block)
	}
	signed := []byte(strings.TrimRight(string(md), "\n") + "\n\n" + block)
	ok, info, err := VerifyReport(signed)
	if err != nil || !ok {
		t.Fatalf("verify failed: ok=%v info=%+v err=%v", ok, info, err)
	}
	if info.PublicKeyFingerprint != sig.PublicKeyFingerprint {
		t.Fatalf("fingerprint mismatch: block %s vs key %s", info.PublicKeyFingerprint, sig.PublicKeyFingerprint)
	}
	if info.SignedAt != sig.SignedAt {
		t.Fatalf("signed_at mismatch: block %s vs sig %s", info.SignedAt, sig.SignedAt)
	}
	if info.Algorithm != sig.Algorithm {
		t.Fatalf("algorithm mismatch: block %s vs sig %s", info.Algorithm, sig.Algorithm)
	}
}

// TestTamperedByteRejected flips one byte of the report body and expects
// verification to fail: the signature binds the exact content.
func TestTamperedByteRejected(t *testing.T) {
	testKeyPair(t)
	md := []byte("# Report\n\nsome findings\n")
	block := SignatureBlock(SignReport(md))
	signed := []byte(strings.TrimRight(string(md), "\n") + "\n\n" + block)
	// flip one byte inside the body
	i := len("# Report\n\nso")
	if signed[i] == 'm' {
		signed[i] = 'x'
	} else {
		signed[i] = 'm'
	}
	ok, info, err := VerifyReport(signed)
	if ok || err == nil {
		t.Fatalf("tampered report verified: ok=%v info=%+v err=%v", ok, info, err)
	}
	if info.Valid {
		t.Fatalf("info must not claim validity: %+v", info)
	}
}

// TestNoKeyUnsigned asserts a missing signing key yields a clean unsigned
// marker and no integrity section, without an error blocking delivery.
func TestNoKeyUnsigned(t *testing.T) {
	setEnv(t, signingKeyEnv, "")
	setEnv(t, verifyKeyEnv, "")
	sig := SignReport([]byte("# Report\n"))
	if sig.Signed {
		t.Fatalf("expected unsigned with no key configured")
	}
	if sig.Reason == "" {
		t.Fatalf("unsigned marker must carry a reason")
	}
	if got := SignatureBlock(sig); got != "" {
		t.Fatalf("unsigned report must render no integrity section, got %q", got)
	}
}

// TestWrongKeyRejected signs with one key and verifies with another.
func TestWrongKeyRejected(t *testing.T) {
	testKeyPair(t)
	block := SignatureBlock(SignReport([]byte("# Report\n")))
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	setEnv(t, verifyKeyEnv, hex.EncodeToString(other.Public().(ed25519.PublicKey)))
	signed := []byte("# Report\n\n" + block)
	ok, _, err := VerifyReport(signed)
	if ok || err == nil {
		t.Fatalf("foreign key verification must fail: ok=%v err=%v", ok, err)
	}
}

// TestPEMKeyAccepted exercises the PKCS#8 PEM signing-key format.
func TestPEMKeyAccepted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	setEnv(t, signingKeyEnv, string(pemKey))
	setEnv(t, verifyKeyEnv, hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	sig := SignReport([]byte("# PEM report\n"))
	if !sig.Signed {
		t.Fatalf("PEM key not accepted: %s", sig.Reason)
	}
	signed := []byte(string([]byte("# PEM report\n")) + SignatureBlock(sig))
	if ok, _, err := VerifyReport(signed); err != nil || !ok {
		t.Fatalf("PEM-signed report does not verify: ok=%v err=%v", ok, err)
	}
}

// TestMalformedSigningKeyFailsLoudly: a configured but broken key must error,
// not silently fall back to unsigned.
func TestMalformedSigningKeyFailsLoudly(t *testing.T) {
	setEnv(t, signingKeyEnv, "zz-not-hex")
	sig := SignReport([]byte("# Report\n"))
	if sig.Signed {
		t.Fatalf("malformed key must not sign")
	}
	if !strings.Contains(sig.Reason, "hex seed") {
		t.Fatalf("unexpected reason: %s", sig.Reason)
	}
}

// TestVerifyWithoutBlock returns ErrNotSigned for a plain report.
func TestVerifyWithoutBlock(t *testing.T) {
	testKeyPair(t)
	_, info, err := VerifyReport([]byte("# plain report\n"))
	if !errors.Is(err, ErrNotSigned) {
		t.Fatalf("expected ErrNotSigned, got %v (info %+v)", err, info)
	}
	if info.Valid {
		t.Fatalf("info must not claim validity: %+v", info)
	}
}
