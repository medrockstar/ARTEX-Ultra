package policy

import (
	"encoding/json"
	"regexp"
	"strings"
)

// secrets.go implements secret-shaped value redaction (Decepticon-inspired):
// tool-call inputs that would send secret material to the LLM (approval cards,
// intercept model judge, transcripts) are masked BEFORE leaving the process.
// This complements wrapping (G2): wrapping marks output as untrusted data;
// redaction removes credential material that should never reach any model or
// be shown verbatim on an approvals page.
//
// Two layers, mirroring security/audit/redact.go but for free-form JSON tool
// inputs rather than audit attribute maps:
//  1. key-shaped: a JSON object key whose name looks secret-bearing has its
//     value replaced wholesale;
//  2. value-shaped: regex patterns catch secrets embedded in strings (command
//     lines, URLs, headers, PEM blocks).

// SecretKeyNames are lowercase substrings that mark a JSON key as
// secret-bearing. The whole value is replaced, never pattern-matched.
var SecretKeyNames = []string{
	"password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
	"access_key", "private_key", "credential", "authorization", "cookie",
	"session_id", "sessionid", "dsn", "connection_string", "client_secret",
	"refresh_token", "bearer",
}

// secretValuePatterns catch secret material embedded inside arbitrary strings:
// shell commands (`curl -H "Authorization: Bearer x"`), URLs with inline creds
// (postgres://user:pass@host), API key formats, private keys.
var secretValuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(bearer)\s+[a-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)\b(basic)\s+[a-z0-9+/=]{12,}`),
	regexp.MustCompile(`\bsk-[a-z0-9]{8,}`),
	regexp.MustCompile(`\bgh[pousr]_[a-z0-9]{8,}`),
	regexp.MustCompile(`\bxox[baprs]-[a-z0-9-]{8,}`), // slack tokens
	regexp.MustCompile(`(?i)\baws_access_key_id\s*[=:]\s*(aws)?[a-z0-9]{16,}`),
	regexp.MustCompile(`(?i)(postgres|postgresql|mysql|mongodb(\+srv)?|redis|amqp)://[^\s/:@]+:[^\s/@]+@`),
	regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?token)\s*[=:]\s*[^\s"']{4,}`),
	regexp.MustCompile(`(?i)(authorization|cookie)\s*:\s*[^\s"']{8,}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

// secretMarker replaces redacted material. The bracketed tag is greppable in
// transcripts and makes the redaction visible rather than silent.
const secretMarker = "[[artex:secret-redacted]]"

// maxSecretScan bounds how much of one string value is scanned. Approval
// inputs are small; a huge blob value is skipped rather than scanned partially.
const maxSecretScan = 32 << 10

// RedactSecretsJSON returns raw JSON with secret-shaped values masked. Invalid
// JSON is returned unchanged (tool inputs are JSON; if they are not, there is
// nothing safe to rewrite, and the caller may still block on other grounds).
// When nothing matches, raw is returned byte-for-byte so clean inputs keep
// their original key order and number formatting. When anything is masked the
// output re-marshals through map[string]any so key order is not preserved —
// callers that need byte-exact round-trips must not use this for anything but
// display/judge purposes (which is its only purpose).
func RedactSecretsJSON(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	hit := false
	redacted := redactSecretValue(v, &hit)
	if !hit {
		return raw
	}
	out, err := json.Marshal(redacted)
	if err != nil {
		return raw
	}
	return out
}

// RedactSecretsString masks secret-shaped substrings in free text (command
// lines, headers, error messages shown in approval cards).
func RedactSecretsString(s string) string {
	if len(s) > maxSecretScan {
		return s
	}
	for _, re := range secretValuePatterns {
		s = re.ReplaceAllString(s, "$1"+secretMarker)
	}
	return s
}

// redactSecretValue walks a decoded JSON value. Maps get the key-shaped
// treatment; strings anywhere get the value-shaped treatment. hit is set to
// true the moment anything is masked so callers can fall back to raw bytes.
func redactSecretValue(v any, hit *bool) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if isSecretKey(k) {
				out[k] = secretMarker
				*hit = true
				continue
			}
			out[k] = redactSecretValue(val, hit)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = redactSecretValue(item, hit)
		}
		return out
	case string:
		got := RedactSecretsString(t)
		if got != t {
			*hit = true
		}
		return got
	default:
		return v
	}
}

func isSecretKey(k string) bool {
	lower := strings.ToLower(k)
	// Strip common decorations so "db_password", "X-Api-Key", "authToken"
	// all match. This mirrors security/audit sensitiveKey behavior.
	lower = strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(lower)
	for _, needle := range SecretKeyNames {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
