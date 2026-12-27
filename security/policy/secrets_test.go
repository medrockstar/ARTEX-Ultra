package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactSecretsJSONKeyShaped(t *testing.T) {
	in := []byte(`{"command":"deploy.sh","password":"hunter2","nested":{"api_key":"abc123"}}`)
	out := RedactSecretsJSON(in)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("output not JSON: %v", err)
	}
	if m["password"] != secretMarker {
		t.Fatalf("password not redacted: %v", m["password"])
	}
	nested, _ := m["nested"].(map[string]any)
	if nested == nil || nested["api_key"] != secretMarker {
		t.Fatalf("nested api_key not redacted: %v", m["nested"])
	}
	if m["command"] != "deploy.sh" {
		t.Fatalf("non-secret value altered: %v", m["command"])
	}
}

func TestRedactSecretsJSONDecoratedKeys(t *testing.T) {
	// db_password / X-Api-Key / authToken must all match the key rules.
	for _, key := range []string{"db_password", "X-Api-Key", "authToken", "AWS_SECRET_ACCESS_KEY"} {
		in, _ := json.Marshal(map[string]any{key: "value123"})
		var m map[string]any
		_ = json.Unmarshal(RedactSecretsJSON(in), &m)
		if m[key] != secretMarker {
			t.Fatalf("key %q not redacted: %v", key, m[key])
		}
	}
}

func TestRedactSecretsJSONValueShaped(t *testing.T) {
	cases := map[string]string{
		// bearer tokens inside a command line
		`{"command":"curl -H 'Authorization: Bearer eyJhbGciOi.token' https://x"}`: "Bearer",
		// connection string with inline credentials
		`{"dsn":"postgres://admin:s3cret@db.internal:5432/app"}`: "postgres",
		// explicit password= in a command
		`{"command":"mysql -u root --password=hunter2 -h db"}`: "password",
		// OpenAI-style key
		`{"note":"key is sk-abcdefghijklmnop1234"}`: "sk-",
		// github token
		`{"note":"ghp_abcdefghijklmnopqrstuvwxyz123456"}`: "ghp_",
	}
	for in, mustNotContain := range cases {
		out := string(RedactSecretsJSON([]byte(in)))
		var m map[string]any
		_ = json.Unmarshal([]byte(out), &m)
		for _, v := range m {
			if s, ok := v.(string); ok && strings.Contains(s, "s3cret") || strings.Contains(s, "hunter2") ||
				strings.Contains(s, "eyJhbGciOi") || strings.Contains(s, "sk-abcdefghijklmnop") ||
				strings.Contains(s, "ghp_abcdefghijklmnopqrstuvwxyz") {
				t.Fatalf("secret leaked in output: %s", out)
			}
		}
		_ = mustNotContain
	}
}

func TestRedactSecretsString(t *testing.T) {
	got := RedactSecretsString("curl -H 'Authorization: Bearer abcdefgh12345' https://api.example.com")
	if strings.Contains(got, "abcdefgh12345") {
		t.Fatalf("bearer token not masked: %s", got)
	}
	if !strings.Contains(got, secretMarker) {
		t.Fatalf("marker missing: %s", got)
	}
	// ordinary URLs untouched
	if got := RedactSecretsString("GET https://example.com/path?q=1"); got != "GET https://example.com/path?q=1" {
		t.Fatalf("ordinary text altered: %s", got)
	}
}

func TestRedactSecretsPEMBlock(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	in, _ := json.Marshal(map[string]any{"key_material": pem})
	// Key-shaped catch fires first: the whole value is replaced.
	var m map[string]any
	_ = json.Unmarshal(RedactSecretsJSON(in), &m)
	if m["key_material"] != secretMarker {
		t.Fatalf("PEM under secret-shaped key not redacted: %v", m["key_material"])
	}
	// Value-shaped catch for PEM under a neutral key.
	in2, _ := json.Marshal(map[string]any{"blob": "prefix " + pem})
	_ = json.Unmarshal(RedactSecretsJSON(in2), &m)
	if strings.Contains(m["blob"].(string), "MIIEow") {
		t.Fatalf("PEM body leaked under neutral key: %v", m["blob"])
	}
}

func TestRedactSecretsJSONInvalidPassthrough(t *testing.T) {
	in := []byte("not json at all {{{")
	if got := RedactSecretsJSON(in); string(got) != string(in) {
		t.Fatalf("invalid JSON should pass through unchanged, got: %s", got)
	}
}

func TestRedactSecretsJSONKeyOrderNotRequired(t *testing.T) {
	// The redacted output is re-marshaled (key order not preserved). This is
	// fine for display/judge; assert it stays valid JSON and still redacts.
	in := []byte(`{"z_last":"ok","password":"x","a_first":{"token":"y"}}`)
	out := RedactSecretsJSON(in)
	if !json.Valid(out) {
		t.Fatalf("invalid JSON out: %s", out)
	}
	if strings.Contains(string(out), `"y"`) {
		t.Fatalf("nested token leaked: %s", out)
	}
}
