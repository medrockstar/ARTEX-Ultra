package sandbox

import (
	"strings"
	"testing"
)

func TestScrubEnvironDropsSecrets(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"OPENAI_API_KEY=sk-leak",
		"ARTEX_PG_DSN=postgres://leak",
		"MY_DB_PASSWORD=leak",
		"GITHUB_TOKEN=leak",
		"HOME=/root",
		"KEEP_THIS=ok",
	}
	got := scrubEnviron(in)
	has := func(prefix string) bool {
		for _, kv := range got {
			if strings.HasPrefix(kv, prefix) {
				return true
			}
		}
		return false
	}
	for _, leaked := range []string{"OPENAI_API_KEY=", "ARTEX_PG_DSN=", "MY_DB_PASSWORD=", "GITHUB_TOKEN="} {
		if has(leaked) {
			t.Fatalf("secret %q leaked into sandbox environ", leaked)
		}
	}
	for _, kept := range []string{"PATH=", "HOME=", "KEEP_THIS="} {
		if !has(kept) {
			t.Fatalf("dropped non-secret var %q", kept)
		}
	}
}
