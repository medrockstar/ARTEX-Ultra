package scope

import (
	"strings"
	"testing"
)

func setEnforceOff(t *testing.T, v string) {
	t.Helper()
	t.Setenv(EnforceEnv, v)
}

func newScope() *Manager {
	m := &Manager{scopes: map[int64]*taskScope{}}
	return m
}

func TestCheckTable(t *testing.T) {
	tests := []struct {
		name     string
		targets  []string
		llm      string
		taskID   int64
		host     string
		want     bool
		wantReas string
	}{
		{name: "hostname target allowed", targets: []string{"example.com"}, taskID: 7, host: "example.com", want: true, wantReas: "target"},
		{name: "case-insensitive host", targets: []string{"Example.COM"}, taskID: 7, host: "EXAMPLE.com", want: true, wantReas: "target"},
		{name: "host with port stripped", targets: []string{"example.com:8443"}, taskID: 7, host: "example.com:9000", want: true, wantReas: "target"},
		{name: "URL target normalized", targets: []string{"https://example.com:8443/p"}, taskID: 7, host: "example.com", want: true, wantReas: "target"},
		{name: "foreign host denied", targets: []string{"example.com"}, taskID: 7, host: "evil.example.net", want: false, wantReas: DeniedReason},
		{name: "lookalike suffix denied", targets: []string{"example.com"}, taskID: 7, host: "notexample.com", want: false, wantReas: DeniedReason},
		{name: "bare IP target", targets: []string{"10.1.2.3"}, taskID: 7, host: "10.1.2.3", want: true, wantReas: "target"},
		{name: "other IP denied", targets: []string{"10.1.2.3"}, taskID: 7, host: "10.1.2.4", want: false, wantReas: DeniedReason},
		{name: "CIDR target covers IP", targets: []string{"10.0.0.0/8"}, taskID: 7, host: "10.200.1.1", want: true, wantReas: "target"},
		{name: "outside CIDR denied", targets: []string{"10.0.0.0/8"}, taskID: 7, host: "192.168.1.1", want: false, wantReas: DeniedReason},
		{name: "loopback allowed with no scope", taskID: 7, host: "127.0.0.1", want: true, wantReas: "loopback"},
		{name: "localhost allowed with no scope", taskID: 7, host: "localhost", want: true, wantReas: "loopback"},
		{name: "ipv6 loopback allowed", taskID: 7, host: "[::1]:8080", want: true, wantReas: "loopback"},
		{name: "no scope fails closed", taskID: 7, host: "example.com", want: false, wantReas: DeniedReason},
		{name: "no scope fails closed for RFC1918", taskID: 7, host: "192.168.0.1", want: false, wantReas: DeniedReason},
		{name: "cleared scope fails closed", targets: []string{}, taskID: 7, host: "example.com", want: false, wantReas: DeniedReason},
		{name: "llm endpoint allowed", llm: "gateway.internal", taskID: 7, host: "gateway.internal:443", want: true, wantReas: "llm-endpoint"},
		{name: "non-task run allowed", taskID: 0, host: "anything.example", want: true, wantReas: "non-task-run"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newScope()
			if tc.targets != nil || strings.Contains(tc.name, "cleared") {
				m.SetTaskScope(tc.taskID, tc.targets)
			}
			if tc.llm != "" {
				m.SetLLMEndpoint(tc.llm)
			}
			got, reason := m.Check(tc.taskID, tc.host)
			if got != tc.want || reason != tc.wantReas {
				t.Fatalf("Check(%d, %q) = (%v, %q), want (%v, %q)", tc.taskID, tc.host, got, reason, tc.want, tc.wantReas)
			}
		})
	}
}

func TestCheckEnforceOff(t *testing.T) {
	setEnforceOff(t, "off")
	m := newScope()
	m.SetTaskScope(1, []string{"example.com"})
	got, reason := m.Check(1, "evil.example.net")
	if !got || reason != "scope-enforcement-off" {
		t.Fatalf("enforcement off should allow: got (%v, %q)", got, reason)
	}
}

func TestCheckCIDRCommands(t *testing.T) {
	m := newScope()
	m.SetTaskScope(9, []string{"10.0.0.0/8"})
	cases := []struct {
		host string
		want bool
	}{
		{"10.0.0.0/8", true},  // exact match
		{"10.1.0.0/16", true}, // contained
		{"10.0.0.0/4", false}, // broader than allowed
		{"11.0.0.0/8", false}, // disjoint
	}
	for _, tc := range cases {
		if got, _ := m.Check(9, tc.host); got != tc.want {
			t.Fatalf("Check(9, %q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestExtractHosts(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    []string
	}{
		{name: "curl URL", command: `curl -s https://target.example.com/api`, want: []string{"target.example.com"}},
		{name: "curl two URLs", command: "curl http://a.com http://b.org", want: []string{"a.com", "b.org"}},
		{name: "nmap host", command: "nmap -sV -p 443 target.example.com", want: []string{"target.example.com"}},
		{name: "nmap numeric-only args filtered", command: "nmap -p 80,443 -T4 10.0.0.5", want: []string{"10.0.0.5"}},
		{name: "nmap CIDR", command: "nmap 10.0.0.0/24", want: []string{"10.0.0.0/24"}},
		{name: "nc with port", command: "nc -vz 10.1.1.1 22", want: []string{"10.1.1.1"}},
		{name: "wget URL", command: `wget -qO- "http://10.0.0.9:8080/x"`, want: []string{"10.0.0.9"}},
		{name: "httpx URL flag", command: "httpx -u https://scanme.sh", want: []string{"scanme.sh"}},
		{name: "nuclei target", command: "nuclei -t nuclei/http -target example.com", want: []string{"example.com"}},
		{name: "user@host skipped", command: "ssh admin@10.0.0.3", want: []string{"10.0.0.3"}},
		{name: "unrelated command", command: "ls -la && cat report.md", want: nil},
		{name: "chained commands", command: "nmap example.com; curl http://other.io", want: []string{"example.com", "other.io"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractHosts(tc.command)
			if len(got) != len(tc.want) {
				t.Fatalf("ExtractHosts(%q) = %v, want %v", tc.command, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("ExtractHosts(%q) = %v, want %v", tc.command, got, tc.want)
				}
			}
		})
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"HTTPS://Example.com:8443/a": "example.com",
		"example.com:80":             "example.com",
		"[::1]:8080":                 "::1",
		" 10.0.0.1 ":                 "10.0.0.1",
		"10.0.0.0/8":                 "10.0.0.0/8",
		"":                           "",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Fatalf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}
