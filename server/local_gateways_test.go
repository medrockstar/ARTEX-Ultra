package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestLocalGatewayCatalogCoversCommonRouters(t *testing.T) {
	seen := map[string]bool{}
	cloud := map[string]bool{}
	for _, g := range localGatewayCatalog() {
		seen[g.ID] = true
		if g.Name == "" || g.BaseURL == "" {
			t.Fatalf("incomplete gateway: %+v", g)
		}
		if g.Cloud {
			cloud[g.ID] = true
			if g.DefaultPort != 0 {
				t.Errorf("cloud gateway %s must not carry a loopback port", g.ID)
			}
			if g.Note == "" {
				t.Errorf("cloud gateway %s needs a setup note", g.ID)
			}
		} else if g.DefaultPort == 0 {
			t.Fatalf("local gateway missing port: %+v", g)
		}
	}
	for _, id := range []string{"magpie", "cc-switch", "claude-code-router", "litellm", "ollama", "lm-studio"} {
		if !seen[id] {
			t.Errorf("missing gateway %s", id)
		}
	}
	for _, id := range []string{"azure-openai", "aws-bedrock"} {
		if !seen[id] {
			t.Errorf("missing cloud gateway %s", id)
		}
		if !cloud[id] {
			t.Errorf("gateway %s must be marked cloud", id)
		}
	}
}

func TestLocalGatewaysProbeLoopbackModels(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "local-model"}}})
	}))
	defer upstream.Close()

	old := localGatewayCatalog
	localGatewayCatalog = func() []localGateway {
		return []localGateway{{ID: "test", Name: "Test", Format: "openai", BaseURL: upstream.URL, DefaultPort: 1}}
	}
	defer func() { localGatewayCatalog = old }()

	rec := httptest.NewRecorder()
	(&Server{}).localGateways(rec, httptest.NewRequest(http.MethodGet, "/api/llm/gateways", nil))
	var result struct {
		Gateways []localGateway `json:"gateways"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Gateways) != 1 || !result.Gateways[0].Detected || result.Gateways[0].ModelCount != 1 {
		t.Fatalf("result=%+v", result)
	}
}

func TestLocalGatewaysSkipCloudProviders(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "x"}}})
	}))
	defer upstream.Close()

	old := localGatewayCatalog
	localGatewayCatalog = func() []localGateway {
		return []localGateway{{ID: "cloudy", Name: "Cloudy", Format: "openai", BaseURL: upstream.URL, Cloud: true, Note: "setup"}}
	}
	defer func() { localGatewayCatalog = old }()

	rec := httptest.NewRecorder()
	(&Server{}).localGateways(rec, httptest.NewRequest(http.MethodGet, "/api/llm/gateways", nil))
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("cloud provider was probed (%d hits)", n)
	}
	var result struct {
		Gateways []localGateway `json:"gateways"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Gateways) != 1 || result.Gateways[0].Detected {
		t.Fatalf("result=%+v", result)
	}
}
