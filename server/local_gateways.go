package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// localGateway is an OpenAI/Anthropic-compatible model router preset. Most are
// local, with a stable loopback endpoint that gets probed; a few are cloud
// providers (Cloud=true) that are never probed and only prefill a BaseURL
// template. Users can still add any other gateway as a normal custom profile.
type localGateway struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Format      string `json:"format"`
	BaseURL     string `json:"base_url"`
	ModelHint   string `json:"model_hint,omitempty"`
	DocsURL     string `json:"docs_url,omitempty"`
	DefaultPort int    `json:"default_port"`
	Detected    bool   `json:"detected"`
	ModelCount  int    `json:"model_count,omitempty"`
	// Cloud marks a hosted provider: it carries no loopback port, is never
	// probed (no outbound call, no key sent), and only prefills a BaseURL
	// template the user completes.
	Cloud bool `json:"cloud,omitempty"`
	// Note tells the user how to finish wiring a cloud preset — what to replace
	// and whether a gateway is required.
	Note string `json:"note,omitempty"`
}

var localGatewayCatalog = func() []localGateway {
	return []localGateway{
		{ID: "magpie", Name: "Magpie", Format: "openai", BaseURL: "http://127.0.0.1:3425/v1", ModelHint: "group/<id>", DocsURL: "https://usemagpie.ai/docs/routing-groups", DefaultPort: 3425},
		{ID: "cc-switch", Name: "CC Switch", Format: "openai", BaseURL: "http://127.0.0.1:15721/v1", DocsURL: "https://github.com/farion1231/cc-switch", DefaultPort: 15721},
		{ID: "claude-code-router", Name: "Claude Code Router", Format: "openai", BaseURL: "http://127.0.0.1:3456/v1", DocsURL: "https://github.com/musistudio/claude-code-router", DefaultPort: 3456},
		{ID: "litellm", Name: "LiteLLM Proxy", Format: "openai", BaseURL: "http://127.0.0.1:4000/v1", DocsURL: "https://docs.litellm.ai/docs/simple_proxy", DefaultPort: 4000},
		{ID: "new-api", Name: "New API", Format: "openai", BaseURL: "http://127.0.0.1:3000/v1", DocsURL: "https://github.com/QuantumNous/new-api", DefaultPort: 3000},
		{ID: "one-api", Name: "One API", Format: "openai", BaseURL: "http://127.0.0.1:3000/v1", DocsURL: "https://github.com/songquanpeng/one-api", DefaultPort: 3000},
		{ID: "ollama", Name: "Ollama", Format: "openai", BaseURL: "http://127.0.0.1:11434/v1", DocsURL: "https://docs.ollama.com/api/openai-compatibility", DefaultPort: 11434},
		{ID: "lm-studio", Name: "LM Studio", Format: "openai", BaseURL: "http://127.0.0.1:1234/v1", DocsURL: "https://lmstudio.ai/docs/app/api/endpoints/openai", DefaultPort: 1234},
		{ID: "vllm", Name: "vLLM", Format: "openai", BaseURL: "http://127.0.0.1:8000/v1", DocsURL: "https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html", DefaultPort: 8000},
		{ID: "localai", Name: "LocalAI", Format: "openai", BaseURL: "http://127.0.0.1:8080/v1", DocsURL: "https://localai.io/basics/getting_started/", DefaultPort: 8080},
		{ID: "llama-cpp", Name: "llama.cpp server", Format: "openai", BaseURL: "http://127.0.0.1:8080/v1", DocsURL: "https://github.com/ggml-org/llama.cpp/tree/master/tools/server", DefaultPort: 8080},
		{ID: "jan", Name: "Jan", Format: "openai", BaseURL: "http://127.0.0.1:1337/v1", DocsURL: "https://jan.ai/docs/api", DefaultPort: 1337},
		{ID: "text-generation-webui", Name: "Text generation web UI", Format: "openai", BaseURL: "http://127.0.0.1:5000/v1", DocsURL: "https://github.com/oobabooga/text-generation-webui", DefaultPort: 5000},
		{ID: "koboldcpp", Name: "KoboldCpp", Format: "openai", BaseURL: "http://127.0.0.1:5001/v1", DocsURL: "https://github.com/LostRuins/koboldcpp", DefaultPort: 5001},
		{ID: "open-webui", Name: "Open WebUI", Format: "openai", BaseURL: "http://127.0.0.1:3000/api", DocsURL: "https://docs.openwebui.com/getting-started/api-access/", DefaultPort: 3000},
		{ID: "one-hub", Name: "One Hub", Format: "openai", BaseURL: "http://127.0.0.1:3000/v1", DocsURL: "https://github.com/Martial-Being/one-hub", DefaultPort: 3000},
		{ID: "done-hub", Name: "Done Hub", Format: "openai", BaseURL: "http://127.0.0.1:3000/v1", DocsURL: "https://github.com/deanxv/done-hub", DefaultPort: 3000},
		// Cloud providers: never probed (no loopback port, no key, no outbound call).
		// Azure OpenAI's v1 API is OpenAI-compatible — key-based Bearer auth, no
		// api-version — so format=openai reaches it directly against
		// {resource}.openai.azure.com/openai/v1 once the resource and deployment
		// name are filled in.
		{ID: "azure-openai", Name: "Azure OpenAI", Format: "openai", BaseURL: "https://<resource>.openai.azure.com/openai/v1", ModelHint: "<deployment-name>", DocsURL: "https://learn.microsoft.com/azure/ai-foundry/openai/api-version-lifecycle", Cloud: true, Note: "v1 API: replace <resource> with your Azure OpenAI resource and set the model to your deployment name. Key-based Bearer auth, no api-version needed."},
		// Bedrock has no OpenAI-native endpoint and needs AWS SigV4 (or its own
		// /model/.../converse path), neither of which the engine signs. It is
		// reached only through an OpenAI-compatible gateway, so the preset points
		// at the gateway, not at bedrock-runtime.
		{ID: "aws-bedrock", Name: "AWS Bedrock (via gateway)", Format: "openai", BaseURL: "http://127.0.0.1:4000/v1", ModelHint: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", DocsURL: "https://docs.litellm.ai/docs/providers/bedrock", Cloud: true, Note: "No native OpenAI endpoint: run an OpenAI-compatible gateway (LiteLLM or aws-samples/bedrock-access-gateway) configured for your AWS region. The engine cannot sign native SigV4 Bedrock calls."},
	}
}

// localGateways lists known local gateways and probes only their loopback
// endpoints. It never scans arbitrary ports or sends API keys.
func (s *Server) localGateways(w http.ResponseWriter, r *http.Request) {
	gateways := localGatewayCatalog()
	client := &http.Client{Timeout: 700 * time.Millisecond}
	var wg sync.WaitGroup
	for i := range gateways {
		if gateways[i].Cloud {
			continue // never probe a cloud provider: no loopback, no key, no outbound call
		}
		wg.Add(1)
		go func(g *localGateway) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), 900*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(g.BaseURL, "/")+"/models", nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
			resp.Body.Close()
			// 401/403 still proves a gateway is listening; only 200 can supply
			// a model count without credentials.
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				g.Detected = true
				return
			}
			if resp.StatusCode != http.StatusOK {
				return
			}
			var parsed struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if json.Unmarshal(body, &parsed) != nil {
				return
			}
			g.Detected = true
			g.ModelCount = len(parsed.Data)
		}(&gateways[i])
	}
	wg.Wait()
	writeJSON(w, 200, map[string]any{"gateways": gateways})
}
