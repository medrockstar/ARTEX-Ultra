package mcpserve

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPBackend forwards a whitelisted GET to the running ARTEX server's local API
// with the operator's bearer token. It is GET-only: NewHTTPBackend is the only
// constructor and Get is the only method, so nothing here can mutate state.
type HTTPBackend struct {
	base   string // e.g. http://127.0.0.1:8787
	token  string
	client *http.Client
}

func NewHTTPBackend(base, token string) *HTTPBackend {
	return &HTTPBackend{
		base:   strings.TrimRight(base, "/"),
		token:  token,
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

func (b *HTTPBackend) Get(ctx context.Context, path string) (int, []byte, error) {
	if !strings.HasPrefix(path, "/") {
		return 0, nil, fmt.Errorf("bad path")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.base+path, nil)
	if err != nil {
		return 0, nil, err
	}
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return resp.StatusCode, body, err
}
