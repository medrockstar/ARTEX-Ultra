// Package mcpserve exposes ARTEX as a Model Context Protocol server over stdio,
// so another agent can drive it. v1 is a deliberately SAFE, READ-ONLY facade
// over the local /api/v1 HTTP surface: every tool is a GET whitelisted here, so
// an MCP client can read tasks, findings, assets, the report and stats, but
// cannot create, pause, retest or otherwise mutate state — that is impossible by
// construction (no POST path is reachable). Auth is the operator's own API
// token, forwarded as a bearer; the facade holds no privileges of its own.
//
// Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio
// framing). The dispatch is pure (handle) so it is unit-tested without a socket.
package mcpserve

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
)

const protocolVersion = "2024-11-05"

// apiTool is one whitelisted GET endpoint. The zero mutating verbs are the whole
// point: a tool can only ever be a GET against Path, optionally with a single
// {id} path segment and a fixed set of allowed query params.
type apiTool struct {
	Name    string
	Desc    string
	Path    string   // e.g. "/api/v1/tasks" or "/api/v1/tasks/{id}"
	IDParam string   // name of the arg that fills {id}, "" if Path has no {id}
	Query   []string // allowed query param names (ignored if absent from args)
}

// SafeTools is the complete v1 surface. Adding anything here must stay GET-only.
var SafeTools = []apiTool{
	{Name: "list_tasks", Desc: "List pentest tasks (engagements).", Path: "/api/v1/tasks"},
	{Name: "get_task", Desc: "Get one task by id.", Path: "/api/v1/tasks/{id}", IDParam: "id"},
	{Name: "list_findings", Desc: "List confirmed findings; optional task filter.", Path: "/api/v1/findings", Query: []string{"task"}},
	{Name: "get_finding", Desc: "Get one finding by id.", Path: "/api/v1/findings/{id}", IDParam: "id"},
	{Name: "list_assets", Desc: "List assets in scope; optional task filter.", Path: "/api/v1/assets", Query: []string{"task", "type"}},
	{Name: "report", Desc: "Get the engagement report; optional task filter.", Path: "/api/v1/report", Query: []string{"task"}},
	{Name: "stats", Desc: "Get summary stats.", Path: "/api/v1/stats"},
}

// Backend performs an authenticated GET against the local API and returns the
// HTTP status and raw body. Kept as an interface so tests need no socket.
type Backend interface {
	Get(ctx context.Context, path string) (status int, body []byte, err error)
}

type Server struct {
	Name    string
	Version string
	tools   []apiTool
	backend Backend
}

func New(name, version string, backend Backend) *Server {
	return &Server{Name: name, Version: version, tools: SafeTools, backend: backend}
}

// ----- JSON-RPC 2.0 -----

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"` // absent => notification
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *Server) ok(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
}
func (s *Server) fail(id json.RawMessage, code int, msg string) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

// Serve runs the stdio loop until EOF. One JSON-RPC message per line.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(s.fail(nil, -32700, "parse error"))
			continue
		}
		resp := s.handle(ctx, &req)
		if resp == nil { // notification: no reply
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

// handle dispatches one request. Returns nil for notifications (no id). Pure
// apart from the backend call in tools/call.
func (s *Server) handle(ctx context.Context, req *rpcRequest) *rpcResponse {
	isNotification := len(req.ID) == 0
	switch req.Method {
	case "initialize":
		return s.ok(req.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": s.Name, "version": s.Version},
		})
	case "notifications/initialized":
		return nil
	case "ping":
		return s.ok(req.ID, map[string]any{})
	case "tools/list":
		return s.ok(req.ID, map[string]any{"tools": s.toolDescriptors()})
	case "tools/call":
		if isNotification {
			return nil
		}
		return s.callTool(ctx, req)
	default:
		if isNotification {
			return nil
		}
		return s.fail(req.ID, -32601, "method not found: "+req.Method)
	}
}

func (s *Server) toolDescriptors() []map[string]any {
	out := make([]map[string]any, 0, len(s.tools))
	for _, t := range s.tools {
		props := map[string]any{}
		required := []string{}
		if t.IDParam != "" {
			props[t.IDParam] = map[string]any{"type": "string", "description": "resource id"}
			required = append(required, t.IDParam)
		}
		for _, q := range t.Query {
			props[q] = map[string]any{"type": "string", "description": "optional filter: " + q}
		}
		out = append(out, map[string]any{
			"name":        t.Name,
			"description": t.Desc + " (read-only)",
			"inputSchema": map[string]any{"type": "object", "properties": props, "required": required},
		})
	}
	return out
}

func (s *Server) findTool(name string) (apiTool, bool) {
	for _, t := range s.tools {
		if t.Name == name {
			return t, true
		}
	}
	return apiTool{}, false
}

func (s *Server) callTool(ctx context.Context, req *rpcRequest) *rpcResponse {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	_ = json.Unmarshal(req.Params, &p)
	tool, ok := s.findTool(p.Name)
	if !ok {
		// Anything not in the read-only whitelist is simply unknown.
		return s.fail(req.ID, -32602, "unknown tool: "+p.Name)
	}
	path, err := buildPath(tool, p.Arguments)
	if err != nil {
		return s.fail(req.ID, -32602, err.Error())
	}
	status, body, err := s.backend.Get(ctx, path)
	if err != nil {
		return s.ok(req.ID, errorContent("backend error: "+err.Error()))
	}
	if status < 200 || status >= 300 {
		return s.ok(req.ID, errorContent(fmt.Sprintf("api returned %d: %s", status, truncate(string(body), 500))))
	}
	return s.ok(req.ID, map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(body)}},
		"isError": false,
	})
}

// buildPath substitutes {id} and appends allowed query params. GET only; it can
// never produce a mutating request.
func buildPath(t apiTool, args map[string]any) (string, error) {
	path := t.Path
	if t.IDParam != "" {
		raw, ok := args[t.IDParam]
		id := strings.TrimSpace(fmt.Sprintf("%v", raw))
		if !ok || id == "" || raw == nil {
			return "", fmt.Errorf("%s is required", t.IDParam)
		}
		path = strings.ReplaceAll(path, "{"+t.IDParam+"}", url.PathEscape(id))
	}
	q := url.Values{}
	for _, key := range t.Query {
		if v, ok := args[key]; ok && v != nil {
			if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
				q.Set(key, s)
			}
		}
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return path, nil
}

func errorContent(msg string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": msg}}, "isError": true}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
