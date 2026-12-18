package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/solidserver-mcp/services"
)

// newTestMux builds the HTTP mux with a throwaway client and a silent logger.
func newTestMux(t *testing.T) *http.ServeMux {
	t.Helper()

	client, err := services.NewSolidServerClient("solidserver.invalid", "token-id", "token-secret", true)
	if err != nil {
		t.Fatalf("NewSolidServerClient: %v", err)
	}

	return newHTTPMux(client, slog.New(slog.DiscardHandler), nil, TransportHTTP)
}

// newFakeUpstreamClient returns a client wired to a TLS server that answers
// every request with an empty successful list, standing in for a healthy
// appliance.
func newFakeUpstreamClient(t *testing.T) *services.APIClientWrapper {
	t.Helper()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(server.Close)

	host := strings.TrimPrefix(server.URL, "https://")
	client, err := services.NewSolidServerClient(host, "id", "secret", false)
	if err != nil {
		t.Fatalf("NewSolidServerClient: %v", err)
	}
	return client
}

// TestMCPEndpointRejectsCrossOriginPost guards the CSRF protection on /mcp.
// The MCP SDK enabled a zero-value CrossOriginProtection by default up to
// v1.5.0 and removed that default in v1.6.0, so the protection now lives in
// newHTTPMux. Without this test an SDK bump silently drops the check.
func TestMCPEndpointRejectsCrossOriginPost(t *testing.T) {
	mux := newTestMux(t)

	tests := []struct {
		name    string
		headers map[string]string
	}{
		{
			name:    "cross-site Sec-Fetch-Site",
			headers: map[string]string{"Sec-Fetch-Site": "cross-site"},
		},
		{
			name:    "mismatched Origin",
			headers: map[string]string{"Origin": "https://attacker.example"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			req.Host = "mcp.example"
			req.Header.Set("Content-Type", "application/json")
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Errorf("cross-origin POST to /mcp: got status %d, want %d", rec.Code, http.StatusForbidden)
			}
		})
	}
}

// TestMCPEndpointAllowsSameOriginPost ensures the CSRF middleware does not
// reject legitimate same-origin and non-browser requests.
func TestMCPEndpointAllowsSameOriginPost(t *testing.T) {
	mux := newTestMux(t)

	tests := []struct {
		name    string
		headers map[string]string
	}{
		{
			name:    "same-origin Sec-Fetch-Site",
			headers: map[string]string{"Sec-Fetch-Site": "same-origin"},
		},
		{
			name:    "matching Origin",
			headers: map[string]string{"Origin": "https://mcp.example"},
		},
		{
			name:    "no browser headers",
			headers: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			req.Host = "mcp.example"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("same-origin POST to /mcp: got status %d, want %d (body %q)", rec.Code, http.StatusOK, rec.Body.String())
			}
			// Assert on the JSON-RPC reply rather than just the status, so an
			// unregistered or renamed /mcp route fails here instead of passing
			// on a 404 that merely is not a 403.
			if body := rec.Body.String(); !strings.Contains(body, `"result"`) {
				t.Errorf("same-origin POST to /mcp: got body %q, want a JSON-RPC result", body)
			}
		})
	}
}

// TestHealthEndpoint checks the health route stays reachable.
func TestHealthEndpoint(t *testing.T) {
	mux := newTestMux(t)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health", http.NoBody)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health: got status %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("GET /health: got Content-Type %q, want %q", ct, "application/json")
	}
	if body := rec.Body.String(); !strings.Contains(body, `"status":"ok"`) {
		t.Errorf("GET /health: expected status ok in body %q", body)
	}
}

// TestReadyEndpoint verifies the /ready probe behavior.
func TestReadyEndpoint(t *testing.T) {
	t.Run("ready endpoint with failing upstream", func(t *testing.T) {
		mux := newTestMux(t)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ready", http.NoBody)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		// With invalid host "solidserver.invalid", upstream probe will fail with 503
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET /ready: got status %d, want %d", rec.Code, http.StatusServiceUnavailable)
		}
		if body := rec.Body.String(); !strings.Contains(body, `"status":"unavailable"`) {
			t.Errorf("GET /ready: expected unavailable status in body %q", body)
		}
	})

	t.Run("ready endpoint with healthy mock upstream", func(t *testing.T) {
		client := newFakeUpstreamClient(t)

		mux := newHTTPMux(client, slog.New(slog.DiscardHandler), nil, TransportHTTP)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ready", http.NoBody)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /ready: got status %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
		}
		if body := rec.Body.String(); !strings.Contains(body, `"status":"ready"`) {
			t.Errorf("GET /ready: expected ready status in body %q", body)
		}
	})
}

// fencedBody returns the one-line JSON body of a fenced tool result and fails
// unless the result is exactly one text block holding one fence.
func fencedBody(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("expected one content block, got %d", len(res.Content))
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content is %T, want text", res.Content[0])
	}
	lines := strings.Split(tc.Text, "\n")
	if len(lines) != 4 || lines[1] != `<untrusted-data source="solidserver">` || lines[3] != "</untrusted-data>" {
		t.Fatalf("not exactly one fenced block: %q", tc.Text)
	}
	return lines[2]
}

// TestMCPToolCallOverHTTP runs a tools/call through the real streamable HTTP
// handler and buildServer, so tool registration, the fence middleware and the
// SDK's HTTP layer are exercised together. The limit is written as 3.0 to cover
// argument decoding of an integral number on the wire.
func TestMCPToolCallOverHTTP(t *testing.T) {
	mux := newHTTPMux(newFakeUpstreamClient(t), slog.New(slog.DiscardHandler), nil, TransportHTTP)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).
		Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "solidserver_vlan_domain_list",
		Arguments: json.RawMessage(`{"limit":3.0}`),
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool returned an error result: %+v", res.Content)
	}
	if res.StructuredContent != nil {
		t.Errorf("StructuredContent = %v, want none", res.StructuredContent)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(fencedBody(t, res)), &out); err != nil {
		t.Fatalf("fenced body is not a JSON object: %v", err)
	}
	// The numeric Go type of a decoded JSON number differs between SDK
	// versions, so compare the printed value.
	if got := fmt.Sprint(out["limit"]); got != "3" {
		t.Errorf("limit = %s, want 3", got)
	}

	// A call the SDK rejects while decoding its arguments never reaches a
	// handler; the middleware must still fence that error text. The success-only
	// call above would not notice a factory that builds servers without it.
	bad, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "solidserver_vlan_domain_list",
		Arguments: json.RawMessage(`{"limit":3.5}`),
	})
	if err != nil {
		t.Fatalf("CallTool with a bad limit: %v", err)
	}
	if !bad.IsError {
		t.Fatal("expected an error result for a non-integer limit")
	}
	fencedBody(t, bad)
}

// The Unix socket transport end-to-end test lives in server_unix_test.go, which
// is built only on non-Windows platforms.
