package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/policy"
	"github.com/tphakala/solidserver-mcp/services"
	"github.com/tphakala/solidserver-mcp/tools"
)

// newTestCatalog builds a tool catalog at the given access level over client.
func newTestCatalog(t *testing.T, access policy.Access, client *services.APIClientWrapper) *tools.Catalog {
	t.Helper()
	c, err := tools.NewCatalog(&tools.CatalogOptions{
		Access: access,
		Client: client,
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	return c
}

// newTestMux builds the HTTP mux with a throwaway client and a silent logger.
func newTestMux(t *testing.T) *http.ServeMux {
	t.Helper()

	client, err := services.NewSolidServerClient("solidserver.invalid", "token-id", "token-secret", true)
	if err != nil {
		t.Fatalf("NewSolidServerClient: %v", err)
	}

	return newHTTPMux(client, slog.New(slog.DiscardHandler), newTestCatalog(t, policy.AccessFull, client), TransportHTTP)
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

		mux := newHTTPMux(client, slog.New(slog.DiscardHandler), newTestCatalog(t, policy.AccessFull, client), TransportHTTP)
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

// connectOverHTTP serves a catalog at the given access level through the real
// streamable HTTP handler and returns a connected client session.
func connectOverHTTP(t *testing.T, access policy.Access) *mcp.ClientSession {
	t.Helper()
	client := newFakeUpstreamClient(t)
	mux := newHTTPMux(client, slog.New(slog.DiscardHandler), newTestCatalog(t, access, client), TransportHTTP)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).
		Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// TestMCPToolCallOverHTTP runs a tools/call through the real streamable HTTP
// handler and newMCPServer, so tool registration, the fence middleware and the
// SDK's HTTP layer are exercised together. The limit is written as 3.0 to cover
// argument decoding of an integral number on the wire.
func TestMCPToolCallOverHTTP(t *testing.T) {
	cs := connectOverHTTP(t, policy.AccessFull)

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

// TestMCPToolsFollowAccessOverHTTP pins that the per-request server factory
// installs the catalog: at read access a client sees no write or delete tool and
// cannot call one. A factory that built servers without Install would list every
// tool and let the call through.
func TestMCPToolsFollowAccessOverHTTP(t *testing.T) {
	cs := connectOverHTTP(t, policy.AccessRead)

	listed, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make(map[string]bool, len(listed.Tools))
	for _, tool := range listed.Tools {
		names[tool.Name] = true
	}
	if !names["solidserver_ip_list"] {
		t.Error("read tool solidserver_ip_list is not listed at read access")
	}
	for _, hidden := range []string{"solidserver_ip_create", "solidserver_ip_delete"} {
		if names[hidden] {
			t.Errorf("%s is listed at read access", hidden)
		}
	}

	_, err = cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "solidserver_ip_create",
		Arguments: json.RawMessage(`{}`),
	})
	rpcErr, ok := errors.AsType[*jsonrpc.Error](err)
	if !ok || rpcErr.Code != jsonrpc.CodeInvalidParams {
		t.Fatalf("calling a hidden tool: error = %v, want JSON-RPC code %d", err, jsonrpc.CodeInvalidParams)
	}
}

// TestRunStartup pins the startup order: the client and the tool catalog are
// built before any transport starts, so a missing credential or an invalid tool
// policy fails run with nothing served. The http row uses a context that is already
// cancelled, so the transport shuts down at once. The stdio row is left out: it
// would read the test process's stdin.
func TestRunStartup(t *testing.T) {
	valid := func() *Config {
		return &Config{
			Transport:   TransportHTTP,
			Host:        "solidserver.invalid",
			TokenID:     "token-id",
			TokenSecret: "token-secret",
			HTTPHost:    "127.0.0.1",
			HTTPPort:    0,
			Access:      policy.AccessRead,
		}
	}
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"missing credentials", func(c *Config) { c.TokenID = "" }, "creating solidserver client"},
		{"unknown toolset", func(c *Config) { c.Toolsets = []string{"dnss"} }, "SOLIDSERVER_TOOLSETS"},
		{"unknown disabled tool", func(c *Config) { c.DisabledTools = []string{"solidserver_nope"} }, "SOLIDSERVER_DISABLED_TOOLS"},
		{"unset access level", func(c *Config) { c.Access = 0 }, "invalid tool policy"},
		{"http transport stops on cancel", func(*Config) {}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid()
			tt.mutate(cfg)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			err := run(ctx, cfg, slog.New(slog.DiscardHandler))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("run returned %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("run error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestRunLogsToolPolicy pins the startup log line an operator reads to see why a
// tool is missing: the access level, the policy summary and the hidden tools.
func TestRunLogsToolPolicy(t *testing.T) {
	cfg := &Config{
		Transport:   TransportHTTP,
		Host:        "solidserver.invalid",
		TokenID:     "token-id",
		TokenSecret: "token-secret",
		HTTPHost:    "127.0.0.1",
		Access:      policy.AccessRead,
		Toolsets:    []string{"dns"},
	}
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(ctx, cfg, slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, want := range []string{`msg="tool policy"`, "access=read", "classes=read", "toolsets=dns", "exposed=", "solidserver_dns_record_create", "solidserver_ip_list"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("startup log lacks %q:\n%s", want, buf.String())
		}
	}
}

// TestGuardrailsFromConfig pins that every protected and allowed list in the
// config reaches the guardrails the handlers enforce. A dropped copy would
// leave the operator's list silently ignored and every write allowed.
func TestGuardrailsFromConfig(t *testing.T) {
	cfg := &Config{
		ProtectedSpaces:  []string{"prod"},
		ProtectedZones:   []string{"corp.internal"},
		ProtectedSubnets: []string{"10.0.0.0/8"},
		AllowedSpaces:    []string{"dev"},
		AllowedZones:     []string{"lab.example.com"},
		AllowedSubnets:   []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")},
	}
	want := &tools.Guardrails{
		ProtectedSpaces:  cfg.ProtectedSpaces,
		ProtectedZones:   cfg.ProtectedZones,
		ProtectedSubnets: cfg.ProtectedSubnets,
		AllowedSpaces:    cfg.AllowedSpaces,
		AllowedZones:     cfg.AllowedZones,
		AllowedSubnets:   cfg.AllowedSubnets,
	}
	if got := guardrailsFromConfig(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("guardrailsFromConfig = %+v, want %+v", got, want)
	}
}

// TestRunWarnsAboutUnscopedWrites pins that startup names the exposed write
// tools no configured allow list limits, so an operator who allow-lists only
// zones sees that the VLAN tools stay open, and that a server with no allow list
// does not warn.
func TestRunWarnsAboutUnscopedWrites(t *testing.T) {
	base := Config{
		Transport:   TransportHTTP,
		Host:        "solidserver.invalid",
		TokenID:     "token-id",
		TokenSecret: "token-secret",
		HTTPHost:    "127.0.0.1",
		Access:      policy.AccessFull,
		Toolsets:    []string{"dns", "vlan"},
	}
	runLog := func(cfg *Config) string {
		var buf bytes.Buffer
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := run(ctx, cfg, slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
			t.Fatalf("run: %v", err)
		}
		return buf.String()
	}
	warnLines := func(log string) []string {
		var out []string
		for line := range strings.SplitSeq(log, "\n") {
			if strings.Contains(line, "level=WARN") {
				out = append(out, line)
			}
		}
		return out
	}

	withZones := base
	withZones.AllowedZones = []string{"lab.example.com"}
	lines := warnLines(runLog(&withZones))
	if len(lines) != 1 {
		t.Fatalf("expected one warning, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "solidserver_vlan_create") || strings.Contains(lines[0], "solidserver_dns_record_create") {
		t.Errorf("warning should name the VLAN tools and not the zone-limited DNS tools: %s", lines[0])
	}

	if lines := warnLines(runLog(&base)); len(lines) != 0 {
		t.Errorf("no allow list is set, but startup warned: %v", lines)
	}
}

// The Unix socket transport end-to-end test lives in server_unix_test.go, which
// is built only on non-Windows platforms.

// TestAllowListsReachTheHandlersFromTheEnvironment loads the three allow lists
// from the environment, builds the catalog the way run does, and calls one
// write tool outside each list over a session. Deleting the line that copies a
// list in guardrailsFromConfig leaves that call unrefused, so each list has its
// own subtest. The refusals happen before any appliance request, so the client
// can point at an unresolvable host.
func TestAllowListsReachTheHandlersFromTheEnvironment(t *testing.T) {
	t.Setenv(envHost, "solidserver.invalid")
	t.Setenv(envTokenID, "token-id")
	t.Setenv(envTokenSecret, "token-secret")
	for _, name := range []string{envAccess, envReadOnly, envToolsets, envDisabledTools, envProtectedSpaces, envProtectedZones, envProtectedSubnets, envTransport} {
		t.Setenv(name, "")
	}
	t.Setenv(envAllowedSpaces, "dev")
	t.Setenv(envAllowedZones, "lab.example.com")
	t.Setenv(envAllowedSubnets, "10.1.0.0/24")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	client, err := newClientFromConfig(&cfg)
	if err != nil {
		t.Fatalf("newClientFromConfig: %v", err)
	}
	c, err := tools.NewCatalog(&tools.CatalogOptions{
		Access: cfg.Access, Guardrails: guardrailsFromConfig(&cfg), Client: client, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	cs := connectSession(t, c)

	calls := []struct{ name, tool, args, want string }{
		{"spaces", "solidserver_space_delete", `{"name":"prod"}`, "SOLIDSERVER_ALLOWED_SPACES"},
		{"zones", "solidserver_dns_zone_delete", `{"zone":"corp.internal"}`, "SOLIDSERVER_ALLOWED_ZONES"},
		{"subnets", "solidserver_dhcp_static_delete", `{"server":"dhcp1","ip":"10.9.0.1"}`, "SOLIDSERVER_ALLOWED_SUBNETS"},
	}
	for _, call := range calls {
		t.Run(call.name, func(t *testing.T) {
			isError, text := callToolText(t, cs, call.tool, call.args)
			if !isError || !strings.Contains(text, call.want) {
				t.Errorf("%s was not refused by %s: isError=%v text=%q", call.tool, call.want, isError, text)
			}
		})
	}
}

// connectSession serves the catalog over an in-memory transport and returns a
// connected client session.
func connectSession(t *testing.T, c *tools.Catalog) *mcp.ClientSession {
	t.Helper()
	server := c.NewServer(&mcp.Implementation{Name: "solidserver-mcp", Version: "test"})
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ss, err := server.Connect(t.Context(), serverTransport, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// callToolText calls a tool and returns whether it reported an error and its
// text content.
func callToolText(t *testing.T, cs *mcp.ClientSession, tool, args string) (isError bool, text string) {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: json.RawMessage(args)})
	if err != nil {
		t.Fatalf("CallTool %s: %v", tool, err)
	}
	var b strings.Builder
	for _, block := range res.Content {
		if tc, ok := block.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return res.IsError, b.String()
}
