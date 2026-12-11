package tools

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// connectVlanTools registers only the VLAN tools against a fake appliance and
// returns a connected client session plus the fake. It mirrors
// connectResources so tools/call goes through the SDK's argument decoding and
// result handling, which direct handler calls skip.
func connectVlanTools(t *testing.T, status int, body string) (*mcp.ClientSession, *fakeAppliance) {
	t.Helper()
	client, fake := newFakeAppliance(t, status, body)
	cs := connectServer(t, func(s *mcp.Server) { RegisterVlanTools(s, client, testLogger(), nil) })
	return cs, fake
}

// callVlanDomainList calls solidserver_vlan_domain_list with raw JSON
// arguments. It fails the test on a protocol error; a tool-level error is
// returned as an IsError result.
func callVlanDomainList(t *testing.T, cs *mcp.ClientSession, args string) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "solidserver_vlan_domain_list",
		Arguments: json.RawMessage(args),
	})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", args, err)
	}
	return res
}

func TestCallToolAcceptsIntegralNumbers(t *testing.T) {
	tests := []struct {
		name       string
		args       string
		wantLimit  string
		wantOffset string
	}{
		{"canonical integer", `{"limit":3}`, "3", "0"},
		{"integer written with a fraction", `{"limit":3.0}`, "3", "0"},
		{"exponent form and fraction on offset", `{"limit":1e2,"offset":2.0}`, "100", "2"},
		// clampLimit (tools.go) caps an in-range int32 at maxListLimit.
		{"int32 max is clamped, not rejected", `{"limit":2147483647}`, "1000", "0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs, fake := connectVlanTools(t, http.StatusOK, `{"data":[]}`)
			res := callVlanDomainList(t, cs, tt.args)
			if res.IsError {
				t.Fatalf("args %s: tool returned an error result: %+v", tt.args, res.Content)
			}
			q := fake.lastQuery()
			if got := q.Get("limit"); got != tt.wantLimit {
				t.Errorf("args %s: appliance limit = %q, want %q", tt.args, got, tt.wantLimit)
			}
			if got := q.Get("offset"); got != tt.wantOffset {
				t.Errorf("args %s: appliance offset = %q, want %q", tt.args, got, tt.wantOffset)
			}
		})
	}
}

func TestCallToolRejectsNonInt32Numbers(t *testing.T) {
	for _, args := range []string{`{"limit":3.5}`, `{"limit":2147483648}`} {
		t.Run(args, func(t *testing.T) {
			cs, fake := connectVlanTools(t, http.StatusOK, `{"data":[]}`)
			res := callVlanDomainList(t, cs, args)
			if !res.IsError {
				t.Errorf("args %s: expected an error result", args)
			}
			if n := fake.count(); n != 0 {
				t.Errorf("args %s: %d appliance request(s) sent for rejected arguments", args, n)
			}
		})
	}
}

func TestCallToolApplianceErrorResult(t *testing.T) {
	cs, _ := connectVlanTools(t, http.StatusInternalServerError, `{"errno":"500","errmsg":"boom"}`)
	res := callVlanDomainList(t, cs, `{}`)

	if !res.IsError {
		t.Fatal("expected an error result for an appliance 500")
	}
	var text strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text.WriteString(tc.Text)
		}
	}
	for _, want := range []string{untrustedOpen, "status 500"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("error text %q does not contain %q", text.String(), want)
		}
	}
	// go-sdk v1.9.1 mcp/server.go:466-469 skips output marshaling for an
	// IsError result; v1.7.0 attached the handler's zero-value output. If a
	// future SDK restores it, revisit the release note about this change.
	if res.StructuredContent != nil {
		t.Errorf("error result carries StructuredContent: %v", res.StructuredContent)
	}
}

func TestCallUnknownToolCode(t *testing.T) {
	cs, _ := connectVlanTools(t, http.StatusOK, `{"data":[]}`)
	_, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "solidserver_nope"})
	if got := wireCode(t, err); got != jsonrpc.CodeInvalidParams {
		t.Errorf("unknown tool: code = %d, want %d", got, jsonrpc.CodeInvalidParams)
	}
}
