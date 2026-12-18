package tools

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/solidserver-mcp/services"
)

// fakeAppliance stands in for a SolidServer appliance. The real client is
// pointed at it over TLS, so these tests exercise request construction,
// signing, transport and response decoding rather than mocking them away.
type fakeAppliance struct {
	server *httptest.Server

	mu       sync.Mutex
	requests []recordedRequest

	// status and body are the default reply for any path without a per-path
	// override in responses.
	status int
	body   string

	// responses overrides the reply for specific API paths. A handler that makes
	// more than one call (a resolve step then a mutation) can then get a body
	// shaped like each endpoint, instead of decoding one global body as every
	// response type. Empty by default, so callers that only set status/body are
	// unaffected.
	responses map[string]fakeResponse

	// queued holds sequenced replies per API path: each request to the path pops
	// the first one, and once the queue is empty the reply falls back to responses
	// and then to the default. It lets a handler that calls one endpoint several
	// times see a different answer each time.
	queued map[string][]fakeResponse
}

type fakeResponse struct {
	status int
	body   string
}

type recordedRequest struct {
	method string
	path   string
	query  url.Values
	body   string
}

// newFakeAppliance starts a TLS test server returning the given status and body
// for every request, and returns a client wired to it.
func newFakeAppliance(t *testing.T, status int, body string) (*services.APIClientWrapper, *fakeAppliance) {
	t.Helper()

	fake := &fakeAppliance{status: status, body: body}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqBody, _ := io.ReadAll(r.Body)
		fake.mu.Lock()
		fake.requests = append(fake.requests, recordedRequest{
			method: r.Method,
			path:   r.URL.Path,
			query:  r.URL.Query(),
			body:   string(reqBody),
		})
		status, body := fake.status, fake.body
		if resp, ok := fake.responses[r.URL.Path]; ok {
			status, body = resp.status, resp.body
		}
		if q := fake.queued[r.URL.Path]; len(q) > 0 {
			status, body = q[0].status, q[0].body
			fake.queued[r.URL.Path] = q[1:]
		}
		fake.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(fake.server.Close)

	// The client builds https://<host>/api/v2.0, and sslVerify=false sets
	// InsecureSkipVerify, which is what lets it accept the test certificate.
	host := strings.TrimPrefix(fake.server.URL, "https://")
	client, err := services.NewSolidServerClient(host, "token-id", "token-secret", false)
	if err != nil {
		t.Fatalf("NewSolidServerClient: %v", err)
	}
	return client, fake
}

// setResponse overrides the reply for one API path, leaving every other path on
// the default status/body. It lets a test whose handler makes a resolve call and
// then a mutation return a body shaped like each endpoint, so the mutation does
// not decode the resolve body as its own success type, and lets a resolve step
// return an error status while the mutation stays healthy.
func (f *fakeAppliance) setResponse(path string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.responses == nil {
		f.responses = make(map[string]fakeResponse)
	}
	f.responses[path] = fakeResponse{status: status, body: body}
}

// queueResponses appends sequenced replies for one API path; see queued. Avoid
// 429, 502, 503 and 504 for a GET: the client transport retries those and would
// consume the next queued reply. A POST is re-sent only after a 429 (a failed
// dial or proxy connect never reaches the fake), so keep 429 out of queued add
// replies too (services/retry.go, mayRetryStatus and requestNeverSent).
func (f *fakeAppliance) queueResponses(path string, rs ...fakeResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queued == nil {
		f.queued = make(map[string][]fakeResponse)
	}
	f.queued[path] = append(f.queued[path], rs...)
}

// addedAddresses returns the address_hostaddr of every recorded request to the
// address add endpoint, in request order.
func addedAddresses(t *testing.T, f *fakeAppliance) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var addrs []string
	for _, r := range f.requests {
		if r.path != pathAddrAdd {
			continue
		}
		var in struct {
			Hostaddr string `json:"address_hostaddr"`
		}
		if err := json.Unmarshal([]byte(r.body), &in); err != nil {
			t.Fatalf("decode add request body %q: %v", r.body, err)
		}
		addrs = append(addrs, in.Hostaddr)
	}
	return addrs
}

// resolveWhere finds the "where" query recorded for a request to path. The fake
// ignores the query when choosing a response, so this is the only way a test can
// pin that a resolve step scoped its filter correctly.
func resolveWhere(t *testing.T, f *fakeAppliance, path string) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.requests {
		if r.path == path {
			return r.query.Get("where")
		}
	}
	t.Fatalf("no recorded request to %s", path)
	return ""
}

// scopeRowsBody builds a dhcp/scope/list response body with n rows, to exercise
// the truncation fail-closed path when a resolve fills the whole page.
func scopeRowsBody(t *testing.T, n int) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"data":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"scope_net_addr":"192.0.2.0","scope_size":"256"}`)
	}
	b.WriteString(`]}`)
	return b.String()
}

// staticRowsBody builds a dhcp/static/list response body with n rows, to exercise
// the group guard's truncation fail-closed path.
func staticRowsBody(t *testing.T, n int) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"data":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"static_addr":"192.0.2.50"}`)
	}
	b.WriteString(`]}`)
	return b.String()
}

// lastPath returns the path of the most recent request, or "" if none.
func (f *fakeAppliance) lastPath() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		return ""
	}
	return f.requests[len(f.requests)-1].path
}

func (f *fakeAppliance) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// paths returns a copy of the recorded request paths. The test server writes
// f.requests from its own goroutine, so callers must not reach into the slice
// directly even after the response has been read.
func (f *fakeAppliance) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.requests))
	for i, r := range f.requests {
		out[i] = r.path
	}
	return out
}

func testLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// fakeCalled reports whether the fake appliance recorded a request to path.
func fakeCalled(fake *fakeAppliance, path string) bool {
	for _, p := range fake.paths() {
		if p == path {
			return true
		}
	}
	return false
}

// newTestCatalog builds a catalog from o and fails the test when it is
// invalid. A zero Logger becomes a discard logger.
func newTestCatalog(t *testing.T, o *CatalogOptions) *Catalog {
	t.Helper()
	if o.Logger == nil {
		o.Logger = testLogger()
	}
	c, err := NewCatalog(o)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	return c
}

// connectCatalog builds a catalog from o, builds an in-memory MCP server with
// Catalog.NewServer, as the production constructor does, and returns a connected client session. It is the single place the catalog
// install, NewInMemoryTransports and Connect wiring lives, shared by the tool,
// resource, prompt and quality tests so those call sites could not drift.
func connectCatalog(t *testing.T, o *CatalogOptions) *mcp.ClientSession {
	t.Helper()
	cs, _ := connectCatalogWith(t, o)
	return cs
}

// connectCatalogWith is connectCatalog that also returns the catalog.
func connectCatalogWith(t *testing.T, o *CatalogOptions) (*mcp.ClientSession, *Catalog) {
	t.Helper()

	c := newTestCatalog(t, o)
	server := c.NewServer(&mcp.Implementation{Name: "solidserver-mcp", Version: "test"})

	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx := t.Context()

	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })

	clientSession, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).
		Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() { _ = clientSession.Close() })

	return clientSession, c
}

// wireCode returns the JSON-RPC error code a client session received. It fails
// the test when err is not a JSON-RPC error, which includes a nil err.
func wireCode(t *testing.T, err error) int64 {
	t.Helper()
	we, ok := errors.AsType[*jsonrpc.Error](err)
	if !ok {
		t.Fatalf("expected a JSON-RPC error, got %T: %v", err, err)
	}
	return we.Code
}

// handlerCase drives one tool handler against the fake appliance. invoke wraps
// the handler so the table can hold handlers with different input types.
type handlerCase struct {
	name string
	// wantPath is the API endpoint the handler is expected to call. Asserting
	// it catches a handler wired to the wrong SolidServer endpoint, which a
	// success-only assertion would miss.
	wantPath string
	invoke   func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error)
}

// Shared fixture values, named so the table reads as one scenario rather than
// a scatter of unrelated literals.
const (
	testSpace    = "default"
	testSubnet   = "192.0.2.0"
	testVlanDom  = "corp"
	testRecord   = "web"
	pathAddrList = "/api/v2.0/ipam/address/list"
	pathAddrAdd  = "/api/v2.0/ipam/address/add"
)

func handlerCases() []handlerCase {
	l := testLogger()
	return []handlerCase{
		{"vlan_domain_list", "/api/v2.0/vlan/domain/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := vlanDomainListHandler(c, l)(ctx, nil, VlanDomainListInput{})
			return res, out, err
		}},
		{"vlan_list", "/api/v2.0/vlan/vlan/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := vlanListHandler(c, l)(ctx, nil, VlanListInput{Domain: testVlanDom})
			return res, out, err
		}},
		{"vlan_create", "/api/v2.0/vlan/vlan/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := vlanCreateHandler(c, l)(ctx, nil, VlanCreateInput{Domain: testVlanDom, VlanID: 10, Name: "guest"})
			return res, out, err
		}},
		{"vlan_delete", "/api/v2.0/vlan/vlan/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := vlanDeleteHandler(c, l)(ctx, nil, VlanDeleteInput{Domain: testVlanDom, Name: "guest"})
			return res, out, err
		}},
		{"dns_record_create", "/api/v2.0/dns/rr/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dnsRecordCreateHandler(c, l, nil)(ctx, nil, DNSRecordCreateInput{Zone: "example.com", Name: testRecord, Type: "A", Value: "192.0.2.10"})
			return res, out, err
		}},
		{"dns_record_delete", "/api/v2.0/dns/rr/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dnsRecordDeleteHandler(c, l, nil)(ctx, nil, DNSRecordDeleteInput{Zone: "example.com", Name: testRecord, Type: "A"})
			return res, out, err
		}},
		{"dns_record_list", "/api/v2.0/dns/rr/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dnsRecordListHandler(c, l)(ctx, nil, DNSRecordListInput{})
			return res, out, err
		}},
		{"dns_zone_list", "/api/v2.0/dns/zone/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dnsZoneListHandler(c, l)(ctx, nil, DNSZoneListInput{})
			return res, out, err
		}},
		{"subnet_list", "/api/v2.0/ipam/network/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := subnetListHandler(c, l)(ctx, nil, SubnetListInput{Space: testSpace})
			return res, out, err
		}},
		{"subnet_info", "/api/v2.0/ipam/network/info", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := subnetInfoHandler(c, l)(ctx, nil, SubnetInfoInput{ID: 42})
			return res, out, err
		}},
		{"subnet_create", "/api/v2.0/ipam/network/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := subnetCreateHandler(c, l, nil)(ctx, nil, SubnetCreateInput{Space: testSpace, Address: testSubnet, Prefix: "24", Name: "lan"})
			return res, out, err
		}},
		{"subnet_delete", "/api/v2.0/ipam/network/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := subnetDeleteHandler(c, l, nil)(ctx, nil, SubnetDeleteInput{Space: testSpace, Address: testSubnet})
			return res, out, err
		}},
		{"space_list", "/api/v2.0/ipam/space/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := spaceListHandler(c, l)(ctx, nil, SpaceListInput{})
			return res, out, err
		}},
		{"ip_delete", "/api/v2.0/ipam/address/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := ipDeleteHandler(c, l, nil)(ctx, nil, IPDeleteInput{IPAddress: "192.0.2.10", Space: testSpace})
			return res, out, err
		}},
		{"ip_find_free", pathAddrList, func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := ipFindFreeHandler(c, l)(ctx, nil, IPFindFreeInput{Space: testSpace, Subnet: testSubnet})
			return res, out, err
		}},
		{"ip_list", pathAddrList, func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := ipListHandler(c, l)(ctx, nil, IPListInput{Space: testSpace})
			return res, out, err
		}},
		{"dhcp_server_list", "/api/v2.0/dhcp/server/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpServerListHandler(c, l)(ctx, nil, DhcpServerListInput{})
			return res, out, err
		}},
		{"dhcp_scope_list", "/api/v2.0/dhcp/scope/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpScopeListHandler(c, l)(ctx, nil, DhcpScopeListInput{})
			return res, out, err
		}},
		{"dhcp_range_list", "/api/v2.0/dhcp/range/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpRangeListHandler(c, l)(ctx, nil, DhcpRangeListInput{})
			return res, out, err
		}},
		{"dhcp_lease_list", "/api/v2.0/dhcp/lease/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpLeaseListHandler(c, l)(ctx, nil, DhcpLeaseListInput{})
			return res, out, err
		}},
		{"dhcp_static_add", "/api/v2.0/dhcp/static/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpStaticAddHandler(c, l, nil)(ctx, nil, DhcpStaticAddInput{Server: "dhcp1", Name: "printer", IP: "192.0.2.50", MAC: "01:00:11:22:33:44:55"})
			return res, out, err
		}},
		{"dhcp_static_delete", "/api/v2.0/dhcp/static/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpStaticDeleteHandler(c, l, nil)(ctx, nil, DhcpStaticDeleteInput{Server: "dhcp1", IP: "192.0.2.50"})
			return res, out, err
		}},
		{"dns_record_update", "/api/v2.0/dns/rr/edit", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dnsRecordUpdateHandler(c, l, nil)(ctx, nil, DNSRecordUpdateInput{RrID: 1, Value: "192.0.2.20"})
			return res, out, err
		}},
		{"dns_zone_create", "/api/v2.0/dns/zone/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dnsZoneCreateHandler(c, l, nil)(ctx, nil, DNSZoneCreateInput{Zone: "example.com", Type: ZoneTypeMaster})
			return res, out, err
		}},
		{"dns_zone_delete", "/api/v2.0/dns/zone/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dnsZoneDeleteHandler(c, l, nil)(ctx, nil, DNSZoneDeleteInput{Zone: "example.com"})
			return res, out, err
		}},
		{"ip_update", "/api/v2.0/ipam/address/edit", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := ipUpdateHandler(c, l, nil)(ctx, nil, IPUpdateInput{AddressID: 1, Name: "web01"})
			return res, out, err
		}},
		{"space_create", "/api/v2.0/ipam/space/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := spaceCreateHandler(c, l, nil)(ctx, nil, SpaceCreateInput{Name: "newspace"})
			return res, out, err
		}},
		{"space_delete", "/api/v2.0/ipam/space/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := spaceDeleteHandler(c, l, nil)(ctx, nil, SpaceDeleteInput{Name: "newspace"})
			return res, out, err
		}},
		{"vlan_domain_create", "/api/v2.0/vlan/domain/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := vlanDomainCreateHandler(c, l)(ctx, nil, VlanDomainCreateInput{Name: testVlanDom})
			return res, out, err
		}},
		{"vlan_domain_delete", "/api/v2.0/vlan/domain/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := vlanDomainDeleteHandler(c, l)(ctx, nil, VlanDomainDeleteInput{Name: testVlanDom})
			return res, out, err
		}},
		{"dhcp_scope_create", "/api/v2.0/dhcp/scope/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpScopeCreateHandler(c, l, nil)(ctx, nil, DhcpScopeCreateInput{Server: "dhcp1", Address: testSubnet, Prefix: "24"})
			return res, out, err
		}},
		{"dhcp_range_create", "/api/v2.0/dhcp/range/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpRangeCreateHandler(c, l, nil)(ctx, nil, DhcpRangeCreateInput{Server: "dhcp1", Start: "192.0.2.10", End: "192.0.2.50"})
			return res, out, err
		}},
		{"dhcp_scope_delete", "/api/v2.0/dhcp/scope/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpScopeDeleteHandler(c, l, nil)(ctx, nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: testSubnet})
			return res, out, err
		}},
		{"dhcp_range_delete", "/api/v2.0/dhcp/range/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpRangeDeleteHandler(c, l, nil)(ctx, nil, DhcpRangeDeleteInput{Server: "dhcp1", Start: "192.0.2.10", End: "192.0.2.50"})
			return res, out, err
		}},
		{"subnet_update", "/api/v2.0/ipam/network/edit", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := subnetUpdateHandler(c, l, nil)(ctx, nil, SubnetUpdateInput{SubnetID: 1, Name: "lan-renamed"})
			return res, out, err
		}},
		{"dhcp_shared_network_list", "/api/v2.0/dhcp/sharednetwork/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpSharedNetworkListHandler(c, l)(ctx, nil, DhcpSharedNetworkListInput{})
			return res, out, err
		}},
		{"dhcp_shared_network_create", "/api/v2.0/dhcp/sharednetwork/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpSharedNetworkCreateHandler(c, l)(ctx, nil, DhcpSharedNetworkCreateInput{Server: "dhcp1", Name: "campus"})
			return res, out, err
		}},
		{"dhcp_shared_network_delete", "/api/v2.0/dhcp/sharednetwork/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpSharedNetworkDeleteHandler(c, l, nil)(ctx, nil, DhcpSharedNetworkDeleteInput{Server: "dhcp1", Name: "campus"})
			return res, out, err
		}},
		{"dhcp_group_list", "/api/v2.0/dhcp/group/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpGroupListHandler(c, l)(ctx, nil, DhcpGroupListInput{})
			return res, out, err
		}},
		{"dhcp_group_create", "/api/v2.0/dhcp/group/add", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpGroupCreateHandler(c, l)(ctx, nil, DhcpGroupCreateInput{Server: "dhcp1", Name: "printers"})
			return res, out, err
		}},
		{"dhcp_group_delete", "/api/v2.0/dhcp/group/delete", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpGroupDeleteHandler(c, l, nil)(ctx, nil, DhcpGroupDeleteInput{Server: "dhcp1", Name: "printers"})
			return res, out, err
		}},
		{"dhcp_static_list", "/api/v2.0/dhcp/static/list", func(ctx context.Context, c *services.APIClientWrapper) (*mcp.CallToolResult, any, error) {
			res, out, err := dhcpStaticListHandler(c, l)(ctx, nil, DhcpStaticListInput{})
			return res, out, err
		}},
	}
}

// TestSubnetInfoResolvesByCIDR covers the CIDR resolution path added to
// subnet_info: a CIDR is looked up via network/list and then the numeric ID is
// used against network/info, and an unresolvable or ambiguous CIDR fails
// clearly instead of hitting network/info with a bogus ID.
func TestSubnetInfoResolvesByCIDR(t *testing.T) {
	l := testLogger()
	const listPath = "/api/v2.0/ipam/network/list"
	const infoPath = "/api/v2.0/ipam/network/info"

	t.Run("single match resolves then fetches detail", func(t *testing.T) {
		client, fake := newFakeAppliance(t, http.StatusOK,
			`{"data":[{"network_id":"42","network_start_hostaddr":"10.0.0.0","network_is_terminal":"1","network_size":"256"}]}`)
		res, _, err := subnetInfoHandler(client, l)(t.Context(), nil, SubnetInfoInput{CIDR: "10.0.0.0/24"})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if res == nil || res.IsError {
			t.Fatalf("expected success, got error result: %s", resultText(res))
		}
		if !fakeCalled(fake, listPath) || !fakeCalled(fake, infoPath) {
			t.Errorf("expected network/list then network/info, got %v", fake.paths())
		}
	})

	t.Run("no match fails without hitting network/info", func(t *testing.T) {
		client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
		res, _, err := subnetInfoHandler(client, l)(t.Context(), nil, SubnetInfoInput{CIDR: "10.0.0.0/24"})
		assertRefusal(t, res, err, "no terminal subnet found")
		if fakeCalled(fake, infoPath) {
			t.Error("network/info was called despite no resolution")
		}
	})

	t.Run("ambiguous match asks for disambiguation", func(t *testing.T) {
		client, _ := newFakeAppliance(t, http.StatusOK,
			`{"data":[{"network_id":"1","network_start_hostaddr":"10.0.0.0","network_is_terminal":"1","network_size":"64"},{"network_id":"2","network_start_hostaddr":"10.0.0.0","network_is_terminal":"1","network_size":"32"}]}`)
		res, _, err := subnetInfoHandler(client, l)(t.Context(), nil, SubnetInfoInput{CIDR: "10.0.0.0/24"})
		assertRefusal(t, res, err, "matches 2 subnets")
	})

	t.Run("single candidate whose size contradicts the prefix is rejected", func(t *testing.T) {
		// One row shares the start address but is a /25 (128 addresses), not the
		// requested /24 (256). Returning it would resolve the wrong subnet, so the
		// lookup must refuse rather than fetch its detail.
		client, fake := newFakeAppliance(t, http.StatusOK,
			`{"data":[{"network_id":"42","network_start_hostaddr":"10.0.0.0","network_is_terminal":"1","network_size":"128"}]}`)
		res, _, err := subnetInfoHandler(client, l)(t.Context(), nil, SubnetInfoInput{CIDR: "10.0.0.0/24"})
		assertRefusal(t, res, err, "does not match /24")
		if fakeCalled(fake, infoPath) {
			t.Error("network/info was called despite the size mismatch")
		}
	})
}

// TestHandlersSuccess checks every handler reaches its intended endpoint and
// reports success when the appliance answers normally.
func TestHandlersSuccess(t *testing.T) {
	for _, tc := range handlerCases() {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[{"id":"1"}]}`)

			res, _, err := tc.invoke(t.Context(), client)
			if err != nil {
				t.Fatalf("handler returned a transport error: %v", err)
			}
			if res == nil {
				t.Fatal("handler returned a nil result")
			}
			if res.IsError {
				t.Errorf("handler reported an error for a healthy response: %s", resultText(res))
			}
			if fake.count() == 0 {
				t.Fatal("handler made no request to the appliance")
			}
			if got := fake.lastPath(); got != tc.wantPath {
				t.Errorf("called %s, want %s", got, tc.wantPath)
			}
		})
	}
}

// TestHandlersReportAPIErrors checks that an appliance failure comes back as a
// tool error result rather than a Go error. Returning err would surface as a
// JSON-RPC protocol error and lose the message; the handlers deliberately
// convert it into IsError content the model can read.
func TestHandlersReportAPIErrors(t *testing.T) {
	for _, tc := range handlerCases() {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := newFakeAppliance(t, http.StatusInternalServerError, `{"errno":"1","errmsg":"appliance exploded"}`)

			res, _, err := tc.invoke(t.Context(), client)
			if err != nil {
				t.Fatalf("handler returned a Go error instead of an error result: %v", err)
			}
			if res == nil {
				t.Fatal("handler returned a nil result")
			}
			if !res.IsError {
				t.Errorf("handler reported success for a 500 response: %s", resultText(res))
			}
			if text := resultText(res); text == "" {
				t.Error("error result carries no text for the model to read")
			}
		})
	}
}

// TestIPCreateFreeRowAddress covers the two-step path in ipCreateHandler: with
// no hostaddr it lists free rows, then allocates the address the first row
// yields. The table pins which row field supplies it and that an unusable row
// allocates nothing.
func TestIPCreateFreeRowAddress(t *testing.T) {
	cases := []struct {
		name     string
		row      string
		wantAddr string // "" means the call must fail without an add
		wantErr  string
	}{
		{"address_hostaddr is used", `{"address_hostaddr":"192.0.2.25"}`, "192.0.2.25", ""},
		{"address_hostaddr wins over free_start_address_addr",
			`{"address_hostaddr":"192.0.2.25","free_start_address_addr":"c000021e","network_start_address_addr":"c0000200"}`,
			"192.0.2.25", ""},
		{"free_start_address_addr is decoded when address_hostaddr is absent",
			`{"free_start_address_addr":"c000021e","network_start_address_addr":"c0000200"}`, "192.0.2.30", ""},
		{"free_start_address_addr is decoded when address_hostaddr is not an IPv4 address",
			`{"address_hostaddr":"bogus","free_start_address_addr":"c000021e","network_start_address_addr":"c0000200"}`,
			"192.0.2.30", ""},
		{"free_start_address_addr is decoded when address_hostaddr is an IPv6 address",
			`{"address_hostaddr":"2001:db8::1","free_start_address_addr":"c000021e","network_start_address_addr":"c0000200"}`,
			"192.0.2.30", ""},
		{"free_start_address_addr is decoded when address_hostaddr is an IPv4-mapped address",
			`{"address_hostaddr":"::ffff:192.0.2.25","free_start_address_addr":"c000021e","network_start_address_addr":"c0000200"}`,
			"192.0.2.30", ""},
		{"undecodable free_start_address_addr fails without allocating",
			`{"free_start_address_addr":"zz","network_start_address_addr":"c0000200"}`,
			"", "neither address_hostaddr nor free_start_address_addr"},
		{"free start without a network start fails without allocating",
			`{"free_start_address_addr":"c000021e"}`, "", "network_start_address_addr is missing"},
		{"free start decoded with the wrong byte order fails without allocating",
			`{"free_start_address_addr":"1e0200c0","network_start_address_addr":"000200c0"}`, "", "byte order"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
			fake.setResponse(pathAddrList, http.StatusOK, `{"data":[`+tc.row+`]}`)
			fake.setResponse(pathAddrAdd, http.StatusOK, `{"data":[{"id":"1"}]}`)

			res, _, err := ipCreateHandler(client, testLogger(), nil)(t.Context(), nil,
				IPCreateInput{Space: testSpace, Subnet: testSubnet})
			if err != nil {
				t.Fatalf("handler error: %v", err)
			}
			wantAdded, wantPaths := []string(nil), []string{pathAddrList}
			if tc.wantAddr != "" {
				wantAdded, wantPaths = []string{tc.wantAddr}, []string{pathAddrList, pathAddrAdd}
			}
			if got := addedAddresses(t, fake); !slices.Equal(got, wantAdded) {
				t.Errorf("added addresses = %v, want %v", got, wantAdded)
			}
			if got := fake.paths(); !slices.Equal(got, wantPaths) {
				t.Errorf("paths = %v, want %v (a list call, then an add only for a usable row)", got, wantPaths)
			}
			// An empty wantErr is contained in any text, so it only asserts success.
			if res.IsError != (tc.wantErr != "") || !strings.Contains(resultText(res), tc.wantErr) {
				t.Errorf("result = %q (IsError %v), want error containing %q", resultText(res), res.IsError, tc.wantErr)
			}
		})
	}
}

// TestIPCreateRetriesWhenFreeAddressIsTaken covers the retry in ipCreateHandler
// when no hostaddr is given: after the appliance refuses an add with a 4xx, the
// lookup runs again and the add is retried only with a different first-free
// address. Replies are queued per path, so the paths column pins the order of
// lookups and adds.
func TestIPCreateRetriesWhenFreeAddressIsTaken(t *testing.T) {
	freeRow := func(ip string) fakeResponse {
		return fakeResponse{http.StatusOK, `{"data":[{"address_hostaddr":"` + ip + `"}]}`}
	}
	refused := func(status int, msg string) fakeResponse {
		return fakeResponse{status, `{"errno":"1","errmsg":"` + msg + `"}`}
	}
	addOK := fakeResponse{http.StatusOK, `{"data":[{"id":"1"}]}`}
	noRows := fakeResponse{http.StatusOK, `{"data":[]}`}
	const (
		list = pathAddrList
		add  = pathAddrAdd
	)
	cases := []struct {
		name       string
		guard      *Guardrails
		lists      []fakeResponse
		adds       []fakeResponse
		wantAdded  []string
		wantPaths  []string
		wantErr    string // "" means the call must succeed
		wantNotErr string
	}{
		{name: "taken address is retried with the next free one",
			lists:     []fakeResponse{freeRow("192.0.2.10"), freeRow("192.0.2.11")},
			adds:      []fakeResponse{refused(http.StatusBadRequest, "first failure"), addOK},
			wantAdded: []string{"192.0.2.10", "192.0.2.11"},
			wantPaths: []string{list, add, list, add}},
		{name: "still-free address is not retried",
			lists:     []fakeResponse{freeRow("192.0.2.10"), freeRow("192.0.2.10")},
			adds:      []fakeResponse{refused(http.StatusBadRequest, "first failure")},
			wantAdded: []string{"192.0.2.10"},
			wantPaths: []string{list, add, list},
			wantErr:   "first failure"},
		{name: "failed re-lookup returns the add error, not the lookup error",
			lists:      []fakeResponse{freeRow("192.0.2.10"), noRows},
			adds:       []fakeResponse{refused(http.StatusBadRequest, "first failure")},
			wantAdded:  []string{"192.0.2.10"},
			wantPaths:  []string{list, add, list},
			wantErr:    "first failure",
			wantNotErr: "no free IP found"},
		{name: "attempts are capped at three adds",
			lists: []fakeResponse{freeRow("192.0.2.10"), freeRow("192.0.2.11"), freeRow("192.0.2.12"), freeRow("192.0.2.13")},
			adds: []fakeResponse{refused(http.StatusBadRequest, "failure one"),
				refused(http.StatusBadRequest, "failure two"), refused(http.StatusBadRequest, "failure three")},
			wantAdded: []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"},
			wantPaths: []string{list, add, list, add, list, add},
			wantErr:   "failure three"},
		{name: "server error on add is not retried",
			lists:     []fakeResponse{freeRow("192.0.2.10"), freeRow("192.0.2.11")},
			adds:      []fakeResponse{refused(http.StatusInternalServerError, "server failure"), addOK},
			wantAdded: []string{"192.0.2.10"},
			wantPaths: []string{list, add},
			wantErr:   "server failure"},
		{name: "request timeout status on add is not retried",
			lists:     []fakeResponse{freeRow("192.0.2.10"), freeRow("192.0.2.11")},
			adds:      []fakeResponse{refused(http.StatusRequestTimeout, "timeout failure"), addOK},
			wantAdded: []string{"192.0.2.10"},
			wantPaths: []string{list, add},
			wantErr:   "timeout failure"},
		{name: "retry candidate in a protected subnet is refused",
			guard:     &Guardrails{ProtectedSubnets: []string{"192.0.2.128/25"}},
			lists:     []fakeResponse{freeRow("192.0.2.10"), freeRow("192.0.2.200")},
			adds:      []fakeResponse{refused(http.StatusBadRequest, "first failure"), addOK},
			wantAdded: []string{"192.0.2.10"},
			wantPaths: []string{list, add, list},
			wantErr:   "within protected subnet"},
		{name: "retry candidate outside the allowed subnets is refused",
			guard:     &Guardrails{AllowedSubnets: mustPrefixes(t, "192.0.2.0/25")},
			lists:     []fakeResponse{freeRow("192.0.2.10"), freeRow("192.0.2.200")},
			adds:      []fakeResponse{refused(http.StatusBadRequest, "first failure"), addOK},
			wantAdded: []string{"192.0.2.10"},
			wantPaths: []string{list, add, list},
			wantErr:   "SOLIDSERVER_ALLOWED_SUBNETS"},
		{name: "first candidate outside the allowed subnets is refused",
			guard:     &Guardrails{AllowedSubnets: mustPrefixes(t, "192.0.2.0/25")},
			lists:     []fakeResponse{freeRow("192.0.2.200")},
			adds:      []fakeResponse{addOK},
			wantAdded: nil,
			wantPaths: []string{list},
			wantErr:   "SOLIDSERVER_ALLOWED_SUBNETS"},
		{name: "first candidate in a protected subnet is refused",
			guard:     &Guardrails{ProtectedSubnets: []string{"192.0.2.128/25"}},
			lists:     []fakeResponse{freeRow("192.0.2.200")},
			adds:      []fakeResponse{addOK},
			wantAdded: nil,
			wantPaths: []string{list},
			wantErr:   "within protected subnet"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
			fake.queueResponses(list, tc.lists...)
			fake.queueResponses(add, tc.adds...)

			res, _, err := ipCreateHandler(client, testLogger(), tc.guard)(t.Context(), nil,
				IPCreateInput{Space: testSpace, Subnet: testSubnet})
			if err != nil {
				t.Fatalf("handler error: %v", err)
			}
			if got := addedAddresses(t, fake); !slices.Equal(got, tc.wantAdded) {
				t.Errorf("added addresses = %v, want %v", got, tc.wantAdded)
			}
			if got := fake.paths(); !slices.Equal(got, tc.wantPaths) {
				t.Errorf("paths = %v, want %v", got, tc.wantPaths)
			}
			// An empty wantErr is contained in any text, so it only asserts success.
			if res.IsError != (tc.wantErr != "") || !strings.Contains(resultText(res), tc.wantErr) {
				t.Errorf("result = %q (IsError %v), want error containing %q", resultText(res), res.IsError, tc.wantErr)
			}
			if tc.wantNotErr != "" && strings.Contains(resultText(res), tc.wantNotErr) {
				t.Errorf("result %q contains %q, want the add error instead", resultText(res), tc.wantNotErr)
			}
		})
	}
}

// TestRefusedByAppliance pins which add replies count as the appliance refusing
// the address. It calls the classifier directly so the 429 row runs without the
// client transport's own 429 retries and backoff (services/retry.go,
// mayRetryStatus and waitRetry).
func TestRefusedByAppliance(t *testing.T) {
	cases := []struct {
		name string
		resp *http.Response
		want bool
	}{
		{"no response (transport error)", nil, false},
		{"200 (reply that failed to decode)", &http.Response{StatusCode: http.StatusOK}, false},
		{"399", &http.Response{StatusCode: 399}, false},
		{"400", &http.Response{StatusCode: http.StatusBadRequest}, true},
		{"409", &http.Response{StatusCode: http.StatusConflict}, true},
		{"408", &http.Response{StatusCode: http.StatusRequestTimeout}, false},
		{"429", &http.Response{StatusCode: http.StatusTooManyRequests}, false},
		{"499", &http.Response{StatusCode: 499}, true},
		{"500", &http.Response{StatusCode: http.StatusInternalServerError}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := refusedByAppliance(tc.resp); got != tc.want {
				t.Errorf("refusedByAppliance = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestIPCreateExplicitAddressRefusalIsNotRetried pins that a refused add with a
// hostaddr surfaces its error after the single add: no lookup, no second add.
func TestIPCreateExplicitAddressRefusalIsNotRetried(t *testing.T) {
	client, fake := newFakeAppliance(t, http.StatusBadRequest, `{"errno":"1","errmsg":"explicit refusal"}`)

	res, _, err := ipCreateHandler(client, testLogger(), nil)(t.Context(), nil,
		IPCreateInput{Space: testSpace, Subnet: testSubnet, Hostaddr: "192.0.2.99"})
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "explicit refusal") {
		t.Errorf("result = %q (IsError %v), want the add error", resultText(res), res.IsError)
	}
	if got := fake.paths(); !slices.Equal(got, []string{pathAddrAdd}) {
		t.Errorf("paths = %v, want a single add", got)
	}
}

// TestIPCreateWithExplicitAddressSkipsLookup checks the other branch: a caller
// supplying hostaddr must not trigger the free-address search.
func TestIPCreateWithExplicitAddressSkipsLookup(t *testing.T) {
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[{"id":"1"}]}`)

	res, _, err := ipCreateHandler(client, testLogger(), nil)(t.Context(), nil,
		IPCreateInput{Space: testSpace, Subnet: testSubnet, Hostaddr: "192.0.2.99", Name: testRecord, Mac: "00:11:22:33:44:55"})
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected success, got error result: %s", resultText(res))
	}
	if fake.count() != 1 {
		t.Fatalf("expected a single add call, got %d request(s)", fake.count())
	}
	if got := fake.lastPath(); got != pathAddrAdd {
		t.Errorf("called %s, want the allocation endpoint", got)
	}
}

// TestIPCreateExplicitIPv6AddressIsNotRejectedLocally pins that the IPv4-only
// subnet rule applies to the free-address lookup only: with hostaddr set, an
// IPv6 subnet and hostaddr pass local validation and the hostaddr is sent to
// the add endpoint as before. How the appliance answers an IPv6 address there
// is NOT MEASURED.
func TestIPCreateExplicitIPv6AddressIsNotRejectedLocally(t *testing.T) {
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[{"id":"1"}]}`)

	res, _, err := ipCreateHandler(client, testLogger(), nil)(t.Context(), nil,
		IPCreateInput{Space: testSpace, Subnet: "2001:db8::", Hostaddr: "2001:db8::5"})
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected the request to go through, got error result: %s", resultText(res))
	}
	if got := addedAddresses(t, fake); !slices.Equal(got, []string{"2001:db8::5"}) {
		t.Errorf("added addresses = %v, want [2001:db8::5]", got)
	}
}

// TestIPCreateNoFreeAddress covers the exhausted-subnet path: the lookup
// succeeds but returns nothing, which must be an error result rather than an
// allocation attempt with an empty address.
func TestIPCreateNoFreeAddress(t *testing.T) {
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)

	res, _, err := ipCreateHandler(client, testLogger(), nil)(t.Context(), nil,
		IPCreateInput{Space: testSpace, Subnet: testSubnet})
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected an error result when the subnet has no free address")
	}
	for _, want := range []string{"no free IP found", "subnet must be the first address"} {
		if !strings.Contains(resultText(res), want) {
			t.Errorf("error text %q does not contain %q", resultText(res), want)
		}
	}
	if fake.count() != 1 {
		t.Errorf("expected only the lookup call, got %d request(s); an allocation must not be attempted", fake.count())
	}
}

// TestFindFreeIPErrorIsFenced covers the free-IP lookup inside ip_create, the
// one path where a failed appliance call travels as a Go error before it
// becomes a result. The appliance text must arrive fenced exactly once, with
// the server's own context in the structured message.
func TestFindFreeIPErrorIsFenced(t *testing.T) {
	client, _ := newFakeAppliance(t, http.StatusInternalServerError, `{"errno":"9","errmsg":"lookup blew up"}`)

	res, _, err := ipCreateHandler(client, testLogger(), nil)(t.Context(), nil,
		IPCreateInput{Space: testSpace, Subnet: testSubnet})
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected an error result when the free-IP lookup fails")
	}
	apiErr := decodeFenced[APIError](t, res)
	if !strings.Contains(apiErr.Message, "finding free IP in subnet "+testSubnet) {
		t.Errorf("expected the lookup context in the message, got: %q", apiErr.Message)
	}
	if apiErr.Errmsg != "lookup blew up" {
		t.Errorf("expected the appliance errmsg in the structured field, got %q", apiErr.Errmsg)
	}
}

// TestFreeLookupErrorLogsCause pins that a lookup failure keeps the appliance
// answer for the server log while Error stays free of it.
func TestFreeLookupErrorLogsCause(t *testing.T) {
	err := &freeLookupError{subnet: testSubnet, err: errors.New("lookup blew up")}
	if strings.Contains(err.Error(), "blew up") {
		t.Errorf("Error must not carry the appliance text: %q", err.Error())
	}
	if got := err.LogValue().String(); !strings.Contains(got, "lookup blew up") || !strings.Contains(got, testSubnet) {
		t.Errorf("log value %q lacks the subnet or the cause", got)
	}
}

// TestHandlerInputValidationRejectsLocally confirms every handler's client-side
// validation fires before making an HTTP request. The fake appliance returns
// HTTP 200 with an empty body; if a request is made, the test fails on the count.
func TestHandlerInputValidationRejectsLocally(t *testing.T) {
	l := testLogger()
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)

	cases := []struct {
		name    string
		invoke  func() (*mcp.CallToolResult, any, error)
		wantMsg string
	}{
		{
			name: "ip_create invalid subnet",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipCreateHandler(client, l, nil)(t.Context(), nil, IPCreateInput{Space: testSpace, Subnet: "999.999.999.999"})
				return res, out, err
			},
			wantMsg: "is not a valid IP address",
		},
		{
			name: "ip_create rejects IPv6 subnet",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipCreateHandler(client, l, nil)(t.Context(), nil, IPCreateInput{Space: testSpace, Subnet: "2001:db8::"})
				return res, out, err
			},
			wantMsg: "IPv4 subnets only",
		},
		{
			name: "ip_create rejects IPv4-mapped subnet",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipCreateHandler(client, l, nil)(t.Context(), nil, IPCreateInput{Space: testSpace, Subnet: "::ffff:192.0.2.0"})
				return res, out, err
			},
			wantMsg: "IPv4 subnets only",
		},
		{
			name: "ip_find_free rejects IPv6 subnet",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipFindFreeHandler(client, l)(t.Context(), nil, IPFindFreeInput{Space: testSpace, Subnet: "2001:db8::"})
				return res, out, err
			},
			wantMsg: "IPv4 subnets only",
		},
		{
			name: "ip_find_free rejects IPv4-mapped subnet",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipFindFreeHandler(client, l)(t.Context(), nil, IPFindFreeInput{Space: testSpace, Subnet: "::ffff:192.0.2.0"})
				return res, out, err
			},
			wantMsg: "IPv4 subnets only",
		},
		{
			name: "ip_create with hostaddr rejects an unparseable subnet",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipCreateHandler(client, l, nil)(t.Context(), nil, IPCreateInput{Space: testSpace, Subnet: "999.999.999.999", Hostaddr: "192.0.2.10"})
				return res, out, err
			},
			wantMsg: "is not a valid IP address",
		},
		{
			name: "ip_create invalid hostaddr",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipCreateHandler(client, l, nil)(t.Context(), nil, IPCreateInput{Space: testSpace, Subnet: testSubnet, Hostaddr: "invalid-ip"})
				return res, out, err
			},
			wantMsg: "is not a valid IP address",
		},
		{
			name: "ip_create invalid mac",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipCreateHandler(client, l, nil)(t.Context(), nil, IPCreateInput{Space: testSpace, Subnet: testSubnet, Hostaddr: "192.0.2.10", Mac: "bad-mac"})
				return res, out, err
			},
			wantMsg: "is not a valid MAC address",
		},
		{
			name: "ip_delete invalid ip",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipDeleteHandler(client, l, nil)(t.Context(), nil, IPDeleteInput{Space: testSpace, IPAddress: "not-an-ip"})
				return res, out, err
			},
			wantMsg: "is not a valid IP address",
		},
		{
			name: "subnet_create invalid prefix",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := subnetCreateHandler(client, l, nil)(t.Context(), nil, SubnetCreateInput{Space: testSpace, Address: testSubnet, Prefix: "45", Name: "test"})
				return res, out, err
			},
			wantMsg: "prefix 45 is invalid for IPv4",
		},
		{
			name: "subnet_info without id or cidr",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := subnetInfoHandler(client, l)(t.Context(), nil, SubnetInfoInput{})
				return res, out, err
			},
			wantMsg: "provide either id or cidr",
		},
		{
			name: "subnet_info invalid cidr",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := subnetInfoHandler(client, l)(t.Context(), nil, SubnetInfoInput{CIDR: "not-a-cidr"})
				return res, out, err
			},
			wantMsg: "is not a valid CIDR",
		},
		{
			name: "vlan_create invalid vlan id",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := vlanCreateHandler(client, l)(t.Context(), nil, VlanCreateInput{Domain: testVlanDom, VlanID: 5000, Name: "guest"})
				return res, out, err
			},
			wantMsg: "vlan_id must be between 1 and 4094",
		},
		{
			name: "dns_record_create invalid type",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dnsRecordCreateHandler(client, l, nil)(t.Context(), nil, DNSRecordCreateInput{Zone: "example.com", Name: "host", Type: "INVALID_TYPE", Value: "192.0.2.1"})
				return res, out, err
			},
			wantMsg: "unsupported DNS record type",
		},
		{
			name: "dns_record_create A record with IPv6 value",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dnsRecordCreateHandler(client, l, nil)(t.Context(), nil, DNSRecordCreateInput{Zone: "example.com", Name: "host", Type: "A", Value: "2001:db8::1"})
				return res, out, err
			},
			wantMsg: "is not a valid IPv4 address",
		},
		{
			name: "dhcp_static_add invalid mac",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dhcpStaticAddHandler(client, l, nil)(t.Context(), nil, DhcpStaticAddInput{Server: "srv1", Name: "printer", IP: "192.0.2.50", MAC: "invalid-mac"})
				return res, out, err
			},
			wantMsg: "is not a valid DHCP MAC address",
		},
		{
			name: "ip_list null byte in space rejected",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipListHandler(client, l)(t.Context(), nil, IPListInput{Space: "corp\x00space"})
				return res, out, err
			},
			wantMsg: "cannot contain null bytes",
		},
		{
			name: "vlan_list null byte in domain rejected",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := vlanListHandler(client, l)(t.Context(), nil, VlanListInput{Domain: "dom\x00ain"})
				return res, out, err
			},
			wantMsg: "cannot contain null bytes",
		},
		{
			name: "dns_record_create null byte in zone rejected",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dnsRecordCreateHandler(client, l, nil)(t.Context(), nil, DNSRecordCreateInput{Zone: "example\x00.com", Name: "host", Type: "A", Value: "192.0.2.1"})
				return res, out, err
			},
			wantMsg: "cannot contain null bytes",
		},
		{
			name: "dns_record_update with nothing to change",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dnsRecordUpdateHandler(client, l, nil)(t.Context(), nil, DNSRecordUpdateInput{RrID: 1})
				return res, out, err
			},
			wantMsg: "no fields to update",
		},
		{
			name: "dns_zone_create invalid type",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dnsZoneCreateHandler(client, l, nil)(t.Context(), nil, DNSZoneCreateInput{Zone: "example.com", Type: "bogus"})
				return res, out, err
			},
			wantMsg: "unsupported DNS zone type",
		},
		{
			name: "ip_update with nothing to change",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := ipUpdateHandler(client, l, nil)(t.Context(), nil, IPUpdateInput{AddressID: 1})
				return res, out, err
			},
			wantMsg: "no fields to update",
		},
		{
			name: "space_create missing name",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := spaceCreateHandler(client, l, nil)(t.Context(), nil, SpaceCreateInput{})
				return res, out, err
			},
			wantMsg: "name parameter is required",
		},
		{
			name: "dhcp_scope_create rejects IPv6",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dhcpScopeCreateHandler(client, l, nil)(t.Context(), nil, DhcpScopeCreateInput{Server: "dhcp1", Address: "2001:db8::", Prefix: "64"})
				return res, out, err
			},
			wantMsg: "must be IPv4",
		},
		{
			name: "dhcp_range_create invalid end",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dhcpRangeCreateHandler(client, l, nil)(t.Context(), nil, DhcpRangeCreateInput{Server: "dhcp1", Start: "192.0.2.10", End: "not-an-ip"})
				return res, out, err
			},
			wantMsg: "is not a valid IP address",
		},
		{
			name: "dhcp_range_create reversed range",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dhcpRangeCreateHandler(client, l, nil)(t.Context(), nil, DhcpRangeCreateInput{Server: "dhcp1", Start: "192.0.2.50", End: "192.0.2.10"})
				return res, out, err
			},
			wantMsg: "must not be before start",
		},
		{
			name: "dhcp_range_create mixed address family",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dhcpRangeCreateHandler(client, l, nil)(t.Context(), nil, DhcpRangeCreateInput{Server: "dhcp1", Start: "192.0.2.10", End: "2001:db8::1"})
				return res, out, err
			},
			wantMsg: "same address family",
		},
		{
			// Pins that dhcp_range_delete shares the endpoint validator with create,
			// so the same reversed-range rejection holds on the delete path.
			name: "dhcp_range_delete reversed range",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dhcpRangeDeleteHandler(client, l, nil)(t.Context(), nil, DhcpRangeDeleteInput{Server: "dhcp1", Start: "192.0.2.50", End: "192.0.2.10"})
				return res, out, err
			},
			wantMsg: "must not be before start",
		},
		{
			name: "dns_record_update null byte in zone",
			invoke: func() (*mcp.CallToolResult, any, error) {
				res, out, err := dnsRecordUpdateHandler(client, l, nil)(t.Context(), nil, DNSRecordUpdateInput{RrID: 1, Value: "192.0.2.20", Zone: "corp\x00.internal"})
				return res, out, err
			},
			wantMsg: "cannot contain null bytes",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeCount := fake.count()
			res, _, err := tc.invoke()
			if err != nil {
				t.Fatalf("unexpected transport error: %v", err)
			}
			if res == nil || !res.IsError {
				t.Fatalf("expected error result, got %v", res)
			}
			if !strings.Contains(resultText(res), tc.wantMsg) {
				t.Errorf("error text %q does not contain expected substring %q", resultText(res), tc.wantMsg)
			}
			if fake.count() != beforeCount {
				t.Errorf("handler contacted the appliance for invalid input; requests before=%d, after=%d", beforeCount, fake.count())
			}
		})
	}
}

// TestWHEREClauseSanitizationAndEscaping checks that quotes in identifiers are properly
// escaped when interpolated into WHERE clauses.
func TestWHEREClauseSanitizationAndEscaping(t *testing.T) {
	l := testLogger()
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)

	t.Run("ip_find_free escapes quote in space and subnet", func(t *testing.T) {
		_, _, _ = ipFindFreeHandler(client, l)(t.Context(), nil, IPFindFreeInput{
			Space:  "corp's space",
			Subnet: testSubnet,
		})
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if len(fake.requests) == 0 {
			t.Fatal("expected request to fake appliance")
		}
		lastReq := fake.requests[len(fake.requests)-1]
		whereQuery := lastReq.query.Get("where")
		if !strings.Contains(whereQuery, `space_name='corp\'s space'`) {
			t.Errorf("WHERE query %q does not contain properly escaped space_name", whereQuery)
		}
	})

	t.Run("vlan_list escapes quote in domain name", func(t *testing.T) {
		_, _, _ = vlanListHandler(client, l)(t.Context(), nil, VlanListInput{
			Domain: "dom'ain",
		})
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if len(fake.requests) == 0 {
			t.Fatal("expected request to fake appliance")
		}
		lastReq := fake.requests[len(fake.requests)-1]
		whereQuery := lastReq.query.Get("where")
		if !strings.Contains(whereQuery, `domain_name='dom\'ain'`) {
			t.Errorf("WHERE query %q does not contain properly escaped domain_name", whereQuery)
		}
	})
}

// TestUnbalancedWHEREClauseRejected checks that WHERE clauses with unclosed quotes
// are rejected on the client side.
func TestUnbalancedWHEREClauseRejected(t *testing.T) {
	l := testLogger()
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)

	res, _, err := ipListHandler(client, l)(t.Context(), nil, IPListInput{
		Space: testSpace,
		Where: "address_name = 'unterminated",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("expected error result for unbalanced quote, got %v", res)
	}
	if !strings.Contains(resultText(res), "unclosed single quote") {
		t.Errorf("expected unclosed quote error message, got %s", resultText(res))
	}
	if fake.count() != 0 {
		t.Errorf("handler contacted appliance despite invalid where clause")
	}
}

// resultText flattens a tool result's content for assertions.
// resultText delegates to the production contentText so the test extraction of
// a result's text cannot silently diverge from what resources render.
func resultText(res *mcp.CallToolResult) string {
	return contentText(res)
}

// Test-local copies of the fence markers, so a change to the fence format shows
// up as a failing test rather than silently following the production constant.
const (
	fenceOpen  = `<untrusted-data source="solidserver">`
	fenceClose = `</untrusted-data>`
)

// unfence checks that text is exactly one fence (a note line, the opening tag,
// one body line, the closing tag) and returns the body line, so a test can
// parse the JSON that tool output carries inside its envelope.
func unfence(t *testing.T, text string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	if len(lines) != 4 || lines[1] != fenceOpen || lines[3] != fenceClose {
		t.Fatalf("not exactly one fenced block of four lines: %q", text)
	}
	return lines[2]
}

// decodeFenced decodes the body of a fenced tool result into T.
func decodeFenced[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(unfence(t, resultText(res))), &v); err != nil {
		t.Fatalf("fenced body is not valid JSON for %T: %v (text: %s)", v, err, resultText(res))
	}
	return v
}

// TestStructuredAPIErrorDetails verifies that errno, errmsg, HTTP status, and remediation hints
// are surfaced in error responses for model consumption.
func TestStructuredAPIErrorDetails(t *testing.T) {
	client, _ := newFakeAppliance(t, http.StatusNotFound, `{"errno":"1404","errmsg":"space not found"}`)

	res, _, err := ipListHandler(client, testLogger())(t.Context(), nil, IPListInput{
		Space: "nonexistent",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError to be true on 404 response")
	}
	text := resultText(res)
	if !strings.Contains(text, "status 404") {
		t.Errorf("expected error to mention status 404, got: %s", text)
	}
	if !strings.Contains(text, "errno 1404") {
		t.Errorf("expected error to mention errno 1404, got: %s", text)
	}
	if !strings.Contains(text, "space not found") {
		t.Errorf("expected error to contain errmsg 'space not found', got: %s", text)
	}
	if !strings.Contains(text, "verify target space") {
		t.Errorf("expected remediation hint in error text, got: %s", text)
	}

	// The error is surfaced as a structured APIError so a client can branch on
	// fields rather than parse prose. It rides inside the untrusted-data fence.
	apiErr := decodeFenced[APIError](t, res)
	if apiErr.Status != http.StatusNotFound {
		t.Errorf("expected structured Status=404, got %d", apiErr.Status)
	}
	if apiErr.Errno != "1404" {
		t.Errorf("expected structured Errno=1404, got %q", apiErr.Errno)
	}
	if apiErr.Errmsg != "space not found" {
		t.Errorf("expected structured Errmsg='space not found', got %q", apiErr.Errmsg)
	}
	if apiErr.Hint == "" {
		t.Error("expected a non-empty structured Hint")
	}
}

// TestListOutputsGuaranteeArraysAndPagination verifies that empty listings serialize
// as empty arrays rather than null and carry pagination metadata.
func TestListOutputsGuaranteeArraysAndPagination(t *testing.T) {
	client, _ := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)

	res, _, err := subnetListHandler(client, testLogger())(t.Context(), nil, SubnetListInput{
		Space:  testSpace,
		Limit:  25,
		Offset: 10,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected success, got error: %s", resultText(res))
	}
	out := decodeFenced[SubnetListOut](t, res)
	if out.Data == nil {
		t.Fatal("expected non-nil Data slice, got nil")
	}
	if len(out.Data) != 0 {
		t.Errorf("expected 0 items, got %d", len(out.Data))
	}
	if out.Count != 0 {
		t.Errorf("expected Count=0, got %d", out.Count)
	}
	if out.Limit != 25 {
		t.Errorf("expected Limit=25, got %d", out.Limit)
	}
	if out.Offset != 10 {
		t.Errorf("expected Offset=10, got %d", out.Offset)
	}
	if out.HasMore {
		t.Errorf("expected HasMore=false for an empty page, got true")
	}
	if out.NextOffset != 0 {
		t.Errorf("expected NextOffset=0 for an empty page, got %d", out.NextOffset)
	}

	text := resultText(res)
	if strings.Contains(text, `"data":null`) {
		t.Errorf("output serialized null data array: %s", text)
	}
	if !strings.Contains(text, `"data":[]`) {
		t.Errorf("output should contain empty JSON array: %s", text)
	}
}

// TestIPAMListWhereColumns pins the WHERE clauses the IPAM handlers send to
// the v2.0 network and address list services. Those services accept only their
// own output parameters as filter columns; the classic names site_name,
// parent_subnet_addr and is_free made the appliance answer HTTP 400 (issues #56
// and #74).
func TestIPAMListWhereColumns(t *testing.T) {
	l := testLogger()
	const netList = "/api/v2.0/ipam/network/list"
	const wantFree = "network_start_hostaddr='192.0.2.0' AND address_type='free' AND space_name='corp'"

	cases := []struct {
		name string
		path string
		want string
		call func(ctx context.Context, c *services.APIClientWrapper)
	}{
		{"subnet_list", netList, "space_name='corp'", func(ctx context.Context, c *services.APIClientWrapper) {
			_, _, _ = subnetListHandler(c, l)(ctx, nil, SubnetListInput{Space: "corp"})
		}},
		{"subnet_info by CIDR and space", netList,
			"network_start_hostaddr='10.0.0.0' AND network_is_terminal='1' AND space_name='corp'",
			func(ctx context.Context, c *services.APIClientWrapper) {
				_, _, _ = subnetInfoHandler(c, l)(ctx, nil, SubnetInfoInput{CIDR: "10.0.0.0/24", Space: "corp"})
			}},
		{"subnet_delete extent guard", netList, "network_start_hostaddr='10.0.0.0' AND space_name='corp'",
			func(ctx context.Context, c *services.APIClientWrapper) {
				g := &Guardrails{ProtectedSubnets: []string{"172.16.0.0/12"}}
				_, _, _ = subnetDeleteHandler(c, l, g)(ctx, nil, SubnetDeleteInput{Space: "corp", Address: "10.0.0.0"})
			}},
		{"ip_list", pathAddrList, "space_name='corp'", func(ctx context.Context, c *services.APIClientWrapper) {
			_, _, _ = ipListHandler(c, l)(ctx, nil, IPListInput{Space: "corp"})
		}},
		{"ip_find_free", pathAddrList, wantFree, func(ctx context.Context, c *services.APIClientWrapper) {
			_, _, _ = ipFindFreeHandler(c, l)(ctx, nil, IPFindFreeInput{Space: "corp", Subnet: testSubnet})
		}},
		{"ip_find_free canonicalizes a padded subnet", pathAddrList, wantFree, func(ctx context.Context, c *services.APIClientWrapper) {
			_, _, _ = ipFindFreeHandler(c, l)(ctx, nil, IPFindFreeInput{Space: "corp", Subnet: " 192.0.2.0 "})
		}},
		{"ip_create without hostaddr", pathAddrList, wantFree, func(ctx context.Context, c *services.APIClientWrapper) {
			_, _, _ = ipCreateHandler(c, l, nil)(ctx, nil, IPCreateInput{Space: "corp", Subnet: testSubnet})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
			tc.call(t.Context(), client)
			if got := resolveWhere(t, fake, tc.path); got != tc.want {
				t.Errorf("where on %s = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}
