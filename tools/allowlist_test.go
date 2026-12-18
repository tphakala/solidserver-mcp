package tools

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/solidserver-mcp/services"
)

const (
	pathAddrDelete   = "/api/v2.0/ipam/address/delete"
	pathAddrEdit     = "/api/v2.0/ipam/address/edit"
	pathAddrInfo     = "/api/v2.0/ipam/address/info"
	pathNetAdd       = "/api/v2.0/ipam/network/add"
	pathNetDelete    = "/api/v2.0/ipam/network/delete"
	pathNetEdit      = "/api/v2.0/ipam/network/edit"
	pathNetInfo      = "/api/v2.0/ipam/network/info"
	pathNetList      = "/api/v2.0/ipam/network/list"
	pathSpaceAdd     = "/api/v2.0/ipam/space/add"
	pathSpaceDelete  = "/api/v2.0/ipam/space/delete"
	pathRRAdd        = "/api/v2.0/dns/rr/add"
	pathRRDelete     = "/api/v2.0/dns/rr/delete"
	pathRREdit       = "/api/v2.0/dns/rr/edit"
	pathRRList       = "/api/v2.0/dns/rr/list"
	pathZoneAdd      = "/api/v2.0/dns/zone/add"
	pathZoneDelete   = "/api/v2.0/dns/zone/delete"
	pathStaticAdd    = "/api/v2.0/dhcp/static/add"
	pathStaticDelete = "/api/v2.0/dhcp/static/delete"
	pathStaticList   = "/api/v2.0/dhcp/static/list"
	pathScopeAdd     = "/api/v2.0/dhcp/scope/add"
	pathScopeDelete  = "/api/v2.0/dhcp/scope/delete"
	pathScopeList    = "/api/v2.0/dhcp/scope/list"
	pathRangeAdd     = "/api/v2.0/dhcp/range/add"
	pathRangeDelete  = "/api/v2.0/dhcp/range/delete"
	pathSharedDelete = "/api/v2.0/dhcp/sharednetwork/delete"
	pathGroupDelete  = "/api/v2.0/dhcp/group/delete"
)

// allowedWorld allows the space dev, the zone lab.example.com and the subnet
// 10.1.0.0/24. A refusal row puts one dimension outside these and keeps the
// others inside, so only the check under test can refuse it.
func allowedWorld(t *testing.T) *Guardrails {
	t.Helper()
	return &Guardrails{
		AllowedSpaces:  []string{"dev"},
		AllowedZones:   []string{"lab.example.com"},
		AllowedSubnets: mustPrefixes(t, "10.1.0.0/24"),
	}
}

// networkBody is a network/list or network/info reply for one resolved extent.
func networkBody(start, end, space string) string {
	return fmt.Sprintf(`{"data":[{"network_start_hostaddr":%q,"network_end_hostaddr":%q,"space_name":%q}]}`, start, end, space)
}

// scopeBody is a scope/list reply for one scope of the given size: a member of
// the shared network sharedNetworkObject resolves, and the scope that a scope
// delete on server dhcp1 resolves to id 41.
func scopeBody(netAddr string, size int) string {
	return fmt.Sprintf(`{"data":[{"scope_net_addr":%q,"scope_size":"%d","sharednetwork_id":"7","scope_id":"41","server_id":"3","server_name":"dhcp1"}]}`, netAddr, size)
}

// lastQuery returns the query of the last recorded request to path, or nil.
func lastQuery(f *fakeAppliance, path string) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range slices.Backward(f.requests) {
		if r.path == path {
			return r.query
		}
	}
	return nil
}

// requestText returns the decoded query values and the body of the last request
// to path, so a test can look for a value without knowing which field carries it.
func requestText(f *fakeAppliance, path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range slices.Backward(f.requests) {
		if r.path == path {
			var b strings.Builder
			for _, vs := range r.query {
				b.WriteString(strings.Join(vs, " "))
				b.WriteByte('\n')
			}
			b.WriteString(r.body)
			return b.String()
		}
	}
	return ""
}

type writeSiteCase struct {
	name  string
	setup func(f *fakeAppliance)
	call  func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error)
	// write is the mutating endpoint the case would reach.
	write string
	// refuse says whether the guardrails must stop the call before write.
	refuse bool
	// omit lists values the refusal text must not quote.
	omit []string
	// wantText, when set, must appear in the refusal, so a row cannot pass on
	// an earlier refusal of a different check.
	wantText string
	// applianceError marks a row refused because the appliance answered with an
	// error, whose text is the fenced appliance error rather than the server's.
	applianceError bool
	// lookup, when set, is a path whose recorded WHERE must contain whereHas
	// and none of whereNot.
	lookup   string
	whereHas string
	whereNot string
	// writeQuery, when set, must equal the named query parameter of write.
	writeQueryKey, writeQueryVal string
	// padded lists space-padded values the case passed in; the write request
	// must carry none of them, because handlers trim identifiers before the
	// guard, the lookup and the request see them.
	padded []string
}

func (tc *writeSiteCase) run(t *testing.T) {
	t.Helper()
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
	if tc.setup != nil {
		tc.setup(fake)
	}
	res, _, err := tc.call(client, allowedWorld(t))
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if res == nil {
		t.Fatal("nil result")
	}
	tc.checkOutcome(t, res, fakeCalled(fake, tc.write))
	if tc.lookup != "" {
		where := resolveWhere(t, fake, tc.lookup)
		if !strings.Contains(where, tc.whereHas) || (tc.whereNot != "" && strings.Contains(where, tc.whereNot)) {
			t.Errorf("lookup WHERE = %q, want it to contain %q and not %q", where, tc.whereHas, tc.whereNot)
		}
	}
	for _, p := range tc.padded {
		if got := requestText(fake, tc.write); strings.Contains(got, p) {
			t.Errorf("%s request still carries the padded value %q: %s", tc.write, p, got)
		}
	}
	if tc.writeQueryKey != "" {
		if got := lastQuery(fake, tc.write).Get(tc.writeQueryKey); got != tc.writeQueryVal {
			t.Errorf("%s sent %s=%q, want %q", tc.write, tc.writeQueryKey, got, tc.writeQueryVal)
		}
	}
}

// checkOutcome asserts a refusal that left the write endpoint uncalled, or a
// write that went through.
func (tc *writeSiteCase) checkOutcome(t *testing.T, res *mcp.CallToolResult, writeCalled bool) {
	t.Helper()
	if !tc.refuse {
		if res.IsError {
			t.Fatalf("expected the write to proceed, got %s", resultText(res))
		}
		if !writeCalled {
			t.Errorf("write endpoint %s was not called", tc.write)
		}
		return
	}
	if !res.IsError {
		t.Fatalf("expected a refusal, got %s", resultText(res))
	}
	text := resultText(res)
	if writeCalled {
		t.Errorf("write endpoint %s was called despite the refusal %q", tc.write, text)
	}
	if !tc.applianceError && !strings.Contains(text, "SOLIDSERVER_ALLOWED_") && !strings.Contains(text, "cannot verify") {
		t.Errorf("refusal does not name an allow list: %s", text)
	}
	if tc.wantText != "" && !strings.Contains(text, tc.wantText) {
		t.Errorf("refusal %q does not contain %q", text, tc.wantText)
	}
	assertRefusalOmits(t, res, tc.omit...)
}

// TestAllowListsAtWriteSites has one row per allow-list call site. Every other
// dimension of a row is inside the lists, so only the named check can refuse,
// and the write endpoint must stay uncalled. The inside rows prove the checks
// do not refuse everything.
func TestAllowListsAtWriteSites(t *testing.T) {
	logger := testLogger()
	freeRow := func(addr string) func(f *fakeAppliance) {
		return func(f *fakeAppliance) {
			f.setResponse(pathAddrList, http.StatusOK, fmt.Sprintf(`{"data":[{"address_hostaddr":%q}]}`, addr))
		}
	}
	extent := func(start, end string) func(f *fakeAppliance) {
		return func(f *fakeAppliance) { f.setResponse(pathNetList, http.StatusOK, networkBody(start, end, "dev")) }
	}
	scopes := func(netAddr string, size int) func(f *fakeAppliance) {
		return func(f *fakeAppliance) { f.setResponse(pathScopeList, http.StatusOK, scopeBody(netAddr, size)) }
	}
	ctx := t.Context()
	cases := []writeSiteCase{
		{name: "ip_create space", write: pathAddrAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipCreateHandler(c, logger, g)(ctx, nil, IPCreateInput{Space: "prod", Subnet: "10.1.0.0", Hostaddr: "10.1.0.5"})
			}},
		{name: "ip_create hostaddr", write: pathAddrAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipCreateHandler(c, logger, g)(ctx, nil, IPCreateInput{Space: "dev", Subnet: "10.1.0.0", Hostaddr: "10.9.0.5"})
			}},
		{name: "ip_create free candidate outside", write: pathAddrAdd, refuse: true, setup: freeRow("10.9.0.7"), omit: []string{"10.9.0.7"},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipCreateHandler(c, logger, g)(ctx, nil, IPCreateInput{Space: "dev", Subnet: "10.1.0.0"})
			}},
		{name: "ip_create free candidate inside", write: pathAddrAdd, setup: freeRow("10.1.0.7"),
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipCreateHandler(c, logger, g)(ctx, nil, IPCreateInput{Space: "dev", Subnet: "10.1.0.0"})
			}},
		{name: "ip_create explicit address inside, padded", write: pathAddrAdd, padded: []string{" dev ", " 10.1.0.5 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipCreateHandler(c, logger, g)(ctx, nil, IPCreateInput{Space: " dev ", Subnet: " 10.1.0.0 ", Hostaddr: " 10.1.0.5 "})
			}},
		{name: "ip_delete inside, padded", write: pathAddrDelete, padded: []string{" dev ", " 10.1.0.5 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipDeleteHandler(c, logger, g)(ctx, nil, IPDeleteInput{Space: " dev ", IPAddress: " 10.1.0.5 "})
			}},
		{name: "ip_delete space", write: pathAddrDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipDeleteHandler(c, logger, g)(ctx, nil, IPDeleteInput{Space: "prod", IPAddress: "10.1.0.5"})
			}},
		{name: "ip_delete address", write: pathAddrDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipDeleteHandler(c, logger, g)(ctx, nil, IPDeleteInput{Space: "dev", IPAddress: "10.9.0.5"})
			}},
		{name: "ip_delete inside", write: pathAddrDelete,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return ipDeleteHandler(c, logger, g)(ctx, nil, IPDeleteInput{Space: "dev", IPAddress: "10.1.0.5"})
			}},
		{name: "subnet_create space", write: pathNetAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetCreateHandler(c, logger, g)(ctx, nil, SubnetCreateInput{Space: "prod", Address: "10.1.0.0", Prefix: "25", Name: "n"})
			}},
		{name: "subnet_create wider CIDR", write: pathNetAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetCreateHandler(c, logger, g)(ctx, nil, SubnetCreateInput{Space: "dev", Address: "10.1.0.0", Prefix: "16", Name: "n"})
			}},
		{name: "subnet_create without prefix", write: pathNetAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetCreateHandler(c, logger, g)(ctx, nil, SubnetCreateInput{Space: "dev", Address: "10.1.0.0", Name: "n"})
			}},
		{name: "subnet_create inside, padded", write: pathNetAdd, padded: []string{" dev ", " 10.1.0.128 ", " 25 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetCreateHandler(c, logger, g)(ctx, nil, SubnetCreateInput{Space: " dev ", Address: " 10.1.0.128 ", Prefix: " 25 ", Name: "n"})
			}},
		{name: "subnet_delete space", write: pathNetDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetDeleteHandler(c, logger, g)(ctx, nil, SubnetDeleteInput{Space: "prod", Address: "10.1.0.0"})
			}},
		{name: "subnet_delete input address", write: pathNetDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetDeleteHandler(c, logger, g)(ctx, nil, SubnetDeleteInput{Space: "dev", Address: "10.9.0.0"})
			}},
		{name: "subnet_delete resolved extent wider", write: pathNetDelete, refuse: true,
			setup: extent("10.1.0.0", "10.1.255.255"), omit: []string{"10.1.255.255"},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetDeleteHandler(c, logger, g)(ctx, nil, SubnetDeleteInput{Space: "dev", Address: "10.1.0.0"})
			}},
		{name: "subnet_delete with no resolved subnet", write: pathNetDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetDeleteHandler(c, logger, g)(ctx, nil, SubnetDeleteInput{Space: "dev", Address: "10.1.0.0"})
			}},
		{name: "subnet_delete padded space, extent looked up with the trimmed name", write: pathNetDelete, refuse: true,
			setup: extent("10.1.0.0", "10.1.255.255"), lookup: pathNetList, whereHas: "='dev'", whereNot: "' dev",
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetDeleteHandler(c, logger, g)(ctx, nil, SubnetDeleteInput{Space: " dev ", Address: "10.1.0.0"})
			}},
		{name: "subnet_delete inside, request carries the trimmed space", write: pathNetDelete,
			setup: extent("10.1.0.0", "10.1.0.255"), writeQueryKey: "space_name", writeQueryVal: "dev", padded: []string{" dev ", " 10.1.0.0 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return subnetDeleteHandler(c, logger, g)(ctx, nil, SubnetDeleteInput{Space: " dev ", Address: " 10.1.0.0 "})
			}},
		{name: "space_create", write: pathSpaceAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return spaceCreateHandler(c, logger, g)(ctx, nil, SpaceCreateInput{Name: "prod"})
			}},
		{name: "space_delete", write: pathSpaceDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return spaceDeleteHandler(c, logger, g)(ctx, nil, SpaceDeleteInput{Name: "prod"})
			}},
		{name: "space_create inside, padded", write: pathSpaceAdd, padded: []string{" dev "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return spaceCreateHandler(c, logger, g)(ctx, nil, SpaceCreateInput{Name: " dev "})
			}},
		{name: "space_delete inside, trimmed", write: pathSpaceDelete, padded: []string{" dev "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return spaceDeleteHandler(c, logger, g)(ctx, nil, SpaceDeleteInput{Name: " dev "})
			}},
		{name: "space_delete in another case", write: pathSpaceDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return spaceDeleteHandler(c, logger, g)(ctx, nil, SpaceDeleteInput{Name: "DEV"})
			}},
		{name: "dns_record_create", write: pathRRAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordCreateHandler(c, logger, g)(ctx, nil, DNSRecordCreateInput{Zone: "corp.internal", Name: "www", Type: "A", Value: "10.1.0.5"})
			}},
		{name: "dns_record_create inside, padded zone", write: pathRRAdd, padded: []string{" lab.example.com "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordCreateHandler(c, logger, g)(ctx, nil, DNSRecordCreateInput{Zone: " lab.example.com ", Name: "www", Type: "A", Value: "10.1.0.5"})
			}},
		{name: "dns_record_create inside", write: pathRRAdd,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordCreateHandler(c, logger, g)(ctx, nil, DNSRecordCreateInput{Zone: "Lab.Example.com.", Name: "www", Type: "A", Value: "10.1.0.5"})
			}},
		{name: "dns_record_create name in another zone", write: pathRRAdd, refuse: true, omit: []string{"other.test"},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordCreateHandler(c, logger, g)(ctx, nil, DNSRecordCreateInput{Zone: "lab.example.com", Name: "www.other.test.", Type: "A", Value: "10.1.0.5"})
			}},
		{name: "dns_record_delete inside, padded", write: pathRRDelete, padded: []string{" lab.example.com "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordDeleteHandler(c, logger, g)(ctx, nil, DNSRecordDeleteInput{Zone: " lab.example.com ", Name: "www", Type: "A"})
			}},
		{name: "dns_zone_create inside, padded", write: pathZoneAdd, padded: []string{" lab.example.com "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsZoneCreateHandler(c, logger, g)(ctx, nil, DNSZoneCreateInput{Zone: " lab.example.com ", Type: "master"})
			}},
		{name: "dns_zone_delete inside, padded", write: pathZoneDelete, padded: []string{" lab.example.com "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsZoneDeleteHandler(c, logger, g)(ctx, nil, DNSZoneDeleteInput{Zone: " lab.example.com "})
			}},
		{name: "dns_record_create fqdn in the zone", write: pathRRAdd,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordCreateHandler(c, logger, g)(ctx, nil, DNSRecordCreateInput{Zone: "lab.example.com", Name: "www.lab.example.com.", Type: "A", Value: "10.1.0.5"})
			}},
		{name: "dns_record_delete name in another zone", write: pathRRDelete, refuse: true, omit: []string{"other.test"},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordDeleteHandler(c, logger, g)(ctx, nil, DNSRecordDeleteInput{Zone: "lab.example.com", Name: "www.other.test", Type: "A"})
			}},
		{name: "dns_record_delete", write: pathRRDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsRecordDeleteHandler(c, logger, g)(ctx, nil, DNSRecordDeleteInput{Zone: "corp.internal", Name: "www", Type: "A"})
			}},
		{name: "dns_zone_create", write: pathZoneAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsZoneCreateHandler(c, logger, g)(ctx, nil, DNSZoneCreateInput{Zone: "corp.internal", Type: "master"})
			}},
		{name: "dns_zone_delete", write: pathZoneDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsZoneDeleteHandler(c, logger, g)(ctx, nil, DNSZoneDeleteInput{Zone: "corp.internal"})
			}},
		{name: "dhcp_static_add", write: pathStaticAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpStaticAddHandler(c, logger, g)(ctx, nil, DhcpStaticAddInput{Server: "dhcp1", Name: "h", IP: "10.9.0.5", MAC: "00:11:22:33:44:55"})
			}},
		{name: "dhcp_static_add inside, padded", write: pathStaticAdd, padded: []string{" 10.1.0.5 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpStaticAddHandler(c, logger, g)(ctx, nil, DhcpStaticAddInput{Server: "dhcp1", Name: "h", IP: " 10.1.0.5 ", MAC: "00:11:22:33:44:55"})
			}},
		{name: "dhcp_static_delete inside, padded", write: pathStaticDelete, padded: []string{" 10.1.0.5 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpStaticDeleteHandler(c, logger, g)(ctx, nil, DhcpStaticDeleteInput{Server: "dhcp1", IP: " 10.1.0.5 "})
			}},
		{name: "dhcp_static_delete", write: pathStaticDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpStaticDeleteHandler(c, logger, g)(ctx, nil, DhcpStaticDeleteInput{Server: "dhcp1", IP: "10.9.0.5"})
			}},
		{name: "dhcp_scope_create", write: pathScopeAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpScopeCreateHandler(c, logger, g)(ctx, nil, DhcpScopeCreateInput{Server: "dhcp1", Address: "10.1.0.0", Prefix: "16"})
			}},
		{name: "dhcp_scope_create inside", write: pathScopeAdd, padded: []string{" 10.1.0.0 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpScopeCreateHandler(c, logger, g)(ctx, nil, DhcpScopeCreateInput{Server: "dhcp1", Address: " 10.1.0.0 ", Prefix: " 24 "})
			}},
		{name: "dhcp_scope_delete inside, padded server", write: pathScopeDelete, setup: scopes("10.1.0.0", 256), padded: []string{" dhcp1 "},
			writeQueryKey: "scope_id", writeQueryVal: "41",
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpScopeDeleteHandler(c, logger, g)(ctx, nil, DhcpScopeDeleteInput{Server: " dhcp1 ", Address: "10.1.0.0"})
			}},
		{name: "dhcp_scope_delete input address", write: pathScopeDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpScopeDeleteHandler(c, logger, g)(ctx, nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: "10.9.0.0"})
			}},
		{name: "dhcp_scope_delete resolved extent wider", write: pathScopeDelete, refuse: true,
			setup: scopes("10.1.0.0", 65536), omit: []string{"10.1.255.255"},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpScopeDeleteHandler(c, logger, g)(ctx, nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: "10.1.0.0"})
			}},
		{name: "dhcp_scope_delete with no resolved scope", write: pathScopeDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpScopeDeleteHandler(c, logger, g)(ctx, nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: "10.1.0.0"})
			}},
		{name: "dhcp_scope_delete inside", write: pathScopeDelete, setup: scopes("10.1.0.0", 256),
			writeQueryKey: "scope_id", writeQueryVal: "41",
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpScopeDeleteHandler(c, logger, g)(ctx, nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: "10.1.0.0"})
			}},
		{name: "dhcp_range_create", write: pathRangeAdd, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpRangeCreateHandler(c, logger, g)(ctx, nil, DhcpRangeCreateInput{Server: "dhcp1", Start: "10.1.0.200", End: "10.1.1.10"})
			}},
		{name: "dhcp_range_delete", write: pathRangeDelete, refuse: true,
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpRangeDeleteHandler(c, logger, g)(ctx, nil, DhcpRangeDeleteInput{Server: "dhcp1", Start: "10.1.0.200", End: "10.1.1.10"})
			}},
		{name: "dhcp_range_create inside, padded", write: pathRangeAdd, padded: []string{" 10.1.0.10 ", " 10.1.0.20 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpRangeCreateHandler(c, logger, g)(ctx, nil, DhcpRangeCreateInput{Server: "dhcp1", Start: " 10.1.0.10 ", End: " 10.1.0.20 "})
			}},
		{name: "dhcp_range_delete inside", write: pathRangeDelete, padded: []string{" 10.1.0.10 ", " 10.1.0.20 "},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpRangeDeleteHandler(c, logger, g)(ctx, nil, DhcpRangeDeleteInput{Server: "dhcp1", Start: " 10.1.0.10 ", End: " 10.1.0.20 "})
			}},
		{name: "dhcp_shared_network_delete member extent outside", write: pathSharedDelete, refuse: true,
			setup: func(f *fakeAppliance) {
				f.setResponse(sharedNetworkObjectPath, http.StatusOK, sharedNetworkObject)
				scopes("10.1.0.0", 65536)(f)
			}, omit: []string{"10.1.255.255"}, wantText: "a member scope",
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpSharedNetworkDeleteHandler(c, logger, g)(ctx, nil, DhcpSharedNetworkDeleteInput{Server: "dhcp1", Name: "campus"})
			}},
		{name: "dhcp_shared_network_delete without members", write: pathSharedDelete, refuse: true, wantText: "cannot be shown to be inside",
			setup: func(f *fakeAppliance) { f.setResponse(sharedNetworkObjectPath, http.StatusOK, sharedNetworkObject) },
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpSharedNetworkDeleteHandler(c, logger, g)(ctx, nil, DhcpSharedNetworkDeleteInput{Server: "dhcp1", Name: "campus"})
			}},
		{name: "dhcp_shared_network_delete members inside", write: pathSharedDelete,
			setup: func(f *fakeAppliance) {
				f.setResponse(sharedNetworkObjectPath, http.StatusOK, sharedNetworkObject)
				scopes("10.1.0.0", 256)(f)
			},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpSharedNetworkDeleteHandler(c, logger, g)(ctx, nil, DhcpSharedNetworkDeleteInput{Server: "dhcp1", Name: "campus"})
			}},
		{name: "dhcp_group_delete member address outside", write: pathGroupDelete, refuse: true,
			omit: []string{"10.9.0.1"}, wantText: "a member reservation",
			setup: func(f *fakeAppliance) {
				f.setResponse(groupObjectPath, http.StatusOK, groupObject)
				f.setResponse(pathStaticList, http.StatusOK, `{"data":[{"static_addr":"10.1.0.4","group_id":"5"},{"static_addr":"10.9.0.1","group_id":"5"}]}`)
			},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpGroupDeleteHandler(c, logger, g)(ctx, nil, DhcpGroupDeleteInput{Server: "dhcp1", Name: "printers"})
			}},
		{name: "dhcp_group_delete without members", write: pathGroupDelete, refuse: true, wantText: "cannot be shown to be inside",
			setup: func(f *fakeAppliance) { f.setResponse(groupObjectPath, http.StatusOK, groupObject) },
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpGroupDeleteHandler(c, logger, g)(ctx, nil, DhcpGroupDeleteInput{Server: "dhcp1", Name: "printers"})
			}},
		{name: "dhcp_group_delete members inside", write: pathGroupDelete,
			setup: func(f *fakeAppliance) {
				f.setResponse(groupObjectPath, http.StatusOK, groupObject)
				f.setResponse(pathStaticList, http.StatusOK, `{"data":[{"static_addr":"10.1.0.4","group_id":"5"}]}`)
			},
			call: func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpGroupDeleteHandler(c, logger, g)(ctx, nil, DhcpGroupDeleteInput{Server: "dhcp1", Name: "printers"})
			}},
	}
	for i := range cases {
		t.Run(cases[i].name, cases[i].run)
	}
}

// TestAllowListsResolveUpdates covers the three update tools, which receive
// only a numeric id: with only allow lists configured the object is still
// resolved, and a resolved value outside the lists is refused without quoting
// what the appliance returned.
func TestAllowListsResolveUpdates(t *testing.T) {
	logger := testLogger()
	ctx := t.Context()
	addr := func(hostaddr, space string) func(f *fakeAppliance) {
		return func(f *fakeAppliance) {
			body := fmt.Sprintf(`{"data":[{"address_hostaddr":%q,"space_name":%q}]}`, hostaddr, space)
			if hostaddr == "" {
				body = fmt.Sprintf(`{"data":[{"space_name":%q}]}`, space)
			}
			f.setResponse(pathAddrInfo, http.StatusOK, body)
		}
	}
	subnet := func(start, end, space string) func(f *fakeAppliance) {
		return func(f *fakeAppliance) { f.setResponse(pathNetInfo, http.StatusOK, networkBody(start, end, space)) }
	}
	rr := func(zone string) func(f *fakeAppliance) {
		return func(f *fakeAppliance) {
			f.setResponse(pathRRList, http.StatusOK, fmt.Sprintf(`{"data":[{"rr_id":"5","zone_name":%q}]}`, zone))
		}
	}
	ipUpdate := func(in IPUpdateInput) func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
		return func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
			return ipUpdateHandler(c, logger, g)(ctx, nil, in)
		}
	}
	subnetUpdate := func(in SubnetUpdateInput) func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
		return func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
			return subnetUpdateHandler(c, logger, g)(ctx, nil, in)
		}
	}
	rrUpdate := func(in DNSRecordUpdateInput) func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
		return func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
			return dnsRecordUpdateHandler(c, logger, g)(ctx, nil, in)
		}
	}
	cases := []writeSiteCase{
		{name: "ip_update input space outside", write: pathAddrEdit, refuse: true,
			call: ipUpdate(IPUpdateInput{AddressID: 7, Name: "n", Space: "prod"})},
		{name: "ip_update resolved space outside", write: pathAddrEdit, refuse: true,
			setup: addr("10.1.0.5", "prod-secret"), omit: []string{"prod-secret"},
			call: ipUpdate(IPUpdateInput{AddressID: 7, Name: "n"})},
		{name: "ip_update resolved hostaddr outside", write: pathAddrEdit, refuse: true,
			setup: addr("10.9.0.5", "dev"), omit: []string{"10.9.0.5"},
			call: ipUpdate(IPUpdateInput{AddressID: 7, Name: "n"})},
		{name: "ip_update resolved no hostaddr", write: pathAddrEdit, refuse: true,
			setup: addr("", "dev"),
			call:  ipUpdate(IPUpdateInput{AddressID: 7, Name: "n"})},
		{name: "ip_update resolved no space", write: pathAddrEdit, refuse: true,
			setup: addr("10.1.0.5", ""),
			call:  ipUpdate(IPUpdateInput{AddressID: 7, Name: "n"})},
		{name: "ip_update lookup failure", write: pathAddrEdit, refuse: true, applianceError: true,
			setup: func(f *fakeAppliance) {
				f.setResponse(pathAddrInfo, http.StatusInternalServerError, `{"errno":"1","errmsg":"boom"}`)
			},
			call: ipUpdate(IPUpdateInput{AddressID: 7, Name: "n"})},
		{name: "ip_update inside", write: pathAddrEdit, setup: addr("10.1.0.5", "dev"),
			call: ipUpdate(IPUpdateInput{AddressID: 7, Name: "n", Space: " dev "})},
		{name: "subnet_update input space outside", write: pathNetEdit, refuse: true,
			call: subnetUpdate(SubnetUpdateInput{SubnetID: 7, Name: "n", Space: "prod"})},
		{name: "subnet_update pre-edit extent outside", write: pathNetEdit, refuse: true,
			setup: subnet("10.9.0.0", "10.9.0.255", "dev"), omit: []string{"10.9.0.0", "10.9.0.255"},
			call: subnetUpdate(SubnetUpdateInput{SubnetID: 7, Name: "n"})},
		{name: "subnet_update resize beyond the allowed prefix", write: pathNetEdit, refuse: true,
			setup: subnet("10.1.0.0", "10.1.0.255", "dev"), omit: []string{"10.1.0.0", "10.1.0.255"},
			call: subnetUpdate(SubnetUpdateInput{SubnetID: 7, Prefix: "16"})},
		{name: "subnet_update resolved space outside", write: pathNetEdit, refuse: true,
			setup: subnet("10.1.0.0", "10.1.0.255", "prod-secret"), omit: []string{"prod-secret"},
			call: subnetUpdate(SubnetUpdateInput{SubnetID: 7, Name: "n"})},
		{name: "subnet_update resolved no space", write: pathNetEdit, refuse: true,
			setup: subnet("10.1.0.0", "10.1.0.255", ""),
			call:  subnetUpdate(SubnetUpdateInput{SubnetID: 7, Name: "n"})},
		{name: "subnet_update resolved no extent", write: pathNetEdit, refuse: true,
			setup: func(f *fakeAppliance) { f.setResponse(pathNetInfo, http.StatusOK, `{"data":[{"space_name":"dev"}]}`) },
			call:  subnetUpdate(SubnetUpdateInput{SubnetID: 7, Name: "n"})},
		{name: "subnet_update inside, shrink", write: pathNetEdit, setup: subnet("10.1.0.0", "10.1.0.255", "dev"),
			call: subnetUpdate(SubnetUpdateInput{SubnetID: 7, Prefix: "25"})},
		{name: "dns_record_update input zone outside", write: pathRREdit, refuse: true,
			call: rrUpdate(DNSRecordUpdateInput{RrID: 5, Value: "10.1.0.9", Zone: "corp.internal"})},
		{name: "dns_record_update resolved zone outside", write: pathRREdit, refuse: true,
			setup: rr("secret.corp.internal"), omit: []string{"secret.corp.internal"},
			call: rrUpdate(DNSRecordUpdateInput{RrID: 5, Value: "10.1.0.9"})},
		{name: "dns_record_update resolved no zone", write: pathRREdit, refuse: true,
			setup: func(f *fakeAppliance) { f.setResponse(pathRRList, http.StatusOK, `{"data":[{"rr_id":"5"}]}`) },
			call:  rrUpdate(DNSRecordUpdateInput{RrID: 5, Value: "10.1.0.9"})},
		{name: "dns_record_update inside, padded zone", write: pathRREdit, setup: rr("lab.example.com"), padded: []string{" lab.example.com "},
			call: rrUpdate(DNSRecordUpdateInput{RrID: 5, Value: "10.1.0.9", Zone: " lab.example.com "})},
		{name: "dns_record_update inside", write: pathRREdit, setup: rr("lab.example.com"),
			call: rrUpdate(DNSRecordUpdateInput{RrID: 5, Value: "10.1.0.9"})},
	}
	for i := range cases {
		t.Run(cases[i].name, cases[i].run)
	}
}

// TestProtectedWinsOverAllowed puts an object in both lists: the allow check
// passes, so the refusal can only come from the protected list.
func TestProtectedWinsOverAllowed(t *testing.T) {
	logger := testLogger()
	ctx := t.Context()
	cases := []struct {
		name string
		g    *Guardrails
		call func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error)
		want string
	}{
		{"space", &Guardrails{AllowedSpaces: []string{"dev"}, ProtectedSpaces: []string{"dev"}},
			func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return spaceDeleteHandler(c, logger, g)(ctx, nil, SpaceDeleteInput{Name: "dev"})
			}, "protected space"},
		{"zone", &Guardrails{AllowedZones: []string{"lab.example.com"}, ProtectedZones: []string{"lab.example.com"}},
			func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dnsZoneDeleteHandler(c, logger, g)(ctx, nil, DNSZoneDeleteInput{Zone: "lab.example.com"})
			}, "protected DNS zone"},
		{"subnet", &Guardrails{AllowedSubnets: mustPrefixes(t, "10.1.0.0/24"), ProtectedSubnets: []string{"10.1.0.0/25"}},
			func(c *services.APIClientWrapper, g *Guardrails) (*mcp.CallToolResult, any, error) {
				return dhcpStaticAddHandler(c, logger, g)(ctx, nil, DhcpStaticAddInput{Server: "s", Name: "n", IP: "10.1.0.5", MAC: "00:11:22:33:44:55"})
			}, "protected subnet"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
			res, _, err := tc.call(client, tc.g)
			assertRefusal(t, res, err, tc.want)
			if len(fake.paths()) != 0 {
				t.Errorf("appliance was called despite the protected refusal: %v", fake.paths())
			}
		})
	}
}

// dhcpMemberKind describes a DHCP object whose delete is guarded by its
// members: a shared network (members are scopes) or a group (members are static
// reservations).
type dhcpMemberKind struct {
	name       string
	objectPath string // list endpoint that resolves the object
	memberPath string // list endpoint that returns its members
	deletePath string
	idKey      string // id field and parameter, for example sharednetwork_id
	nameKey    string // name field and parameter
	member     func(id string) string
	memberBody func(rows ...string) string
	del        func(c *services.APIClientWrapper, g *Guardrails, server, name string) (*mcp.CallToolResult, any, error)
}

func dhcpMemberKinds(t *testing.T) []dhcpMemberKind {
	t.Helper()
	logger := testLogger()
	ctx := t.Context()
	body := func(rows ...string) string { return `{"data":[` + strings.Join(rows, ",") + `]}` }
	return []dhcpMemberKind{
		{name: "shared network", objectPath: "/api/v2.0/dhcp/sharednetwork/list", memberPath: pathScopeList,
			deletePath: pathSharedDelete, idKey: "sharednetwork_id", nameKey: "sharednetwork_name",
			member: func(id string) string {
				return fmt.Sprintf(`{"scope_net_addr":"192.0.2.0","scope_size":"256","sharednetwork_id":%q}`, id)
			},
			memberBody: body,
			del: func(c *services.APIClientWrapper, g *Guardrails, server, name string) (*mcp.CallToolResult, any, error) {
				return dhcpSharedNetworkDeleteHandler(c, logger, g)(ctx, nil, DhcpSharedNetworkDeleteInput{Server: server, Name: name})
			}},
		{name: "group", objectPath: "/api/v2.0/dhcp/group/list", memberPath: pathStaticList,
			deletePath: pathGroupDelete, idKey: "group_id", nameKey: "group_name",
			member: func(id string) string {
				return fmt.Sprintf(`{"static_addr":"192.0.2.9","group_id":%q}`, id)
			},
			memberBody: body,
			del: func(c *services.APIClientWrapper, g *Guardrails, server, name string) (*mcp.CallToolResult, any, error) {
				return dhcpGroupDeleteHandler(c, logger, g)(ctx, nil, DhcpGroupDeleteInput{Server: server, Name: name})
			}},
	}
}

// objectRow is the list row that resolves the object to id with server id 3.
func (k *dhcpMemberKind) objectRow(id, name, server string) string {
	return k.objectRowServerID(id, name, `"3"`, server)
}

// objectRowServerID is objectRow with the server_id value given as raw JSON; an
// empty serverID leaves the field out.
func (k *dhcpMemberKind) objectRowServerID(id, name, serverID, server string) string {
	field := ""
	if serverID != "" {
		field = `"server_id":` + serverID + ","
	}
	return fmt.Sprintf(`{%q:%q,%q:%q,%s"server_name":%q}`, k.idKey, id, k.nameKey, name, field, server)
}

// call serves the object and member replies, runs the delete of "campus" on
// "dhcp1" and returns the result and the fake. An empty reply is left on the
// default empty list.
func (k *dhcpMemberKind) call(t *testing.T, g *Guardrails, object, members string) (*mcp.CallToolResult, *fakeAppliance) {
	t.Helper()
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
	if object != "" {
		fake.setResponse(k.objectPath, http.StatusOK, object)
	}
	if members != "" {
		fake.setResponse(k.memberPath, http.StatusOK, members)
	}
	res, _, err := k.del(client, g, "dhcp1", "campus")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	return res, fake
}

// assertDeletedByID checks the request order and that the object was resolved
// by name and server, its members looked up by id, and the delete sent the
// resolved ids and no names.
func (k *dhcpMemberKind) assertDeletedByID(t *testing.T, fake *fakeAppliance) {
	t.Helper()
	if got := fake.paths(); !slices.Equal(got, []string{k.objectPath, k.memberPath, k.deletePath}) {
		t.Errorf("request order = %v", got)
	}
	objWhere := resolveWhere(t, fake, k.objectPath)
	if !strings.Contains(objWhere, k.nameKey+"='campus'") || !strings.Contains(objWhere, "server_name='dhcp1'") {
		t.Errorf("object WHERE = %q, want the trimmed name and server", objWhere)
	}
	// The fake ignores limit, so pin that the lookup asks for two rows: with one
	// the appliance could never return the second row of an ambiguous match.
	if got := lastQuery(fake, k.objectPath).Get("limit"); got != "2" {
		t.Errorf("object lookup limit = %q, want 2", got)
	}
	if memWhere := resolveWhere(t, fake, k.memberPath); !strings.Contains(memWhere, k.idKey+"='41'") || strings.Contains(memWhere, "campus") {
		t.Errorf("member WHERE = %q, want the object id and no name", memWhere)
	}
	q := lastQuery(fake, k.deletePath)
	if q.Get(k.idKey) != "41" || q.Get("server_id") != "3" || q.Get(k.nameKey) != "" || q.Get("server_name") != "" {
		t.Errorf("delete query = %v, want the resolved ids and no names", q)
	}
}

// TestDhcpMemberDeleteResolvesObjectByID pins that, with any subnet rule set, a
// shared network or group delete resolves the object itself first, needs
// exactly one row whose name and server match the input exactly, looks the
// members up by that object's id and deletes by that id. A lookup by name could
// resolve nothing while a delete by name removes an object that has protected or
// out-of-scope members, if the appliance's filter and its delete parameter differ
// in trimming or case.
func TestDhcpMemberDeleteResolvesObjectByID(t *testing.T) {
	protected := &Guardrails{ProtectedSubnets: []string{"10.0.0.0/8"}}
	allowed := &Guardrails{AllowedSubnets: mustPrefixes(t, "192.0.2.0/24")}
	for _, k := range dhcpMemberKinds(t) {
		t.Run(k.name+" resolves by name, looks members up by id, deletes by id", func(t *testing.T) {
			res, fake := k.call(t, protected, k.memberBody(k.objectRow("41", "campus", "dhcp1")), k.memberBody(k.member("41")))
			if res.IsError {
				t.Fatalf("expected the delete to proceed, got %s", resultText(res))
			}
			k.assertDeletedByID(t, fake)
		})
		k.runRefusals(t, protected, allowed)
		k.runPadded(t, protected)
		k.runLookupFailures(t, protected)
		t.Run(k.name+" allows no member with only protected subnets", func(t *testing.T) {
			res, fake := k.call(t, protected, k.memberBody(k.objectRow("41", "campus", "dhcp1")), k.memberBody())
			if res.IsError || !fakeCalled(fake, k.deletePath) {
				t.Errorf("expected the delete to proceed, got %s", resultText(res))
			}
		})
		t.Run(k.name+" without a subnet rule looks nothing up and deletes by name", func(t *testing.T) {
			res, fake := k.call(t, &Guardrails{ProtectedZones: []string{"corp.internal"}}, "", "")
			if res.IsError {
				t.Fatalf("expected the delete to proceed, got %s", resultText(res))
			}
			if got := fake.paths(); !slices.Equal(got, []string{k.deletePath}) {
				t.Errorf("request order = %v, want only the delete", got)
			}
			if q := lastQuery(fake, k.deletePath); q.Get(k.nameKey) != "campus" || q.Get("server_name") != "dhcp1" {
				t.Errorf("delete query = %v, want the names", q)
			}
		})
	}
}

// runRefusals runs the cases where the delete must not be sent: the object does
// not resolve to exactly one exact match, a member row is not the object's, or
// an allow list cannot be satisfied by an empty object.
func (k *dhcpMemberKind) runRefusals(t *testing.T, protected, allowed *Guardrails) {
	t.Helper()
	one := k.memberBody(k.objectRow("41", "campus", "dhcp1"))
	const unverified = "cannot verify subnet rules"
	cases := []struct {
		name, object, members, want string
		g                           *Guardrails
	}{
		{"an object that does not resolve", k.memberBody(), k.memberBody(k.member("41")), unverified, protected},
		{"two matching rows", k.memberBody(k.objectRow("41", "campus", "dhcp1"), k.objectRow("42", "campus", "dhcp1")), "", unverified, protected},
		{"a name that differs in case", k.memberBody(k.objectRow("41", "CAMPUS", "dhcp1")), "", unverified, protected},
		{"a server that differs", k.memberBody(k.objectRow("41", "campus", "DHCP1")), "", unverified, protected},
		{"an id that does not parse", k.memberBody(k.objectRow("x", "campus", "dhcp1")), "", unverified, protected},
		{"an id of zero", k.memberBody(k.objectRow("0", "campus", "dhcp1")), "", unverified, protected},
		{"a missing server id", k.memberBody(k.objectRowServerID("41", "campus", "", "dhcp1")), "", unverified, protected},
		{"a server id of zero", k.memberBody(k.objectRowServerID("41", "campus", `"0"`, "dhcp1")), "", unverified, protected},
		{"a negative server id", k.memberBody(k.objectRowServerID("41", "campus", `"-3"`, "dhcp1")), "", unverified, protected},
		{"a non-numeric server id", k.memberBody(k.objectRowServerID("41", "campus", `"abc"`, "dhcp1")), "", unverified, protected},
		{"a member row of another object", one, k.memberBody(k.member("99")), unverified, protected},
		{"no member with allowed subnets", one, k.memberBody(), "cannot be shown to be inside the allowed subnets", allowed},
	}
	for _, c := range cases {
		t.Run(k.name+" refuses "+c.name, func(t *testing.T) {
			res, fake := k.call(t, c.g, c.object, c.members)
			if !res.IsError || !strings.Contains(resultText(res), c.want) {
				t.Errorf("expected a refusal containing %q, got %q", c.want, resultText(res))
			}
			if fakeCalled(fake, k.deletePath) {
				t.Errorf("delete was called despite the refusal: %v", fake.paths())
			}
		})
	}
}

// runLookupFailures runs the cases where an appliance error on the object or the
// member lookup must stop the delete.
func (k *dhcpMemberKind) runLookupFailures(t *testing.T, g *Guardrails) {
	t.Helper()
	t.Run(k.name+" refuses when the object lookup fails", func(t *testing.T) {
		client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
		fake.setResponse(k.objectPath, http.StatusInternalServerError, `{"errno":"1","errmsg":"boom"}`)
		res, _, err := k.del(client, g, "dhcp1", "campus")
		if err != nil || !res.IsError || fakeCalled(fake, k.deletePath) || fakeCalled(fake, k.memberPath) {
			t.Errorf("expected a refusal with no member lookup and no delete, got %v, %v; requests %v", res, err, fake.paths())
		}
	})
	t.Run(k.name+" refuses when the member lookup fails", func(t *testing.T) {
		client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
		fake.setResponse(k.objectPath, http.StatusOK, k.memberBody(k.objectRow("41", "campus", "dhcp1")))
		fake.setResponse(k.memberPath, http.StatusInternalServerError, `{"errno":"1","errmsg":"boom"}`)
		res, _, err := k.del(client, g, "dhcp1", "campus")
		if err != nil || !res.IsError || fakeCalled(fake, k.deletePath) {
			t.Errorf("expected a refusal and no delete, got %v, %v; requests %v", res, err, fake.paths())
		}
	})
}

// scopeRow is a scope/list row for a scope at netAddr of the given size, with
// the id, server id and server name a scope delete on server dhcp1 resolves; an
// empty serverID leaves server_id out.
func scopeRow(id, netAddr, size, serverID, server string) string {
	field := ""
	if serverID != "" {
		field = `"server_id":` + serverID + ","
	}
	return fmt.Sprintf(`{"scope_id":%q,"scope_net_addr":%q,"scope_size":%q,%s"server_name":%q}`, id, netAddr, size, field, server)
}

// scopeDeleteCase runs the handler for server " dhcp1 " and address
// " 192.0.2.0 " against a fake that answers the scope list with listBody.
func scopeDeleteCase(t *testing.T, g *Guardrails, listBody string) (*mcp.CallToolResult, *fakeAppliance) {
	t.Helper()
	client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
	if listBody != "" {
		fake.setResponse(pathScopeList, http.StatusOK, listBody)
	}
	res, _, err := dhcpScopeDeleteHandler(client, testLogger(), g)(t.Context(), nil, DhcpScopeDeleteInput{Server: " dhcp1 ", Address: " 192.0.2.0 "})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	return res, fake
}

// scopeRows joins scope/list rows into a reply body.
func scopeRows(rows ...string) string { return `{"data":[` + strings.Join(rows, ",") + `]}` }

// TestDhcpScopeDeleteResolvesScopeByID pins that, with any subnet rule set, a
// scope delete resolves the scope by exact server and address to one row with
// usable ids, and deletes by its id. A lookup by address could resolve nothing
// while a delete by the same strings removes a scope the guard never saw, if the
// appliance's filter and its delete parameter differ in trimming or case.
func TestDhcpScopeDeleteResolvesScopeByID(t *testing.T) {
	protected := &Guardrails{ProtectedSubnets: []string{"10.5.0.0/16"}}
	allowed := &Guardrails{AllowedSubnets: mustPrefixes(t, "192.0.2.0/24")}
	good := scopeRow("41", "192.0.2.0", "256", `"3"`, "dhcp1")

	for name, g := range map[string]*Guardrails{"protected": protected, "allowed": allowed} {
		t.Run("resolves by exact server and address and deletes by id, "+name, func(t *testing.T) {
			res, fake := scopeDeleteCase(t, g, scopeRows(good))
			if res.IsError {
				t.Fatalf("expected the delete to proceed, got %s", resultText(res))
			}
			if got := fake.paths(); !slices.Equal(got, []string{pathScopeList, pathScopeDelete}) {
				t.Errorf("request order = %v", got)
			}
			where := resolveWhere(t, fake, pathScopeList)
			if !strings.Contains(where, "scope_net_addr='192.0.2.0'") || !strings.Contains(where, "server_name='dhcp1'") {
				t.Errorf("scope WHERE = %q, want the trimmed address and server", where)
			}
			q := lastQuery(fake, pathScopeDelete)
			if q.Get("scope_id") != "41" || q.Get("server_id") != "3" || q.Get("scope_net_addr") != "" || q.Get("server_name") != "" {
				t.Errorf("delete query = %v, want the resolved ids and no names", q)
			}
			// The fake ignores limit, so pin that the lookup asks for two rows: with one
			// the appliance could never return the second row of an ambiguous match.
			if got := lastQuery(fake, pathScopeList).Get("limit"); got != "2" {
				t.Errorf("scope lookup limit = %q, want 2", got)
			}
		})
	}
}

// TestDhcpScopeDeleteRefusals runs the cases where the scope delete must not be
// sent: the scope does not resolve to exactly one exact match with usable ids, or
// its extent is unusable or outside the rules.
func TestDhcpScopeDeleteRefusals(t *testing.T) {
	protected := &Guardrails{ProtectedSubnets: []string{"10.5.0.0/16"}}
	allowed := &Guardrails{AllowedSubnets: mustPrefixes(t, "192.0.2.0/24")}
	const unverified = "cannot verify subnet rules"
	cases := []struct {
		name, body, want string
		g                *Guardrails
	}{
		{"a scope that does not resolve", scopeRows(), unverified, protected},
		{"two matching rows", scopeRows(scopeRow("41", "192.0.2.0", "256", `"3"`, "dhcp1"), scopeRow("42", "192.0.2.0", "256", `"3"`, "dhcp1")), unverified, protected},
		{"an address that differs", scopeRows(scopeRow("41", "192.0.2.1", "256", `"3"`, "dhcp1")), unverified, protected},
		{"a server that differs in case", scopeRows(scopeRow("41", "192.0.2.0", "256", `"3"`, "DHCP1")), unverified, protected},
		{"an id that does not parse", scopeRows(scopeRow("x", "192.0.2.0", "256", `"3"`, "dhcp1")), unverified, protected},
		{"an id of zero", scopeRows(scopeRow("0", "192.0.2.0", "256", `"3"`, "dhcp1")), unverified, protected},
		{"a missing server id", scopeRows(scopeRow("41", "192.0.2.0", "256", "", "dhcp1")), unverified, protected},
		{"a server id of zero", scopeRows(scopeRow("41", "192.0.2.0", "256", `"0"`, "dhcp1")), unverified, protected},
		{"a negative server id", scopeRows(scopeRow("41", "192.0.2.0", "256", `"-3"`, "dhcp1")), unverified, protected},
		{"a non-numeric server id", scopeRows(scopeRow("41", "192.0.2.0", "256", `"abc"`, "dhcp1")), unverified, protected},
		{"an extent that cannot be derived", scopeRows(scopeRow("41", "192.0.2.0", "", `"3"`, "dhcp1")), "resolved no usable address extent", protected},
		{"an extent that cannot be derived with allowed subnets", scopeRows(scopeRow("41", "192.0.2.0", "", `"3"`, "dhcp1")), "resolved no usable address extent", allowed},
		{"an extent outside the allowed subnets", scopeRows(scopeRow("41", "192.0.2.0", "65536", `"3"`, "dhcp1")), "SOLIDSERVER_ALLOWED_SUBNETS", allowed},
	}
	for _, c := range cases {
		t.Run("refuses "+c.name, func(t *testing.T) {
			res, fake := scopeDeleteCase(t, c.g, c.body)
			if !res.IsError || !strings.Contains(resultText(res), c.want) {
				t.Errorf("expected a refusal containing %q, got %q", c.want, resultText(res))
			}
			if fakeCalled(fake, pathScopeDelete) {
				t.Errorf("delete was called despite the refusal: %v", fake.paths())
			}
		})
	}
}

// TestDhcpScopeDeleteOtherPaths covers a protected extent, a failed lookup, and
// a config with no subnet rule, which looks nothing up and deletes by name.
func TestDhcpScopeDeleteOtherPaths(t *testing.T) {
	protected := &Guardrails{ProtectedSubnets: []string{"10.5.0.0/16"}}
	t.Run("refuses an extent that encloses a protected subnet, after the lookup", func(t *testing.T) {
		// The net address 10.0.0.0 is outside the protected 10.5.0.0/16, so only the
		// resolved extent (10.0.0.0 to 10.255.255.255) can trigger the refusal.
		client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
		fake.setResponse(pathScopeList, http.StatusOK, scopeRows(scopeRow("41", "10.0.0.0", "16777216", `"3"`, "dhcp1")))
		res, _, err := dhcpScopeDeleteHandler(client, testLogger(), protected)(t.Context(), nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: "10.0.0.0"})
		assertRefusal(t, res, err, "overlapping protected subnet")
		if !fakeCalled(fake, pathScopeList) || fakeCalled(fake, pathScopeDelete) {
			t.Errorf("expected the lookup and no delete, got %v", fake.paths())
		}
	})
	t.Run("refuses when the scope lookup fails", func(t *testing.T) {
		client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
		fake.setResponse(pathScopeList, http.StatusInternalServerError, `{"errno":"1","errmsg":"boom"}`)
		res, _, err := dhcpScopeDeleteHandler(client, testLogger(), protected)(t.Context(), nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: "192.0.2.0"})
		if err != nil || !res.IsError || fakeCalled(fake, pathScopeDelete) {
			t.Errorf("expected a refusal and no delete, got %v, %v; requests %v", res, err, fake.paths())
		}
	})
	t.Run("without a subnet rule nothing is looked up and the delete goes by name", func(t *testing.T) {
		client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
		res, _, err := dhcpScopeDeleteHandler(client, testLogger(), &Guardrails{ProtectedZones: []string{"corp.internal"}})(t.Context(), nil, DhcpScopeDeleteInput{Server: "dhcp1", Address: "192.0.2.0"})
		if err != nil || res.IsError {
			t.Fatalf("expected the delete to proceed, got %v, %v", resultText(res), err)
		}
		if got := fake.paths(); !slices.Equal(got, []string{pathScopeDelete}) {
			t.Errorf("request order = %v, want only the delete", got)
		}
		if q := lastQuery(fake, pathScopeDelete); q.Get("scope_net_addr") != "192.0.2.0" || q.Get("server_name") != "dhcp1" {
			t.Errorf("delete query = %v, want the names", q)
		}
	})
}

// runPadded checks that the name and server are trimmed before the object lookup.
func (k *dhcpMemberKind) runPadded(t *testing.T, g *Guardrails) {
	t.Helper()
	t.Run(k.name+" trims the name and server before the object lookup", func(t *testing.T) {
		client, fake := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
		fake.setResponse(k.objectPath, http.StatusOK, k.memberBody(k.objectRow("41", "campus", "dhcp1")))
		fake.setResponse(k.memberPath, http.StatusOK, k.memberBody(k.member("41")))
		res, _, err := k.del(client, g, " dhcp1 ", " campus ")
		if err != nil || res.IsError {
			t.Fatalf("expected the delete to proceed, got %v, %v", resultText(res), err)
		}
		if where := resolveWhere(t, fake, k.objectPath); !strings.Contains(where, k.nameKey+"='campus'") || !strings.Contains(where, "server_name='dhcp1'") {
			t.Errorf("object WHERE does not carry the trimmed name and server: %q", where)
		}
	})
}
