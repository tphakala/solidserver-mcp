package tools

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/policy"
)

// classAllowed says whether an access level enables a tool class, spelled out
// here so the expected set does not come from the code under test.
func classAllowed(a policy.Access, c toolClass) bool {
	switch c {
	case classRead:
		return true
	case classAdditive:
		return a == policy.AccessWrite || a == policy.AccessFull
	case classDestructive:
		return a == policy.AccessFull
	}
	return false
}

// wantExposed computes the tools a policy exposes from expectedTools alone: the
// class is enabled, the tool's toolset is selected (or it has none, like the
// doctor), and it is not denied.
func wantExposed(access policy.Access, toolsets, deny []string) []string {
	var want []string
	for name, et := range expectedTools {
		if !classAllowed(access, et.class) {
			continue
		}
		if len(toolsets) > 0 && et.toolset != "" && !slices.Contains(toolsets, et.toolset) {
			continue
		}
		if slices.Contains(deny, name) {
			continue
		}
		want = append(want, name)
	}
	slices.Sort(want)
	return want
}

// exposureCases are the policies the catalog tests run over. The single
// toolset rows at full access enable every class, so a tool registered on the
// wrong toolset changes at least one row.
var exposureCases = []struct {
	name     string
	access   policy.Access
	toolsets []string
	deny     []string
}{
	{name: "full all", access: policy.AccessFull},
	{name: "write all", access: policy.AccessWrite},
	{name: "read all", access: policy.AccessRead},
	{name: "full ipam", access: policy.AccessFull, toolsets: []string{"ipam"}},
	{name: "full dns", access: policy.AccessFull, toolsets: []string{"dns"}},
	{name: "full dhcp", access: policy.AccessFull, toolsets: []string{"dhcp"}},
	{name: "full vlan", access: policy.AccessFull, toolsets: []string{"vlan"}},
	{name: "read ipam and vlan", access: policy.AccessRead, toolsets: []string{"ipam", "vlan"}},
	{name: "full all, ip_delete and doctor denied", access: policy.AccessFull, deny: []string{"solidserver_ip_delete", "solidserver_doctor"}},
}

// TestCatalogExposure pins which tools each policy exposes against a set
// computed from expectedTools. It catches a wrong class or toolset at any
// registration, and exposure that depends on anything but the tool and the
// policy: every row also checks that the hidden set is the complement.
func TestCatalogExposure(t *testing.T) {
	for _, tt := range exposureCases {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCatalog(t, &CatalogOptions{Access: tt.access, Toolsets: tt.toolsets, DisabledTools: tt.deny})
			want := wantExposed(tt.access, tt.toolsets, tt.deny)
			if got := c.Exposed(); !slices.Equal(got, want) {
				t.Errorf("exposed tools differ\n got: %v\nwant: %v", got, want)
			}
			if got := len(c.Exposed()) + len(c.Hidden()); got != len(expectedTools) {
				t.Errorf("exposed + hidden = %d, want every registered tool (%d)", got, len(expectedTools))
			}
		})
	}
}

// TestCatalogRejectsInvalidPolicy pins that a bad policy fails NewCatalog, which
// is what stops startup before any transport binds. Ignoring the Finish error
// would instead panic in Install on the first request.
func TestCatalogRejectsInvalidPolicy(t *testing.T) {
	tests := []struct {
		name    string
		opts    *CatalogOptions
		wantErr error
	}{
		{"unknown toolset", &CatalogOptions{Access: policy.AccessFull, Toolsets: []string{"dnss"}}, policy.ErrUnknownToolset},
		{"unknown disabled tool", &CatalogOptions{Access: policy.AccessFull, DisabledTools: []string{"solidserver_nope"}}, policy.ErrUnknownTool},
		{"no access level", &CatalogOptions{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.Logger = testLogger()
			c, err := NewCatalog(tt.opts)
			if err == nil {
				t.Fatalf("NewCatalog succeeded, exposing %v", c.Exposed())
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("error %v does not match %v", err, tt.wantErr)
			}
		})
	}
}

// TestCatalogPolicyString pins that the startup log line names the enabled
// classes, and that a catalog built without a logger works.
func TestCatalogPolicyString(t *testing.T) {
	c, err := NewCatalog(&CatalogOptions{Access: policy.AccessRead, Toolsets: []string{"dns"}})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	got := c.PolicyString()
	for _, want := range []string{"read", "dns"} {
		if !strings.Contains(got, want) {
			t.Errorf("PolicyString() = %q, want it to mention %q", got, want)
		}
	}
	if strings.Contains(got, "write") {
		t.Errorf("PolicyString() = %q mentions write at read access", got)
	}
}

// sessionNames lists the names a client sees for resources, resource templates
// and prompts, sorted.
func sessionNames(t *testing.T, cs *mcp.ClientSession) (resources, templates, prompts []string) {
	t.Helper()
	rs, err := cs.ListResources(t.Context(), nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	for _, r := range rs.Resources {
		resources = append(resources, r.URI)
	}
	ts, err := cs.ListResourceTemplates(t.Context(), nil)
	if err != nil {
		t.Fatalf("ListResourceTemplates: %v", err)
	}
	for _, r := range ts.ResourceTemplates {
		templates = append(templates, r.URITemplate)
	}
	ps, err := cs.ListPrompts(t.Context(), nil)
	if err != nil {
		t.Fatalf("ListPrompts: %v", err)
	}
	for _, p := range ps.Prompts {
		prompts = append(prompts, p.Name)
	}
	slices.Sort(resources)
	slices.Sort(templates)
	slices.Sort(prompts)
	return resources, templates, prompts
}

// TestCatalogFiltersResourcesAndPrompts pins that a resource exists only while
// the read tool it calls is exposed, and a prompt only while every tool it
// names is. The provision rows document that a prompt naming a conditional
// tool (the DHCP reservation step) is hidden with the DHCP tools.
func TestCatalogFiltersResourcesAndPrompts(t *testing.T) {
	allResources := []string{uriDHCPServers, uriDNSZones, uriSpaces, uriVLANDomains}
	allTemplates := []string{tmplZoneRecords, tmplSubnetByID, tmplDomainVLANs}
	allPrompts := []string{promptAuditSubnet, promptDecommissionHost, promptPlanVLANSubnet, promptProvisionHost}

	tests := []struct {
		name          string
		opts          *CatalogOptions
		wantResources []string
		wantTemplates []string
		wantPrompts   []string
	}{
		{"full all", &CatalogOptions{Access: policy.AccessFull}, allResources, allTemplates, allPrompts},
		{
			"read all keeps audit and every resource",
			&CatalogOptions{Access: policy.AccessRead},
			allResources, allTemplates, []string{promptAuditSubnet},
		},
		{
			"ipam only",
			&CatalogOptions{Access: policy.AccessFull, Toolsets: []string{"ipam"}},
			[]string{uriSpaces}, []string{tmplSubnetByID}, nil,
		},
		{
			"ipam and vlan plan a vlan",
			&CatalogOptions{Access: policy.AccessFull, Toolsets: []string{"ipam", "vlan"}},
			[]string{uriSpaces, uriVLANDomains}, []string{tmplSubnetByID, tmplDomainVLANs}, []string{promptPlanVLANSubnet},
		},
		{
			"ipam and dns lose provision with the DHCP tools",
			&CatalogOptions{Access: policy.AccessFull, Toolsets: []string{"ipam", "dns"}},
			[]string{uriDNSZones, uriSpaces}, []string{tmplZoneRecords, tmplSubnetByID}, nil,
		},
		{
			"dns_record_delete denied drops only decommission",
			&CatalogOptions{Access: policy.AccessFull, DisabledTools: []string{"solidserver_dns_record_delete"}},
			allResources, allTemplates,
			[]string{promptAuditSubnet, promptPlanVLANSubnet, promptProvisionHost},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := connectCatalog(t, tt.opts)
			resources, templates, prompts := sessionNames(t, cs)
			if !slices.Equal(resources, tt.wantResources) {
				t.Errorf("resources = %v, want %v", resources, tt.wantResources)
			}
			if !slices.Equal(templates, tt.wantTemplates) {
				t.Errorf("templates = %v, want %v", templates, tt.wantTemplates)
			}
			if !slices.Equal(prompts, tt.wantPrompts) {
				t.Errorf("prompts = %v, want %v", prompts, tt.wantPrompts)
			}
		})
	}
}

// TestEachResourceFollowsItsTool denies one read tool at a time and checks that
// exactly the resource that tool backs disappears. The tool-to-resource table is
// spelled out here, so a gate pointing at a sibling tool of the same toolset
// (for example dns_record_list on the zones resource) fails.
func TestEachResourceFollowsItsTool(t *testing.T) {
	backing := map[string]string{
		"solidserver_space_list":       uriSpaces,
		"solidserver_dns_zone_list":    uriDNSZones,
		"solidserver_vlan_domain_list": uriVLANDomains,
		"solidserver_dhcp_server_list": uriDHCPServers,
		"solidserver_subnet_info":      tmplSubnetByID,
		"solidserver_dns_record_list":  tmplZoneRecords,
		"solidserver_vlan_list":        tmplDomainVLANs,
	}
	all := []string{uriDHCPServers, uriDNSZones, uriSpaces, uriVLANDomains, tmplZoneRecords, tmplSubnetByID, tmplDomainVLANs}
	for tool, uri := range backing {
		t.Run(tool, func(t *testing.T) {
			cs := connectCatalog(t, &CatalogOptions{Access: policy.AccessFull, DisabledTools: []string{tool}})
			resources, templates, _ := sessionNames(t, cs)
			got := slices.Concat(resources, templates)
			want := slices.DeleteFunc(slices.Clone(all), func(u string) bool { return u == uri })
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("with %s denied, resources = %v, want %v", tool, got, want)
			}
		})
	}
}

// TestResourceAndPromptGatesNameRealTools pins that every gate names a
// registered tool. IsExposed is false for an unknown name, so a typo in a gate
// would silently drop its resource or prompt in every configuration.
func TestResourceAndPromptGatesNameRealTools(t *testing.T) {
	for _, e := range resourceEntries(nil, testLogger()) {
		if _, ok := expectedTools[e.tool]; !ok {
			t.Errorf("resource %s is gated on unknown tool %q", e.uri, e.tool)
		}
	}
	for _, e := range promptEntries(testLogger()) {
		for _, name := range e.tools {
			if _, ok := expectedTools[name]; !ok {
				t.Errorf("prompt %s is gated on unknown tool %q", e.prompt.Name, name)
			}
		}
	}
}

// TestInstructionPhrases pins that every registered tool except the doctor has a
// capability phrase and that the phrases are distinct, which the absence checks
// in TestInstructionsFollowExposure depend on.
func TestInstructionPhrases(t *testing.T) {
	seen := make(map[string]string)
	for _, f := range instructionFamilies {
		for _, tp := range f.tools {
			if prev, dup := seen[tp.phrase]; dup {
				t.Errorf("phrase %q is used by %s and %s; absence checks need distinct phrases", tp.phrase, prev, tp.tool)
			}
			seen[tp.phrase] = tp.tool
		}
	}
	covered := slices.Collect(maps.Values(seen))
	for name := range expectedTools {
		if name == doctorToolName {
			continue
		}
		if !slices.Contains(covered, name) {
			t.Errorf("tool %s has no instruction phrase", name)
		}
	}
}

// TestInstructionsFollowExposure pins that the server instructions name only
// what the policy exposes: families, kept resources and kept prompts, with the
// disabled note exactly when something is hidden.
func TestInstructionsFollowExposure(t *testing.T) {
	rows := []struct {
		name         string
		opts         *CatalogOptions
		wantContains []string
		wantOmits    []string
	}{
		{
			name:         "full all names every family",
			opts:         &CatalogOptions{Access: policy.AccessFull},
			wantContains: []string{"solidserver_ip_*", "solidserver_subnet_* and solidserver_space_*", "solidserver_dns_*", "solidserver_vlan_*", "solidserver_dhcp_*", "solidserver_doctor", "MCP resources", "MCP prompts", "Resource contents carry the same fence."},
			wantOmits:    []string{instructionsDisabled},
		},
		{
			name:         "read all drops write phrases and hidden prompts",
			opts:         &CatalogOptions{Access: policy.AccessRead},
			wantContains: []string{instructionsDisabled, "listing addresses", promptAuditSubnet},
			wantOmits:    []string{"allocation", "release", promptProvisionHost, promptDecommissionHost, promptPlanVLANSubnet},
		},
		{
			name:         "dns only has no other family and no prompts",
			opts:         &CatalogOptions{Access: policy.AccessFull, Toolsets: []string{"dns"}},
			wantContains: []string{"solidserver_dns_*", uriDNSZones, tmplZoneRecords, "solidserver_doctor", instructionsDisabled},
			wantOmits:    []string{"solidserver_ip_*", "solidserver_subnet_*", "solidserver_space_*", "solidserver_vlan_*", "solidserver_dhcp_*", "MCP prompts", "solidserver://spaces"},
		},
		{
			name:         "doctor denied is not advertised",
			opts:         &CatalogOptions{Access: policy.AccessFull, DisabledTools: []string{"solidserver_doctor"}},
			wantContains: []string{instructionsDisabled, "solidserver_ip_*"},
			wantOmits:    []string{"solidserver_doctor"},
		},
		{
			name:      "vlan with both list tools denied has no resources sentence",
			opts:      &CatalogOptions{Access: policy.AccessFull, Toolsets: []string{"vlan"}, DisabledTools: []string{"solidserver_vlan_domain_list", "solidserver_vlan_list"}},
			wantOmits: []string{"MCP resources", "solidserver://", "Resource contents carry the same fence."},
			wantContains: []string{
				"solidserver_vlan_*", "creating VLANs", instructionsDisabled,
			},
		},
	}
	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCatalog(t, tt.opts)
			got := c.Instructions()

			if !strings.Contains(got, applianceFence.Instructions()) {
				t.Errorf("instructions lack the fence sentence: %s", got)
			}
			for _, want := range tt.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("instructions lack %q: %s", want, got)
				}
			}
			for _, omit := range tt.wantOmits {
				if strings.Contains(got, omit) {
					t.Errorf("instructions contain %q: %s", omit, got)
				}
			}
			assertNoHiddenPhrases(t, c, got)
			assertResourcesAndPromptsMatch(t, c, got)
		})
	}
}

// assertNoHiddenPhrases checks that no hidden tool's capability phrase appears.
func assertNoHiddenPhrases(t *testing.T, c *Catalog, instructions string) {
	t.Helper()
	for _, name := range c.Hidden() {
		for _, f := range instructionFamilies {
			for _, tp := range f.tools {
				if tp.tool == name && strings.Contains(instructions, tp.phrase) {
					t.Errorf("hidden tool %s: its phrase %q is in the instructions", name, tp.phrase)
				}
			}
		}
	}
}

// assertResourcesAndPromptsMatch checks the instructions name exactly the
// resources and prompts the catalog keeps, out of every one that exists.
func assertResourcesAndPromptsMatch(t *testing.T, c *Catalog, instructions string) {
	t.Helper()
	keptURIs := make(map[string]bool)
	for _, e := range c.resources {
		keptURIs[e.uri] = true
	}
	for _, e := range resourceEntries(nil, testLogger()) {
		if got := strings.Contains(instructions, e.uri); got != keptURIs[e.uri] {
			t.Errorf("resource %s: named in instructions = %v, kept = %v", e.uri, got, keptURIs[e.uri])
		}
	}
	keptPrompts := make(map[string]bool)
	for _, e := range c.prompts {
		keptPrompts[e.prompt.Name] = true
	}
	for _, e := range promptEntries(testLogger()) {
		if got := strings.Contains(instructions, e.prompt.Name); got != keptPrompts[e.prompt.Name] {
			t.Errorf("prompt %s: named in instructions = %v, kept = %v", e.prompt.Name, got, keptPrompts[e.prompt.Name])
		}
	}
}

// TestUnscopedWrites pins which exposed write and delete tools the startup
// warning names: the ones that none of the configured allow lists constrains.
// Each row gives the lists that are set and the tools that must, or must not,
// be named.
func TestUnscopedWrites(t *testing.T) {
	spaces := []string{"dev"}
	zones := []string{"lab.example.com"}
	subnets := mustPrefixes(t, "10.1.0.0/24")
	vlanAndUnscoped := []string{
		"solidserver_vlan_create", "solidserver_vlan_delete", "solidserver_vlan_domain_create",
		"solidserver_vlan_domain_delete", "solidserver_dhcp_shared_network_create", "solidserver_dhcp_group_create",
	}
	tests := []struct {
		name    string
		access  policy.Access
		deny    []string
		g       *Guardrails
		want    []string // exact set when non-nil
		named   []string // must be named
		unnamed []string // must not be named
	}{
		{name: "no allow list", access: policy.AccessFull, g: &Guardrails{ProtectedSpaces: []string{"prod"}}},
		{name: "nil guardrails", access: policy.AccessFull},
		{name: "all three lists leave only the tools with no space, zone or subnet", access: policy.AccessFull,
			g: &Guardrails{AllowedSpaces: spaces, AllowedZones: zones, AllowedSubnets: subnets}, want: vlanAndUnscoped},
		{name: "spaces only", access: policy.AccessFull, g: &Guardrails{AllowedSpaces: spaces},
			named: []string{
				"solidserver_dns_record_create", "solidserver_dns_zone_delete", "solidserver_dhcp_static_add",
				"solidserver_dhcp_scope_delete", "solidserver_vlan_create", "solidserver_dhcp_group_create",
			},
			unnamed: []string{"solidserver_ip_create", "solidserver_ip_update", "solidserver_subnet_delete", "solidserver_space_create", "solidserver_space_delete"}},
		{name: "zones only", access: policy.AccessFull, g: &Guardrails{AllowedZones: zones},
			named:   []string{"solidserver_ip_create", "solidserver_space_delete", "solidserver_dhcp_range_create", "solidserver_vlan_delete"},
			unnamed: []string{"solidserver_dns_record_create", "solidserver_dns_record_update", "solidserver_dns_zone_create", "solidserver_dns_zone_delete"}},
		{name: "subnets only names the space tools and the DNS tools", access: policy.AccessFull, g: &Guardrails{AllowedSubnets: subnets},
			named: []string{"solidserver_space_create", "solidserver_space_delete", "solidserver_dns_record_delete"},
			unnamed: []string{
				"solidserver_ip_create", "solidserver_subnet_update", "solidserver_dhcp_static_delete",
				"solidserver_dhcp_shared_network_delete", "solidserver_dhcp_group_delete",
			}},
		{name: "a hidden tool is not named", access: policy.AccessFull, deny: []string{"solidserver_vlan_create"},
			g: &Guardrails{AllowedSpaces: spaces, AllowedZones: zones, AllowedSubnets: subnets}, unnamed: []string{"solidserver_vlan_create"},
			named: []string{"solidserver_vlan_delete"}},
		{name: "read access exposes no write tool to name", access: policy.AccessRead, g: &Guardrails{AllowedSpaces: spaces}},
		{name: "write access never names a delete tool", access: policy.AccessWrite, g: &Guardrails{AllowedSpaces: spaces},
			named: []string{"solidserver_vlan_create"}, unnamed: []string{"solidserver_vlan_delete", "solidserver_dns_zone_delete"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCatalog(t, &CatalogOptions{Access: tt.access, DisabledTools: tt.deny, Guardrails: tt.g})
			got := c.UnscopedWrites()
			if tt.want != nil && !slices.Equal(got, slices.Sorted(slices.Values(tt.want))) {
				t.Errorf("unscoped writes\n got: %v\nwant: %v", got, slices.Sorted(slices.Values(tt.want)))
			}
			assertNamed(t, got, tt.named, true)
			assertNamed(t, got, tt.unnamed, false)
			if tt.want == nil && tt.named == nil && len(got) != 0 {
				t.Errorf("expected no tool to be named, got %v", got)
			}
		})
	}
}

// assertNamed checks that each of names is in got when want is true, and absent
// when it is false.
func assertNamed(t *testing.T, got, names []string, want bool) {
	t.Helper()
	for _, n := range names {
		if slices.Contains(got, n) != want {
			t.Errorf("%s: named = %v, want %v (got %v)", n, !want, want, got)
		}
	}
}

// TestWriteScopesCoverEveryWriteTool pins the scope table against the tool
// table: a new write or delete tool needs an entry (an empty one when no list
// can scope it), and an entry must name a registered write or delete tool.
func TestWriteScopesCoverEveryWriteTool(t *testing.T) {
	for name, et := range expectedTools {
		if et.class == classRead {
			continue
		}
		if _, ok := writeScopes[name]; !ok {
			t.Errorf("%s changes appliance state but has no entry in writeScopes", name)
		}
	}
	for name := range writeScopes {
		if et, ok := expectedTools[name]; !ok || et.class == classRead {
			t.Errorf("writeScopes names %s, which is not a registered write or delete tool", name)
		}
	}
}
