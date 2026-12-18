package tools

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/policy"
	"github.com/tphakala/solidserver-mcp/services"
)

// Toolset names. SOLIDSERVER_TOOLSETS selects among these; solidserver_doctor
// is registered on no toolset, so a selection never hides it.
const (
	toolsetIPAM = "ipam"
	toolsetDNS  = "dns"
	toolsetDHCP = "dhcp"
	toolsetVLAN = "vlan"
)

// CatalogOptions is everything NewCatalog needs: the access policy, the
// guardrails the handlers enforce, and the appliance client.
type CatalogOptions struct {
	// Access is the access level; its classes are the ones the policy enables.
	Access policy.Access
	// Toolsets selects toolsets by name; empty selects all of them.
	Toolsets []string
	// DisabledTools names tools to hide.
	DisabledTools []string
	Guardrails    *Guardrails
	Client        *services.APIClientWrapper
	Logger        *slog.Logger
}

// Catalog is the server's tool, resource and prompt set under one access
// policy. NewCatalog builds it once at startup: it registers every tool on a
// ruori registrar, validates the policy, and filters the resources and prompts
// and builds the instructions from what the policy exposes. Install then
// equips each per-request server cheaply, so exposure is the same on every
// server a client can reach. A Catalog is safe for concurrent use.
type Catalog struct {
	registrar    *policy.Registrar
	policy       *policy.Policy
	guardrails   *Guardrails
	access       string
	instructions string
	resources    []resourceEntry
	prompts      []promptEntry
}

// NewCatalog registers every tool under the policy in o and returns an error
// when the policy is invalid or names a tool or toolset that does not exist, so
// a typo in the configuration stops startup instead of the first request.
func NewCatalog(o *CatalogOptions) (*Catalog, error) {
	logger := o.Logger
	if logger == nil {
		logger = slog.Default()
	}

	p := &policy.Policy{
		Classes:  o.Access.Classes(),
		Toolsets: slices.Clone(o.Toolsets),
		Deny:     slices.Clone(o.DisabledTools),
	}
	r, err := policy.NewRegistrar(p, applianceFence)
	if err != nil {
		return nil, fmt.Errorf("invalid tool policy: %w", err)
	}

	c := &Catalog{
		registrar:  r,
		policy:     p,
		guardrails: o.Guardrails,
		access:     o.Access.String(),
	}
	registerTools(r, o.Client, logger, o.Guardrails, c.accessReport)
	if err := r.Finish(); err != nil {
		return nil, fmt.Errorf("invalid tool policy (SOLIDSERVER_TOOLSETS, SOLIDSERVER_DISABLED_TOOLS): %w", err)
	}

	c.resources = slices.DeleteFunc(resourceEntries(o.Client, logger), func(e resourceEntry) bool {
		return !r.IsExposed(e.tool)
	})
	c.prompts = slices.DeleteFunc(promptEntries(logger), func(e promptEntry) bool {
		return slices.ContainsFunc(e.tools, func(name string) bool { return !r.IsExposed(name) })
	})
	c.instructions = c.buildInstructions()
	return c, nil
}

// registerTools registers every tool: the IPAM, subnet and space tools on the
// ipam toolset, the others on their own, and the doctor on the root registrar.
func registerTools(r *policy.Registrar, client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails, report func() AccessReport) {
	ipam := r.Toolset(toolsetIPAM)
	registerIPAMTools(ipam, client, logger, g)
	registerSubnetTools(ipam, client, logger, g)
	registerDNSTools(r.Toolset(toolsetDNS), client, logger, g)
	registerVlanTools(r.Toolset(toolsetVLAN), client, logger)
	registerDhcpTools(r.Toolset(toolsetDHCP), client, logger, g)
	registerDoctorTool(r, client, logger, report)
}

func (c *Catalog) buildInstructions() string {
	in := instructionsInput{
		exposed:   c.registrar.IsExposed,
		anyHidden: len(c.registrar.Hidden()) > 0,
		fenceNote: applianceFence.Instructions(),
	}
	for _, e := range c.resources {
		if strings.Contains(e.uri, "{") {
			in.resourceTemplates = append(in.resourceTemplates, e.uri)
		} else {
			in.resourceURIs = append(in.resourceURIs, e.uri)
		}
	}
	for _, e := range c.prompts {
		in.prompts = append(in.prompts, e.prompt.Name)
	}
	return buildInstructions(&in)
}

// accessReport describes the effective policy for the doctor tool, including
// the protected and allowed object lists. The hidden
// list comes from the registrar, which is final once NewCatalog has called
// Finish; no handler runs before that.
func (c *Catalog) accessReport() AccessReport {
	g := c.guardrails
	if g == nil {
		g = &Guardrails{}
	}
	return AccessReport{
		Access:           c.access,
		Toolsets:         nonNil(c.policy.Toolsets),
		DisabledTools:    nonNil(c.policy.Deny),
		HiddenTools:      nonNil(c.registrar.Hidden()),
		ProtectedSpaces:  nonNil(g.ProtectedSpaces),
		ProtectedZones:   nonNil(g.ProtectedZones),
		ProtectedSubnets: nonNil(g.ProtectedSubnets),
		AllowedSpaces:    nonNil(g.AllowedSpaces),
		AllowedZones:     nonNil(g.AllowedZones),
		AllowedSubnets:   prefixStrings(g.AllowedSubnets),
	}
}

// prefixStrings renders prefixes as a never-nil list of CIDR strings.
func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

// nonNil returns a copy of s that is never nil, so the report encodes empty
// lists as [] instead of null.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// Instructions returns the server instructions, built from the exposed tools.
func (c *Catalog) Instructions() string { return c.instructions }

// NewServer returns an MCP server equipped from the catalog: instructions built
// from the exposed tools, the shared schema cache, and the exposed tools,
// resources and prompts, with the server sealed to them and fencing its errors.
// Every server a client can reach is built here, so the policy holds on all of
// them.
func (c *Catalog) NewServer(impl *mcp.Implementation) *mcp.Server {
	s := mcp.NewServer(impl, &mcp.ServerOptions{
		Instructions: c.instructions,
		SchemaCache:  c.registrar.SchemaCache(),
	})
	c.registrar.Install(s)
	for _, e := range c.resources {
		e.add(s)
	}
	for _, e := range c.prompts {
		s.AddPrompt(e.prompt, e.handler)
	}
	return s
}

// Exposed returns the sorted names of the exposed tools.
func (c *Catalog) Exposed() []string { return c.registrar.Exposed() }

// Hidden returns the sorted names of the registered tools the policy hides.
func (c *Catalog) Hidden() []string { return c.registrar.Hidden() }

// PolicyString describes the tool policy for the startup log.
func (c *Catalog) PolicyString() string { return c.policy.String() }

// allowKind names one of the three object allow lists.
type allowKind int

const (
	allowSpace allowKind = iota
	allowZone
	allowSubnet
)

// writeScopes maps every tool that changes appliance state to the allow lists
// that constrain it, at the call sites that run the CheckAllowed* guards. An
// empty entry is a tool no list can scope: the four VLAN tools, which have no
// space, zone or address, and the shared network and group create tools, which
// carry no address of their own. A write tool missing from the map counts as
// unscoped, so a tool added without an entry is warned about, not skipped.
var writeScopes = map[string][]allowKind{
	"solidserver_ip_create":                  {allowSpace, allowSubnet},
	"solidserver_ip_update":                  {allowSpace, allowSubnet},
	"solidserver_ip_delete":                  {allowSpace, allowSubnet},
	"solidserver_subnet_create":              {allowSpace, allowSubnet},
	"solidserver_subnet_update":              {allowSpace, allowSubnet},
	"solidserver_subnet_delete":              {allowSpace, allowSubnet},
	"solidserver_space_create":               {allowSpace},
	"solidserver_space_delete":               {allowSpace},
	"solidserver_dns_record_create":          {allowZone},
	"solidserver_dns_record_update":          {allowZone},
	"solidserver_dns_record_delete":          {allowZone},
	"solidserver_dns_zone_create":            {allowZone},
	"solidserver_dns_zone_delete":            {allowZone},
	"solidserver_dhcp_static_add":            {allowSubnet},
	"solidserver_dhcp_static_delete":         {allowSubnet},
	"solidserver_dhcp_scope_create":          {allowSubnet},
	"solidserver_dhcp_scope_delete":          {allowSubnet},
	"solidserver_dhcp_range_create":          {allowSubnet},
	"solidserver_dhcp_range_delete":          {allowSubnet},
	"solidserver_dhcp_shared_network_create": {},
	"solidserver_dhcp_shared_network_delete": {allowSubnet},
	"solidserver_dhcp_group_create":          {},
	"solidserver_dhcp_group_delete":          {allowSubnet},
	"solidserver_vlan_create":                {},
	"solidserver_vlan_delete":                {},
	"solidserver_vlan_domain_create":         {},
	"solidserver_vlan_domain_delete":         {},
}

// configuredAllowKinds returns the allow lists that are set.
func (g *Guardrails) configuredAllowKinds() map[allowKind]bool {
	if g == nil {
		return nil
	}
	return map[allowKind]bool{
		allowSpace:  len(g.AllowedSpaces) > 0,
		allowZone:   len(g.AllowedZones) > 0,
		allowSubnet: len(g.AllowedSubnets) > 0,
	}
}

// UnscopedWrites returns the sorted names of the exposed write and delete tools
// that no configured allow list constrains, so the operator can see which writes
// the lists leave open. It returns nil when no allow list is set: with none
// configured nothing is meant to be scoped.
func (c *Catalog) UnscopedWrites() []string {
	set := c.guardrails.configuredAllowKinds()
	if !set[allowSpace] && !set[allowZone] && !set[allowSubnet] {
		return nil
	}
	var names []string
	for _, name := range c.registrar.Exposed() {
		class, _ := c.registrar.ClassOf(name)
		if class.Base() == policy.Read {
			continue
		}
		if !slices.ContainsFunc(writeScopes[name], func(k allowKind) bool { return set[k] }) {
			names = append(names, name)
		}
	}
	return names
}
