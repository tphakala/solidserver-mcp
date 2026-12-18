package tools

import (
	"fmt"
	"log/slog"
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
	toolsets     []string
	disabled     []string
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
		Toolsets: o.Toolsets,
		Deny:     o.DisabledTools,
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
		toolsets:   slices.Clone(o.Toolsets),
		disabled:   slices.Clone(o.DisabledTools),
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

// accessReport describes the effective policy for the doctor tool. The hidden
// list comes from the registrar, which is final once NewCatalog has called
// Finish; no handler runs before that.
func (c *Catalog) accessReport() AccessReport {
	g := c.guardrails
	if g == nil {
		g = &Guardrails{}
	}
	return AccessReport{
		Access:           c.access,
		Toolsets:         nonNil(c.toolsets),
		DisabledTools:    nonNil(c.disabled),
		HiddenTools:      nonNil(c.registrar.Hidden()),
		ProtectedSpaces:  nonNil(g.ProtectedSpaces),
		ProtectedZones:   nonNil(g.ProtectedZones),
		ProtectedSubnets: nonNil(g.ProtectedSubnets),
	}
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

// SchemaCache returns the cache to pass as mcp.ServerOptions.SchemaCache to a
// server built per request, so tool schemas are derived once.
func (c *Catalog) SchemaCache() *mcp.SchemaCache { return c.registrar.SchemaCache() }

// Install seals s to the exposed tools, makes it fence its errors, and adds the
// exposed tools, resources and prompts. Every server a client can reach must
// pass through Install.
func (c *Catalog) Install(s *mcp.Server) {
	c.registrar.Install(s)
	for _, e := range c.resources {
		e.add(s)
	}
	for _, e := range c.prompts {
		s.AddPrompt(e.prompt, e.handler)
	}
}

// Exposed returns the sorted names of the exposed tools.
func (c *Catalog) Exposed() []string { return c.registrar.Exposed() }

// Hidden returns the sorted names of the registered tools the policy hides.
func (c *Catalog) Hidden() []string { return c.registrar.Hidden() }

// PolicyString describes the tool policy for the startup log.
func (c *Catalog) PolicyString() string { return c.policy.String() }
