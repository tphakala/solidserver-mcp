package tools

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/fence"
	"github.com/tphakala/solidserver-mcp/services"
)

// MCP resources expose read-only IPAM/DNS topology snapshots under
// solidserver:// URIs, so a client can attach appliance context without issuing
// a tool call. Each resource delegates to the matching read tool handler and
// renders that handler's fenced output, so a resource read hits the same
// endpoint, validation, and untrusted-data fence as the tool it mirrors. The
// catalog installs a resource only while that tool is exposed.
const (
	// resourceMIMEType is text/plain, not application/json, because the body is
	// the untrusted-data envelope (a note and markers wrapping compact JSON), not
	// raw JSON. Unwrapping the fence yields valid JSON; the format is documented
	// at ruori v0.1.1 fence/fence.go:4-12.
	resourceMIMEType = "text/plain; charset=utf-8"

	// resourceListLimit requests as complete a snapshot as the tool ceiling
	// allows (the fence cap can still truncate it). A resource is a document view, so it pulls the full first page
	// rather than the tool default of defaultListLimit.
	resourceListLimit = maxListLimit

	uriSpaces      = "solidserver://spaces"
	uriDNSZones    = "solidserver://dns/zones"
	uriVLANDomains = "solidserver://vlan/domains"
	uriDHCPServers = "solidserver://dhcp/servers"

	tmplSubnetByID  = "solidserver://subnets/{id}"
	tmplZoneRecords = "solidserver://dns/zones/{zone}/records"
	tmplDomainVLANs = "solidserver://vlan/domains/{domain}/vlans"

	prefixSubnets = "solidserver://subnets/"
	prefixZones   = "solidserver://dns/zones/"
	suffixRecords = "/records"
	prefixDomains = "solidserver://vlan/domains/"
	suffixVLANs   = "/vlans"
)

// contentText concatenates the text of every TextContent block in a tool
// result. On success a delegated read handler returns exactly one TextContent
// holding the fence.Result text, so this recovers that fenced body for the
// resource contents.
func contentText(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

// resourceResult turns a delegated read handler's (result, error) into a
// resource read. Every failure, a non-nil handler error, a nil result, or the
// tool's own IsError path whose text is the fenced appliance error, collapses
// to ONE generic error. The error is a fence.Refuse, which the fence middleware
// leaves unfenced (ruori v0.1.1 fence/middleware.go:125-141, 178-190). The wire
// code stays -32603, which TestReadResourceApplianceError pins. The
// attacker-controllable appliance errmsg must never reach the error through any
// path; the tool handler already logged the detail. Routing the handler error through
// here too (rather than wrapping it with %w at each call site) keeps that
// redaction single-sourced. On success it returns the handler's fenced JSON as
// the resource text.
func resourceResult(uri string, res *mcp.CallToolResult, err error) (*mcp.ReadResourceResult, error) {
	if err != nil || res == nil || res.IsError {
		return nil, fence.Refuse(fmt.Sprintf("failed to read resource %s: appliance request failed", uri))
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{{
			URI:      uri,
			MIMEType: resourceMIMEType,
			Text:     contentText(res),
		}},
	}, nil
}

// staticResourceHandler builds a resource handler for a fixed-URI list resource.
// run delegates to the mirrored read tool and returns its (result, error); the
// helper feeds that through resourceResult, so the delegate-then-resourceResult
// tail lives in one place rather than being repeated per static resource.
func staticResourceHandler(uri string, run func(ctx context.Context) (*mcp.CallToolResult, error)) func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	return func(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		res, err := run(ctx)
		return resourceResult(uri, res, err)
	}
}

// resourceEntry is one resource or resource template together with the read
// tool whose handler it calls. The catalog installs the entry only when that
// tool is exposed, so a resource never reaches data its tool hides.
type resourceEntry struct {
	// uri is the URI or URI template the server instructions name.
	uri string
	// tool is the read tool whose handler the resource reuses.
	tool string
	add  func(s *mcp.Server)
}

func staticResource(r *mcp.Resource, tool string, h mcp.ResourceHandler) resourceEntry {
	return resourceEntry{uri: r.URI, tool: tool, add: func(s *mcp.Server) { s.AddResource(r, h) }}
}

func templateResource(r *mcp.ResourceTemplate, tool string, h mcp.ResourceHandler) resourceEntry {
	return resourceEntry{uri: r.URITemplate, tool: tool, add: func(s *mcp.Server) { s.AddResourceTemplate(r, h) }}
}

// resourceEntries lists the static list resources and the URI-template
// resources. Resources reuse read tool handlers, so the protected-object and
// allow-list guardrails, which apply to writes only, never apply to them and
// they take no *Guardrails. Which of them a
// server offers follows tool exposure: the catalog keeps an entry only when its
// tool is exposed under the access policy.
func resourceEntries(client *services.APIClientWrapper, logger *slog.Logger) []resourceEntry {
	return []resourceEntry{
		staticResource(&mcp.Resource{
			Name:        "spaces",
			Title:       "IPAM spaces",
			URI:         uriSpaces,
			MIMEType:    resourceMIMEType,
			Description: "All IPAM spaces on the appliance. A space is the top-level container that subnets and addresses live in; separate spaces may reuse the same RFC 1918 ranges. Mirrors solidserver_space_list.",
		}, "solidserver_space_list", staticResourceHandler(uriSpaces, func(ctx context.Context) (*mcp.CallToolResult, error) {
			res, _, err := spaceListHandler(client, logger)(ctx, &mcp.CallToolRequest{}, SpaceListInput{Limit: resourceListLimit})
			return res, err
		})),
		staticResource(&mcp.Resource{
			Name:        "dns-zones",
			Title:       "DNS zones",
			URI:         uriDNSZones,
			MIMEType:    resourceMIMEType,
			Description: "All hosted DNS zones on the appliance. Mirrors solidserver_dns_zone_list.",
		}, "solidserver_dns_zone_list", staticResourceHandler(uriDNSZones, func(ctx context.Context) (*mcp.CallToolResult, error) {
			res, _, err := dnsZoneListHandler(client, logger)(ctx, &mcp.CallToolRequest{}, DNSZoneListInput{Limit: resourceListLimit})
			return res, err
		})),
		staticResource(&mcp.Resource{
			Name:        "vlan-domains",
			Title:       "VLAN domains",
			URI:         uriVLANDomains,
			MIMEType:    resourceMIMEType,
			Description: "All defined VLAN domains on the appliance. Mirrors solidserver_vlan_domain_list.",
		}, "solidserver_vlan_domain_list", staticResourceHandler(uriVLANDomains, func(ctx context.Context) (*mcp.CallToolResult, error) {
			res, _, err := vlanDomainListHandler(client, logger)(ctx, &mcp.CallToolRequest{}, VlanDomainListInput{Limit: resourceListLimit})
			return res, err
		})),
		staticResource(&mcp.Resource{
			Name:        "dhcp-servers",
			Title:       "DHCP servers",
			URI:         uriDHCPServers,
			MIMEType:    resourceMIMEType,
			Description: "All DHCP servers the appliance manages. Mirrors solidserver_dhcp_server_list.",
		}, "solidserver_dhcp_server_list", staticResourceHandler(uriDHCPServers, func(ctx context.Context) (*mcp.CallToolResult, error) {
			res, _, err := dhcpServerListHandler(client, logger)(ctx, &mcp.CallToolRequest{}, DhcpServerListInput{Limit: resourceListLimit})
			return res, err
		})),
		templateResource(&mcp.ResourceTemplate{
			Name:        "subnet-detail",
			Title:       "Subnet detail by ID",
			URITemplate: tmplSubnetByID,
			MIMEType:    resourceMIMEType,
			Description: "Full detail and usage for one subnet, addressed by its numeric ID, e.g. solidserver://subnets/42. Mirrors solidserver_subnet_info.",
		}, "solidserver_subnet_info", subnetResourceHandler(client, logger)),
		templateResource(&mcp.ResourceTemplate{
			Name:        "dns-zone-records",
			Title:       "Records in a DNS zone",
			URITemplate: tmplZoneRecords,
			MIMEType:    resourceMIMEType,
			Description: "Resource records within a DNS zone, addressed by zone name, e.g. solidserver://dns/zones/example.com/records. Mirrors solidserver_dns_record_list filtered to the zone.",
		}, "solidserver_dns_record_list", zoneRecordsResourceHandler(client, logger)),
		templateResource(&mcp.ResourceTemplate{
			Name:        "vlan-domain-vlans",
			Title:       "VLANs in a domain",
			URITemplate: tmplDomainVLANs,
			MIMEType:    resourceMIMEType,
			Description: "VLANs within a VLAN domain, addressed by domain name, e.g. solidserver://vlan/domains/corp/vlans. Mirrors solidserver_vlan_list filtered to the domain.",
		}, "solidserver_vlan_list", vlanDomainVLANsResourceHandler(client, logger)),
	}
}

// subnetResourceHandler serves solidserver://subnets/{id}. The SDK matches the
// template and passes the raw URI; the handler parses {id} out of it.
func subnetResourceHandler(client *services.APIClientWrapper, logger *slog.Logger) mcp.ResourceHandler {
	return func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		uri := req.Params.URI
		idStr := strings.TrimPrefix(uri, prefixSubnets)
		if idStr == uri || idStr == "" {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		id64, err := strconv.ParseInt(idStr, 10, 32)
		if err != nil || id64 <= 0 {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		res, _, herr := subnetInfoHandler(client, logger)(ctx, &mcp.CallToolRequest{}, SubnetInfoInput{ID: int32(id64)})
		return resourceResult(uri, res, herr)
	}
}

// zoneRecordsResourceHandler serves solidserver://dns/zones/{zone}/records.
func zoneRecordsResourceHandler(client *services.APIClientWrapper, logger *slog.Logger) mcp.ResourceHandler {
	return func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		uri := req.Params.URI
		mid := strings.TrimPrefix(uri, prefixZones)
		if mid == uri {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		zoneEnc := strings.TrimSuffix(mid, suffixRecords)
		if zoneEnc == mid || zoneEnc == "" {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		zone, err := url.PathUnescape(zoneEnc)
		if err != nil || zone == "" {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		where := fmt.Sprintf("%s='%s'", dnsRRZoneColumn, EscapeWhereValue(zone))
		res, _, herr := dnsRecordListHandler(client, logger)(ctx, &mcp.CallToolRequest{}, DNSRecordListInput{Where: where, Limit: resourceListLimit})
		return resourceResult(uri, res, herr)
	}
}

// vlanDomainVLANsResourceHandler serves solidserver://vlan/domains/{domain}/vlans.
func vlanDomainVLANsResourceHandler(client *services.APIClientWrapper, logger *slog.Logger) mcp.ResourceHandler {
	return func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		uri := req.Params.URI
		mid := strings.TrimPrefix(uri, prefixDomains)
		if mid == uri {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		domainEnc := strings.TrimSuffix(mid, suffixVLANs)
		if domainEnc == mid || domainEnc == "" {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		domain, err := url.PathUnescape(domainEnc)
		if err != nil || domain == "" {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		// vlanListHandler builds the domain_name filter from VlanListInput.Domain.
		res, _, herr := vlanListHandler(client, logger)(ctx, &mcp.CallToolRequest{}, VlanListInput{Domain: domain, Limit: resourceListLimit})
		return resourceResult(uri, res, herr)
	}
}
