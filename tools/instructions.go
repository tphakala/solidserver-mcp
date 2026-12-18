package tools

import (
	"fmt"
	"strings"
)

// toolPhrase is the short capability phrase the server instructions use for one
// tool, such as "allocation" for solidserver_ip_create.
type toolPhrase struct {
	tool   string
	phrase string
}

// instructionFamily is one sentence of the server instructions: the tool name
// globs it introduces, what they are for, and one phrase per tool. A phrase
// appears only when its tool is exposed, so the instructions never advertise a
// tool the policy hides. TestInstructionsFollowExposure requires every
// registered tool to have a phrase here.
type instructionFamily struct {
	globs   []string
	subject string
	tools   []toolPhrase
}

var instructionFamilies = []instructionFamily{
	{
		globs:   []string{"solidserver_ip_"},
		subject: "IP addresses",
		tools: []toolPhrase{
			{"solidserver_ip_list", "listing addresses"},
			{"solidserver_ip_find_free", "finding free addresses"},
			{"solidserver_ip_create", "allocation"},
			{"solidserver_ip_update", "metadata or hostname update"},
			{"solidserver_ip_delete", "release"},
		},
	},
	{
		globs:   []string{"solidserver_subnet_", "solidserver_space_"},
		subject: "subnets and spaces",
		tools: []toolPhrase{
			{"solidserver_subnet_list", "listing subnets and looking one up by CIDR"},
			{"solidserver_subnet_info", "subnet detail and usage"},
			{"solidserver_subnet_create", "creating subnets"},
			{"solidserver_subnet_update", "updating a subnet's name, size, or class"},
			{"solidserver_subnet_delete", "deleting subnets"},
			{"solidserver_space_list", "listing spaces"},
			{"solidserver_space_create", "creating spaces"},
			{"solidserver_space_delete", "deleting spaces"},
		},
	},
	{
		globs:   []string{"solidserver_dns_"},
		subject: "DNS records and zones",
		tools: []toolPhrase{
			{"solidserver_dns_record_list", "listing records"},
			{"solidserver_dns_record_create", "creating records"},
			{"solidserver_dns_record_update", "updating records"},
			{"solidserver_dns_record_delete", "deleting records"},
			{"solidserver_dns_zone_list", "listing zones"},
			{"solidserver_dns_zone_create", "creating zones"},
			{"solidserver_dns_zone_delete", "deleting zones"},
		},
	},
	{
		globs:   []string{"solidserver_vlan_"},
		subject: "VLANs and VLAN domains",
		tools: []toolPhrase{
			{"solidserver_vlan_domain_list", "listing domains"},
			{"solidserver_vlan_domain_create", "creating domains"},
			{"solidserver_vlan_domain_delete", "deleting domains"},
			{"solidserver_vlan_list", "listing VLANs"},
			{"solidserver_vlan_create", "creating VLANs"},
			{"solidserver_vlan_delete", "deleting VLANs"},
		},
	},
	{
		globs:   []string{"solidserver_dhcp_"},
		subject: "DHCP servers, scopes, ranges, leases, static reservations, shared networks, and groups",
		tools: []toolPhrase{
			{"solidserver_dhcp_server_list", "listing servers"},
			{"solidserver_dhcp_scope_list", "listing scopes"},
			{"solidserver_dhcp_scope_create", "creating scopes"},
			{"solidserver_dhcp_scope_delete", "deleting scopes"},
			{"solidserver_dhcp_range_list", "listing ranges"},
			{"solidserver_dhcp_range_create", "creating ranges"},
			{"solidserver_dhcp_range_delete", "deleting ranges"},
			{"solidserver_dhcp_lease_list", "listing leases"},
			{"solidserver_dhcp_static_list", "listing static reservations"},
			{"solidserver_dhcp_static_add", "adding static reservations"},
			{"solidserver_dhcp_static_delete", "deleting static reservations"},
			{"solidserver_dhcp_shared_network_list", "listing shared networks"},
			{"solidserver_dhcp_shared_network_create", "creating shared networks"},
			{"solidserver_dhcp_shared_network_delete", "deleting shared networks"},
			{"solidserver_dhcp_group_list", "listing groups"},
			{"solidserver_dhcp_group_create", "creating groups"},
			{"solidserver_dhcp_group_delete", "deleting groups"},
		},
	},
}

const (
	doctorToolName = "solidserver_doctor"

	instructionsOpening  = "EfficientIP SolidServer IPAM/DNS MCP Server."
	instructionsDoctor   = "Use solidserver_doctor for diagnostics and to read the effective access policy."
	instructionsDisabled = "Tools that are not listed are disabled by this server's configuration."
	instructionsResource = "Resource contents carry the same fence."
)

// joinList joins items as an English list: "a", "a and b", "a, b, and c".
func joinList(items []string) string {
	if len(items) == 0 {
		return ""
	}
	head, last := items[:len(items)-1], items[len(items)-1]
	if len(head) > 1 {
		return strings.Join(head, ", ") + ", and " + last
	}
	return strings.Join(items, " and ")
}

// familySentence renders the sentence for one family, or "" when none of its
// tools is exposed. A glob is named only when an exposed tool carries its
// prefix, so a family cut down to its space tools names only solidserver_space_*.
func familySentence(f instructionFamily, exposed func(string) bool) string {
	var phrases []string
	var globs []string
	for _, tp := range f.tools {
		if !exposed(tp.tool) {
			continue
		}
		phrases = append(phrases, tp.phrase)
		for _, g := range f.globs {
			glob := g + "*"
			if strings.HasPrefix(tp.tool, g) && !containsString(globs, glob) {
				globs = append(globs, glob)
			}
		}
	}
	if len(phrases) == 0 {
		return ""
	}
	return fmt.Sprintf("Use %s tools for %s, including %s.", joinList(globs), f.subject, joinList(phrases))
}

func containsString(items []string, s string) bool {
	for _, it := range items {
		if it == s {
			return true
		}
	}
	return false
}

// resourcesSentence names the kept resources, split into fixed URIs and URI
// templates, or returns "" when none is kept.
func resourcesSentence(uris, templates []string) string {
	var parts []string
	if len(uris) > 0 {
		parts = append(parts, joinList(uris))
	}
	if len(templates) > 0 {
		parts = append(parts, "URI templates "+joinList(templates))
	}
	if len(parts) == 0 {
		return ""
	}
	return "Read-only topology snapshots are also exposed as MCP resources under solidserver:// URIs: " +
		strings.Join(parts, ", plus ") + "."
}

// promptsSentence names the kept prompts, or returns "" when none is kept.
func promptsSentence(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return "Guided multi-step DDI workflows are available as MCP prompts: " + joinList(names) + "."
}

// instructionsInput is what buildInstructions needs from the finished catalog.
type instructionsInput struct {
	exposed func(string) bool
	// resourceURIs and resourceTemplates are the kept resources, in order.
	resourceURIs      []string
	resourceTemplates []string
	prompts           []string
	// anyHidden reports that at least one registered tool is not exposed.
	anyHidden bool
	// fenceNote is the fence's own instructions sentence.
	fenceNote string
}

// buildInstructions assembles the server instructions from what is exposed:
// one sentence per family that has an exposed tool, the kept resources and
// prompts, a note when something is hidden, and the fence sentences. Empty
// parts are omitted rather than rendered as an empty list.
func buildInstructions(in *instructionsInput) string {
	parts := []string{instructionsOpening}
	for _, f := range instructionFamilies {
		if s := familySentence(f, in.exposed); s != "" {
			parts = append(parts, s)
		}
	}
	if in.exposed(doctorToolName) {
		parts = append(parts, instructionsDoctor)
	}
	if s := resourcesSentence(in.resourceURIs, in.resourceTemplates); s != "" {
		parts = append(parts, s)
	}
	if s := promptsSentence(in.prompts); s != "" {
		parts = append(parts, s)
	}
	if in.anyHidden {
		parts = append(parts, instructionsDisabled)
	}
	parts = append(parts, in.fenceNote)
	if len(in.resourceURIs)+len(in.resourceTemplates) > 0 {
		parts = append(parts, instructionsResource)
	}
	return strings.Join(parts, " ")
}
