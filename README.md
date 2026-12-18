# SolidServer MCP Server

<p align="center">
  <!-- Project Status -->
  <a href="https://github.com/tphakala/solidserver-mcp/releases">
    <img src="https://img.shields.io/github/v/release/tphakala/solidserver-mcp?include_prereleases&style=flat-square&color=blue">
  </a>
  <a href="https://github.com/tphakala/solidserver-mcp/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/tphakala/solidserver-mcp?style=flat-square&color=green">
  </a>
  <a href="https://github.com/tphakala/solidserver-mcp/actions/workflows/test.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/tphakala/solidserver-mcp/test.yml?style=flat-square&label=CI">
  </a>
  <a href="https://github.com/tphakala/solidserver-mcp/actions/workflows/codeql.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/tphakala/solidserver-mcp/codeql.yml?style=flat-square&label=CodeQL">
  </a>

  <br>

  <!-- Code Quality -->
  <a href="https://golang.org">
    <img src="https://img.shields.io/badge/Built%20with-Go-teal?style=flat-square&logo=go">
  </a>

  <br>

  <!-- Community -->
  <a href="https://github.com/tphakala/solidserver-mcp/issues">
    <img src="https://img.shields.io/github/issues/tphakala/solidserver-mcp?style=flat-square&color=red">
  </a>
  <a href="https://coderabbit.ai">
    <img src="https://img.shields.io/coderabbit/prs/github/tphakala/solidserver-mcp?utm_source=oss&utm_medium=github&utm_campaign=tphakala%2Fsolidserver-mcp&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews">
  </a>
  <a href="https://github.com/sponsors/tphakala">
    <img src="https://img.shields.io/github/sponsors/tphakala?style=flat-square&logo=github&color=EA4AAA&label=Sponsor">
  </a>
</p>

An MCP (Model Context Protocol) server for EfficientIP SolidServer IPAM/DNS management.

## Installation

Download a prebuilt binary for your platform from the
[releases page](https://github.com/tphakala/solidserver-mcp/releases). Builds are
published for Linux, macOS and Windows on amd64 and arm64, with a `checksums.txt`
alongside them. Extract the archive and put the binary somewhere on your PATH, or
point your MCP client straight at it (see [Stdio Mode](#stdio-mode-standard)).

Build from source instead with Go 1.27 or newer:

```bash
go install github.com/tphakala/solidserver-mcp@latest
```

Or build and run it as a container:

```bash
docker build -t solidserver-mcp .

docker run --rm -i \
  -e SOLIDSERVER_HOST=sds.example.com \
  -e SOLIDSERVER_TOKEN_ID=yourtokenid \
  -e SOLIDSERVER_TOKEN_SECRET=yourtokensecret \
  solidserver-mcp
```

That runs the default stdio transport, so `-i` is required to keep stdin open
for the JSON-RPC channel. For HTTP transport, set `SOLIDSERVER_TRANSPORT=http` and
`SOLIDSERVER_HTTP_HOST=0.0.0.0` and publish the port with `-p 8080:8080`.

## Features

- **IPAM Tools**:
  - `solidserver_ip_create`: Allocate a new IP address (next free in an IPv4 subnet, or a specific address).
  - `solidserver_ip_update`: Update an existing IP address allocation.
  - `solidserver_ip_delete`: Release an IP address.
  - `solidserver_ip_find_free`: Find available free IP addresses in an IPv4 subnet.
  - `solidserver_ip_list`: List and filter IP addresses in a space.
- **Space Tools**:
  - `solidserver_space_list`: List available IPAM spaces.
  - `solidserver_space_create`: Create a new IPAM space.
  - `solidserver_space_delete`: Delete an IPAM space.
- **Subnet Tools**:
  - `solidserver_subnet_list`: List and filter subnets in a space.
  - `solidserver_subnet_info`: Get detailed information for a specific subnet.
  - `solidserver_subnet_create`: Create a new subnet within a space.
  - `solidserver_subnet_delete`: Delete a specific subnet from a space.
- **DNS Tools**:
  - `solidserver_dns_record_create`: Create A, AAAA, CNAME, and other records.
  - `solidserver_dns_record_update`: Update an existing DNS resource record.
  - `solidserver_dns_record_delete`: Delete DNS records.
  - `solidserver_dns_record_list`: List and filter DNS resource records.
  - `solidserver_dns_zone_list`: List DNS zones.
  - `solidserver_dns_zone_create`: Create a new DNS zone.
  - `solidserver_dns_zone_delete`: Delete a DNS zone.
- **VLAN Tools**:
  - `solidserver_vlan_domain_list`: List VLAN domains.
  - `solidserver_vlan_domain_create`: Create a new VLAN domain.
  - `solidserver_vlan_domain_delete`: Delete a VLAN domain.
  - `solidserver_vlan_list`: List and filter VLANs.
  - `solidserver_vlan_create`: Create a new VLAN.
  - `solidserver_vlan_delete`: Delete a specific VLAN.
- **DHCP Tools**:
  - `solidserver_dhcp_server_list`: List DHCP servers.
  - `solidserver_dhcp_scope_list`: List DHCP scopes.
  - `solidserver_dhcp_scope_create`: Create a new DHCP scope.
  - `solidserver_dhcp_scope_delete`: Delete a DHCP scope.
  - `solidserver_dhcp_range_list`: List DHCP ranges.
  - `solidserver_dhcp_range_create`: Create a new DHCP range within a scope.
  - `solidserver_dhcp_range_delete`: Delete a DHCP range.
  - `solidserver_dhcp_lease_list`: List DHCP leases.
  - `solidserver_dhcp_static_list`: List static DHCP reservations.
  - `solidserver_dhcp_static_add`: Add a static DHCP reservation.
  - `solidserver_dhcp_static_delete`: Delete a static DHCP reservation.
  - `solidserver_dhcp_shared_network_list`: List DHCP shared networks.
  - `solidserver_dhcp_shared_network_create`: Create a DHCP shared network.
  - `solidserver_dhcp_shared_network_delete`: Delete a DHCP shared network (refuses when a member scope overlaps a protected subnet or lies outside the allowed subnets).
  - `solidserver_dhcp_group_list`: List DHCP groups.
  - `solidserver_dhcp_group_create`: Create a DHCP group.
  - `solidserver_dhcp_group_delete`: Delete a DHCP group (refuses when a member reservation sits inside a protected subnet or outside the allowed subnets).
- **Diagnostics**:
  - `solidserver_doctor`: Run preflight diagnostic checks against the appliance (DNS resolution, network reachability, TLS handshake, and API authentication). It also reports the effective access policy: access level, toolset selection, disabled and hidden tools, and the protected and allowed lists.

### Resources and prompts

Beyond tools, the server exposes read-only MCP **resources** so a client can pull
inventory without a tool call: `solidserver://spaces`, `solidserver://dns/zones`,
`solidserver://vlan/domains`, and `solidserver://dhcp/servers`, plus templated
resources for a single subnet (`solidserver://subnets/{id}`), the records in a zone
(`solidserver://dns/zones/{zone}/records`), and the VLANs in a domain
(`solidserver://vlan/domains/{domain}/vlans`).

It also ships guided **prompts** for common DDI workflows: `solidserver_provision_host`,
`solidserver_decommission_host`, `solidserver_audit_subnet`, and
`solidserver_plan_vlan_subnet`.

Resources and prompts follow the tool policy described below. A resource is offered
only when the list or info tool it mirrors is exposed, and a prompt only when every
tool its text names is exposed. That includes tools a prompt names only for some
arguments: `solidserver_provision_host` and `solidserver_decommission_host` name DHCP
tools only when the DHCP arguments are given, but they are hidden whenever those DHCP
tools are hidden.

### Access control and guardrails

Three settings decide which tools a client can see at all. `SOLIDSERVER_ACCESS` sets
the access level: `read` exposes only tools that read, `write` adds tools that create
or edit, and `full` (the default) adds tools that delete. `SOLIDSERVER_TOOLSETS`
selects toolsets (`ipam`, `dns`, `dhcp`, `vlan`; the default is all of them), and
`SOLIDSERVER_DISABLED_TOOLS` hides single tools by name. The `ipam` toolset holds the
IP, subnet, and space tools. A tool the policy does not expose is absent from
`tools/list`, and calling it fails as an unknown tool, on every transport.
`solidserver_doctor` belongs to no toolset, so choosing toolsets never hides it; only
naming it in `SOLIDSERVER_DISABLED_TOOLS` does. The server instructions, resources, and
prompts list only what remains exposed.

`SOLIDSERVER_READ_ONLY=true` is an alias for `SOLIDSERVER_ACCESS=read`. Write and
delete tools are now absent from `tools/list` instead of listed and refused. Setting
the two variables to values that disagree is a startup error.

The tools that remain exposed also honour per-object protection lists
(`SOLIDSERVER_PROTECTED_SPACES`, `SOLIDSERVER_PROTECTED_ZONES`,
`SOLIDSERVER_PROTECTED_SUBNETS`) that refuse mutations against named spaces, zones,
or subnets. On start the server logs the tool policy and, when an allow list is set, warns about the write tools no list limits, and `solidserver_doctor`
reports the full effective policy, including the protected and allowed lists. See [Configuration](#configuration) for the full list.

Write allow lists work the other way round. `SOLIDSERVER_ALLOWED_SPACES`,
`SOLIDSERVER_ALLOWED_ZONES`, and `SOLIDSERVER_ALLOWED_SUBNETS` name the only spaces,
DNS zones, and subnets that write tools may touch, and a write aimed anywhere else is
refused before it reaches the appliance. A list that is not set restricts nothing. They
limit writes only: read tools, resources, and prompts are not filtered by them. Each
write tool is limited by the lists that match what it touches:

- Space lists limit the IP, subnet, and space tools.
- Zone lists limit the DNS record and zone tools.
- Subnet lists limit the IP and subnet tools, and the DHCP tools that carry an address:
  static reservations, scopes, and ranges, plus shared network and group deletes, which
  check their member scopes or reservations.
- Nothing limits the four VLAN tools, `solidserver_dhcp_shared_network_create`, and
  `solidserver_dhcp_group_create`: they have no space, zone, or address. Hide them with
  `SOLIDSERVER_TOOLSETS` or `SOLIDSERVER_DISABLED_TOOLS`. When any allow list is set, the
  startup log warns and names every exposed write tool that no configured list limits.

An allow list fails closed. A target that is empty, cannot be parsed, or cannot be
resolved is refused, and so is an address of a family the list does not hold, an IPv6
address with a zone, and an IPv4-mapped IPv6 address. Tools that receive only an id
(`solidserver_ip_update`, `solidserver_subnet_update`, `solidserver_dns_record_update`)
look the object up on the appliance first and check what it returns, and a subnet
delete whose lookup finds nothing is refused. With any protected or allowed subnet list
set, a scope, shared network, or group delete first resolves the object by server and
name (a scope by its network address), needs exactly one exact match (case included)
with a usable id and server id, checks the scope's extent or looks the members up by the
object's id, and deletes by that id; it is refused when the object does not resolve to
exactly one match. Deleting a shared network
or group that has no member scope or reservation is also refused when allowed subnets are set, because an empty object cannot be shown
to be inside the allowed subnets. A range, a subnet, or a resize must
lie inside one allowed prefix; one that spans two adjacent allowed prefixes is refused.
Allowed space names match exactly after trimming surrounding spaces, including case,
because the appliance's case rules for space names are not known; a space spelled in
another case counts as a different space, and the space an update resolves is compared the
same way. Zones match without regard to case, and a trailing dot is ignored. With allowed
zones set, a DNS record name must be a single label relative to the zone, or end in the
zone's name; any other name could belong to a different zone and is refused. A protected
list wins over an allow list: an object in both is refused.
An allow-list refusal names the list and the identifiers you passed, never a value the
appliance returned. With `solidserver_ip_create` and no `hostaddr`, the first free address of the
subnet is checked, so a list narrower than the subnet can refuse it; pass a `hostaddr`
inside the list instead.

These controls narrow what a client can attempt; they are defense in depth. The
rights of the appliance API token remain the primary boundary, so scope the token to
what the deployment needs.

### Output and error contract

- **Untrusted-data fencing**: SOLIDserver free-text fields (record comments, object names, descriptions, class metadata, appliance error messages) are writable by anyone who can create or edit an object, so they are a prompt-injection surface. Every appliance-derived result is one text block of four lines: a note telling the model to treat the contents as data, not instructions, an opening `<untrusted-data source="solidserver">` tag, the data as compact one-line JSON, and the closing tag. Tools return no `structuredContent` and declare no output schema, because a structured copy of the data would sit outside the fence; clients read the data from the fenced text. The server's own refusals (validation errors, guardrail refusals) arrive as plain text, so a safety refusal is never labelled as ignorable data. Argument-validation errors produced by the MCP SDK before a tool runs arrive fenced. The fence format comes from [ruori](https://github.com/tphakala/ruori).
- **Result size cap**: a fenced body is limited to 256 KiB. A larger result is replaced by `{"truncated":true,"totalBytes":...,"prefix":...}`, which also drops `has_more` and `next_offset`. The `limit` parameter of every list tool says so; when a result is truncated, repeat the call with a smaller `limit`, or narrow it with `where`. MCP resources are read with the maximum page of 1000 rows and are capped the same way; a resource takes no `limit`, so a truncated one is read again through its list tool.
- **Guaranteed arrays**: list tools always serialize `data` as a JSON array, never `null`, even for an empty result.
- **Pagination signals**: list results carry `has_more` and `next_offset`. The appliance does not return a total count, so `has_more` is a heuristic (a page that fills the requested `limit` is reported as possibly having more); a final page of exactly `limit` items reports `has_more: true`, and the next page returns `count: 0`. If the appliance enforces a page cap below the requested `limit`, `has_more` can be a false negative, so keep `limit` at or below the appliance's page size.
- **Structured errors**: API failures are returned as a JSON object, inside the fence, with `message` plus, when available, `status`, `errno`, `errmsg`, and `hint`, so a client can branch on fields instead of parsing prose. The `message` is always present and carries the full human-readable summary with a remediation hint.

## Configuration

The server is configured via environment variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `SOLIDSERVER_HOST` | Hostname or IP of the SolidServer appliance | Required |
| `SOLIDSERVER_TOKEN_ID` | API token ID | Required |
| `SOLIDSERVER_TOKEN_ID_FILE` | Path to a file holding the token ID (alternative to `SOLIDSERVER_TOKEN_ID`) | |
| `SOLIDSERVER_TOKEN_SECRET` | API token secret | Required |
| `SOLIDSERVER_TOKEN_SECRET_FILE` | Path to a file holding the token secret (alternative to `SOLIDSERVER_TOKEN_SECRET`) | |
| `SOLIDSERVER_SSL_VERIFY` | Verify the appliance TLS certificate | `true` |
| `SOLIDSERVER_TRANSPORT` | Transport mode (`stdio`, `http`, or `unix`) | `stdio` |
| `SOLIDSERVER_LOG_LEVEL` | Logging level (`debug`, `info`, `warn`, `error`) | `info` |
| `SOLIDSERVER_HTTP_HOST` | Host/IP to bind the HTTP server (http transport) | `127.0.0.1` |
| `SOLIDSERVER_HTTP_PORT` | Port for HTTP transport | `8080` |
| `SOLIDSERVER_SOCKET` | Absolute Unix socket path (unix transport) | `$XDG_RUNTIME_DIR/solidserver-mcp.sock`, else `/tmp/solidserver-mcp.sock` |
| `SOLIDSERVER_ACCESS` | Access level: `read`, `write`, or `full`. Defense in depth: the appliance token's rights stay the primary boundary | `full` |
| `SOLIDSERVER_TOOLSETS` | Comma-separated toolsets to expose: `ipam`, `dns`, `dhcp`, `vlan`. `solidserver_doctor` is outside every toolset and is never hidden by this setting | all |
| `SOLIDSERVER_DISABLED_TOOLS` | Comma-separated tool names to hide, for example `solidserver_ip_delete` | |
| `SOLIDSERVER_READ_ONLY` | Alias for `SOLIDSERVER_ACCESS=read` when `true`; combining it with a conflicting `SOLIDSERVER_ACCESS` is a startup error | unset |
| `SOLIDSERVER_PROTECTED_SPACES` | Comma-separated space names that refuse mutation | |
| `SOLIDSERVER_PROTECTED_ZONES` | Comma-separated DNS zones that refuse mutation | |
| `SOLIDSERVER_PROTECTED_SUBNETS` | Comma-separated subnets that refuse mutation | |
| `SOLIDSERVER_ALLOWED_SPACES` | Comma-separated space names. When set, write tools may touch only these spaces, matched exactly (case-sensitive) after trimming; a protected space is still refused. Reads are not filtered | |
| `SOLIDSERVER_ALLOWED_ZONES` | Comma-separated DNS zones. When set, write tools may touch only these zones; a protected zone is still refused. Reads are not filtered | |
| `SOLIDSERVER_ALLOWED_SUBNETS` | Comma-separated CIDR prefixes, IPv4 or IPv6, with no host bits set. When set, write tools may touch only addresses inside them; a protected subnet is still refused. Reads are not filtered | |
| `SOLIDSERVER_HTTP_TIMEOUT` | Per-request timeout to the appliance (e.g. `30s`, `1m`) | `30s` |
| `SOLIDSERVER_MAX_RETRIES` | Retry attempts for transient appliance failures; a create or delete is not re-sent once it may have reached the appliance | `3` |
| `SOLIDSERVER_RATE_LIMIT` | Client-side request rate cap in requests/sec (`0` = unlimited) | `0` |
| `SOLIDSERVER_LOG_REDACT_PII` | Redact PII from logs | `false` |

An unset optional variable falls back to its default. A value that is set but
malformed (an unknown transport or log level, a non-boolean `SOLIDSERVER_SSL_VERIFY`,
a non-numeric or out-of-range `SOLIDSERVER_HTTP_PORT`, a non-absolute or over-long
`SOLIDSERVER_SOCKET`) is rejected at startup with an error on stderr, so a typo
cannot be silently ignored. The same holds for the tool policy: an unknown
`SOLIDSERVER_ACCESS` level, an empty entry in `SOLIDSERVER_TOOLSETS` or
`SOLIDSERVER_DISABLED_TOOLS` (`dns,,dhcp`, a trailing comma), a toolset or tool name
that does not exist, and `SOLIDSERVER_READ_ONLY` contradicting `SOLIDSERVER_ACCESS`
(`true` with `write` or `full`, `false` with `read`) all stop startup. So does a
malformed entry in an allow list: an empty entry, an invalid zone name, or a subnet that
does not parse, has host bits set (`10.0.0.1/24`), or is an IPv4-mapped IPv6 prefix. The
protected lists skip a malformed entry instead.

## Usage

### Stdio Mode (Standard)

Designed for use with Claude Desktop, Cursor, and other local MCP clients.

```json
{
  "mcpServers": {
    "solidserver": {
      "command": "/path/to/solidserver-mcp",
      "env": {
        "SOLIDSERVER_HOST": "sds.example.com",
        "SOLIDSERVER_TOKEN_ID": "yourtokenid",
        "SOLIDSERVER_TOKEN_SECRET": "yourtokensecret"
      }
    }
  }
}
```

### HTTP Mode

For remote deployment or shared contexts.

```bash
export SOLIDSERVER_TRANSPORT=http
export SOLIDSERVER_HOST=sds.example.com
export SOLIDSERVER_TOKEN_ID=yourtokenid
export SOLIDSERVER_TOKEN_SECRET=yourtokensecret
./solidserver-mcp
```

### Unix Socket Mode

For local clients that prefer a filesystem socket over a TCP port. The socket
path defaults to `$XDG_RUNTIME_DIR/solidserver-mcp.sock` (or `/tmp` when that is
unset); override it with an absolute `SOLIDSERVER_SOCKET`.

```bash
export SOLIDSERVER_TRANSPORT=unix
export SOLIDSERVER_SOCKET=/run/solidserver-mcp.sock
export SOLIDSERVER_HOST=sds.example.com
export SOLIDSERVER_TOKEN_ID=yourtokenid
export SOLIDSERVER_TOKEN_SECRET=yourtokensecret
./solidserver-mcp
```

## Development

Requires Go 1.27.

- **Check** (fmt + vet + lint + test): `task check`
- **Build**: `task go:build`
- **Lint**: `task go:lint` (builds the golangci-lint version pinned in `.golangci-lint-version` on first use)
- **Format**: `task go:fmt`
- **Tidy**: `task go:tidy`
- **Container image**: `task image:build` (override tool: `CONTAINER_TOOL=docker task image:build`)

## License

Apache-2.0
