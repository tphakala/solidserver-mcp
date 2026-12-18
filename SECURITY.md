# Security Policy

## Reporting a vulnerability

Please report security issues privately, not in a public issue or pull request.

Use GitHub's private vulnerability reporting: go to the [Security tab](https://github.com/tphakala/solidserver-mcp/security) and click **Report a vulnerability**. That opens a private advisory visible only to you and the maintainer.

Please include enough detail to reproduce: the version or commit, your transport and configuration (redact any tokens, hostnames, or IPs), and the impact you observed. A minimal proof of concept helps a lot.

You can expect an acknowledgement within a few days. Once a fix is ready, it ships in a patch release and the advisory is published with credit to you, unless you prefer to stay anonymous.

## Supported versions

This is a small, single-maintainer project. Security fixes land on the latest release line only; please upgrade to the newest `v1.x` release before reporting.

| Version | Supported |
|---------|-----------|
| Latest `v1.x` release | Yes |
| Older releases | No |

## Scope and hardening notes

A few things worth knowing when assessing or deploying this server:

- **Credentials.** The server authenticates to the SOLIDserver appliance with an API token supplied through `SOLIDSERVER_TOKEN_ID` / `SOLIDSERVER_TOKEN_SECRET`, or from files via the `*_FILE` variants (prefer the file form for Docker or Kubernetes secret mounts). Tokens are never written to logs; set `SOLIDSERVER_LOG_REDACT_PII=true` to also redact IP and MAC addresses from log output.
- **Untrusted appliance data.** Free-text fields returned by the appliance (record comments, object names, descriptions, error messages) are writable by anyone who can edit those objects, so they are a prompt-injection surface. Every appliance-derived result is wrapped in an explicit `<untrusted-data>` envelope. Tools return no structured copy of the data, so the fenced text is the only place it appears. The server's own refusals are not fenced, so a refusal is never labelled as ignorable data.
- **Blast-radius controls.** The rights of the appliance API token are the primary boundary: scope the token to only what the deployment needs. The server's own controls are defense in depth that narrows what a client can attempt. `SOLIDSERVER_ACCESS` (`read`, `write` or `full`), `SOLIDSERVER_TOOLSETS` and `SOLIDSERVER_DISABLED_TOOLS` remove tools from the client's view: a hidden tool is absent from `tools/list` and refused as unknown when called, and resources and prompts that depend on it disappear too. `SOLIDSERVER_READ_ONLY=true` is an alias for `SOLIDSERVER_ACCESS=read`. Fence production objects with `SOLIDSERVER_PROTECTED_SPACES` / `SOLIDSERVER_PROTECTED_ZONES` / `SOLIDSERVER_PROTECTED_SUBNETS`. Restrict writes to named objects with `SOLIDSERVER_ALLOWED_SPACES` / `SOLIDSERVER_ALLOWED_ZONES` / `SOLIDSERVER_ALLOWED_SUBNETS`: a write outside the lists is refused, an unparseable or unresolvable target is refused, and a protected object stays refused even when it is listed. The allow lists limit writes only; reads, resources and prompts are not filtered, and the VLAN tools and the shared network and group create tools have no object to check, so hide them with the toolset or disabled-tool settings. The startup log shows the tool policy and names the write tools no allow list limits, and the `solidserver_doctor` tool reports the effective policy, including the protected and allowed lists.
- **Transport binding.** The HTTP transport binds to `127.0.0.1` by default. Only widen `SOLIDSERVER_HTTP_HOST` (for example to `0.0.0.0`) behind your own authentication and network controls; the server does not add an auth layer of its own. The unix socket transport keeps access to local filesystem permissions.
- **TLS.** Appliance TLS verification is on by default (`SOLIDSERVER_SSL_VERIFY=true`). Disable it only for a lab appliance with a self-signed certificate, never in production.
