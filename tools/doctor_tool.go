package tools

import (
	"context"
	"log/slog"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/policy"
	"github.com/tphakala/solidserver-mcp/services"
)

// doctorToolName is the doctor tool's name; the instructions test it for exposure.
const doctorToolName = "solidserver_doctor"

// DoctorInput defines optional arguments for solidserver_doctor tool.
type DoctorInput struct{}

// DoctorDiagnosticData contains the diagnostic check results.
type DoctorDiagnosticData struct {
	Healthy bool                       `json:"healthy" jsonschema:"Whether all diagnostic preflight checks passed."`
	Host    string                     `json:"host" jsonschema:"Target SOLIDserver hostname."`
	Checks  []services.DiagnosticCheck `json:"checks" jsonschema:"List of individual diagnostic check results."`
	Access  AccessReport               `json:"access" jsonschema:"Effective access policy of this server."`
}

// AccessReport describes the access policy this server runs under: the access
// level, the toolset selection, the tools an operator disabled, the tools the
// policy hides (the toolset and class filters plus the disabled list together),
// and the protected and allowed object lists. It is configuration, not appliance
// data.
type AccessReport struct {
	Access           string   `json:"access" jsonschema:"Access level: read, write or full."`
	Toolsets         []string `json:"toolsets" jsonschema:"Selected toolsets; empty means all."`
	DisabledTools    []string `json:"disabled_tools" jsonschema:"Tools disabled by SOLIDSERVER_DISABLED_TOOLS."`
	HiddenTools      []string `json:"hidden_tools" jsonschema:"Tools this server does not expose."`
	ProtectedSpaces  []string `json:"protected_spaces" jsonschema:"Spaces that writes refuse."`
	ProtectedZones   []string `json:"protected_zones" jsonschema:"DNS zones that writes refuse."`
	ProtectedSubnets []string `json:"protected_subnets" jsonschema:"Subnets that writes refuse."`
	AllowedSpaces    []string `json:"allowed_spaces" jsonschema:"When not empty, the only spaces writes may touch."`
	AllowedZones     []string `json:"allowed_zones" jsonschema:"When not empty, the only DNS zones writes may touch."`
	AllowedSubnets   []string `json:"allowed_subnets" jsonschema:"When not empty, the only subnets whose addresses writes may touch."`
}

// DoctorOut is the payload shape of the doctor tool, matching the standard Data wrapper convention.
type DoctorOut struct {
	Data []DoctorDiagnosticData `json:"data" jsonschema:"Diagnostic preflight check results."`
}

// registerDoctorTool registers the solidserver_doctor diagnostic tool on the
// root registrar, so toolset selection never hides it. report supplies the
// effective policy at call time.
func registerDoctorTool(r *policy.Registrar, client *services.APIClientWrapper, logger *slog.Logger, report func() AccessReport) {
	policy.AddTool(r, policy.Read, &mcp.Tool{
		Name:        doctorToolName,
		Title:       "Run SOLIDserver connectivity and credentials doctor",
		Annotations: readOnlyTool("Run SOLIDserver connectivity and credentials doctor"),
		Description: "Performs preflight diagnostic checks against the remote SOLIDserver appliance, " +
			"testing DNS resolution, TCP network reachability, TLS handshake validation, and REST API " +
			"token authentication. Use this tool to troubleshoot connection failures, certificate " +
			"errors, or invalid credentials before running other operations like solidserver_space_list " +
			"or solidserver_ip_list. Also reports the effective access policy: the access level, " +
			"toolsets, disabled and hidden tools, and the protected and allowed lists, which explains why a tool is " +
			"missing. Returns structured diagnostics and actionable remediation hints without " +
			"exposing sensitive credentials.",
	}, doctorHandler(client, logger, report))
}

func doctorHandler(client *services.APIClientWrapper, logger *slog.Logger, report func() AccessReport) mcp.ToolHandlerFor[DoctorInput, any] {
	return func(ctx context.Context, request *mcp.CallToolRequest, in DoctorInput) (*mcp.CallToolResult, any, error) {
		logger.Info("running solidserver_doctor preflight checks")
		var host string
		var sslVerify bool
		if client != nil {
			host = client.Host()
			sslVerify = client.SSLVerify()
		}

		res := services.RunDoctor(ctx, client, host, sslVerify)
		out := DoctorOut{
			Data: []DoctorDiagnosticData{
				{
					Healthy: res.Healthy,
					Host:    res.Host,
					Checks:  res.Checks,
					Access:  report(),
				},
			},
		}

		if !res.Healthy {
			return applianceFence.ErrorResult(out)
		}
		return applianceFence.Result(out)
	}
}
