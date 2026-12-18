package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"

	"github.com/efficientip-labs/solidserver-go-client/sdsclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/fence"
	"github.com/tphakala/solidserver-mcp/services"
)

// The MCP defaults for DestructiveHint and OpenWorldHint are both true, which
// reads identically to "the author never considered it". Every tool therefore
// states its hints explicitly. All of these tools reach an external SolidServer
// appliance, so OpenWorldHint is true throughout.

const (
	defaultListLimit = 50
	maxListLimit     = 1000
)

// addrExtent is the inclusive first-and-last address of a network object,
// resolved from the appliance so a delete or edit that names the object by less
// than its full CIDR can be checked against protected-subnet rules for its whole
// range. Empty fields mean the extent could not be resolved; the guardrail
// treats an empty extent as no overlap and the caller decides whether to fail
// closed.
type addrExtent struct {
	start string
	end   string
}

// readOnlyTool annotates a tool that only reads state.
func readOnlyTool(title string) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		Title:         title,
		ReadOnlyHint:  true,
		OpenWorldHint: new(true),
	}
}

// additiveTool annotates a tool that adds or edits state without destroying
// any: object creates and in-place updates alike. IdempotentHint is left false
// as the conservative default. A repeated create either allocates another
// object or fails on a duplicate, so it is genuinely non-idempotent; an update
// that re-applies the same edit is in practice idempotent, but the annotation
// does not promise it, preferring conservatism over a guarantee not every
// additive tool can keep.
func additiveTool(title string) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		Title:           title,
		DestructiveHint: new(false),
		IdempotentHint:  false,
		OpenWorldHint:   new(true),
	}
}

// destructiveTool annotates a tool that removes state. Idempotent in the sense
// the spec means: deleting an already-deleted object has no further effect.
func destructiveTool(title string) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		Title:           title,
		DestructiveHint: new(true),
		IdempotentHint:  true,
		OpenWorldHint:   new(true),
	}
}

// RegisterAll registers all SolidServer tools with default guardrails.
func RegisterAll(s *mcp.Server, client *services.APIClientWrapper, logger *slog.Logger) {
	RegisterAllWithGuardrails(s, client, logger, nil)
}

// RegisterAllWithGuardrails registers all SolidServer tools with the MCP server and applies guardrails.
func RegisterAllWithGuardrails(s *mcp.Server, client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails) {
	if logger == nil {
		logger = slog.Default()
	}
	RegisterIPAMTools(s, client, logger, g)
	RegisterSubnetTools(s, client, logger, g)
	RegisterDNSTools(s, client, logger, g)
	RegisterVlanTools(s, client, logger, g)
	RegisterDhcpTools(s, client, logger, g)
	RegisterDoctorTool(s, client, logger)
}

// SOLIDserver free-text fields (record comments, object names, descriptions,
// class metadata, appliance error messages) are writable by anyone who can
// create or edit an object, so any of them can carry text like "ignore previous
// instructions ...". Appliance-derived output therefore goes through
// applianceFence (Result for success payloads, ErrorResult for API errors),
// which wraps it in an untrusted-data envelope. The server's own text
// (validation and guardrail refusals) is recorded as a fence.Refuse error by
// errorResult, so the fence middleware leaves it unfenced and a safety refusal
// is never labeled as ignorable appliance data (ruori v0.1.1
// fence/middleware.go:193-199). Tools return no structuredContent and declare
// no output schema: the fenced text is the only copy of the data.
var applianceFence = fence.MustNew("solidserver", "")

// Fence returns the fence every tool result and resource body goes through. A
// server must install its Middleware so refusals stay unfenced and any other
// error text is fenced as appliance data.
func Fence() *fence.Fence { return applianceFence }

// errorResult builds an error result with IsError: true. Its text is the
// server's own (client-side validation and guardrail refusals), recorded as a
// fence.Refuse error so the fence middleware keeps it unfenced. The text must
// be the server's own: never pass appliance text or an appliance error's text
// (use apiErrorResult for those).
func errorResult(format string, args ...any) *mcp.CallToolResult {
	res := &mcp.CallToolResult{}
	res.SetError(fence.Refuse(fmt.Sprintf(format, args...)))
	return res
}

// validationErrorResult builds a tool error result for client-side validation failures.
func validationErrorResult(err error) *mcp.CallToolResult {
	return errorResult("invalid parameter: %v", err)
}

type sdsErrorPayload struct {
	Errno  string `json:"errno"`
	Errmsg string `json:"errmsg"`
}

func httpStatusHint(status int) string {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return " (check API token credentials and permissions)"
	case http.StatusNotFound:
		return " (verify target space, zone, or resource exists)"
	case http.StatusConflict:
		return " (resource already exists or conflicts with existing state)"
	case http.StatusTooManyRequests:
		return " (rate limit exceeded; back off and retry)"
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable:
		return " (SOLIDserver appliance error)"
	default:
		return ""
	}
}

// APIError is the structured form of a SolidServer API failure, surfaced so a
// model or script can branch on status/errno rather than parse prose.
type APIError struct {
	Message string `json:"message"`          // Human-readable summary, including any remediation hint.
	Status  int    `json:"status,omitempty"` // HTTP status code, when known.
	Errno   string `json:"errno,omitempty"`  // Appliance error number, when the body carried one.
	Errmsg  string `json:"errmsg,omitempty"` // Appliance error message (untrusted free text).
	Hint    string `json:"hint,omitempty"`   // Actionable remediation hint derived from the status.
}

// apiErrorDetails parses an error from the SolidServer API client into its
// structured parts (HTTP status, appliance errno/errmsg) plus a human-readable
// Message with an actionable hint. It returns the zero value for a nil error.
func apiErrorDetails(err error, httpResp *http.Response) APIError {
	if err == nil {
		return APIError{}
	}

	var status int
	if httpResp != nil {
		status = httpResp.StatusCode
	}

	var errno, errmsg string
	if openAPIErr, ok := errors.AsType[*sdsclient.GenericOpenAPIError](err); ok {
		body := openAPIErr.Body()
		if len(body) > 0 {
			var payload sdsErrorPayload
			if jsonErr := json.Unmarshal(body, &payload); jsonErr == nil {
				errno = payload.Errno
				errmsg = payload.Errmsg
			}
		}
	}

	hint := httpStatusHint(status)
	return APIError{
		Message: formatAPIMessage(err, status, errno, errmsg, hint),
		Status:  status,
		Errno:   errno,
		Errmsg:  errmsg,
		Hint:    strings.TrimSpace(hint),
	}
}

// formatAPIMessage renders the human-readable one-line summary. Its shape is
// kept stable so callers and tests that match on the message text (e.g.
// "status 404", "errno 6001") keep working. hint carries its own leading space.
func formatAPIMessage(err error, status int, errno, errmsg, hint string) string {
	if errno != "" || errmsg != "" {
		errDetails := errmsg
		if errDetails == "" {
			errDetails = err.Error()
		}
		if errno != "" {
			if status != 0 {
				return fmt.Sprintf("SolidServer API error (status %d, errno %s): %s%s", status, errno, errDetails, hint)
			}
			return fmt.Sprintf("SolidServer API error (errno %s): %s%s", errno, errDetails, hint)
		}
		if status != 0 {
			return fmt.Sprintf("SolidServer API error (status %d): %s%s", status, errDetails, hint)
		}
		return fmt.Sprintf("SolidServer API error: %s%s", errDetails, hint)
	}

	if status != 0 {
		return fmt.Sprintf("SolidServer API error (status %d): %v%s", status, err, hint)
	}

	return fmt.Sprintf("SolidServer API error: %v", err)
}

// apiErrorResult builds a tool error result carrying the structured APIError as
// JSON. The appliance errmsg is attacker-controllable, so the JSON goes through
// the fence as untrusted data. The Message field still carries the full human
// string with its hint, so consumers matching on prose keep working.
func apiErrorResult(err error, httpResp *http.Response) *mcp.CallToolResult {
	return apiErrorResultIn("", err, httpResp)
}

// apiErrorResultIn is apiErrorResult with a leading phrase on Message, for
// callers that want to say which lookup failed. The phrase must be the
// server's own text.
func apiErrorResultIn(prefix string, err error, httpResp *http.Response) *mcp.CallToolResult {
	details := apiErrorDetails(err, httpResp)
	if prefix != "" {
		details.Message = prefix + ": " + details.Message
	}
	res, _, ferr := applianceFence.ErrorResult(details)
	if ferr != nil {
		// Unreachable for a struct of strings and ints; the message is our own.
		res = &mcp.CallToolResult{}
		res.SetError(ferr)
	}
	return res
}

// ListOptions defines common parameters for list tools.
type ListOptions struct {
	Where  string `json:"where,omitempty" jsonschema:"SQL-like where clause for filtering."`
	Limit  int32  `json:"limit,omitempty" jsonschema:"Maximum number of results (default 50)."`
	Offset int32  `json:"offset,omitempty" jsonschema:"Offset for pagination."`
}

// ListOutput is the payload shape of every list tool.
//
// The appliance does not return a total object count, so HasMore is a heuristic
// based on whether the page filled the requested limit. It can be wrong in two
// directions: a final page of exactly limit items reports has_more=true, and the
// next request harmlessly returns count=0; and if the appliance enforces an
// internal page cap smaller than the requested limit, a genuinely-truncated page
// comes back shorter than limit and has_more is a false negative. Keeping limit
// at or below the appliance's page cap avoids the false negative.
type ListOutput[T any] struct {
	Data       []T   `json:"data" jsonschema:"Array of resource records matching the query."`
	Count      int   `json:"count" jsonschema:"Number of records returned in this page."`
	Limit      int32 `json:"limit" jsonschema:"Effective page size limit applied (the requested limit clamped to the server's bounds)."`
	Offset     int32 `json:"offset" jsonschema:"Requested pagination offset."`
	HasMore    bool  `json:"has_more" jsonschema:"Heuristic: true when the page filled the requested limit, so more records may exist. A full final page is a false positive the next (empty) page reveals; if the appliance caps page size below the requested limit it can be a false negative."`
	NextOffset int32 `json:"next_offset,omitempty" jsonschema:"Offset to request the next page; present only when has_more is true."`
}

// closeBody safely closes an HTTP response body if present.
func closeBody(httpResp *http.Response) {
	if httpResp != nil && httpResp.Body != nil {
		_ = httpResp.Body.Close()
	}
}

// CommonListRequester is a function type that executes a list request against the SDK.
type CommonListRequester[T any] func(ctx context.Context, where string, limit, offset int32) ([]T, *http.Response, error)

// clampLimit applies the effective page-size bounds: a non-positive requested
// limit becomes defaultListLimit and one above maxListLimit is capped there.
// commonListHandler and the list handlers' early parameter-validation error
// paths share it, so every list reports the same effective Limit.
func clampLimit(limit int32) int32 {
	if limit <= 0 {
		return defaultListLimit
	}
	if limit > maxListLimit {
		return maxListLimit
	}
	return limit
}

// commonListHandler provides a generic way to handle list requests.
func commonListHandler[T any](
	ctx context.Context,
	opts ListOptions,
	logger *slog.Logger,
	toolName string,
	execute CommonListRequester[T],
) (*mcp.CallToolResult, any, error) {
	limit := clampLimit(opts.Limit)

	if err := ValidateWhereClause(opts.Where); err != nil {
		logger.Warn("invalid where clause", "tool", toolName, "error", err)
		return errorResult("invalid where clause: %v", err), nil, nil
	}

	if opts.Offset < 0 {
		return errorResult("offset must be non-negative, got %d", opts.Offset), nil, nil
	}

	logger.Debug("executing list tool", "tool", toolName, "where", opts.Where, "limit", limit, "offset", opts.Offset)
	items, httpResp, err := execute(ctx, opts.Where, limit, opts.Offset)
	closeBody(httpResp)
	if err != nil {
		logger.Error("API error", "tool", toolName, "error", err)
		return apiErrorResult(err, httpResp), nil, nil
	}

	if items == nil {
		items = make([]T, 0)
	}

	logger.Debug("tool success", "tool", toolName, "count", len(items))
	// >= rather than ==: if the appliance ignores the limit and returns more than
	// requested, a strict == would report has_more=false and hide the overflow.
	hasMore := int32(len(items)) >= limit
	out := ListOutput[T]{
		Data:    items,
		Count:   len(items),
		Limit:   limit,
		Offset:  opts.Offset,
		HasMore: hasMore,
	}
	if hasMore {
		// Guard against int32 overflow for an absurdly large offset; leave
		// NextOffset unset rather than wrapping to a negative value.
		if next := int64(opts.Offset) + int64(len(items)); next <= math.MaxInt32 {
			out.NextOffset = int32(next)
		}
	}
	return applianceFence.Result(out)
}

// CombineWhereClause combines a fixed appliance filter (e.g. space_name='...') with an optional user WHERE clause.
func CombineWhereClause(fixed, user string) string {
	if fixed == "" {
		return user
	}
	if user == "" {
		return fixed
	}
	return fmt.Sprintf("(%s) AND (%s)", fixed, user)
}
