package tools

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/efficientip-labs/solidserver-go-client/sdsclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/policy"
	"github.com/tphakala/solidserver-mcp/services"
)

// IPAM address list WHERE columns, bound to the SDK address-list model (see
// sdsColumn).
var (
	ipamAddressSpaceColumn        = sdsColumn[sdsclient.DataInnerIpamAddressData]("SpaceName")
	ipamAddressNetworkStartColumn = sdsColumn[sdsclient.DataInnerIpamAddressData]("NetworkStartHostaddr")
	ipamAddressTypeColumn         = sdsColumn[sdsclient.DataInnerIpamAddressData]("AddressType")
)

// freeAddressWhere filters the address list to the free rows of the subnet that
// starts at subnet, in space. A subnet that parses as an address is trimmed and
// sent in canonical form. In the 8.4 API spec a free row (address_type 'free')
// stands for a run of unassigned addresses, bounded by free_start_address_addr
// and free_end_address_addr (hex) and counted by free_scope_size.
func freeAddressWhere(space, subnet string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(subnet)); err == nil {
		subnet = addr.String()
	}
	return fmt.Sprintf("%s='%s' AND %s='free' AND %s='%s'",
		ipamAddressNetworkStartColumn, EscapeWhereValue(subnet),
		ipamAddressTypeColumn,
		ipamAddressSpaceColumn, EscapeWhereValue(space))
}

// IPAM Input Structs
type IPCreateInput struct {
	Space    string `json:"space" jsonschema:"The name of the space."`
	Subnet   string `json:"subnet" jsonschema:"The network address of the subnet, its first address (e.g. 10.0.0.0). When hostaddr is omitted the subnet must be IPv4, because the free-address lookup does not cover IPv6 subnets."`
	Hostaddr string `json:"hostaddr,omitempty" jsonschema:"Specific IP address to allocate (optional)."`
	Name     string `json:"name,omitempty" jsonschema:"The name to associate with the IP address."`
	Mac      string `json:"mac,omitempty" jsonschema:"The MAC address to associate with the IP address."`
}

type IPDeleteInput struct {
	IPAddress string `json:"ip_address" jsonschema:"The IP address to delete."`
	Space     string `json:"space" jsonschema:"The name of the space."`
}

type IPFindFreeInput struct {
	Space  string `json:"space" jsonschema:"The name of the space."`
	Subnet string `json:"subnet" jsonschema:"The network address of the subnet, its first address (e.g. 10.0.0.0). Any other address matches no subnet and returns no rows. IPv4 only; IPv6 subnets are not supported."`
	Limit  int32  `json:"limit,omitempty" jsonschema:"Maximum number of free rows to return (default 10). Each row is a run of free addresses: address_hostaddr, when set, is taken as the address to allocate; free_start_address_addr and free_end_address_addr give the run bounds in hexadecimal, and free_scope_size the run length. If a result is cut off (truncated is true), repeat the call with a smaller limit."`
	Offset int32  `json:"offset,omitempty" jsonschema:"Offset for pagination."`
}

type IPListInput struct {
	Space  string `json:"space" jsonschema:"The name of the space."`
	Where  string `json:"where,omitempty" jsonschema:"SQL-like where clause for filtering (e.g., \"address_name LIKE 'web%'\")."`
	Limit  int32  `json:"limit,omitempty" jsonschema:"Maximum number of results (default 50). If a result is cut off (truncated is true), repeat the call with a smaller limit."`
	Offset int32  `json:"offset,omitempty" jsonschema:"Offset for pagination."`
}

type IPUpdateInput struct {
	AddressID int32  `json:"address_id" jsonschema:"Numeric address ID from solidserver_ip_list."`
	Name      string `json:"name,omitempty" jsonschema:"New hostname to record against the address. Omit to leave unchanged."`
	Mac       string `json:"mac,omitempty" jsonschema:"New MAC address to associate with the address. Omit to leave unchanged."`
	Space     string `json:"space,omitempty" jsonschema:"IPAM space name (used for the protected-space and allowed-space guardrails)."`
}

// IPAM Output Structs
type IPCreateOut struct {
	Data []sdsclient.DataInnerIpamAddressAddSuccess `json:"data" jsonschema:"Allocated IP address records."`
}

type IPDeleteOut struct {
	Data []sdsclient.DataInnerIpamAddressDeleteSuccess `json:"data" jsonschema:"Deleted IP address response records."`
}

type IPUpdateOut struct {
	Data []sdsclient.DataInnerIpamAddressEditSuccess `json:"data" jsonschema:"Updated IP address response records."`
}

type IPFindFreeOut = ListOutput[sdsclient.DataInnerIpamAddressData]
type IPListOut = ListOutput[sdsclient.DataInnerIpamAddressData]

// registerIPAMTools registers IP management tools.
func registerIPAMTools(r *policy.Registrar, client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails) {
	policy.AddTool(r, policy.Write, &mcp.Tool{
		Name:        "solidserver_ip_create",
		Title:       "Allocate an IP address",
		Annotations: additiveTool("Allocate an IP address"),
		Description: "Reserves an address in a subnet and records it against a hostname. Omit " +
			"hostaddr to take the next free address (IPv4 subnets only), or pass one to claim a specific address. This " +
			"is the tool that actually takes an address out of the pool: prefer " +
			"solidserver_ip_find_free when you only want to see what is available, since that " +
			"reserves nothing. With hostaddr omitted, if the appliance refuses the add with a 4xx status " +
			"other than 408 or 429 and the first free address has since changed, the add is retried with " +
			"the new address, which is checked against the protected and allowed subnets like the first, at most " +
			"three adds in all. Do not " +
			"assume a prior find_free result is still free. Changes appliance state " +
			"and is released only by solidserver_ip_delete. Returns the allocated address as JSON.",
	}, ipCreateHandler(client, logger, g))

	policy.AddTool(r, policy.Delete, &mcp.Tool{
		Name:        "solidserver_ip_delete",
		Title:       "Release an IP address",
		Annotations: destructiveTool("Release an IP address"),
		Description: "Releases an allocated address back to its subnet's free pool and drops the " +
			"hostname associated with it. This is destructive and cannot be undone from this server; " +
			"the address can be re-allocated to a different host immediately afterwards. Confirm the " +
			"address is the one you mean with solidserver_ip_list first, since releasing an address " +
			"still configured on a live host invites a duplicate-address conflict later. Returns a " +
			"confirmation message.",
	}, ipDeleteHandler(client, logger, g))

	policy.AddTool(r, policy.Write, &mcp.Tool{
		Name:        "solidserver_ip_update",
		Title:       "Update an IP address",
		Annotations: additiveTool("Update an IP address"),
		Description: "Edits the hostname or MAC recorded against an existing allocation, identified by " +
			"its numeric address_id from solidserver_ip_list, without releasing and re-allocating the " +
			"address. Resolve the exact address_id first, since editing the wrong record renames a " +
			"different host. This changes only the IPAM record, not any live host configuration, so a " +
			"machine keeps its address until it is reconfigured. Use solidserver_ip_create instead to " +
			"allocate a new address rather than change one. Returns the updated address as JSON.",
	}, ipUpdateHandler(client, logger, g))

	policy.AddTool(r, policy.Read, &mcp.Tool{
		Name:        "solidserver_ip_find_free",
		Title:       "Find free IP address ranges",
		Annotations: readOnlyTool("Find free IP address ranges"),
		Description: "Lists the unallocated addresses in an IPv4 subnet, as runs of free addresses, without modifying " +
			"appliance state. Use this to inspect what is free before allocating with " +
			"solidserver_ip_create, or when deciding whether a subnet has enough capacity left for " +
			"new hosts. Use solidserver_ip_list instead when you need to see the addresses already " +
			"taken. Returns the free address ranges as JSON.",
	}, ipFindFreeHandler(client, logger))

	policy.AddTool(r, policy.Read, &mcp.Tool{
		Name:        "solidserver_ip_list",
		Title:       "List IP addresses",
		Annotations: readOnlyTool("List IP addresses"),
		Description: "Enumerates IP address allocations, optionally scoped to a space or narrowed " +
			"by a where clause. Use this to find which host holds a given address, to audit " +
			"allocations in a subnet, or to verify an address exists before calling " +
			"solidserver_ip_delete. Use solidserver_ip_find_free instead to look for unallocated " +
			"addresses. Returns the matching address records as JSON.",
	}, ipListHandler(client, logger))
}

func checkIPCreateGuardrails(g *Guardrails, space, subnet, hostaddr string) error {
	if err := g.CheckProtectedSpace(space); err != nil {
		return err
	}
	if hostaddr != "" {
		if err := g.CheckProtectedSubnet(hostaddr); err != nil {
			return err
		}
	}
	if err := g.CheckProtectedSubnet(subnet); err != nil {
		return err
	}
	if err := g.CheckAllowedSpace(space); err != nil {
		return err
	}
	// subnet is not checked against the allowed subnets: it is the terminal
	// subnet's start address and is not sent with an explicit-address add (see
	// buildIPAddressAddInput), so an allow list narrower than that subnet would
	// refuse every valid create. The created address is what must be inside the
	// list; in free-address mode allocateFreeIP checks each candidate.
	if hostaddr != "" {
		return g.CheckAllowedAddress(hostaddr)
	}
	return nil
}

// buildIPAddressAddInput builds the add request for the explicit-address path.
// Without a hostaddr, allocateFreeIP fills in the looked-up address per attempt.
func buildIPAddressAddInput(in *IPCreateInput) sdsclient.IpamAddressAddInput {
	input := sdsclient.IpamAddressAddInput{
		SpaceName: &in.Space,
	}
	if in.Hostaddr != "" {
		input.AddressHostaddr = &in.Hostaddr
	}
	if in.Name != "" {
		input.AddressName = &in.Name
	}
	if in.Mac != "" {
		input.AddressMacAddr = &in.Mac
	}
	return input
}

// validateFreeLookupSubnet checks a subnet for the free-address lookup, which
// only queries the IPv4 address list. IPv6 and IPv4-mapped IPv6 input would
// match no rows there, so it is refused up front.
func validateFreeLookupSubnet(subnet string) error {
	if err := ValidateIP(subnet, "subnet"); err != nil {
		return err
	}
	if addr, _ := netip.ParseAddr(strings.TrimSpace(subnet)); !addr.Is4() {
		return fmt.Errorf("subnet %q is not an IPv4 address: the free-address lookup supports IPv4 subnets only (IPv6 and IPv4-mapped IPv6 are not supported)", subnet)
	}
	return nil
}

func validateIPCreateInput(in *IPCreateInput) error {
	if err := ValidateRequiredString(in.Space, "space"); err != nil {
		return err
	}
	if in.Hostaddr == "" {
		if err := validateFreeLookupSubnet(in.Subnet); err != nil {
			return err
		}
	} else {
		if err := ValidateIP(in.Subnet, "subnet"); err != nil {
			return err
		}
		if err := ValidateIP(in.Hostaddr, "hostaddr"); err != nil {
			return err
		}
	}
	if in.Mac != "" {
		if err := ValidateMAC(in.Mac, "mac"); err != nil {
			return err
		}
	}
	if in.Name != "" {
		if err := ValidateOptionalString(in.Name, "name"); err != nil {
			return err
		}
	}
	return nil
}

// parseHexIPv4 decodes address hex as big-endian, most significant byte first
// (for example "0a050000" for 10.5.0.0). The appliance's byte order is NOT
// MEASURED; freeRowStart checks it against the row's network start. A nil or
// malformed value reports false.
func parseHexIPv4(s *string) (netip.Addr, bool) {
	if s == nil {
		return netip.Addr{}, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(*s), 16, 32)
	if err != nil {
		return netip.Addr{}, false
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	return netip.AddrFrom4(b), true
}

// freeRowStart returns the first address of a free row in subnet, and the name
// of the field it came from. address_hostaddr is used when it is an IPv4
// address. Otherwise free_start_address_addr (hex) is decoded, and trusted only
// when the same decoder turns the row's network_start_address_addr into subnet:
// the lookup filters on network_start_hostaddr = subnet, so a mismatch means the
// hex is not in the byte order assumed here.
func freeRowStart(row *sdsclient.DataInnerIpamAddressData, subnet netip.Addr) (netip.Addr, string, error) {
	if row.AddressHostaddr != nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(*row.AddressHostaddr)); err == nil && addr.Is4() {
			return addr, "address_hostaddr", nil
		}
	}
	start, ok := parseHexIPv4(row.FreeStartAddressAddr)
	if !ok {
		return netip.Addr{}, "", fmt.Errorf("found a free row in subnet %s but neither address_hostaddr nor free_start_address_addr holds a usable IPv4 address", subnet)
	}
	network, ok := parseHexIPv4(row.NetworkStartAddressAddr)
	if !ok {
		return netip.Addr{}, "", fmt.Errorf("found a free row in subnet %s but cannot verify free_start_address_addr: network_start_address_addr is missing or not hexadecimal", subnet)
	}
	if network != subnet {
		return netip.Addr{}, "", fmt.Errorf("found a free row in subnet %s but its hex address fields do not decode as expected (network_start_address_addr gives %s); the byte order may differ, so free_start_address_addr is not used", subnet, network)
	}
	return start, "free_start_address_addr", nil
}

// freeLookupError is a failed free-address lookup. Error returns only the
// server's own text; the appliance's answer stays in err and resp, and
// allocateFreeIP renders it through apiErrorResultIn so it is fenced once.
type freeLookupError struct {
	subnet string
	err    error
	resp   *http.Response
}

func (e *freeLookupError) Error() string {
	return "free address lookup failed in subnet " + e.subnet
}

func (e *freeLookupError) Unwrap() error { return e.err }

// LogValue puts the appliance's answer in the server log, which Error leaves
// out so it cannot reach a client result by accident.
func (e *freeLookupError) LogValue() slog.Value {
	return slog.StringValue(e.Error() + ": " + e.err.Error())
}

func findFirstFreeIP(ctx context.Context, client *services.APIClientWrapper, space, subnet string, logger *slog.Logger) (netip.Addr, error) {
	authCtx := client.AuthContext(ctx)
	logger.Debug("searching for free IP", "subnet", subnet, "space", space)
	listReq := client.IpamAPI.IpamAddressList(authCtx).Where(freeAddressWhere(space, subnet)).Limit(1)
	listResp, httpResp, apiErr := listReq.Execute()
	closeBody(httpResp)
	if apiErr != nil {
		return netip.Addr{}, &freeLookupError{subnet: subnet, err: apiErr, resp: httpResp}
	}
	if listResp == nil || len(listResp.Data) == 0 {
		return netip.Addr{}, fmt.Errorf("no free IP found in subnet: %s (subnet must be the first address of a subnet in space %s)", subnet, space)
	}

	// address_hostaddr is taken as the run start when it is an IPv4 address;
	// otherwise free_start_address_addr (hex, the run's first address per the 8.4
	// spec) is decoded, after checking the decoder against the row's
	// network_start_address_addr. Which field an 8.4 appliance fills on a free row
	// is NOT MEASURED.
	// subnet was validated by the caller; were it not, the zero address would fail
	// the hex calibration and the row would be refused.
	subnetAddr, _ := netip.ParseAddr(strings.TrimSpace(subnet))
	firstFree, field, err := freeRowStart(&listResp.Data[0], subnetAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	logger.Debug("found free IP", "ip", firstFree.String(), "field", field)
	return firstFree, nil
}

// maxFreeIPAttempts caps the adds one ip_create makes without a hostaddr: a
// concurrent caller can take the looked-up address between the lookup and the add.
const maxFreeIPAttempts = 3

// refusedByAppliance reports whether an add failed because the appliance
// answered with a client error, so it processed the request and rejected it.
// 408 and 429 are excluded: neither says the address was refused (the transport
// re-sends a 429 itself, services/retry.go mayRetryStatus). Transport errors,
// 5xx and undecodable 2xx replies may follow a commit, so they are not refusals.
func refusedByAppliance(httpResp *http.Response) bool {
	return httpResp != nil &&
		httpResp.StatusCode >= http.StatusBadRequest && httpResp.StatusCode < http.StatusInternalServerError &&
		httpResp.StatusCode != http.StatusRequestTimeout && httpResp.StatusCode != http.StatusTooManyRequests
}

// addIPAddress sends one add request, logging it before and any failure after.
func addIPAddress(ctx context.Context, client *services.APIClientWrapper, logger *slog.Logger, input *sdsclient.IpamAddressAddInput, attempt int) (*sdsclient.IpamAddressAddSuccess, *http.Response, error) {
	logger.Info("creating IP address", "ip", *input.AddressHostaddr, "space", *input.SpaceName, "attempt", attempt)
	authCtx := client.AuthContext(ctx)
	resp, httpResp, err := client.IpamAPI.IpamAddressAdd(authCtx).IpamAddressAddInput(*input).Execute()
	closeBody(httpResp)
	if err != nil {
		logger.Error("API error", "tool", "solidserver_ip_create", "ip", *input.AddressHostaddr, "attempt", attempt, "error", err)
	}
	return resp, httpResp, err
}

// ipCreated builds the success result for an add reply.
func ipCreated(resp *sdsclient.IpamAddressAddSuccess) (*mcp.CallToolResult, any, error) {
	data := make([]sdsclient.DataInnerIpamAddressAddSuccess, 0)
	if resp != nil && resp.Data != nil {
		data = resp.Data
	}
	return applianceFence.Result(IPCreateOut{Data: data})
}

// allocateFreeIP adds the first free address of in.Subnet. When the appliance
// refuses the add with a client error, it looks up the first free address again
// and retries only if that is a different address, up to maxFreeIPAttempts adds:
// the refused one is then taken, most likely by a concurrent caller. A failed
// re-lookup or an unchanged address returns the original add error. Every
// candidate passes the protected-subnet and allowed-subnet guards right before
// its add.
func allocateFreeIP(ctx context.Context, client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails, in *IPCreateInput, input *sdsclient.IpamAddressAddInput) (*mcp.CallToolResult, any, error) {
	candidate, err := findFirstFreeIP(ctx, client, in.Space, in.Subnet, logger)
	if err != nil {
		if fe, ok := errors.AsType[*freeLookupError](err); ok {
			return apiErrorResultIn("finding free IP in subnet "+fe.subnet, fe.err, fe.resp), nil, nil
		}
		return errorResult("%v", err), nil, nil
	}
	for attempt := 1; ; attempt++ {
		ip := candidate.String()
		if err := g.CheckProtectedSubnet(ip); err != nil {
			return errorResult("%v", err), nil, nil
		}
		if err := g.CheckAllowedAddress(ip); err != nil {
			return errorResult("cannot use the next free address: %v", err), nil, nil
		}
		input.AddressHostaddr = &ip
		resp, httpResp, addErr := addIPAddress(ctx, client, logger, input, attempt)
		if addErr == nil {
			return ipCreated(resp)
		}
		if attempt == maxFreeIPAttempts || !refusedByAppliance(httpResp) {
			return apiErrorResult(addErr, httpResp), nil, nil
		}
		next, lookupErr := findFirstFreeIP(ctx, client, in.Space, in.Subnet, logger)
		if lookupErr != nil {
			logger.Error("free address lookup before retry failed", "tool", "solidserver_ip_create", "attempt", attempt, "error", lookupErr)
			return apiErrorResult(addErr, httpResp), nil, nil
		}
		if next == candidate {
			return apiErrorResult(addErr, httpResp), nil, nil
		}
		logger.Info("free address was taken, retrying with the next one", "taken", ip, "next", next.String(), "space", in.Space)
		candidate = next
	}
}

func ipCreateHandler(client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails) mcp.ToolHandlerFor[IPCreateInput, any] {
	return func(ctx context.Context, request *mcp.CallToolRequest, in IPCreateInput) (*mcp.CallToolResult, any, error) {
		// Trim the identifiers once so the guards, the free-address lookup and the
		// add request all see the same string.
		in.Space = strings.TrimSpace(in.Space)
		in.Subnet = strings.TrimSpace(in.Subnet)
		in.Hostaddr = strings.TrimSpace(in.Hostaddr)

		if err := checkIPCreateGuardrails(g, in.Space, in.Subnet, in.Hostaddr); err != nil {
			return errorResult("%v", err), nil, nil
		}

		if err := validateIPCreateInput(&in); err != nil {
			return validationErrorResult(err), nil, nil
		}

		input := buildIPAddressAddInput(&in)
		if in.Hostaddr == "" {
			return allocateFreeIP(ctx, client, logger, g, &in, &input)
		}

		resp, httpResp, err := addIPAddress(ctx, client, logger, &input, 1)
		if err != nil {
			return apiErrorResult(err, httpResp), nil, nil
		}
		return ipCreated(resp)
	}
}

func ipDeleteHandler(client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails) mcp.ToolHandlerFor[IPDeleteInput, any] {
	return func(ctx context.Context, request *mcp.CallToolRequest, in IPDeleteInput) (*mcp.CallToolResult, any, error) {
		in.Space = strings.TrimSpace(in.Space)
		in.IPAddress = strings.TrimSpace(in.IPAddress)

		if err := g.CheckProtectedSpace(in.Space); err != nil {
			return errorResult("%v", err), nil, nil
		}
		if err := g.CheckProtectedSubnet(in.IPAddress); err != nil {
			return errorResult("%v", err), nil, nil
		}
		if err := g.CheckAllowedSpace(in.Space); err != nil {
			return errorResult("%v", err), nil, nil
		}
		if err := g.CheckAllowedAddress(in.IPAddress); err != nil {
			return errorResult("%v", err), nil, nil
		}

		if err := ValidateRequiredString(in.Space, "space"); err != nil {
			return validationErrorResult(err), nil, nil
		}
		if err := ValidateIP(in.IPAddress, "ip_address"); err != nil {
			return validationErrorResult(err), nil, nil
		}

		logger.Info("deleting IP address", "ip", in.IPAddress, "space", in.Space)
		authCtx := client.AuthContext(ctx)
		req := client.IpamAPI.IpamAddressDelete(authCtx).
			AddressHostaddr(in.IPAddress).
			SpaceName(in.Space)

		resp, httpResp, err := req.Execute()
		closeBody(httpResp)
		if err != nil {
			logger.Error("API error", "tool", "solidserver_ip_delete", "error", err)
			return apiErrorResult(err, httpResp), nil, nil
		}

		var data []sdsclient.DataInnerIpamAddressDeleteSuccess
		if resp != nil && resp.Data != nil {
			data = resp.Data
		} else {
			data = make([]sdsclient.DataInnerIpamAddressDeleteSuccess, 0)
		}
		return applianceFence.Result(IPDeleteOut{Data: data})
	}
}

// lookupAddressLocation resolves an address ID to its hostaddr and space so the
// guardrails can be checked before an edit. It returns a ready-to-return error
// result when the lookup fails or the address does not exist, so ip_update fails
// closed rather than editing an address whose protection could not be verified.
func lookupAddressLocation(ctx context.Context, client *services.APIClientWrapper, logger *slog.Logger, addressID int32) (hostaddr, space string, errResult *mcp.CallToolResult) {
	authCtx := client.AuthContext(ctx)
	resp, httpResp, apiErr := client.IpamAPI.IpamAddressInfo(authCtx).AddressId(addressID).Execute()
	closeBody(httpResp)
	if apiErr != nil {
		logger.Error("API error", "tool", "solidserver_ip_update", "error", apiErr)
		return "", "", apiErrorResult(apiErr, httpResp)
	}
	if resp == nil || len(resp.Data) == 0 {
		return "", "", errorResult("address_id %d not found", addressID)
	}
	row := resp.Data[0]
	if row.AddressHostaddr != nil {
		hostaddr = *row.AddressHostaddr
	}
	if row.SpaceName != nil {
		space = *row.SpaceName
	}
	return hostaddr, space, nil
}

func validateIPUpdateInput(in *IPUpdateInput) error {
	if err := ValidatePositiveInt32(in.AddressID, "address_id"); err != nil {
		return err
	}
	if err := ValidateOptionalString(in.Name, "name"); err != nil {
		return err
	}
	if err := ValidateMAC(in.Mac, "mac"); err != nil {
		return err
	}
	if in.Name == "" && in.Mac == "" {
		return fmt.Errorf("no fields to update: set name, mac, or both")
	}
	return nil
}

// applyIPUpdateProtections enforces the subnet and space guardrails, protected
// and allowed, against the address's real location, which the ip_update input
// does not carry. It returns a ready-to-return error result on refusal or lookup
// failure, or nil to allow the edit. It fails CLOSED: a lookup that resolves no
// usable hostaddr (or no space, when space rules are configured) is refused
// rather than checked against an empty string, which the protected checks treat
// as "no match". An allow-list refusal for a resolved value names only the
// caller's address_id, never the hostaddr or space the appliance returned; the
// protected checks quote the value they matched.
func applyIPUpdateProtections(ctx context.Context, client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails, addressID int32) *mcp.CallToolResult {
	hostaddr, space, errResult := lookupAddressLocation(ctx, client, logger, addressID)
	if errResult != nil {
		return errResult
	}
	if g.hasSubnetRules() && hostaddr == "" {
		return errorResult("cannot verify subnet rules: address_id %d resolved no hostaddr", addressID)
	}
	if err := g.CheckProtectedSubnet(hostaddr); err != nil {
		return errorResult("%v", err)
	}
	if err := g.CheckAllowedAddress(hostaddr); err != nil {
		return errorResult("address_id %d: %v", addressID, err)
	}
	if g.hasSpaceRules() && space == "" {
		return errorResult("cannot verify space rules: address_id %d resolved no space", addressID)
	}
	if err := g.CheckProtectedSpace(space); err != nil {
		return errorResult("%v", err)
	}
	if err := g.CheckAllowedSpace(space); err != nil {
		return errorResult("address_id %d: %v", addressID, err)
	}
	return nil
}

// buildIPAddressEditInput builds the edit payload. Space is deliberately NOT
// forwarded to the appliance: the tool updates name/MAC metadata only, and
// sending space_name on an edit could reassign the address to a different space.
// The space input is used solely for the protected-space and allowed-space
// guardrails.
func buildIPAddressEditInput(in *IPUpdateInput) sdsclient.IpamAddressEditInput {
	input := sdsclient.IpamAddressEditInput{AddressId: &in.AddressID}
	if in.Name != "" {
		input.AddressName = &in.Name
	}
	if in.Mac != "" {
		input.AddressMacAddr = &in.Mac
	}
	return input
}

func ipUpdateHandler(client *services.APIClientWrapper, logger *slog.Logger, g *Guardrails) mcp.ToolHandlerFor[IPUpdateInput, any] {
	return func(ctx context.Context, request *mcp.CallToolRequest, in IPUpdateInput) (*mcp.CallToolResult, any, error) {
		in.Space = strings.TrimSpace(in.Space)

		if err := g.CheckProtectedSpace(in.Space); err != nil {
			return errorResult("%v", err), nil, nil
		}
		// The input space is optional and is not sent to the appliance, so an
		// empty one is not refused here; the resolved space is checked below.
		if in.Space != "" {
			if err := g.CheckAllowedSpace(in.Space); err != nil {
				return errorResult("%v", err), nil, nil
			}
		}
		if err := validateIPUpdateInput(&in); err != nil {
			return validationErrorResult(err), nil, nil
		}

		// The tool takes only the numeric address_id, so a subnet or space rule
		// (protected or allowed) cannot be checked against the input alone. When
		// either kind is configured, resolve the address and re-check so an edit
		// cannot slip past a guardrail a create or delete would hit.
		if g.needsAddressLookup() {
			if res := applyIPUpdateProtections(ctx, client, logger, g, in.AddressID); res != nil {
				return res, nil, nil
			}
		}

		logger.Info("updating IP address", "address_id", in.AddressID, "space", in.Space)
		input := buildIPAddressEditInput(&in)

		authCtx := client.AuthContext(ctx)
		req := client.IpamAPI.IpamAddressEdit(authCtx).IpamAddressEditInput(input)
		resp, httpResp, err := req.Execute()
		closeBody(httpResp)
		if err != nil {
			logger.Error("API error", "tool", "solidserver_ip_update", "error", err)
			return apiErrorResult(err, httpResp), nil, nil
		}

		var data []sdsclient.DataInnerIpamAddressEditSuccess
		if resp != nil && resp.Data != nil {
			data = resp.Data
		} else {
			data = make([]sdsclient.DataInnerIpamAddressEditSuccess, 0)
		}
		return applianceFence.Result(IPUpdateOut{Data: data})
	}
}

func ipFindFreeHandler(client *services.APIClientWrapper, logger *slog.Logger) mcp.ToolHandlerFor[IPFindFreeInput, any] {
	return func(ctx context.Context, request *mcp.CallToolRequest, in IPFindFreeInput) (*mcp.CallToolResult, any, error) {
		if err := ValidateRequiredString(in.Space, "space"); err != nil {
			return validationErrorResult(err), nil, nil
		}
		if err := validateFreeLookupSubnet(in.Subnet); err != nil {
			return validationErrorResult(err), nil, nil
		}

		limit := in.Limit
		if limit <= 0 {
			limit = 10
		}
		opts := ListOptions{Limit: limit, Offset: in.Offset}
		return commonListHandler(ctx, opts, logger, "solidserver_ip_find_free",
			func(c context.Context, _ string, limit, offset int32) ([]sdsclient.DataInnerIpamAddressData, *http.Response, error) {
				authCtx := client.AuthContext(c)
				req := client.IpamAPI.IpamAddressList(authCtx).
					Where(freeAddressWhere(in.Space, in.Subnet)).
					Limit(limit).
					Offset(offset)
				resp, httpResp, apiErr := req.Execute()
				if apiErr != nil {
					return nil, httpResp, apiErr
				}
				if resp == nil || resp.Data == nil {
					return nil, httpResp, nil
				}
				return resp.Data, httpResp, nil
			})
	}
}

//nolint:dupl // similar list logic across modules
func ipListHandler(client *services.APIClientWrapper, logger *slog.Logger) mcp.ToolHandlerFor[IPListInput, any] {
	return func(ctx context.Context, request *mcp.CallToolRequest, in IPListInput) (*mcp.CallToolResult, any, error) {
		if err := ValidateRequiredString(in.Space, "space"); err != nil {
			return validationErrorResult(err), nil, nil
		}

		opts := ListOptions{Where: in.Where, Limit: in.Limit, Offset: in.Offset}
		return commonListHandler(ctx, opts, logger, "solidserver_ip_list",
			func(c context.Context, where string, limit, offset int32) ([]sdsclient.DataInnerIpamAddressData, *http.Response, error) {
				w := CombineWhereClause(fmt.Sprintf("%s='%s'", ipamAddressSpaceColumn, EscapeWhereValue(in.Space)), where)
				authCtx := client.AuthContext(c)
				req := client.IpamAPI.IpamAddressList(authCtx).
					Where(w).
					Limit(limit).
					Offset(offset)
				resp, httpResp, apiErr := req.Execute()
				if apiErr != nil {
					return nil, httpResp, apiErr
				}
				if resp == nil || resp.Data == nil {
					return nil, httpResp, nil
				}
				return resp.Data, httpResp, nil
			})
	}
}
