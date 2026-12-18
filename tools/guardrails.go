package tools

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Guardrails configures the protected object rules and the write allow lists.
// A protected list refuses writes that touch a named object. An allow list
// refuses every write whose target is not named, so an empty list means "no
// restriction" and a configured list fails closed: a target that is empty,
// cannot be parsed, or cannot be resolved is refused. Protected lists win: an
// object in both lists is refused.
type Guardrails struct {
	ProtectedSpaces  []string
	ProtectedZones   []string
	ProtectedSubnets []string

	AllowedSpaces  []string
	AllowedZones   []string
	AllowedSubnets []netip.Prefix
}

// The allow-check refusals. Their text names the list and never the target, so
// a refusal for a value the appliance resolved (a space, a zone, an address)
// cannot echo appliance data in the server's own voice; a caller that wants to
// say which object was refused adds its own caller-supplied identifier.
var (
	errSpaceNotAllowed   = errors.New("the space is empty or not in SOLIDSERVER_ALLOWED_SPACES")
	errZoneNotAllowed    = errors.New("the DNS zone is empty or not in SOLIDSERVER_ALLOWED_ZONES")
	errAddressNotAllowed = errors.New("the address is not a plain IP address inside SOLIDSERVER_ALLOWED_SUBNETS")
	errRangeNotAllowed   = errors.New("the address range is not inside one prefix of SOLIDSERVER_ALLOWED_SUBNETS")
	errRecordNotAllowed  = errors.New("the record name is not a single relative label and does not end in the zone's name, so it may belong to a zone outside SOLIDSERVER_ALLOWED_ZONES")
	errSubnetNotAllowed  = errors.New("the subnet is not a valid CIDR inside SOLIDSERVER_ALLOWED_SUBNETS")
)

// hasSpaceRules reports whether a protected or allowed space list is set.
func (g *Guardrails) hasSpaceRules() bool {
	return g != nil && (len(g.ProtectedSpaces) > 0 || len(g.AllowedSpaces) > 0)
}

// hasSubnetRules reports whether a protected or allowed subnet list is set.
func (g *Guardrails) hasSubnetRules() bool {
	return g != nil && (len(g.ProtectedSubnets) > 0 || len(g.AllowedSubnets) > 0)
}

// hasZoneRules reports whether a protected or allowed zone list is set.
func (g *Guardrails) hasZoneRules() bool {
	return g != nil && (len(g.ProtectedZones) > 0 || len(g.AllowedZones) > 0)
}

// needsAddressLookup reports whether any configured rule needs the real subnet
// or space of an object the input names only by number (ip_update, subnet_update).
func (g *Guardrails) needsAddressLookup() bool {
	return g.hasSubnetRules() || g.hasSpaceRules()
}

// NormalizeZone lower-cases a zone name and drops surrounding spaces and the
// trailing dot, the comparison form shared by the protected and allowed lists.
func NormalizeZone(zone string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
}

// CheckAllowedSpace returns an error when an allowed-space list is configured
// and space is empty or not in it. The comparison is exact after trimming: it is
// NOT MEASURED whether the appliance treats space names as case-sensitive, so a
// match that ignored case could allow a distinct space spelled in another case.
// The protected list keeps its case-insensitive match, the safe direction for it.
func (g *Guardrails) CheckAllowedSpace(space string) error {
	if g == nil || len(g.AllowedSpaces) == 0 {
		return nil
	}
	space = strings.TrimSpace(space)
	if space == "" {
		return errSpaceNotAllowed
	}
	for _, a := range g.AllowedSpaces {
		if strings.TrimSpace(a) == space {
			return nil
		}
	}
	return errSpaceNotAllowed
}

// CheckAllowedZone returns an error when an allowed-zone list is configured and
// zone is empty or not in it (trimmed, case-insensitive, trailing dot ignored).
func (g *Guardrails) CheckAllowedZone(zone string) error {
	if g == nil || len(g.AllowedZones) == 0 {
		return nil
	}
	want := NormalizeZone(zone)
	if want == "" {
		return errZoneNotAllowed
	}
	for _, a := range g.AllowedZones {
		if NormalizeZone(a) == want {
			return nil
		}
	}
	return errZoneNotAllowed
}

// CheckAllowedRecordName returns an error when an allowed-zone list is
// configured and a DNS record name could belong to a zone other than zone. The
// add and delete requests carry both the zone and the record name, and a
// name such as www.other.test. may be read as a full name; whether the
// appliance files it under zone_name or rejects it is NOT MEASURED, so the
// stricter reading holds. A name passes when it is a single relative label (it
// has no dot and cannot name another zone) or, with a trailing dot dropped and
// case folded, equals zone or ends with "." and zone. A trailing dot makes a
// name absolute, so "www." is a top-level name, not a label, and is refused.
// The refusal never quotes the name.
func (g *Guardrails) CheckAllowedRecordName(zone, name string) error {
	if g == nil || len(g.AllowedZones) == 0 {
		return nil
	}
	rec := strings.ToLower(strings.TrimSpace(name))
	if rec == "" {
		return errRecordNotAllowed
	}
	if !strings.Contains(rec, ".") {
		return nil
	}
	rec = strings.TrimSuffix(rec, ".")
	z := NormalizeZone(zone)
	if z != "" && (rec == z || strings.HasSuffix(rec, "."+z)) {
		return nil
	}
	return errRecordNotAllowed
}

// parsePlainAddr parses an address for an allow check. An allow list admits
// only a plain IPv4 or IPv6 address, so it rejects an unparseable value, an
// IPv6 zone and an IPv4-mapped IPv6 address.
func parsePlainAddr(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return netip.Addr{}, false
	}
	return addr, true
}

// CheckAllowedAddress returns an error when an allowed-subnet list is
// configured and addr is not a plain IP address inside one of its prefixes.
func (g *Guardrails) CheckAllowedAddress(addr string) error {
	if g == nil || len(g.AllowedSubnets) == 0 {
		return nil
	}
	a, ok := parsePlainAddr(addr)
	if !ok {
		return errAddressNotAllowed
	}
	if !g.inAllowedPrefix(a) {
		return errAddressNotAllowed
	}
	return nil
}

// CheckAllowedRange returns an error when an allowed-subnet list is configured
// and the inclusive range [start, end] is not inside a single allowed prefix. A
// prefix is contiguous, so containing both ends means containing the range; a
// range that spans two adjacent allowed prefixes is refused.
func (g *Guardrails) CheckAllowedRange(start, end string) error {
	if g == nil || len(g.AllowedSubnets) == 0 {
		return nil
	}
	lo, okLo := parsePlainAddr(start)
	hi, okHi := parsePlainAddr(end)
	if !okLo || !okHi {
		return errRangeNotAllowed
	}
	if !g.inAllowedPrefix(lo, hi) {
		return errRangeNotAllowed
	}
	return nil
}

// CheckAllowedCIDR returns an error when an allowed-subnet list is configured
// and the subnet given by a start address and prefix-length string is not a
// valid CIDR inside one allowed prefix. The network is built with netip.Addr.Prefix,
// so a non-canonical prefix such as " 24 " or "08" cannot make the check fail open.
func (g *Guardrails) CheckAllowedCIDR(address, prefix string) error {
	if g == nil || len(g.AllowedSubnets) == 0 {
		return nil
	}
	addr, ok := parsePlainAddr(address)
	if !ok {
		return errSubnetNotAllowed
	}
	n, err := strconv.Atoi(strings.TrimSpace(prefix))
	if err != nil {
		return errSubnetNotAllowed
	}
	p, err := addr.Prefix(n)
	if err != nil {
		return errSubnetNotAllowed
	}
	for _, a := range g.AllowedSubnets {
		if a.Addr().BitLen() == p.Addr().BitLen() && a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
			return nil
		}
	}
	return errSubnetNotAllowed
}

// inAllowedPrefix reports whether one allowed prefix contains every address.
func (g *Guardrails) inAllowedPrefix(addrs ...netip.Addr) bool {
	return slices.ContainsFunc(g.AllowedSubnets, func(p netip.Prefix) bool {
		return !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !p.Contains(a) })
	})
}

// CheckProtectedSpace returns an error if space matches any protected space.
func (g *Guardrails) CheckProtectedSpace(space string) error {
	if g == nil || space == "" || len(g.ProtectedSpaces) == 0 {
		return nil
	}
	for _, p := range g.ProtectedSpaces {
		if strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(space)) {
			return fmt.Errorf("cannot modify or delete protected space %q", space)
		}
	}
	return nil
}

// CheckProtectedZone returns an error if zone matches any protected DNS zone.
func (g *Guardrails) CheckProtectedZone(zone string) error {
	if g == nil || zone == "" || len(g.ProtectedZones) == 0 {
		return nil
	}
	trimmedZone := NormalizeZone(zone)
	for _, p := range g.ProtectedZones {
		if trimmedZone == NormalizeZone(p) {
			return fmt.Errorf("cannot modify or delete protected DNS zone %q", zone)
		}
	}
	return nil
}

// overlappingProtectedSubnet reports the first protected subnet that the
// inclusive address range [start, end] overlaps, if any. A single-endpoint
// check is not enough: a range can start outside every protected subnet yet
// span one, so both endpoints and any protected subnet enclosed between them
// must be considered. This is the shared core behind both the range-creation
// guard and the resolve-before-enforce checks that delete or resize an existing
// object, whose own extent can enclose a smaller protected subnet a bare-address
// check would miss. Unparseable input is treated as no overlap (left to
// validation), matching CheckProtectedSubnet.
func (g *Guardrails) overlappingProtectedSubnet(start, end string) (string, bool) {
	if g == nil || len(g.ProtectedSubnets) == 0 {
		return "", false
	}
	lo, _ := netip.ParseAddr(strings.TrimSpace(start))
	hi, _ := netip.ParseAddr(strings.TrimSpace(end))
	if !lo.IsValid() || !hi.IsValid() {
		return "", false
	}
	if hi.Less(lo) {
		lo, hi = hi, lo
	}
	for _, p := range g.ProtectedSubnets {
		prot, err := netip.ParsePrefix(strings.TrimSpace(p))
		if err != nil {
			continue
		}
		first := prot.Masked().Addr()
		// Overlap iff an endpoint sits inside the protected subnet, or the
		// subnet's first address sits inside the range (subnet enclosed by it).
		if prot.Contains(lo) || prot.Contains(hi) || (lo.Compare(first) <= 0 && first.Compare(hi) <= 0) {
			return p, true
		}
	}
	return "", false
}

// overlappingProtectedPrefix reports the first protected subnet entry that the
// CIDR overlaps, if any. Unlike CheckProtectedSubnet it returns the configured
// entry instead of an error that quotes cidr, so a caller whose cidr was built
// from a value the appliance resolved can refuse without echoing it. An
// unparseable cidr or entry is treated as no overlap, as in CheckProtectedSubnet.
func (g *Guardrails) overlappingProtectedPrefix(cidr string) (string, bool) {
	if g == nil || len(g.ProtectedSubnets) == 0 {
		return "", false
	}
	target, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return "", false
	}
	for _, p := range g.ProtectedSubnets {
		if prot, err := netip.ParsePrefix(strings.TrimSpace(p)); err == nil && prot.Overlaps(target) {
			return p, true
		}
	}
	return "", false
}

// CheckProtectedRange returns an error if the inclusive address range
// [start, end] overlaps any protected subnet, for a range-creation operation.
func (g *Guardrails) CheckProtectedRange(start, end string) error {
	if p, ok := g.overlappingProtectedSubnet(start, end); ok {
		return fmt.Errorf("cannot create a range %q-%q overlapping protected subnet %q", start, end, p)
	}
	return nil
}

// CheckProtectedSubnetCIDR runs the protected-subnet guard for an object given
// by a start address and prefix-length string, normalizing through canonicalCIDR
// so a non-canonical ("08") or family-invalid ("/128" on IPv4) prefix cannot
// make the underlying netip.ParsePrefix fail and the guard fall open. A prefix
// that cannot form a valid CIDR falls back to the bare-address containment
// check; its malformed prefix is rejected by input validation next.
func (g *Guardrails) CheckProtectedSubnetCIDR(address, prefix string) error {
	if cidr, ok := canonicalCIDR(address, prefix); ok {
		return g.CheckProtectedSubnet(cidr)
	}
	return g.CheckProtectedSubnet(address)
}

// CheckProtectedSubnet returns an error if subnet or IP matches or is contained within any protected subnet.
func (g *Guardrails) CheckProtectedSubnet(subnet string) error {
	if g == nil || subnet == "" || len(g.ProtectedSubnets) == 0 {
		return nil
	}
	trimmedSubnet := strings.TrimSpace(subnet)
	targetAddr, addrErr := netip.ParseAddr(trimmedSubnet)
	targetPrefix, prefixErr := netip.ParsePrefix(trimmedSubnet)

	for _, p := range g.ProtectedSubnets {
		trimmedP := strings.TrimSpace(p)
		if strings.EqualFold(trimmedP, trimmedSubnet) {
			return fmt.Errorf("cannot modify or delete protected subnet %q", subnet)
		}
		if protPrefix, err := netip.ParsePrefix(trimmedP); err == nil {
			if addrErr == nil && protPrefix.Contains(targetAddr) {
				return fmt.Errorf("cannot modify or delete address %q within protected subnet %q", subnet, p)
			}
			if prefixErr == nil && protPrefix.Overlaps(targetPrefix) {
				return fmt.Errorf("cannot modify or delete subnet %q overlapping protected subnet %q", subnet, p)
			}
		}
	}
	return nil
}
