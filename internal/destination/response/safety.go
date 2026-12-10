package response

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// The safety rules of detection-engine's decisions store (safety.go), applied
// here first so that dry-run reports exactly what enforcement would do and a
// refusal never has to travel to the store to be learned. The store enforces
// them again; this is the first line, not the only one.

// Narrowest-allowed limits for a block target, as in the decisions store.
const (
	MinBlockBits4 = 16
	MinBlockBits6 = 32
)

// Refusal reasons, used as Ref["reason"] values and log fields.
var (
	ErrInvalidTarget = errors.New("not an address or CIDR")
	ErrUnsafeBlock   = errors.New("refusing to block a protected range")
	ErrTooBroad      = errors.New("prefix too broad to block")
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// protectedRanges is the decisions store's list: loopback, private, link-local,
// CGNAT, multicast, reserved and the documentation ranges.
var protectedRanges = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
)

// cdnRanges are CDN and proxy edges: blocking one blocks every visitor behind
// it, and the address in a log line is often the edge, not the client. This is
// Cloudflare's published list, the CDN this pipeline has a lane for. It is a
// floor, not a complete list; the operator extends it with the allowlist.
var cdnRanges = mustPrefixes(
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)

// ParseTarget normalises an address or CIDR to a masked prefix, IPv4-mapped
// IPv6 unmapped and any zone dropped, as the decisions store does.
func ParseTarget(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidTarget, trunc(s))
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidTarget, trunc(s))
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidTarget, trunc(s))
	}
	a = a.WithZone("").Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func trunc(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

func overlaps(list []netip.Prefix, p netip.Prefix) bool {
	for _, q := range list {
		if q.Overlaps(p) {
			return true
		}
	}
	return false
}

// checkBlock applies the decisions store's rules, plus the CDN list, to a
// normalised prefix. allowlist is the operator's own.
func checkBlock(p netip.Prefix, allowlist []netip.Prefix) error {
	if p.Bits() == 0 {
		return fmt.Errorf("%w: %s", ErrTooBroad, p)
	}
	min := MinBlockBits4
	if p.Addr().Is6() {
		min = MinBlockBits6
	}
	if p.Bits() < min {
		return fmt.Errorf("%w: %s is wider than /%d", ErrTooBroad, p, min)
	}
	if overlaps(protectedRanges, p) || overlaps(cdnRanges, p) || overlaps(allowlist, p) {
		return fmt.Errorf("%w: %s", ErrUnsafeBlock, p)
	}
	return nil
}
