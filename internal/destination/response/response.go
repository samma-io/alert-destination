// Package response is the active-response destination: an alert whose rule
// carries the tag
//
//	samma.response.block: <ttl>
//
// produces a block decision for the offending address, with that TTL.
//
// It is DRY-RUN BY DEFAULT. In dry-run it extracts the address, applies every
// safety rule and the rate limit, logs the decision it would have made and
// reports it in the Ref and a metric, and writes nothing. Enforcement is an
// explicit switch (Config.Enforce, ALERTDEST_RESPONSE_ENFORCE) and needs a
// Store; no production Store exists yet (see Store).
//
// A refusal is never an error. An alert that asks to block 10.0.0.1 has been
// handled correctly by not blocking it, and returning an error would walk the
// alert to the DLQ and re-page everyone for a decision that will never change.
package response

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/samma-io/alert-destination/internal/alert"
	"github.com/samma-io/alert-destination/internal/destination"
)

// Name is the destination name routes use.
const Name = "response"

// TagPrefix introduces the tag. The rest is the TTL: "1h", "30m", "2d".
const TagPrefix = "samma.response.block"

// AutoTarget is the route target that means "look in the usual fields".
const AutoTarget = "auto"

// Outcomes, in Ref["response"] and the metric.
const (
	OutcomeNone     = "none"      // the rule did not ask for a block
	OutcomeDryRun   = "dry-run"   // would have blocked
	OutcomeEnforced = "enforced"  // a decision was written
	OutcomeRefused  = "refused"   // asked for, and refused by a safety rule
	OutcomeDup      = "duplicate" // already decided inside its TTL
)

// Defaults.
const (
	DefaultMaxTTL       = 24 * time.Hour
	DefaultMaxPerMinute = 30
)

// DefaultFields are the event fields searched for the address when the route
// target is "auto", in order. Dotted names descend into nested objects; a flat
// key with a dot in it is tried first.
var DefaultFields = []string{
	"source.ip", "client.ip", "src_ip", "sourceIPAddress", "client_ip",
	"remote_addr", "ClientHost", "ClientAddr", "source.address", "ip",
}

// Config is the destination's policy.
type Config struct {
	// Enforce turns decisions on. False (the zero value) is dry-run.
	Enforce bool
	// MaxTTL caps the requested TTL; a longer request is clamped to it, not
	// refused. Zero means DefaultMaxTTL. Never above StoreMaxTTL.
	MaxTTL time.Duration
	// MaxPerMinute limits new decisions, dry-run ones included so a dry-run
	// shows what enforcement would have dropped. Zero means DefaultMaxPerMinute.
	MaxPerMinute int
	// Allowlist is the operator's own never-block list, on top of the built-in
	// private, loopback and CDN ranges.
	Allowlist []netip.Prefix
}

// Client is the response destination.
type Client struct {
	Config Config
	// Store receives enforced decisions. Nil is valid in dry-run; with Enforce
	// set and no Store every tagged alert fails permanently, loudly.
	Store Store
	Log   *slog.Logger
	Now   func() time.Time

	mu     sync.Mutex
	window []time.Time
	seen   map[netip.Prefix]time.Time
}

// Name implements destination.Destination.
func (c *Client) Name() string { return Name }

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

func (c *Client) maxTTL() time.Duration {
	m := c.Config.MaxTTL
	if m <= 0 {
		m = DefaultMaxTTL
	}
	if m > StoreMaxTTL {
		m = StoreMaxTTL
	}
	return m
}

func (c *Client) perMinute() int {
	if c.Config.MaxPerMinute > 0 {
		return c.Config.MaxPerMinute
	}
	return DefaultMaxPerMinute
}

// Deliver implements destination.Destination. target is "auto" or the name of
// the event field holding the address.
func (c *Client) Deliver(ctx context.Context, a alert.Alert, target string) (destination.Ref, error) {
	ttlText, tagged := blockTag(a.Rule.Tags)
	if !tagged {
		return destination.Ref{"response": OutcomeNone}, nil
	}
	mode := "dry-run"
	if c.Config.Enforce {
		mode = "enforce"
	}
	refuse := func(reason string, args ...any) (destination.Ref, error) {
		c.log().Warn("response: refusing to block",
			append([]any{"mode", mode, "alert", a.ID, "rule", a.Rule.RuleID, "reason", reason}, args...)...)
		return destination.Ref{"response": OutcomeRefused, "mode": mode, "reason": reason}, nil
	}

	ttl, err := ParseTTL(ttlText)
	if err != nil {
		return refuse("bad_ttl", "tag_value", trunc(ttlText))
	}
	clamped := false
	if m := c.maxTTL(); ttl > m {
		ttl, clamped = m, true
	}

	if a.Truncated || a.Event == nil {
		return refuse("no_event")
	}
	addr, ok := extractAddr(a.Event, target)
	if !ok {
		return refuse("no_address")
	}
	prefix := netip.PrefixFrom(addr, addr.BitLen())
	if err := checkBlock(prefix, c.Config.Allowlist); err != nil {
		reason := "unsafe_target"
		if errors.Is(err, ErrTooBroad) {
			reason = "too_broad"
		}
		return refuse(reason, "prefix", prefix.String())
	}

	if !c.admit(prefix, ttl) {
		if c.isDuplicate(prefix) {
			return destination.Ref{"response": OutcomeDup, "mode": mode, "prefix": prefix.String()}, nil
		}
		return refuse("rate_limited", "prefix", prefix.String())
	}

	reason := fmt.Sprintf("rule %s alert %s", a.Rule.RuleID, a.ID)
	if len(reason) > MaxReasonLen {
		reason = reason[:MaxReasonLen]
	}
	ref := destination.Ref{
		"mode": mode, "action": string(Block), "prefix": prefix.String(),
		"ttl": ttl.String(), "ttl_clamped": fmt.Sprint(clamped),
	}

	if !c.Config.Enforce {
		c.log().Info("response: dry-run, would block",
			"alert", a.ID, "rule", a.Rule.RuleID, "prefix", prefix.String(), "ttl", ttl.String(), "ttl_clamped", clamped)
		ref["response"] = OutcomeDryRun
		return ref, nil
	}
	if c.Store == nil {
		return nil, destination.Permanent(fmt.Errorf("response: enforcement is on but no decision store is configured"))
	}
	rec, err := c.Store.Put(ctx, Request{
		Target: prefix.String(), Action: Block, Source: SourceLocalRule, Reason: reason, TTL: ttl,
	})
	if err != nil {
		// Transient: the store is the one thing here that can recover.
		c.forget(prefix)
		return nil, fmt.Errorf("response: writing decision for alert %s: %w", a.ID, err)
	}
	c.log().Info("response: block decision written",
		"alert", a.ID, "rule", a.Rule.RuleID, "prefix", prefix.String(), "ttl", ttl.String(),
		"expires_at", rec.ExpiresAt)
	ref["response"] = OutcomeEnforced
	ref["expires_at"] = rec.ExpiresAt.UTC().Format(time.RFC3339)
	return ref, nil
}

// admit records a new decision unless the prefix was already decided inside
// its TTL (a duplicate, free) or the per-minute budget is spent.
func (c *Client) admit(p netip.Prefix, ttl time.Duration) bool {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[netip.Prefix]time.Time{}
	}
	for k, until := range c.seen {
		if !now.Before(until) {
			delete(c.seen, k)
		}
	}
	if _, dup := c.seen[p]; dup {
		return false
	}
	cut := now.Add(-time.Minute)
	kept := c.window[:0]
	for _, t := range c.window {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	c.window = kept
	if len(c.window) >= c.perMinute() {
		return false
	}
	c.window = append(c.window, now)
	c.seen[p] = now.Add(ttl)
	return true
}

func (c *Client) isDuplicate(p netip.Prefix) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.seen[p]
	return ok
}

// forget undoes admit after a failed write, so the retry is not a "duplicate".
func (c *Client) forget(p netip.Prefix) {
	c.mu.Lock()
	delete(c.seen, p)
	c.mu.Unlock()
}

// blockTag finds the tag and returns its TTL text. Sigma tags are strings, so
// both "samma.response.block: 1h" and "samma.response.block:1h" are accepted.
// The first tag wins.
func blockTag(tags []string) (string, bool) {
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if !strings.HasPrefix(t, TagPrefix) {
			continue
		}
		rest := strings.TrimPrefix(t, TagPrefix)
		if !strings.HasPrefix(rest, ":") {
			continue
		}
		return strings.TrimSpace(strings.TrimPrefix(rest, ":")), true
	}
	return "", false
}

// ParseTTL reads "90s", "30m", "1h", "2d". A positive duration is required.
func ParseTTL(s string) (time.Duration, error) {
	if s == "" {
		return 0, fmt.Errorf("empty ttl")
	}
	var d time.Duration
	if strings.HasSuffix(s, "d") {
		var n int
		if _, err := fmt.Sscanf(strings.TrimSuffix(s, "d"), "%d", &n); err != nil || fmt.Sprint(n)+"d" != s {
			return 0, fmt.Errorf("bad ttl %q", trunc(s))
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("bad ttl %q", trunc(s))
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("ttl must be positive")
	}
	return d, nil
}

// extractAddr finds the client address in the event. A field named by the
// route is used alone; "auto" tries DefaultFields. A value may carry a port.
func extractAddr(event map[string]any, target string) (netip.Addr, bool) {
	fields := DefaultFields
	if t := strings.TrimSpace(target); t != "" && t != AutoTarget {
		fields = []string{t}
	}
	for _, f := range fields {
		v, ok := lookup(event, f)
		if !ok {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if ap, err := netip.ParseAddrPort(s); err == nil {
			return ap.Addr().WithZone("").Unmap(), true
		}
		if a, err := netip.ParseAddr(s); err == nil {
			return a.WithZone("").Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func lookup(m map[string]any, path string) (any, bool) {
	if v, ok := m[path]; ok {
		return v, true
	}
	head, rest, found := strings.Cut(path, ".")
	if !found {
		return nil, false
	}
	sub, ok := m[head].(map[string]any)
	if !ok {
		return nil, false
	}
	return lookup(sub, rest)
}
