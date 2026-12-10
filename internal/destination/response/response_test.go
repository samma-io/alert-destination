package response

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/samma-io/alert-destination/internal/alert"
	"github.com/samma-io/alert-destination/internal/destination"
)

var _ destination.Destination = (*Client)(nil)

func tagged(tag, ip string) alert.Alert {
	return alert.Alert{
		ID:    "a1",
		Rule:  alert.Rule{RuleID: "r1", Level: "high", Tags: []string{"attack.t1110", tag}},
		Event: map[string]any{"source": map[string]any{"ip": ip}},
	}
}

func newClient(enforce bool, store Store) *Client {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	return &Client{
		Config: Config{Enforce: enforce}, Store: store,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return t0 },
	}
}

func TestDryRunIsTheDefaultAndWritesNothing(t *testing.T) {
	store := &MemoryStore{}
	c := newClient(false, store)
	ref, err := c.Deliver(context.Background(), tagged("samma.response.block: 1h", "8.8.4.4"), AutoTarget)
	if err != nil {
		t.Fatal(err)
	}
	if ref["response"] != OutcomeDryRun || ref["mode"] != "dry-run" || ref["prefix"] != "8.8.4.4/32" || ref["ttl"] != "1h0m0s" {
		t.Errorf("ref = %v", ref)
	}
	if n := len(store.Records()); n != 0 {
		t.Errorf("dry-run wrote %d records", n)
	}
}

func TestZeroValueConfigDoesNotEnforce(t *testing.T) {
	var cfg Config
	if cfg.Enforce {
		t.Fatal("zero Config enforces")
	}
}

func TestEnforceWritesBlockWithTTL(t *testing.T) {
	store := &MemoryStore{Now: func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }}
	c := newClient(true, store)
	ref, err := c.Deliver(context.Background(), tagged("samma.response.block:30m", "8.8.4.4"), AutoTarget)
	if err != nil {
		t.Fatal(err)
	}
	if ref["response"] != OutcomeEnforced {
		t.Fatalf("ref = %v", ref)
	}
	recs := store.Records()
	if len(recs) != 1 {
		t.Fatalf("records = %d", len(recs))
	}
	r := recs[0]
	if r.Action != Block || r.Source != SourceLocalRule || r.Prefix != netip.MustParsePrefix("8.8.4.4/32") {
		t.Errorf("record = %+v", r)
	}
	if got := r.ExpiresAt.Sub(r.CreatedAt); got != 30*time.Minute {
		t.Errorf("ttl = %s", got)
	}
}

func TestNoTagIsANoOp(t *testing.T) {
	store := &MemoryStore{}
	c := newClient(true, store)
	a := tagged("attack.t1059", "8.8.4.4")
	ref, err := c.Deliver(context.Background(), a, AutoTarget)
	if err != nil || ref["response"] != OutcomeNone || len(store.Records()) != 0 {
		t.Errorf("ref=%v err=%v", ref, err)
	}
	// A look-alike tag must not match.
	a = tagged("samma.response.blockall: 1h", "8.8.4.4")
	if ref, _ := c.Deliver(context.Background(), a, AutoTarget); ref["response"] != OutcomeNone {
		t.Errorf("look-alike matched: %v", ref)
	}
}

func TestNeverDecidesOnProtectedAddresses(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}
	for _, ip := range []string{
		"10.1.2.3", "192.168.0.9", "172.16.5.5", "127.0.0.1", "::1", "169.254.1.1", "100.64.0.1",
		"fd00::1", "fe80::1", "0.0.0.0", "224.0.0.1", "203.0.113.7", "::ffff:10.0.0.1",
		"104.16.0.1", "172.67.1.1", "2606:4700::1", // Cloudflare edge
		"8.8.8.8", // operator allowlist
	} {
		for _, enforce := range []bool{false, true} {
			store := &MemoryStore{}
			c := newClient(enforce, store)
			c.Config.Allowlist = allow
			ref, err := c.Deliver(context.Background(), tagged("samma.response.block: 1h", ip), AutoTarget)
			if err != nil {
				t.Fatalf("%s: %v", ip, err)
			}
			if ref["response"] != OutcomeRefused || ref["reason"] != "unsafe_target" {
				t.Errorf("%s enforce=%v: ref = %v", ip, enforce, ref)
			}
			if len(store.Records()) != 0 {
				t.Errorf("%s: a decision was written", ip)
			}
		}
	}
}

func TestMissingOrGarbageAddressIsRefused(t *testing.T) {
	c := newClient(true, &MemoryStore{})
	for name, ev := range map[string]map[string]any{
		"empty":   {},
		"garbage": {"source": map[string]any{"ip": "not-an-ip"}},
		"number":  {"source": map[string]any{"ip": 42}},
		"cidr":    {"source": map[string]any{"ip": "8.8.0.0/16"}},
	} {
		a := tagged("samma.response.block: 1h", "")
		a.Event = ev
		ref, err := c.Deliver(context.Background(), a, AutoTarget)
		if err != nil || ref["response"] != OutcomeRefused || ref["reason"] != "no_address" {
			t.Errorf("%s: ref=%v err=%v", name, ref, err)
		}
	}
	a := tagged("samma.response.block: 1h", "8.8.4.4")
	a.Truncated, a.Event = true, nil
	if ref, _ := c.Deliver(context.Background(), a, AutoTarget); ref["reason"] != "no_event" {
		t.Errorf("truncated: %v", ref)
	}
}

func TestTTLIsCappedAndBadTTLRefused(t *testing.T) {
	store := &MemoryStore{}
	c := newClient(true, store)
	c.Config.MaxTTL = 2 * time.Hour
	ref, _ := c.Deliver(context.Background(), tagged("samma.response.block: 7d", "8.8.4.4"), AutoTarget)
	if ref["response"] != OutcomeEnforced || ref["ttl"] != "2h0m0s" || ref["ttl_clamped"] != "true" {
		t.Errorf("ref = %v", ref)
	}
	c.Config.MaxTTL = 100 * time.Hour // never above the store's ceiling
	if got := c.maxTTL(); got != StoreMaxTTL {
		t.Errorf("maxTTL = %s", got)
	}
	for _, bad := range []string{"", "forever", "-1h", "0s", "1x", "1.5d", "d"} {
		ref, err := c.Deliver(context.Background(), tagged("samma.response.block: "+bad, "8.8.4.4"), AutoTarget)
		if err != nil || ref["reason"] != "bad_ttl" {
			t.Errorf("%q: ref=%v err=%v", bad, ref, err)
		}
	}
}

func TestRateLimitAndDuplicates(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	c := newClient(false, nil)
	c.Config.MaxPerMinute = 2
	c.Now = func() time.Time { return now }
	deliver := func(ip string) destination.Ref {
		ref, err := c.Deliver(context.Background(), tagged("samma.response.block: 1h", ip), AutoTarget)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	if deliver("8.8.4.1")["response"] != OutcomeDryRun || deliver("8.8.4.2")["response"] != OutcomeDryRun {
		t.Fatal("first two should pass")
	}
	if ref := deliver("8.8.4.2"); ref["response"] != OutcomeDup {
		t.Errorf("repeat = %v", ref)
	}
	if ref := deliver("8.8.4.3"); ref["response"] != OutcomeRefused || ref["reason"] != "rate_limited" {
		t.Errorf("third = %v", ref)
	}
	now = now.Add(61 * time.Second)
	if ref := deliver("8.8.4.3"); ref["response"] != OutcomeDryRun {
		t.Errorf("after the window = %v", ref)
	}
}

type failStore struct{ n int }

func (f *failStore) Put(context.Context, Request) (Record, error) {
	f.n++
	return Record{}, errors.New("store down")
}

func TestStoreFailureIsTransientAndRetryable(t *testing.T) {
	st := &failStore{}
	c := newClient(true, st)
	a := tagged("samma.response.block: 1h", "8.8.4.4")
	for i := 0; i < 2; i++ {
		_, err := c.Deliver(context.Background(), a, AutoTarget)
		if err == nil || destination.IsPermanent(err) {
			t.Fatalf("try %d: err = %v", i, err)
		}
	}
	if st.n != 2 {
		t.Errorf("store calls = %d; a failed write must not read as a duplicate", st.n)
	}
}

func TestEnforceWithoutStoreIsPermanent(t *testing.T) {
	c := newClient(true, nil)
	_, err := c.Deliver(context.Background(), tagged("samma.response.block: 1h", "8.8.4.4"), AutoTarget)
	if err == nil || !destination.IsPermanent(err) {
		t.Errorf("err = %v", err)
	}
}

func TestAddressExtraction(t *testing.T) {
	cases := []struct {
		name   string
		event  map[string]any
		target string
		want   string
	}{
		{"nested", map[string]any{"client": map[string]any{"ip": "8.8.4.4"}}, "auto", "8.8.4.4"},
		{"flat dotted key", map[string]any{"source.ip": "8.8.4.4"}, "auto", "8.8.4.4"},
		{"with port", map[string]any{"ClientAddr": "8.8.4.4:5123"}, "auto", "8.8.4.4"},
		{"ipv6 with port", map[string]any{"ClientAddr": "[2a00:1450::1]:443"}, "auto", "2a00:1450::1"},
		{"mapped", map[string]any{"src_ip": "::ffff:8.8.4.4"}, "auto", "8.8.4.4"},
		{"named field", map[string]any{"attacker": map[string]any{"addr": "8.8.4.4"}, "source": map[string]any{"ip": "1.1.1.1"}}, "attacker.addr", "8.8.4.4"},
	}
	for _, tc := range cases {
		got, ok := extractAddr(tc.event, tc.target)
		if !ok || got.String() != tc.want {
			t.Errorf("%s: got %v %v, want %s", tc.name, got, ok, tc.want)
		}
	}
}

func TestParseTTL(t *testing.T) {
	for in, want := range map[string]time.Duration{"90s": 90 * time.Second, "1h": time.Hour, "2d": 48 * time.Hour, "1h30m": 90 * time.Minute} {
		if got, err := ParseTTL(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
}

func TestMemoryStoreStampsAndBoundsTTL(t *testing.T) {
	m := &MemoryStore{}
	rec, _ := m.Put(context.Background(), Request{Target: "8.8.4.4", Action: Block, Source: SourceLocalRule, Reason: "x", TTL: time.Hour})
	if rec.Prefix.String() != "8.8.4.4/32" {
		t.Errorf("prefix = %s", rec.Prefix)
	}
	if _, err := m.Put(context.Background(), Request{Target: "8.8.4.4", Action: Block, Source: SourceLocalRule, TTL: 48 * time.Hour}); err == nil {
		t.Error("store accepted a ttl above the ceiling")
	}
}
