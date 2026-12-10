package response

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unicode"
)

// This file re-declares the decision record of detection-engine
// (internal/decision, docs/DECISIONS.md). It is copied rather than imported for
// the reason alert.Alert is: that package is internal to another module, and
// the record on the wire, not a Go type, is the contract. Keep the field names,
// the JSON tags and the safety rules in step with it.

// Action is what a decision does to matching clients. Only block is ever
// produced here; allow decisions belong to humans.
type Action string

// Block is the only action this destination creates.
const Block Action = "block"

// Source says where a decision came from. Everything written here is the
// "local-rule" source: a rule in this deployment asked for it.
type Source string

// SourceLocalRule is the decisions store's name for "a local rule asked".
const SourceLocalRule Source = "local-rule"

// MaxReasonLen caps Reason, in bytes, as the decisions store does.
const MaxReasonLen = 256

// StoreMaxTTL is the decisions store's own ceiling. The destination's cap may
// be lower, never higher.
const StoreMaxTTL = 24 * time.Hour

// Request is what the destination hands to a Store. As in detection-engine the
// caller passes a TTL, never a time: the store stamps created_at and expires_at
// from its own clock.
type Request struct {
	Target string        `json:"prefix"`
	Action Action        `json:"action"`
	Source Source        `json:"source"`
	Reason string        `json:"reason"`
	TTL    time.Duration `json:"-"`
}

// Record is one stored decision, in the shape the decisions store keeps.
type Record struct {
	Prefix    netip.Prefix `json:"prefix"`
	Action    Action       `json:"action"`
	Source    Source       `json:"source"`
	Reason    string       `json:"reason"`
	CreatedAt time.Time    `json:"created_at"`
	ExpiresAt time.Time    `json:"expires_at"`
}

// Store is where an enforced decision goes.
//
// No production implementation exists yet. The decisions store recommends a
// JetStream KV bucket or stream the gate follows; that transport is a separate
// piece of infrastructure and a separate ticket. Until it exists, enforcement
// cannot be turned on in the shipped binary (see cmd/alert-destination), and
// MemoryStore stands in for tests and local runs.
type Store interface {
	Put(ctx context.Context, req Request) (Record, error)
}

// ErrInvalidReason mirrors the decisions store's reason check.
var ErrInvalidReason = errors.New("response: reason too long or contains control characters")

func validateReason(s string) error {
	if len(s) > MaxReasonLen {
		return ErrInvalidReason
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return ErrInvalidReason
		}
	}
	return nil
}

// MemoryStore keeps decisions in process. Not shared between replicas and lost
// on restart; it exists so enforcement can be exercised end to end.
type MemoryStore struct {
	Now func() time.Time

	mu   sync.Mutex
	recs []Record
}

// Put stamps and stores a record.
func (m *MemoryStore) Put(_ context.Context, req Request) (Record, error) {
	p, err := ParseTarget(req.Target)
	if err != nil {
		return Record{}, err
	}
	if req.TTL <= 0 || req.TTL > StoreMaxTTL {
		return Record{}, fmt.Errorf("response: ttl %s outside (0, %s]", req.TTL, StoreMaxTTL)
	}
	if err := validateReason(req.Reason); err != nil {
		return Record{}, err
	}
	now := time.Now()
	if m.Now != nil {
		now = m.Now()
	}
	rec := Record{Prefix: p, Action: req.Action, Source: req.Source, Reason: req.Reason,
		CreatedAt: now, ExpiresAt: now.Add(req.TTL)}
	m.mu.Lock()
	m.recs = append(m.recs, rec)
	m.mu.Unlock()
	return rec, nil
}

// Records returns a copy of everything stored.
func (m *MemoryStore) Records() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Record(nil), m.recs...)
}
