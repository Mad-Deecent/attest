// Package identity is the stable core: who a person is, never how they are
// recognized. It holds no biometric material and depends on nothing.
package identity

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	// StatusKnown marks a recognized person (IdP-linked or passwordless local profile).
	StatusKnown = "known"
	// StatusUnrecognized marks a durable identity minted for an unrecognized sighting.
	StatusUnrecognized = "unrecognized"
)

// Identity is a person attest may perceive. ID is the only durable join;
// DisplayName is presentation.
type Identity struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	// Status is "known" (default when empty) or "unrecognized".
	Status string `json:"status,omitempty"`
	// Provider links the identity to an account at an identity provider.
	// Optional: passwordless local profiles and unrecognized identities leave it nil.
	Provider *Provider `json:"provider,omitempty"`
	// Optional non-auth profile metadata.
	Email        string `json:"email,omitempty"`
	Phone        string `json:"phone,omitempty"`
	Relationship string `json:"relationship,omitempty"`
	Notes        string `json:"notes,omitempty"`
	// Sighting metadata updated by producers (never raw media or embeddings).
	FirstSeenAt   *time.Time `json:"firstSeenAt,omitempty"`
	LastSeenAt    *time.Time `json:"lastSeenAt,omitempty"`
	LastZone      string     `json:"lastZone,omitempty"`
	SightingCount int        `json:"sightingCount,omitempty"`
	SnapshotRef   string     `json:"snapshotRef,omitempty"`
	SnapshotCount int        `json:"snapshotCount,omitempty"`
	// VoiceEnrolledAt is when a voice producer last enrolled this identity.
	// The recording itself never reaches attest.
	VoiceEnrolledAt *time.Time `json:"voiceEnrolledAt,omitempty"`
	// FaceEnrolledAt is when a face producer last enrolled this identity.
	// The image itself never reaches attest.
	FaceEnrolledAt *time.Time `json:"faceEnrolledAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

// IsUnrecognized reports whether this identity awaits triage/promotion.
func (id Identity) IsUnrecognized() bool {
	return id.Status == StatusUnrecognized
}

// ProfileInput carries optional non-auth profile fields for local profiles,
// promotions, and metadata updates.
type ProfileInput struct {
	DisplayName  string
	Email        string
	Phone        string
	Relationship string
	Notes        string
}

// Provider names an account at an identity provider. It is a link, never a key.
type Provider struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// NewID returns a random (version 4) UUID.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// Registry is the in-memory identity store.
type Registry struct {
	mu  sync.RWMutex
	ids map[string]Identity
}

func NewRegistry() *Registry { return &Registry{ids: map[string]Identity{}} }

// Put creates or renames an identity.
func (r *Registry) Put(id, displayName string, now time.Time) (Identity, error) {
	if id == "" {
		return Identity{}, errors.New("identity id is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ident, ok := r.ids[id]
	if !ok {
		ident = Identity{ID: id, CreatedAt: now}
	}
	ident.DisplayName = displayName
	ident.UpdatedAt = now
	r.ids[id] = ident
	return ident, nil
}

// Link returns the identity linked to a provider account, creating one with a
// fresh id on first sight. The display name follows the provider.
func (r *Registry) Link(p Provider, displayName string, now time.Time) (Identity, error) {
	if p.Issuer == "" || p.Subject == "" {
		return Identity{}, errors.New("provider issuer and subject are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Linear: a site enrolls people, not a population.
	for id, ident := range r.ids {
		if ident.Provider != nil && *ident.Provider == p {
			ident.DisplayName = displayName
			ident.UpdatedAt = now
			r.ids[id] = ident
			return ident, nil
		}
	}
	ident := Identity{ID: NewID(), DisplayName: displayName, Provider: &p, CreatedAt: now, UpdatedAt: now}
	r.ids[ident.ID] = ident
	return ident, nil
}

// MarkVoiceEnrolled records that a voice producer enrolled the identity.
func (r *Registry) MarkVoiceEnrolled(id string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ident, ok := r.ids[id]
	if !ok {
		return false
	}
	ident.VoiceEnrolledAt = &now
	ident.UpdatedAt = now
	r.ids[id] = ident
	return true
}

// SetVoiceEnrolledAt replaces when the identity's voice was enrolled; nil
// says it has no voice on record. It returns the value it replaced, so a
// change that cannot be saved can be put back.
func (r *Registry) SetVoiceEnrolledAt(id string, at *time.Time, now time.Time) (prev *time.Time, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ident, ok := r.ids[id]
	if !ok {
		return nil, false
	}
	prev = ident.VoiceEnrolledAt
	ident.VoiceEnrolledAt = at
	ident.UpdatedAt = now
	r.ids[id] = ident
	return prev, true
}

// MarkFaceEnrolled records that a face producer enrolled the identity.
func (r *Registry) MarkFaceEnrolled(id string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ident, ok := r.ids[id]
	if !ok {
		return false
	}
	ident.FaceEnrolledAt = &now
	ident.UpdatedAt = now
	r.ids[id] = ident
	return true
}

// SetFaceEnrolledAt replaces when the identity's face was enrolled; nil says
// it has no face on record. Returns the previous value so failed saves revert.
func (r *Registry) SetFaceEnrolledAt(id string, at *time.Time, now time.Time) (prev *time.Time, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ident, ok := r.ids[id]
	if !ok {
		return nil, false
	}
	prev = ident.FaceEnrolledAt
	ident.FaceEnrolledAt = at
	ident.UpdatedAt = now
	r.ids[id] = ident
	return prev, true
}

// CreateUnrecognized mints a durable unrecognized identity for a unique sighting.
func (r *Registry) CreateUnrecognized(displayName, zone, snapshotRef string, snapshotCount int, now time.Time) Identity {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := now
	last := now
	ident := Identity{
		ID:            NewID(),
		DisplayName:   displayName,
		Status:        StatusUnrecognized,
		FirstSeenAt:   &first,
		LastSeenAt:    &last,
		LastZone:      zone,
		SightingCount: 1,
		SnapshotRef:   snapshotRef,
		SnapshotCount: snapshotCount,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if snapshotRef != "" {
		at := now
		ident.FaceEnrolledAt = &at
	}
	r.ids[ident.ID] = ident
	return ident
}

// CreateProfile creates a passwordless, email-optional local identity.
func (r *Registry) CreateProfile(in ProfileInput, now time.Time) (Identity, error) {
	if in.DisplayName == "" {
		return Identity{}, errors.New("displayName is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ident := Identity{
		ID:           NewID(),
		DisplayName:  in.DisplayName,
		Status:       StatusKnown,
		Email:        in.Email,
		Phone:        in.Phone,
		Relationship: in.Relationship,
		Notes:        in.Notes,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	r.ids[ident.ID] = ident
	return ident, nil
}

// UpdateProfile updates optional profile fields (and display name when set).
// When promote is true, Status becomes "known".
func (r *Registry) UpdateProfile(id string, in ProfileInput, promote bool, now time.Time) (Identity, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ident, ok := r.ids[id]
	if !ok {
		return Identity{}, errors.New("no such identity")
	}
	// Only promote unrecognized, non-IdP-linked identities.
	if promote && (!ident.IsUnrecognized() || ident.Provider != nil) {
		return Identity{}, errors.New("only unrecognized local identities can be promoted")
	}
	if in.DisplayName != "" {
		ident.DisplayName = in.DisplayName
	}
	ident.Email = in.Email
	ident.Phone = in.Phone
	ident.Relationship = in.Relationship
	ident.Notes = in.Notes
	if promote {
		ident.Status = StatusKnown
	}
	ident.UpdatedAt = now
	r.ids[id] = ident
	return ident, nil
}

// RecordSighting updates an identity's sighting metadata without touching its
// profile, status, or roles. When attachOnly is true, it attaches reference
// crop metadata without incrementing SightingCount (used right after creating
// a new unrecognized identity for the same detection).
func (r *Registry) RecordSighting(id, zone, snapshotRef string, snapshotCount int, attachOnly bool, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ident, ok := r.ids[id]
	if !ok {
		return false
	}
	if ident.FirstSeenAt == nil || now.Before(*ident.FirstSeenAt) {
		first := now
		ident.FirstSeenAt = &first
	}
	if ident.LastSeenAt == nil || !now.Before(*ident.LastSeenAt) {
		last := now
		ident.LastSeenAt = &last
		if zone != "" {
			ident.LastZone = zone
		}
	}
	if !attachOnly {
		ident.SightingCount++
	} else if ident.SightingCount == 0 {
		ident.SightingCount = 1
	}
	if snapshotRef != "" {
		ident.SnapshotRef = snapshotRef
		at := now
		if ident.FaceEnrolledAt == nil {
			ident.FaceEnrolledAt = &at
		}
	}
	if snapshotCount > 0 {
		ident.SnapshotCount = snapshotCount
	}
	ident.UpdatedAt = now
	r.ids[id] = ident
	return true
}

// MergeStats folds source's sighting and face metadata into target.
func (r *Registry) MergeStats(targetID string, source Identity, mergedRef string, mergedRefCount int, now time.Time) (Identity, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	target, ok := r.ids[targetID]
	if !ok {
		return Identity{}, false
	}
	target.SightingCount += source.SightingCount
	if source.FirstSeenAt != nil && (target.FirstSeenAt == nil || source.FirstSeenAt.Before(*target.FirstSeenAt)) {
		t := *source.FirstSeenAt
		target.FirstSeenAt = &t
	}
	if source.LastSeenAt != nil && (target.LastSeenAt == nil || source.LastSeenAt.After(*target.LastSeenAt)) {
		t := *source.LastSeenAt
		target.LastSeenAt = &t
		if source.LastZone != "" {
			target.LastZone = source.LastZone
		}
	}
	if mergedRef != "" {
		target.SnapshotRef = mergedRef
	} else if target.SnapshotRef == "" && source.SnapshotRef != "" {
		target.SnapshotRef = source.SnapshotRef
	}
	if mergedRefCount > 0 {
		target.SnapshotCount = mergedRefCount
	} else if source.SnapshotCount > target.SnapshotCount {
		target.SnapshotCount = source.SnapshotCount
	}
	if target.FaceEnrolledAt == nil {
		if source.FaceEnrolledAt != nil {
			t := *source.FaceEnrolledAt
			target.FaceEnrolledAt = &t
		} else if mergedRef != "" {
			t := now
			target.FaceEnrolledAt = &t
		}
	}
	target.UpdatedAt = now
	r.ids[targetID] = target
	return target, true
}

func (r *Registry) Get(id string) (Identity, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ident, ok := r.ids[id]
	return ident, ok
}

// RestoreIdentity replaces an identity record verbatim (used to roll back an
// in-memory mutation when persistence fails).
func (r *Registry) RestoreIdentity(ident Identity) {
	if ident.ID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids[ident.ID] = ident
}

// Restore replaces the registry's contents, e.g. from a saved snapshot.
func (r *Registry) Restore(ids []Identity) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = make(map[string]Identity, len(ids))
	for _, ident := range ids {
		r.ids[ident.ID] = ident
	}
}

func (r *Registry) Delete(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.ids[id]
	delete(r.ids, id)
	return ok
}

func (r *Registry) Has(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.ids[id]
	return ok
}

func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.ids)
}

func (r *Registry) List() []Identity {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Identity, 0, len(r.ids))
	for _, ident := range r.ids {
		out = append(out, ident)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
