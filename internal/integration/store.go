package integration

import (
	"sort"
	"sync"
	"time"
)

// ReplayCache deduplicates verified webhook deliveries within the allowed
// signature skew window so captured requests cannot be replayed with fresh
// observation/expiry timestamps.
type ReplayCache struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

func NewReplayCache(ttl time.Duration) *ReplayCache {
	if ttl <= 0 {
		ttl = maxSignatureSkew
	}
	return &ReplayCache{ttl: ttl, seen: map[string]time.Time{}}
}

// Record returns true if key is still retained (duplicate delivery), or records
// key for r.ttl and returns false.
func (r *ReplayCache) Record(key string, now time.Time) bool {
	return r.RecordUntil(key, now.Add(r.ttl), now)
}

// RecordUntil retains key through expiresAt inclusive (matching VerifyHMAC's
// inclusive skew boundary so future-dated deliveries cannot be replayed after
// early eviction).
func (r *ReplayCache) RecordUntil(key string, expiresAt, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, exp := range r.seen {
		if now.After(exp) {
			delete(r.seen, k)
		}
	}
	if exp, ok := r.seen[key]; ok && !now.After(exp) {
		return true
	}
	r.seen[key] = expiresAt
	return false
}

// ShadowLog is a bounded in-memory ring buffer of events received by
// integrations in ModeShadow so operators can audit alignment and calibration
// drift before promoting an integration to ModeActive.
type ShadowLog struct {
	mu      sync.RWMutex
	limit   int
	records []ShadowRecord
}

func NewShadowLog(limit int) *ShadowLog {
	if limit <= 0 {
		limit = 200
	}
	return &ShadowLog{limit: limit}
}

func (s *ShadowLog) Record(rec ShadowRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.records) >= s.limit {
		copy(s.records, s.records[1:])
		s.records[len(s.records)-1] = rec
	} else {
		s.records = append(s.records, rec)
	}
}

func (s *ShadowLog) List(integrationID string) []ShadowRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ShadowRecord, 0, len(s.records))
	for i := len(s.records) - 1; i >= 0; i-- {
		if integrationID == "" || s.records[i].IntegrationID == integrationID {
			out = append(out, s.records[i])
		}
	}
	return out
}

// ComputeCoverage calculates per-zone modality reachability from ACTIVE
// integrations only. Shadow-mode integrations never elevate a zone's max band.
func ComputeCoverage(integrations []Integration) []ZoneCoverage {
	type acc struct {
		face  map[string]bool
		voice map[string]bool
	}
	byZone := map[string]*acc{}
	ensure := func(zone string) *acc {
		if zone == "" {
			zone = "unassigned"
		}
		if byZone[zone] == nil {
			byZone[zone] = &acc{face: map[string]bool{}, voice: map[string]bool{}}
		}
		return byZone[zone]
	}
	for _, ig := range integrations {
		if ig.Mode != ModeActive {
			continue
		}
		for _, cam := range ig.Cameras {
			a := ensure(cam.Zone)
			if cam.FaceRec {
				a.face[cam.ID] = true
			}
			if cam.VoiceBolton {
				a.voice[cam.ID] = true
			}
		}
	}
	zones := make([]string, 0, len(byZone))
	for z := range byZone {
		zones = append(zones, z)
	}
	sort.Strings(zones)

	out := make([]ZoneCoverage, 0, len(zones))
	for _, z := range zones {
		a := byZone[z]
		fs := sortedKeys(a.face)
		vs := sortedKeys(a.voice)
		hasF, hasV := len(fs) > 0, len(vs) > 0
		maxBand := "floor"
		switch {
		case hasF && hasV:
			maxBand = "corroborated"
		case hasF || hasV:
			maxBand = "confident"
		}
		out = append(out, ZoneCoverage{
			Zone:         z,
			FaceSources:  fs,
			VoiceSources: vs,
			MaxBand:      maxBand,
			HasAnchor:    hasF,
		})
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
