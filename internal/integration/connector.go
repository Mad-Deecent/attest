package integration

import (
	"context"
	"strings"
	"sync"
	"time"
)

// DeviceCategory groups discovered hardware consistently across vendors.
type DeviceCategory string

const (
	CategoryCamera       DeviceCategory = "camera"
	CategoryMotionSensor DeviceCategory = "motion_sensor"
	CategoryEntrySensor  DeviceCategory = "entry_sensor"
	CategoryOther        DeviceCategory = "other"
)

// DeviceCapabilities describes what signals a device can provide. Keeping
// motion/contact separate from faceRec prevents anonymous sensors from being
// confused with line-of-sight Modality Anchors.
type DeviceCapabilities struct {
	FaceRec bool `json:"faceRec,omitempty"`
	HasMic  bool `json:"hasMic,omitempty"`
	Motion  bool `json:"motion,omitempty"`
	Contact bool `json:"contact,omitempty"`
}

// Device is a normalized camera or sensor returned by a Connector and stored
// on Integration.Devices once selected by an operator.
type Device struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Category     DeviceCategory     `json:"category"`
	Model        string             `json:"model,omitempty"`
	State        string             `json:"state,omitempty"` // online | offline
	Zone         string             `json:"zone"`
	Capabilities DeviceCapabilities `json:"capabilities"`
	VoiceBolton  bool               `json:"voiceBolton,omitempty"`
	AudioStream  string             `json:"audioStream,omitempty"`
	// SyncStatus is populated transiently by probe/discover responses:
	// "synced", "ignored", or "new".
	SyncStatus string `json:"syncStatus,omitempty"`
}

// ConnectionConfig carries decrypted parameters passed to a Connector.
// APIKey must never be serialized or logged.
type ConnectionConfig struct {
	Host               string
	APIKey             string
	AllowSelfSignedTLS bool
}

// ProbeResult summarizes a successful controller connection check.
type ProbeResult struct {
	Controller   string         `json:"controller"`
	Version      string         `json:"version,omitempty"`
	DeviceCounts map[string]int `json:"deviceCounts,omitempty"`
}

// DiscoverySnapshot holds normalized devices returned by one Connector.Discover call.
type DiscoverySnapshot struct {
	ProbedAt time.Time   `json:"probedAt"`
	Probe    ProbeResult `json:"probe"`
	Devices  []Device    `json:"devices"`
}

// Connector is the narrow vendor abstraction. Third-party wire logic lives in
// subpackages (e.g. internal/integration/protect) so API churn never leaks into
// server routes, storage, or the console UI.
type Connector interface {
	Kind() string
	Test(ctx context.Context, cfg ConnectionConfig) (ProbeResult, error)
	Discover(ctx context.Context, cfg ConnectionConfig) (DiscoverySnapshot, error)
}

// ConnectorRegistry maps integration kinds to their Connector implementations.
type ConnectorRegistry struct {
	mu          sync.RWMutex
	byKind      map[string]Connector
	defaultKind map[string]bool
}

func NewConnectorRegistry() *ConnectorRegistry {
	return &ConnectorRegistry{
		byKind:      map[string]Connector{},
		defaultKind: map[string]bool{},
	}
}

func (r *ConnectorRegistry) Register(c Connector) {
	if r == nil || c == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byKind[c.Kind()] = c
}

func (r *ConnectorRegistry) Get(kind string) (Connector, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byKind[kind]
	return c, ok
}

// SuggestZone converts a vendor device name (e.g. "Living Room", "Doors - Front")
// into a clean kebab-case zone slug, falling back to "unassigned".
func SuggestZone(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case !prevDash && b.Len() > 0:
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "unassigned"
	}
	return out
}

// DiscoveryStatus is the transient, non-persisted auto-discovery state surfaced
// in the console for one integration.
type DiscoveryStatus struct {
	LastCheckedAt   *time.Time `json:"lastCheckedAt,omitempty"`
	LastError       string     `json:"lastError,omitempty"`
	Controller      string     `json:"controller,omitempty"`
	Version         string     `json:"version,omitempty"`
	NewDevicesCount int        `json:"newDevicesCount"`
	NewDevices      []Device   `json:"newDevices,omitempty"`
}

// AnnotateDeviceStatus tags each discovered device as "synced", "ignored", or "new"
// relative to ig's current tracked and ignored sets.
func AnnotateDeviceStatus(ig Integration, devices []Device) []Device {
	synced := make(map[string]Device, len(ig.Devices))
	for _, d := range ig.Devices {
		synced[d.ID] = d
	}
	ignored := make(map[string]bool, len(ig.IgnoredDeviceIDs))
	for _, id := range ig.IgnoredDeviceIDs {
		ignored[id] = true
	}
	out := make([]Device, len(devices))
	for i, d := range devices {
		if cur, ok := synced[d.ID]; ok {
			d.SyncStatus = "synced"
			if cur.Zone != "" {
				d.Zone = cur.Zone
			}
			d.VoiceBolton = cur.VoiceBolton
			if cur.AudioStream != "" {
				d.AudioStream = cur.AudioStream
			}
		} else if ignored[d.ID] {
			d.SyncStatus = "ignored"
		} else {
			d.SyncStatus = "new"
		}
		out[i] = d
	}
	return out
}

// DiscoveryTracker holds in-memory auto-discovery snapshots and pending new
// devices per integration. New devices are NEVER auto-activated.
type DiscoveryTracker struct {
	mu      sync.RWMutex
	byID    map[string]trackerEntry
}

type trackerEntry struct {
	lastCheckedAt *time.Time
	lastError     string
	snapshot      *DiscoverySnapshot
	pending       []Device
}

func NewDiscoveryTracker() *DiscoveryTracker {
	return &DiscoveryTracker{byID: map[string]trackerEntry{}}
}

// UpdateSnapshot records a successful discovery run and diffs against ig.
func (t *DiscoveryTracker) UpdateSnapshot(ig Integration, snap DiscoverySnapshot) DiscoveryStatus {
	annotated := AnnotateDeviceStatus(ig, snap.Devices)
	pending := filterNew(annotated)
	ts := snap.ProbedAt
	snapCopy := snap
	snapCopy.Devices = annotated

	t.mu.Lock()
	t.byID[ig.ID] = trackerEntry{
		lastCheckedAt: &ts,
		lastError:     "",
		snapshot:      &snapCopy,
		pending:       pending,
	}
	t.mu.Unlock()
	return DiscoveryStatus{
		LastCheckedAt:   &ts,
		Controller:      snap.Probe.Controller,
		Version:         snap.Probe.Version,
		NewDevicesCount: len(pending),
		NewDevices:      pending,
	}
}

// RecordError stores the last background discovery error without discarding the
// previous snapshot timestamp.
func (t *DiscoveryTracker) RecordError(integrationID string, at time.Time, errMsg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.byID[integrationID]
	ts := at
	cur.lastCheckedAt = &ts
	cur.lastError = errMsg
	t.byID[integrationID] = cur
}

// Reconcile re-diffs the cached snapshot after the operator updates synced or
// ignored devices so acknowledged devices immediately clear their NEW badge.
func (t *DiscoveryTracker) Reconcile(ig Integration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur, ok := t.byID[ig.ID]
	if !ok || cur.snapshot == nil {
		return
	}
	annotated := AnnotateDeviceStatus(ig, cur.snapshot.Devices)
	cur.snapshot.Devices = annotated
	cur.pending = filterNew(annotated)
	t.byID[ig.ID] = cur
}

// Delete removes cached state for a deleted integration.
func (t *DiscoveryTracker) Delete(integrationID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.byID, integrationID)
}

// Status returns the current DiscoveryStatus for integrationID.
func (t *DiscoveryTracker) Status(integrationID string) *DiscoveryStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	cur, ok := t.byID[integrationID]
	if !ok {
		return nil
	}
	st := &DiscoveryStatus{
		LastCheckedAt:   cur.lastCheckedAt,
		LastError:       cur.lastError,
		NewDevicesCount: len(cur.pending),
	}
	if cur.snapshot != nil {
		st.Controller = cur.snapshot.Probe.Controller
		st.Version = cur.snapshot.Probe.Version
	}
	if len(cur.pending) > 0 {
		st.NewDevices = append([]Device(nil), cur.pending...)
	}
	return st
}

func filterNew(devices []Device) []Device {
	var out []Device
	for _, d := range devices {
		if d.SyncStatus == "new" {
			out = append(out, d)
		}
	}
	return out
}
