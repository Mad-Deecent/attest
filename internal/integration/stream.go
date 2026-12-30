package integration

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mad-deecent/attest/internal/perception"
)

// StreamState describes the lifecycle state of a supervised StreamWatcher.
type StreamState string

const (
	StreamStopped      StreamState = "stopped"
	StreamConnecting   StreamState = "connecting"
	StreamConnected    StreamState = "connected"
	StreamReconnecting StreamState = "reconnecting"
	StreamError        StreamState = "error"
)

// StreamEvent is a normalized real-time event emitted by a StreamWatcher.
// Anonymous kinds (person, motion, entry, ring) never carry identity labels or
// elevate assurance above floor.
type StreamEvent struct {
	EventID     string
	DeviceID    string
	Kind        string // face | person | motion | entry | ring
	SourceLabel string
	RawScore    float64
	ObservedAt  time.Time
}

// StreamStatus is the transient, non-persisted live stream telemetry returned
// on integrationView in the console.
type StreamStatus struct {
	Supported      bool        `json:"supported"`
	State          StreamState `json:"state"`
	ConnectedAt    *time.Time  `json:"connectedAt,omitempty"`
	LastEventAt    *time.Time  `json:"lastEventAt,omitempty"`
	LastError      string      `json:"lastError,omitempty"`
	EventsReceived int64       `json:"eventsReceived"`
	ShadowEvents   int64       `json:"shadowEvents"`
	ActiveEvents   int64       `json:"activeEvents"`
	ReconnectCount int64       `json:"reconnectCount"`
}

// StreamCallbacks receives lifecycle notifications and normalized events from
// a StreamWatcher. Callbacks must return quickly without blocking the read loop.
type StreamCallbacks struct {
	OnConnected func(at time.Time)
	OnEvent     func(ev StreamEvent)
}

// StreamWatcher is an optional Connector capability for live event streams
// (e.g., UniFi Protect WebSocket /subscribe/events, Frigate MQTT).
type StreamWatcher interface {
	Watch(ctx context.Context, cfg ConnectionConfig, cb StreamCallbacks) error
}

// IsGenericFaceLabel reports whether label is a category token rather than a
// personal identity name (so it is never surfaced as a SourceAlias).
func IsGenericFaceLabel(label string) bool {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "", "known", "unknown", "face", "person", "motion", "entry", "ring",
		"true", "false", "smart_detect", "smartdetect", "face_recognized",
		"face_known", "face_unknown", "unrecognized", "none", "null":
		return true
	}
	return false
}

// BuildStreamParsedEvent converts a normalized StreamEvent into a ParsedEvent
// ready for Shadow Mode logging or Fusion observation.
//
// Modality safety invariants:
//   - Only Kind == "face" produces Modality: "face" and resolves SourceAliases.
//   - Anonymous kinds (person, motion, entry, ring) always carry empty
//     Candidates and never forge face identity anchors.
func BuildStreamParsedEvent(ig Integration, ev StreamEvent, now time.Time) (ParsedEvent, bool) {
	kind := strings.ToLower(strings.TrimSpace(ev.Kind))
	deviceID := strings.TrimSpace(ev.DeviceID)
	if deviceID == "" {
		return ParsedEvent{}, false
	}
	eventID := strings.TrimSpace(ev.EventID)
	if eventID == "" {
		eventID = fmt.Sprintf("%d", now.UnixNano())
	}
	observedAt := ev.ObservedAt
	if observedAt.IsZero() {
		observedAt = now
	}
	zone := ig.DeviceZone(deviceID)
	prefix := strings.TrimSpace(ig.Kind)
	if prefix == "" {
		prefix = ig.ID
	}
	subjKey := fmt.Sprintf("%s/%s/%s", prefix, deviceID, eventID)

	switch kind {
	case "face":
		label := strings.TrimSpace(ev.SourceLabel)
		if IsGenericFaceLabel(label) {
			label = ""
		}
		if label != "" {
			score := ev.RawScore
			if score == 0 {
				score = 0.88
			}
			pe := buildFaceEvent(ig, deviceID, label, score, "protect-face-v1", subjKey, observedAt)
			pe.Zone = zone
			pe.Evidence.Subject.Zone = zone
			pe.EventKind = "face"
			pe.Modality = "face"
			return pe, true
		}
		calID := ig.Calibration
		if calID == "" {
			calID = "protect-face-v1"
		}
		return ParsedEvent{
			Evidence: perception.Evidence{
				Subject:     perception.SubjectRef{Key: subjKey, Zone: zone},
				Modality:    "face",
				Source:      ig.ID,
				ObservedAt:  observedAt,
				ExpiresAt:   observedAt.Add(defaultWebhookTTL),
				Candidates:  []perception.Candidate{},
				Calibration: calID,
			},
			CameraID:  deviceID,
			Zone:      zone,
			EventKind: "face",
			Modality:  "face",
		}, true

	case "person", "motion", "entry", "ring":
		return ParsedEvent{
			Evidence: perception.Evidence{
				Subject:     perception.SubjectRef{Key: subjKey, Zone: zone},
				Modality:    kind,
				Source:      ig.ID,
				ObservedAt:  observedAt,
				ExpiresAt:   observedAt.Add(defaultWebhookTTL),
				Candidates:  []perception.Candidate{},
				Calibration: "anonymous-v1",
			},
			CameraID:  deviceID,
			Zone:      zone,
			EventKind: kind,
			Modality:  kind,
		}, true

	default:
		return ParsedEvent{}, false
	}
}
