// Package integration adapts external perception and NVR systems (such as
// UniFi Protect and Frigate NVR) into calibrated perception.Evidence while
// keeping raw media, embeddings, and vendor labels outside attest's core.
package integration

import (
	"math"
	"time"
)

const (
	KindUniFiProtect = "unifi-protect"
	KindFrigate      = "frigate"
	KindVoiceBolton  = "voice-bolton"
	KindCustom       = "custom"

	ModeShadow = "shadow"
	ModeActive = "active"
)

// Integration connects one external NVR, camera system, or perception service.
// New integrations start in ModeShadow so events are validated and observed
// without influencing live beliefs or zone coverage until promoted.
type Integration struct {
	ID                 string        `json:"id"`
	Name               string        `json:"name"`
	Kind               string        `json:"kind"` // unifi-protect | frigate | voice-bolton | custom
	Host               string        `json:"host,omitempty"`
	Protocol           string        `json:"protocol,omitempty"` // ws+webhook | mqtt+go2rtc | http-oidc | webhook | grpc
	Endpoint           string        `json:"endpoint,omitempty"`
	AllowSelfSignedTLS bool          `json:"allowSelfSignedTls,omitempty"`
	APIKeyEncrypted    string        `json:"apiKeyEncrypted,omitempty"`
	WebhookSecret      string        `json:"webhookSecret,omitempty"`
	Calibration        string        `json:"calibration,omitempty"`
	Mode               string        `json:"mode"` // shadow | active
	Modality           string        `json:"modality,omitempty"`
	EnrollURL          string        `json:"enrollUrl,omitempty"`
	ErasureHook        string        `json:"erasureHook,omitempty"`
	Devices            []Device      `json:"devices,omitempty"`
	IgnoredDeviceIDs   []string      `json:"ignoredDeviceIds,omitempty"`
	Cameras            []Camera      `json:"cameras,omitempty"`
	Aliases            []SourceAlias `json:"aliases,omitempty"`
	CreatedAt          time.Time     `json:"createdAt"`
	UpdatedAt          time.Time     `json:"updatedAt"`
}

// SyncCamerasFromDevices rebuilds ig.Cameras from CategoryCamera entries in
// ig.Devices so ComputeCoverage and webhook parsers stay aligned.
func SyncCamerasFromDevices(ig *Integration) {
	cams := make([]Camera, 0)
	for _, d := range ig.Devices {
		if d.Category != CategoryCamera {
			continue
		}
		cams = append(cams, Camera{
			ID:          d.ID,
			Name:        d.Name,
			Zone:        d.Zone,
			FaceRec:     d.Capabilities.FaceRec,
			VoiceBolton: d.VoiceBolton,
			AudioStream: d.AudioStream,
		})
	}
	ig.Cameras = cams
}

// SyncDevicesFromCameras merges legacy PUT /cameras updates back into
// ig.Devices while preserving synced non-camera sensors.
func SyncDevicesFromCameras(ig *Integration) {
	existingByID := make(map[string]Device, len(ig.Devices))
	sensors := make([]Device, 0)
	for _, d := range ig.Devices {
		if d.Category == CategoryCamera {
			existingByID[d.ID] = d
		} else {
			sensors = append(sensors, d)
		}
	}
	next := make([]Device, 0, len(ig.Cameras)+len(sensors))
	for _, c := range ig.Cameras {
		d := existingByID[c.ID]
		d.ID = c.ID
		d.Name = c.Name
		if d.Name == "" {
			d.Name = c.ID
		}
		d.Category = CategoryCamera
		d.Zone = c.Zone
		d.Capabilities.FaceRec = c.FaceRec
		if c.VoiceBolton {
			d.Capabilities.HasMic = true
		}
		d.VoiceBolton = c.VoiceBolton
		d.AudioStream = c.AudioStream
		if d.State == "" {
			d.State = "online"
		}
		next = append(next, d)
	}
	next = append(next, sensors...)
	ig.Devices = next
}

// Camera binds an external camera ID to an attest zone and optionally routes
// its RTSPS or go2rtc audio stream to attest-voice as a Voice Bolt-on.
type Camera struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Zone        string `json:"zone"`
	FaceRec     bool   `json:"faceRec"`
	VoiceBolton bool   `json:"voiceBolton"`
	AudioStream string `json:"audioStream,omitempty"`
}

// SourceAlias explicitly maps an external face/speaker label (such as
// "Natalie" from UniFi Protect) to one canonical attest Identity UUID.
type SourceAlias struct {
	SourceLabel string     `json:"sourceLabel"`
	IdentityID  string     `json:"identityId,omitempty"`
	LastSeenAt  *time.Time `json:"lastSeenAt,omitempty"`
	LastScore   float64    `json:"lastScore,omitempty"`
}

// CalibrationProfile converts a producer's raw similarity score in [0, 1]
// into a clamped log-likelihood ratio.
type CalibrationProfile struct {
	ID     string
	Center float64 // score where LLR = 0
	Slope  float64 // steepness
	MaxLLR float64 // absolute clamp
}

var defaultProfiles = map[string]CalibrationProfile{
	"protect-face-v1":    {ID: "protect-face-v1", Center: 0.55, Slope: 14.0, MaxLLR: 8.0},
	"frigate-arcface-v1": {ID: "frigate-arcface-v1", Center: 0.55, Slope: 14.0, MaxLLR: 8.0},
	"voice-eres2net-v2":  {ID: "voice-eres2net-v2", Center: 0.35, Slope: 16.0, MaxLLR: 8.0},
	"generic-v1":         {ID: "generic-v1", Center: 0.50, Slope: 12.0, MaxLLR: 8.0},
}

// LookupCalibration returns a known calibration profile or generic-v1.
func LookupCalibration(id string) CalibrationProfile {
	if p, ok := defaultProfiles[id]; ok {
		return p
	}
	return defaultProfiles["generic-v1"]
}

// ScoreToLLR maps a similarity score in [0, 1] to a bounded LLR.
func (c CalibrationProfile) ScoreToLLR(score float64) float64 {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return 0
	}
	llr := c.Slope * (score - c.Center)
	if llr > c.MaxLLR {
		return c.MaxLLR
	}
	if llr < -c.MaxLLR {
		return -c.MaxLLR
	}
	return llr
}

// ShadowRecord captures one event ingested while an integration is in ModeShadow.
type ShadowRecord struct {
	IntegrationID string    `json:"integrationId"`
	ReceivedAt    time.Time `json:"receivedAt"`
	CameraID      string    `json:"cameraId,omitempty"`
	Zone          string    `json:"zone,omitempty"`
	EventKind     string    `json:"eventKind,omitempty"`
	Modality      string    `json:"modality,omitempty"`
	Transport     string    `json:"transport,omitempty"` // stream | webhook
	SourceLabel   string    `json:"sourceLabel,omitempty"`
	IdentityID    string    `json:"identityId,omitempty"`
	RawScore      float64   `json:"rawScore"`
	LLR           float64   `json:"llr"`
	Aligned       bool      `json:"aligned"`
}

// ZoneCoverage summarizes which active modalities cover a zone.
// Shadow-mode integrations never elevate coverage.
type ZoneCoverage struct {
	Zone         string   `json:"zone"`
	FaceSources  []string `json:"faceSources"`
	VoiceSources []string `json:"voiceSources"`
	MaxBand      string   `json:"maxBand"` // floor | confident | corroborated
	HasAnchor    bool     `json:"hasAnchor"`
}

func (ig Integration) cameraZone(cameraID string) string {
	return ig.DeviceZone(cameraID)
}

// DeviceZone looks up the configured zone for any tracked camera or sensor.
func (ig Integration) DeviceZone(deviceID string) string {
	for _, c := range ig.Cameras {
		if c.ID == deviceID && c.Zone != "" {
			return c.Zone
		}
	}
	for _, d := range ig.Devices {
		if d.ID == deviceID && d.Zone != "" {
			return d.Zone
		}
	}
	return ""
}

// TracksDevice reports whether events from deviceID should be ingested.
// When no devices or cameras have been configured yet, all devices are accepted.
func (ig Integration) TracksDevice(deviceID string) bool {
	if len(ig.Devices) == 0 && len(ig.Cameras) == 0 {
		return true
	}
	for _, d := range ig.Devices {
		if d.ID == deviceID {
			return true
		}
	}
	for _, c := range ig.Cameras {
		if c.ID == deviceID {
			return true
		}
	}
	return false
}

func (ig Integration) resolveAlias(label string) string {
	for _, a := range ig.Aliases {
		if a.SourceLabel == label {
			return a.IdentityID
		}
	}
	return ""
}
