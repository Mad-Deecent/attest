package integration

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/mad-deecent/attest/internal/perception"
)

const defaultWebhookTTL = 2 * time.Minute
const maxSignatureSkew = 300 * time.Second

// VerifyHMAC checks a webhook's X-Attest-Signature ("sha256=<hex>") and
// required X-Attest-Timestamp (unix seconds) with constant-time comparison.
// On success it returns the verified signed timestamp and canonical lowercase
// hex MAC digest for replay deduplication.
func VerifyHMAC(secret string, body []byte, sigHeader, tsHeader string, now time.Time) (time.Time, string, error) {
	if secret == "" {
		return time.Time{}, "", errors.New("webhook secret is not configured")
	}
	tsStr := strings.TrimSpace(tsHeader)
	if tsStr == "" {
		return time.Time{}, "", errors.New("missing X-Attest-Timestamp")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return time.Time{}, "", errors.New("invalid X-Attest-Timestamp")
	}
	signedAt := time.Unix(ts, 0)
	if skew := math.Abs(now.Sub(signedAt).Seconds()); skew > maxSignatureSkew.Seconds() {
		return time.Time{}, "", errors.New("webhook timestamp outside allowed skew")
	}
	sigHex, ok := strings.CutPrefix(strings.TrimSpace(sigHeader), "sha256=")
	if !ok {
		return time.Time{}, "", errors.New("missing or malformed X-Attest-Signature")
	}
	got, err := hex.DecodeString(sigHex)
	if err != nil {
		return time.Time{}, "", errors.New("invalid hex in X-Attest-Signature")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(body)
	want := mac.Sum(nil)
	if !hmac.Equal(got, want) {
		return time.Time{}, "", errors.New("webhook signature mismatch")
	}
	return signedAt, hex.EncodeToString(want), nil
}

// MaxSignatureSkew returns the inclusive maximum clock skew accepted by VerifyHMAC.
func MaxSignatureSkew() time.Duration { return maxSignatureSkew }

// ParsedEvent is the normalized intermediate result produced by any adapter
// before deciding whether to log in Shadow Mode or commit to perception.Fusion.
type ParsedEvent struct {
	Evidence    perception.Evidence
	CameraID    string
	Zone        string
	EventKind   string
	Modality    string
	SourceLabel string
	IdentityID  string
	RawScore    float64
	LLR         float64
	Aligned     bool
}

// ParseProtectEvent decodes an official UniFi Protect Integration API
// WebSocket event message (/proxy/protect/integration/v1/subscribe/events).
// When smartDetectTypes includes "face" without a resolved profile label, it
// returns an unaligned ParsedEvent suitable for shadow telemetry or floor tracking.
func ParseProtectEvent(ig Integration, body []byte, now time.Time) (ParsedEvent, bool, error) {
	var env struct {
		Type string `json:"type"`
		Item struct {
			ID               string   `json:"id"`
			ModelKey         string   `json:"modelKey"`
			Type             string   `json:"type"`
			Device           string   `json:"device"`
			SmartDetectTypes []string `json:"smartDetectTypes"`
		} `json:"item"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return ParsedEvent{}, false, fmt.Errorf("parse protect event: %w", err)
	}
	hasFace := false
	for _, t := range env.Item.SmartDetectTypes {
		if t == "face" {
			hasFace = true
			break
		}
	}
	if !hasFace {
		return ParsedEvent{}, false, nil
	}
	zone := ig.cameraZone(env.Item.Device)
	subjKey := fmt.Sprintf("protect/%s/%s", env.Item.Device, env.Item.ID)
	ev := perception.Evidence{
		Subject:     perception.SubjectRef{Key: subjKey, Zone: zone},
		Modality:    "face",
		Source:      ig.ID,
		ObservedAt:  now,
		ExpiresAt:   now.Add(defaultWebhookTTL),
		Candidates:  []perception.Candidate{},
		Calibration: ig.Calibration,
	}
	if ev.Calibration == "" {
		ev.Calibration = "protect-face-v1"
	}
	return ParsedEvent{
		Evidence: ev,
		CameraID: env.Item.Device,
		Zone:     zone,
	}, true, nil
}

// ParseProtectAlarmWebhook decodes a Protect Alarm Manager webhook carrying a
// face-recognition trigger (supporting both label and Ubiquiti's real
// sources[].device + triggers[].value + alarm.name payload structure).
func ParseProtectAlarmWebhook(ig Integration, body []byte, now time.Time) (ParsedEvent, bool, error) {
	var env struct {
		Alarm struct {
			Name    string `json:"name"`
			Sources []struct {
				Device string `json:"device"`
				Type   string `json:"type"`
			} `json:"sources"`
			Triggers []struct {
				Device string  `json:"device"`
				Key    string  `json:"key"`
				Type   string  `json:"type"`
				Label  string  `json:"label"`
				Value  string  `json:"value"`
				Score  float64 `json:"score"`
			} `json:"triggers"`
		} `json:"alarm"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return ParsedEvent{}, false, fmt.Errorf("parse protect alarm webhook: %w", err)
	}
	defaultDevice := ""
	for _, src := range env.Alarm.Sources {
		if d := strings.TrimSpace(src.Device); d != "" {
			defaultDevice = d
			break
		}
	}
	alarmName := strings.TrimSpace(env.Alarm.Name)
	for _, tr := range env.Alarm.Triggers {
		trKey := strings.ToLower(strings.TrimSpace(tr.Key))
		trType := strings.ToLower(strings.TrimSpace(tr.Type))
		// Require an explicit face trigger kind and let explicit negatives in
		// EITHER key or type win over positives so conflicting payloads can
		// never fall back to an aliased alarm.name.
		isFaceKind := func(s string) bool {
			return s == "face" || s == "face_recognized" || s == "face_known" ||
				s == "face_unknown" || s == "face_unrecognized"
		}
		isNegKind := func(s string) bool {
			return s == "face_unknown" || s == "face_unrecognized"
		}
		if !isFaceKind(trKey) && !isFaceKind(trType) {
			continue
		}
		explicitNegative := isNegKind(trKey) || isNegKind(trType)
		device := strings.TrimSpace(tr.Device)
		if device == "" {
			device = defaultDevice
		}
		if device == "" {
			return ParsedEvent{}, false, nil
		}
		rawLabel := strings.ToLower(strings.TrimSpace(tr.Label))
		rawValue := strings.ToLower(strings.TrimSpace(tr.Value))
		if rawLabel == "unknown" || rawLabel == "unrecognized" || rawLabel == "false" ||
			rawValue == "unknown" || rawValue == "unrecognized" || rawValue == "false" {
			explicitNegative = true
		}
		label := ""
		if !explicitNegative {
			if cand := strings.TrimSpace(tr.Label); !IsGenericFaceLabel(cand) {
				label = cand
			} else if cand := strings.TrimSpace(tr.Value); !IsGenericFaceLabel(cand) {
				label = cand
			} else if alarmName != "" && !IsGenericFaceLabel(alarmName) {
				// Match alarm.name ONLY on positive triggers when no explicit
				// unknown/negative signal was present and the name matches an
				// existing configured alias.
				for _, a := range ig.Aliases {
					if a.SourceLabel == alarmName {
						label = alarmName
						break
					}
				}
			}
		}
		score := tr.Score
		if score == 0 {
			score = 0.88
		}
		if label == "" {
			zone := ig.DeviceZone(device)
			calID := ig.Calibration
			if calID == "" {
				calID = "protect-face-v1"
			}
			return ParsedEvent{
				Evidence: perception.Evidence{
					Subject:     perception.SubjectRef{Key: fmt.Sprintf("protect/%s/face", device), Zone: zone},
					Modality:    "face",
					Source:      ig.ID,
					ObservedAt:  now,
					ExpiresAt:   now.Add(defaultWebhookTTL),
					Candidates:  []perception.Candidate{},
					Calibration: calID,
				},
				CameraID:  device,
				Zone:      zone,
				EventKind: "face",
				Modality:  "face",
			}, true, nil
		}
		pe := buildFaceEvent(ig, device, label, score, "protect-face-v1", fmt.Sprintf("protect/%s/face", device), now)
		pe.EventKind = "face"
		pe.Modality = "face"
		return pe, true, nil
	}
	return ParsedEvent{}, false, nil
}

// ParseFrigateEvent decodes an MQTT frigate/events JSON payload carrying
// label="person", sub_label, and sub_label_score.
func ParseFrigateEvent(ig Integration, body []byte, now time.Time) (ParsedEvent, bool, error) {
	var env struct {
		Type  string `json:"type"`
		After struct {
			ID            string  `json:"id"`
			Camera        string  `json:"camera"`
			Label         string  `json:"label"`
			SubLabel      any     `json:"sub_label"`
			SubLabelScore float64 `json:"sub_label_score"`
			TopScore      float64 `json:"top_score"`
		} `json:"after"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return ParsedEvent{}, false, fmt.Errorf("parse frigate event: %w", err)
	}
	if env.After.Label != "person" {
		return ParsedEvent{}, false, nil
	}
	label := ""
	score := env.After.SubLabelScore
	switch v := env.After.SubLabel.(type) {
	case string:
		label = v
	case []any:
		if len(v) > 0 {
			if s, ok := v[0].(string); ok {
				label = s
			}
		}
		if len(v) > 1 && score == 0 {
			if f, ok := v[1].(float64); ok {
				score = f
			}
		}
	}
	if score == 0 {
		score = env.After.TopScore
	}
	subj := fmt.Sprintf("frigate/%s/%s", env.After.Camera, env.After.ID)
	return buildFaceEvent(ig, env.After.Camera, label, score, "frigate-arcface-v1", subj, now), true, nil
}

// ParseGenericWebhook decodes a simple signed webhook payload for custom producers.
func ParseGenericWebhook(ig Integration, body []byte, now time.Time) (ParsedEvent, bool, error) {
	var env struct {
		Subject  string `json:"subject"`
		Camera   string `json:"camera"`
		Zone     string `json:"zone"`
		Modality string `json:"modality"`
		Matches  []struct {
			Label      string  `json:"label"`
			IdentityID string  `json:"identityId"`
			Score      float64 `json:"score"`
			LLR        float64 `json:"llr"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return ParsedEvent{}, false, fmt.Errorf("parse generic webhook: %w", err)
	}
	mod := env.Modality
	if mod == "" {
		mod = ig.Modality
	}
	if mod == "" {
		mod = "face"
	}
	zone := env.Zone
	if zone == "" && env.Camera != "" {
		zone = ig.cameraZone(env.Camera)
	}
	subj := env.Subject
	if subj == "" {
		subj = fmt.Sprintf("%s/%s", ig.ID, env.Camera)
	}
	calID := ig.Calibration
	if calID == "" {
		calID = "generic-v1"
	}
	cal := LookupCalibration(calID)
	var pe ParsedEvent
	pe.CameraID = env.Camera
	pe.Zone = zone
	pe.EventKind = mod
	pe.Modality = mod
	pe.Evidence = perception.Evidence{
		Subject:     perception.SubjectRef{Key: subj, Zone: zone},
		Modality:    mod,
		Source:      ig.ID,
		ObservedAt:  now,
		ExpiresAt:   now.Add(defaultWebhookTTL),
		Candidates:  []perception.Candidate{},
		Calibration: cal.ID,
	}
	if len(env.Matches) > 0 {
		m := env.Matches[0]
		id := m.IdentityID
		if id == "" && m.Label != "" {
			id = ig.resolveAlias(m.Label)
		}
		llr := m.LLR
		if llr == 0 && m.Score != 0 {
			llr = cal.ScoreToLLR(m.Score)
		}
		pe.SourceLabel = m.Label
		pe.IdentityID = id
		pe.RawScore = m.Score
		pe.LLR = llr
		pe.Aligned = id != ""
		if id != "" {
			pe.Evidence.Candidates = append(pe.Evidence.Candidates, perception.Candidate{
				IdentityID: id,
				LLR:        llr,
			})
		}
	}
	return pe, true, nil
}

func buildFaceEvent(ig Integration, cameraID, label string, score float64, defaultCal, subjectKey string, now time.Time) ParsedEvent {
	zone := ig.cameraZone(cameraID)
	calID := ig.Calibration
	if calID == "" {
		calID = defaultCal
	}
	cal := LookupCalibration(calID)
	llr := cal.ScoreToLLR(score)
	identID := ""
	if label != "" {
		identID = ig.resolveAlias(label)
	}
	cands := []perception.Candidate{}
	if identID != "" {
		cands = append(cands, perception.Candidate{IdentityID: identID, LLR: llr})
	}
	return ParsedEvent{
		Evidence: perception.Evidence{
			Subject:     perception.SubjectRef{Key: subjectKey, Zone: zone},
			Modality:    "face",
			Source:      ig.ID,
			ObservedAt:  now,
			ExpiresAt:   now.Add(defaultWebhookTTL),
			Candidates:  cands,
			Calibration: cal.ID,
		},
		CameraID:    cameraID,
		Zone:        zone,
		EventKind:   "face",
		Modality:    "face",
		SourceLabel: label,
		IdentityID:  identID,
		RawScore:    score,
		LLR:         llr,
		Aligned:     identID != "",
	}
}
