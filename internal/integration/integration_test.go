package integration

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sign(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	if ts != "" {
		mac.Write([]byte(ts))
		mac.Write([]byte("."))
	}
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestScoreToLLRClamping(t *testing.T) {
	p := LookupCalibration("protect-face-v1")
	if got := p.ScoreToLLR(0.999); got < 5 || got > p.MaxLLR {
		t.Fatalf("high score LLR out of bounds: %v", got)
	}
	if got := p.ScoreToLLR(0.0); got > -5 || got < -p.MaxLLR {
		t.Fatalf("low score LLR out of bounds: %v", got)
	}
	if got := p.ScoreToLLR(p.Center); got != 0 {
		t.Fatalf("center score should yield 0, got %v", got)
	}
}

func TestVerifyHMACAndReplaySkew(t *testing.T) {
	now := time.Unix(1700000000, 0)
	body := []byte(`{"ok":true}`)
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := sign("shh", ts, body)
	signedAt, macHex, err := VerifyHMAC("shh", body, sig, ts, now)
	if err != nil {
		t.Fatalf("expected valid HMAC, got %v", err)
	}
	if !signedAt.Equal(now) {
		t.Fatalf("unexpected signedAt: %v", signedAt)
	}
	// Uppercase hex verifies to the exact same canonical MAC digest.
	upperSig := "sha256=" + strings.ToUpper(strings.TrimPrefix(sig, "sha256="))
	_, macHexUpper, err := VerifyHMAC("shh", body, upperSig, ts, now)
	if err != nil || macHexUpper != macHex {
		t.Fatalf("expected canonical MAC hex match for uppercase sig, got %q vs %q err=%v", macHexUpper, macHex, err)
	}
	if _, _, err := VerifyHMAC("wrong", body, sig, ts, now); err == nil {
		t.Fatal("expected signature mismatch for wrong secret")
	}
	oldTS := strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10)
	if _, _, err := VerifyHMAC("shh", body, sign("shh", oldTS, body), oldTS, now); err == nil {
		t.Fatal("expected skew error for stale timestamp")
	}
	if _, _, err := VerifyHMAC("shh", body, sign("shh", "", body), "", now); err == nil {
		t.Fatal("expected missing timestamp to be rejected")
	}
	// Future-dated delivery (+300s) remains retained through signedAt + 300s inclusive (+600s from receipt).
	cache := NewReplayCache(MaxSignatureSkew())
	future := now.Add(MaxSignatureSkew())
	exp := future.Add(MaxSignatureSkew())
	if dup := cache.RecordUntil("ig1:"+macHex, exp, now); dup {
		t.Fatal("first delivery should not be marked duplicate")
	}
	if dup := cache.RecordUntil("ig1:"+macHex, exp, now.Add(MaxSignatureSkew())); !dup {
		t.Fatal("replay at receipt + maxSkew must be rejected")
	}
	if dup := cache.RecordUntil("ig1:"+macHex, exp, exp); !dup {
		t.Fatal("replay at signedAt + maxSkew (inclusive boundary) must be rejected")
	}
	if dup := cache.RecordUntil("ig1:"+macHex, exp, exp.Add(time.Second)); dup {
		t.Fatal("entry past signedAt + maxSkew should be evicted")
	}
}

func TestProtectAndFrigateAdapters(t *testing.T) {
	now := time.Date(2026, 12, 29, 21, 0, 0, 0, time.UTC)
	protect := Integration{
		ID:          "unifi-protect",
		Kind:        KindUniFiProtect,
		Mode:        ModeActive,
		Calibration: "protect-face-v1",
		Cameras: []Camera{
			{ID: "cam-g4-ops", Zone: "living-room", FaceRec: true, VoiceBolton: true},
		},
		Aliases: []SourceAlias{
			{SourceLabel: "Natalie", IdentityID: "id-natalie"},
		},
	}

	// Official WebSocket event with face detection (no profile name).
	wsBody := []byte(`{"type":"add","item":{"id":"ev-1","modelKey":"event","type":"smartDetectZone","device":"cam-g4-ops","smartDetectTypes":["face"]}}`)
	pe, ok, err := ParseProtectEvent(protect, wsBody, now)
	if err != nil || !ok || pe.Zone != "living-room" || pe.Aligned {
		t.Fatalf("unexpected WS parse: ok=%v err=%v pe=%+v", ok, err, pe)
	}

	// Alarm Manager webhook with named face profile.
	alarmBody := []byte(`{"alarm":{"name":"Known Face","triggers":[{"device":"cam-g4-ops","key":"face","label":"Natalie","score":0.93}]}}`)
	pe, ok, err = ParseProtectAlarmWebhook(protect, alarmBody, now)
	if err != nil || !ok || !pe.Aligned || pe.IdentityID != "id-natalie" || pe.Zone != "living-room" || len(pe.Evidence.Candidates) != 1 {
		t.Fatalf("unexpected Alarm parse: ok=%v err=%v pe=%+v", ok, err, pe)
	}

	// Frigate MQTT event with sub_label + sub_label_score.
	frigate := Integration{
		ID:          "frigate",
		Kind:        KindFrigate,
		Mode:        ModeActive,
		Calibration: "frigate-arcface-v1",
		Cameras: []Camera{
			{ID: "kitchen_cam", Zone: "kitchen", FaceRec: true, VoiceBolton: false},
		},
		Aliases: []SourceAlias{
			{SourceLabel: "natalie", IdentityID: "id-natalie"},
		},
	}
	frBody := []byte(`{"type":"update","after":{"id":"123-abc","camera":"kitchen_cam","label":"person","sub_label":"natalie","sub_label_score":0.91}}`)
	pe, ok, err = ParseFrigateEvent(frigate, frBody, now)
	if err != nil || !ok || !pe.Aligned || pe.IdentityID != "id-natalie" || pe.Zone != "kitchen" || pe.LLR <= 0 {
		t.Fatalf("unexpected Frigate parse: ok=%v err=%v pe=%+v", ok, err, pe)
	}
}

func TestShadowModeDoesNotElevateCoverage(t *testing.T) {
	igs := []Integration{
		{ID: "p-active", Mode: ModeActive, Cameras: []Camera{{ID: "cam-1", Zone: "kitchen", FaceRec: true, VoiceBolton: false}}},
		{ID: "p-shadow", Mode: ModeShadow, Cameras: []Camera{{ID: "cam-2", Zone: "kitchen", FaceRec: true, VoiceBolton: true}}},
	}
	cov := ComputeCoverage(igs)
	if len(cov) != 1 || cov[0].Zone != "kitchen" || cov[0].MaxBand != "confident" || len(cov[0].VoiceSources) != 0 {
		t.Fatalf("shadow integration leaked into coverage: %+v", cov)
	}
	igs[1].Mode = ModeActive
	cov = ComputeCoverage(igs)
	if cov[0].MaxBand != "corroborated" || len(cov[0].VoiceSources) != 1 {
		t.Fatalf("active integration should enable corroborated: %+v", cov)
	}
}
