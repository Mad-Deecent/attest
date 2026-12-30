package integration

import (
	"testing"
	"time"
)

func TestBuildStreamParsedEventModalitySafety(t *testing.T) {
	now := time.Date(2026, 12, 30, 8, 30, 0, 0, time.UTC)
	ig := Integration{
		ID:   "unifi-protect",
		Kind: KindUniFiProtect,
		Mode: ModeActive,
		Devices: []Device{
			{ID: "cam-living", Name: "Living Room", Category: CategoryCamera, Zone: "great-room", Capabilities: DeviceCapabilities{FaceRec: true}},
			{ID: "sen-hall", Name: "Hall Motion", Category: CategoryMotionSensor, Zone: "hallway", Capabilities: DeviceCapabilities{Motion: true}},
		},
		Cameras: []Camera{
			{ID: "cam-living", Name: "Living Room", Zone: "great-room", FaceRec: true},
		},
		Aliases: []SourceAlias{
			{SourceLabel: "Natalie", IdentityID: "id-natalie"},
		},
	}

	// Anonymous kinds MUST NEVER emit Modality="face" or candidates.
	for _, kind := range []string{"person", "motion", "entry", "ring"} {
		pe, ok := BuildStreamParsedEvent(ig, StreamEvent{
			EventID:     "ev-" + kind,
			DeviceID:    "sen-hall",
			Kind:        kind,
			SourceLabel: "Natalie", // even if populated, anonymous kind ignores it
			ObservedAt:  now,
		}, now)
		if !ok {
			t.Fatalf("expected %s to parse", kind)
		}
		if pe.Evidence.Modality != kind || pe.Modality != kind || pe.EventKind != kind {
			t.Fatalf("expected modality/kind %q, got ev=%q pe=%q kind=%q", kind, pe.Evidence.Modality, pe.Modality, pe.EventKind)
		}
		if len(pe.Evidence.Candidates) != 0 {
			t.Fatalf("anonymous %s MUST NOT carry identity candidates: %+v", kind, pe.Evidence.Candidates)
		}
		if pe.Zone != "hallway" {
			t.Fatalf("expected hallway zone from Devices, got %q", pe.Zone)
		}
	}

	// Unnamed face stays unknown (empty candidates).
	pe, ok := BuildStreamParsedEvent(ig, StreamEvent{
		EventID:    "ev-face-unnamed",
		DeviceID:   "cam-living",
		Kind:       "face",
		ObservedAt: now,
	}, now)
	if !ok || pe.Evidence.Modality != "face" || len(pe.Evidence.Candidates) != 0 || pe.Zone != "great-room" {
		t.Fatalf("unexpected unnamed face event: ok=%v %+v", ok, pe)
	}

	// Generic label "known" is stripped so it never becomes a bogus alias.
	pe, ok = BuildStreamParsedEvent(ig, StreamEvent{
		EventID:     "ev-face-known",
		DeviceID:    "cam-living",
		Kind:        "face",
		SourceLabel: "known",
		ObservedAt:  now,
	}, now)
	if !ok || pe.SourceLabel != "" || len(pe.Evidence.Candidates) != 0 {
		t.Fatalf("expected generic label stripped, got %+v", pe)
	}

	// Named face resolves alias and calibrates LLR.
	pe, ok = BuildStreamParsedEvent(ig, StreamEvent{
		EventID:     "ev-face-natalie",
		DeviceID:    "cam-living",
		Kind:        "face",
		SourceLabel: "Natalie",
		RawScore:    0.92,
		ObservedAt:  now,
	}, now)
	if !ok || !pe.Aligned || pe.IdentityID != "id-natalie" || len(pe.Evidence.Candidates) != 1 || pe.Evidence.Candidates[0].LLR <= 0 {
		t.Fatalf("unexpected aligned face event: ok=%v %+v", ok, pe)
	}

	// TracksDevice filters unselected hardware.
	if !ig.TracksDevice("cam-living") || !ig.TracksDevice("sen-hall") || ig.TracksDevice("cam-untracked") {
		t.Fatalf("unexpected TracksDevice behavior")
	}
}

func TestParseProtectAlarmWebhookShapes(t *testing.T) {
	now := time.Date(2026, 12, 30, 8, 30, 0, 0, time.UTC)
	ig := Integration{
		ID:      "unifi-protect",
		Kind:    KindUniFiProtect,
		Cameras: []Camera{{ID: "cam-front", Name: "Front Door", Zone: "porch", FaceRec: true}},
		Aliases: []SourceAlias{{SourceLabel: "Alice", IdentityID: "id-alice"}},
	}

	// 1. Ubiquiti Alarm Manager shape with sources[].device and triggers[].value = personal name.
	pe, ok, err := ParseProtectAlarmWebhook(ig, []byte(`{
		"alarm": {
			"name": "Front Door Face",
			"sources": [{"device": "cam-front", "type": "include"}],
			"triggers": [{"type": "face_recognized", "value": "Maya"}]
		}
	}`), now)
	if err != nil || !ok || pe.CameraID != "cam-front" || pe.Zone != "porch" || pe.SourceLabel != "Maya" || pe.Aligned {
		t.Fatalf("expected unaligned Maya on porch, got ok=%v err=%v %+v", ok, err, pe)
	}

	// 2. Generic value "known" with generic alarm name MUST NOT invent an alias.
	pe, ok, err = ParseProtectAlarmWebhook(ig, []byte(`{
		"alarm": {
			"name": "Front Door - Known Face",
			"sources": [{"device": "cam-front", "type": "include"}],
			"triggers": [{"type": "face_recognized", "value": "known"}]
		}
	}`), now)
	if err != nil || !ok || pe.SourceLabel != "" || len(pe.Evidence.Candidates) != 0 {
		t.Fatalf("expected generic 'known' to stay anonymous face, got ok=%v err=%v %+v", ok, err, pe)
	}

	// 3. Generic value "known" with alarm.name matching an existing alias resolves cleanly.
	pe, ok, err = ParseProtectAlarmWebhook(ig, []byte(`{
		"alarm": {
			"name": "Alice",
			"sources": [{"device": "cam-front", "type": "include"}],
			"triggers": [{"type": "face_recognized", "value": "known"}]
		}
	}`), now)
	if err != nil || !ok || pe.SourceLabel != "Alice" || pe.IdentityID != "id-alice" || !pe.Aligned {
		t.Fatalf("expected alarm.name alias match for Alice, got ok=%v err=%v %+v", ok, err, pe)
	}

	// 4. Negative / unknown signal (including conflicting key/type in either
	// direction) with alarm named "Alice" MUST NEVER attribute Alice.
	for _, raw := range []string{
		`{"alarm":{"name":"Alice","sources":[{"device":"cam-front"}],"triggers":[{"key":"face","value":"unknown"}]}}`,
		`{"alarm":{"name":"Alice","sources":[{"device":"cam-front"}],"triggers":[{"type":"face_unknown","value":"Alice"}]}}`,
		`{"alarm":{"name":"Alice","sources":[{"device":"cam-front"}],"triggers":[{"key":"face","label":"unrecognized"}]}}`,
		`{"alarm":{"name":"Alice","sources":[{"device":"cam-front"}],"triggers":[{"key":"face","type":"face_unknown"}]}}`,
		`{"alarm":{"name":"Alice","sources":[{"device":"cam-front"}],"triggers":[{"key":"face_unknown","type":"face"}]}}`,
	} {
		pe, ok, err = ParseProtectAlarmWebhook(ig, []byte(raw), now)
		if err != nil || !ok || pe.SourceLabel != "" || pe.IdentityID != "" || len(pe.Evidence.Candidates) != 0 {
			t.Fatalf("negative trigger MUST NOT match Alice for %s: ok=%v err=%v %+v", raw, ok, err, pe)
		}
	}

	// 5. Missing trigger kind MUST be ignored even if alarm.name matches an alias.
	pe, ok, err = ParseProtectAlarmWebhook(ig, []byte(`{
		"alarm": {
			"name": "Alice",
			"sources": [{"device": "cam-front"}],
			"triggers": [{"value": "Alice"}]
		}
	}`), now)
	if err != nil || ok {
		t.Fatalf("missing trigger kind must be ignored, got ok=%v err=%v %+v", ok, err, pe)
	}
}
