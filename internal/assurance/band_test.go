package assurance

import (
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/perception"
)

func TestRequiredModalities(t *testing.T) {
	now := time.Date(2026, 12, 29, 21, 0, 0, 0, time.UTC)
	b := Band{
		Name:               "anchored",
		MinConfidence:      0.90,
		MaxAgeSeconds:      300,
		RequiredModalities: []string{"face"},
	}
	voiceOnly := perception.Belief{
		State:      perception.Resolved,
		Confidence: 0.96,
		Modalities: []string{"voice"},
		FreshestAt: now,
		ExpiresAt:  now.Add(5 * time.Minute),
	}
	res := Static{}.Holds(b, voiceOnly, func(string) bool { return false }, now)
	if res.OK {
		t.Fatalf("expected voice-only belief rejected when face is required, got %+v", res)
	}
	withFace := voiceOnly
	withFace.Modalities = []string{"face", "voice"}
	res = Static{}.Holds(b, withFace, func(string) bool { return false }, now)
	if !res.OK {
		t.Fatalf("expected face+voice belief accepted, got %+v", res)
	}
}
