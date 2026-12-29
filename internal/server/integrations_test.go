package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

func signWebhook(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestIntegrationsLifecycleShadowPromoteAndIngest(t *testing.T) {
	data := filepath.Join(t.TempDir(), "attest.json")
	hn := newHarnessWith(t, data)

	// Create UniFi Protect integration — MUST start in shadow mode.
	var created integration.Integration
	hn.call("admin", "POST", "/v1/integrations", map[string]any{
		"id":            "unifi-protect",
		"name":          "UniFi Protect",
		"kind":          "unifi-protect",
		"host":          "unvr.lab.example",
		"protocol":      "ws+webhook",
		"webhookSecret": "topsecret",
		"calibration":   "protect-face-v1",
		"mode":          "active", // server enforces shadow on create
	}, http.StatusCreated, &created)
	if created.Mode != integration.ModeShadow {
		t.Fatalf("new integration must start in shadow mode, got %q", created.Mode)
	}

	// Map camera + align source alias "Natalie" -> ana.
	hn.call("admin", "PUT", "/v1/integrations/unifi-protect/cameras", map[string]any{
		"cameras": []integration.Camera{
			{ID: "cam-g4-ops", Name: "G4 Pro", Zone: "living-room", FaceRec: true, VoiceBolton: true},
		},
	}, http.StatusOK, nil)
	hn.call("admin", "PUT", "/v1/integrations/unifi-protect/aliases", map[string]any{
		"aliases": []integration.SourceAlias{
			{SourceLabel: "Natalie", IdentityID: "ana"},
		},
	}, http.StatusOK, nil)

	// While in shadow mode, coverage is empty.
	var cov []integration.ZoneCoverage
	hn.call("admin", "GET", "/v1/integrations/coverage", nil, http.StatusOK, &cov)
	if len(cov) != 0 {
		t.Fatalf("shadow integration should not contribute coverage, got %+v", cov)
	}

	// Send signed Protect Alarm webhook while in shadow mode.
	body, _ := json.Marshal(map[string]any{
		"alarm": map[string]any{
			"name": "Known Face",
			"triggers": []map[string]any{
				{"device": "cam-g4-ops", "key": "face", "label": "Natalie", "score": 0.94},
			},
		},
	})
	ts := strconv.FormatInt(hn.now.Unix(), 10)
	req := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	req.Header.Set("X-Attest-Timestamp", ts)
	req.Header.Set("X-Attest-Signature", signWebhook("topsecret", ts, body))
	rec := httptest.NewRecorder()
	hn.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("shadow webhook: %d %s", rec.Code, rec.Body)
	}

	// Shadow log has 1 record; live presence is still EMPTY!
	var shadows []integration.ShadowRecord
	hn.call("admin", "GET", "/v1/integrations/unifi-protect/shadow-events", nil, http.StatusOK, &shadows)
	if len(shadows) != 1 || shadows[0].IdentityID != "ana" {
		t.Fatalf("expected 1 shadow record for ana, got %+v", shadows)
	}
	var pres []presenceView
	hn.call("admin", "GET", "/v1/presence", nil, http.StatusOK, &pres)
	if len(pres) != 0 {
		t.Fatalf("shadow webhook leaked into live presence: %+v", pres)
	}

	// Promote to active -> coverage updates and signed webhook populates live presence.
	hn.call("admin", "POST", "/v1/integrations/unifi-protect/promote", nil, http.StatusOK, nil)
	hn.call("admin", "GET", "/v1/integrations/coverage", nil, http.StatusOK, &cov)
	if len(cov) != 1 || cov[0].Zone != "living-room" || cov[0].MaxBand != "corroborated" {
		t.Fatalf("expected corroborated living-room coverage, got %+v", cov)
	}

	// Replaying the exact shadow webhook signature (including uppercase hex) must be rejected.
	sigLower := signWebhook("topsecret", ts, body)
	sigUpper := "sha256=" + strings.ToUpper(strings.TrimPrefix(sigLower, "sha256="))
	for _, s := range []string{sigLower, sigUpper} {
		dupReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
		dupReq.Header.Set("X-Attest-Timestamp", ts)
		dupReq.Header.Set("X-Attest-Signature", s)
		dupRec := httptest.NewRecorder()
		hn.h.ServeHTTP(dupRec, dupReq)
		if dupRec.Code != http.StatusConflict {
			t.Fatalf("expected 409 for replayed webhook delivery (%s), got %d %s", s, dupRec.Code, dupRec.Body)
		}
	}

	// Future-dated delivery (+300s) remains deduplicated through signedAt + 300s inclusive.
	baseNow := hn.now
	futureTS := strconv.FormatInt(baseNow.Add(integration.MaxSignatureSkew()).Unix(), 10)
	futureSig := signWebhook("topsecret", futureTS, body)
	futReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	futReq.Header.Set("X-Attest-Timestamp", futureTS)
	futReq.Header.Set("X-Attest-Signature", futureSig)
	futRec := httptest.NewRecorder()
	hn.h.ServeHTTP(futRec, futReq)
	if futRec.Code != http.StatusAccepted {
		t.Fatalf("expected initial future-dated webhook accepted, got %d %s", futRec.Code, futRec.Body)
	}
	// Advance clock to signedAt + maxSkew (receipt + 600s): VerifyHMAC still accepts, replay cache MUST deny.
	hn.now = baseNow.Add(2 * integration.MaxSignatureSkew())
	futDupReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	futDupReq.Header.Set("X-Attest-Timestamp", futureTS)
	futDupReq.Header.Set("X-Attest-Signature", "sha256="+strings.ToUpper(strings.TrimPrefix(futureSig, "sha256=")))
	futDupRec := httptest.NewRecorder()
	hn.h.ServeHTTP(futDupRec, futDupReq)
	if futDupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for future-dated replay at signedAt+maxSkew boundary, got %d %s", futDupRec.Code, futDupRec.Body)
	}
	// Advance 1s past boundary: VerifyHMAC rejects as stale.
	hn.now = hn.now.Add(time.Second)
	futStaleReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	futStaleReq.Header.Set("X-Attest-Timestamp", futureTS)
	futStaleReq.Header.Set("X-Attest-Signature", futureSig)
	futStaleRec := httptest.NewRecorder()
	hn.h.ServeHTTP(futStaleRec, futStaleReq)
	if futStaleRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 past signedAt+maxSkew boundary, got %d %s", futStaleRec.Code, futStaleRec.Body)
	}
	hn.now = baseNow

	// Fresh signed delivery populates live presence.
	ts2 := strconv.FormatInt(hn.now.Unix()+1, 10)
	req = httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	req.Header.Set("X-Attest-Timestamp", ts2)
	req.Header.Set("X-Attest-Signature", signWebhook("topsecret", ts2, body))
	rec = httptest.NewRecorder()
	hn.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("active webhook: %d %s", rec.Code, rec.Body)
	}

	hn.call("admin", "GET", "/v1/presence", nil, http.StatusOK, &pres)
	if len(pres) != 1 || pres[0].Leading == nil || *pres[0].Leading != "ana" || pres[0].Subject.Zone != "living-room" {
		t.Fatalf("expected active webhook to populate ana in living-room, got %+v", pres)
	}

	// Missing timestamp rejected.
	noTSReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	noTSReq.Header.Set("X-Attest-Signature", signWebhook("topsecret", ts2, body))
	noTSRec := httptest.NewRecorder()
	hn.h.ServeHTTP(noTSRec, noTSReq)
	if noTSRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing timestamp, got %d", noTSRec.Code)
	}

	// Stale timestamp rejected.
	staleTS := strconv.FormatInt(hn.now.Unix()-600, 10)
	staleReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	staleReq.Header.Set("X-Attest-Timestamp", staleTS)
	staleReq.Header.Set("X-Attest-Signature", signWebhook("topsecret", staleTS, body))
	staleRec := httptest.NewRecorder()
	hn.h.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale timestamp, got %d", staleRec.Code)
	}

	// Bad HMAC rejected.
	badReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	badReq.Header.Set("X-Attest-Timestamp", ts2)
	badReq.Header.Set("X-Attest-Signature", "sha256=deadbeef")
	badRec := httptest.NewRecorder()
	hn.h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %d", badRec.Code)
	}
}
