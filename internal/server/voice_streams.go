package server

import (
	"context"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

const voiceStreamCacheTTL = 5 * time.Minute

type voiceStreamCacheKey struct {
	integrationID string
	cameraID      string
	fingerprint   string
}

type voiceStreamCacheEntry struct {
	info      integration.AudioStreamInfo
	expiresAt time.Time
}

type voiceStreamCache struct {
	mu      sync.Mutex
	entries map[voiceStreamCacheKey]voiceStreamCacheEntry
}

func newVoiceStreamCache() *voiceStreamCache {
	return &voiceStreamCache{entries: map[voiceStreamCacheKey]voiceStreamCacheEntry{}}
}

func (c *voiceStreamCache) get(k voiceStreamCacheKey, now time.Time) (integration.AudioStreamInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok || !now.Before(e.expiresAt) {
		if ok {
			delete(c.entries, k)
		}
		return integration.AudioStreamInfo{}, false
	}
	return e.info, true
}

func (c *voiceStreamCache) set(k voiceStreamCacheKey, info integration.AudioStreamInfo, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[k] = voiceStreamCacheEntry{
		info:      info,
		expiresAt: now.Add(voiceStreamCacheTTL),
	}
}

func (c *voiceStreamCache) deleteIntegration(integrationID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.entries {
		if k.integrationID == integrationID {
			delete(c.entries, k)
		}
	}
}

func (s *Server) streamResolverFor(kind string) (integration.StreamResolver, bool) {
	conn, ok := s.connectors.Get(kind)
	if !ok {
		return nil, false
	}
	r, ok := conn.(integration.StreamResolver)
	return r, ok
}

type voiceStreamTarget struct {
	IntegrationID      string `json:"integrationId"`
	CameraID           string `json:"cameraId"`
	Zone               string `json:"zone"`
	URL                string `json:"url"`
	Quality            string `json:"quality,omitempty"`
	AllowSelfSignedTLS bool   `json:"allowSelfSignedTls,omitempty"`
}

func validateDevicesAudioStreams(devices []integration.Device) error {
	for _, d := range devices {
		if err := integration.ValidateAudioStreamURL(d.AudioStream); err != nil {
			return err
		}
	}
	return nil
}

func validateCamerasAudioStreams(cameras []integration.Camera) error {
	for _, c := range cameras {
		if err := integration.ValidateAudioStreamURL(c.AudioStream); err != nil {
			return err
		}
	}
	return nil
}

// listVoiceStreams returns live audio stream targets for cameras with Voice
// Bolt-on enabled on ModeActive integrations only. Resolved RTSPS URLs may
// contain vendor stream tokens and are returned exclusively to authenticated
// voice producers with Cache-Control: no-store.
func (s *Server) listVoiceStreams(w http.ResponseWriter, r *http.Request, p Principal) {
	if s.enroll.voiceProducer != "" && p.ID != s.enroll.voiceProducer {
		fail(w, http.StatusForbidden, "only the configured voice producer may list voice streams")
		return
	}
	igs := slices.Clone(s.cur().settings.Integrations)
	now := s.now()
	out := make([]voiceStreamTarget, 0)
	unresolved := 0

	for _, ig := range igs {
		// Shadow Mode invariant: shadow integrations never drive live voice streams.
		if ig.Mode != integration.ModeActive {
			continue
		}
		fp := streamFingerprint(ig)
		resolver, canResolve := s.streamResolverFor(ig.Kind)
		var apiKey string
		keyLoaded := false

		for _, cam := range ig.Cameras {
			zone := strings.TrimSpace(cam.Zone)
			if !cam.VoiceBolton || zone == "" {
				continue
			}
			explicit := strings.TrimSpace(cam.AudioStream)
			if explicit != "" {
				if err := integration.ValidateAudioStreamURL(explicit); err != nil {
					log.Printf("voice streams: invalid explicit audioStream on %s/%s: %v", ig.ID, cam.ID, err)
					unresolved++
					continue
				}
				out = append(out, voiceStreamTarget{
					IntegrationID:      ig.ID,
					CameraID:           cam.ID,
					Zone:               zone,
					URL:                explicit,
					AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
				})
				continue
			}
			if !canResolve || s.secrets == nil || ig.APIKeyEncrypted == "" || ig.Host == "" {
				unresolved++
				continue
			}
			ck := voiceStreamCacheKey{integrationID: ig.ID, cameraID: cam.ID, fingerprint: fp}
			if cached, ok := s.voiceCache.get(ck, now); ok {
				out = append(out, voiceStreamTarget{
					IntegrationID:      ig.ID,
					CameraID:           cam.ID,
					Zone:               zone,
					URL:                cached.URL,
					Quality:            cached.Quality,
					AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
				})
				continue
			}
			if !keyLoaded {
				opened, err := s.openAPIKey(ig)
				if err != nil {
					log.Printf("voice streams: could not decrypt API key for %s", ig.ID)
					unresolved++
					break
				}
				apiKey = opened
				keyLoaded = true
			}
			reqCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			info, err := resolver.ResolveAudioStream(reqCtx, integration.ConnectionConfig{
				Host:               ig.Host,
				APIKey:             apiKey,
				AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
			}, cam.ID)
			cancel()
			if err != nil {
				log.Printf("voice streams: resolve failed for %s/%s: %v", ig.ID, cam.ID, err)
				unresolved++
				continue
			}
			s.voiceCache.set(ck, info, now)
			out = append(out, voiceStreamTarget{
				IntegrationID:      ig.ID,
				CameraID:           cam.ID,
				Zone:               zone,
				URL:                info.URL,
				Quality:            info.Quality,
				AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
			})
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{
		"streams":    out,
		"unresolved": unresolved,
	})
}
