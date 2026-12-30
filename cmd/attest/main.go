package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mad-deecent/attest/internal/perception"
	"github.com/mad-deecent/attest/internal/server"
)

func main() {
	path := flag.String("config", "attest.json", "path to a config file (optional: without one, attest starts unconfigured and is set up through its API)")
	listen := flag.String("listen", "", "address to listen on (default :8420)")
	data := flag.String("data", "", "file attest keeps its state in (default without a config file: attest/attest.json under the user's state directory)")
	reset := flag.Bool("reset-setup", false, "return to first-run setup and print a new setup code, for an operator locked out of settings")
	initTokensDir := flag.String("init-bundled-tokens", "", "create random voice.token and face.token files (0600) in dir if missing, then exit")
	flag.Parse()
	if *initTokensDir != "" {
		if err := initBundledTokens(*initTokensDir); err != nil {
			log.Fatalf("init bundled tokens: %v", err)
		}
		return
	}
	explicit := false
	flag.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })

	cfg := server.Config{Listen: ":8420", Fusion: perception.DefaultConfig()}
	raw, err := os.ReadFile(*path)
	switch {
	case err == nil:
		if err := server.ParseConfig(raw, &cfg); err != nil {
			log.Fatalf("parse config: %v", err)
		}
	case errors.Is(err, fs.ErrNotExist) && !explicit:
		// No config file: everything is set at runtime and kept in the
		// data file.
		if *data == "" {
			dir, err := stateDir()
			if err != nil {
				log.Fatalf("no config file and no state directory: %v (pass -data)", err)
			}
			*data = filepath.Join(dir, "attest.json")
		}
		if err := os.MkdirAll(filepath.Dir(*data), 0o700); err != nil {
			log.Fatalf("data directory: %v", err)
		}
		log.Printf("no config file; keeping state in %s", *data)
	default:
		log.Fatalf("read config: %v", err)
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *data != "" {
		cfg.Data = *data
	}
	cfg.ResetSetup = *reset
	if hp, ha, kp, ka := os.Getenv("ATTEST_ORY_HYDRA_PUBLIC_URL"),
		os.Getenv("ATTEST_ORY_HYDRA_ADMIN_URL"),
		os.Getenv("ATTEST_ORY_KRATOS_PUBLIC_URL"),
		os.Getenv("ATTEST_ORY_KRATOS_ADMIN_URL"); hp != "" || ha != "" || kp != "" || ka != "" {
		cfg.BundledOry = &server.BundledOryConfig{
			HydraPublicURL:  hp,
			HydraAdminURL:   ha,
			KratosPublicURL: kp,
			KratosAdminURL:  ka,
		}
	}

	cfg.SecretsKey = os.Getenv("ATTEST_SECRETS_KEY")
	if v := os.Getenv("ATTEST_ENROLL_VOICE_URL"); v != "" && cfg.Enroll.VoiceURL == "" {
		cfg.Enroll.VoiceURL = v
	}
	if v := os.Getenv("ATTEST_ENROLL_VOICE_PRODUCER"); v != "" && cfg.Enroll.VoiceProducer == "" {
		cfg.Enroll.VoiceProducer = v
	}
	if v := os.Getenv("ATTEST_ENROLL_FACE_URL"); v != "" && cfg.Enroll.FaceURL == "" {
		cfg.Enroll.FaceURL = v
	}
	if v := os.Getenv("ATTEST_ENROLL_FACE_PRODUCER"); v != "" && cfg.Enroll.FaceProducer == "" {
		cfg.Enroll.FaceProducer = v
	}
	if v := os.Getenv("ATTEST_BUNDLED_FACE_TRIGGER_URL"); v != "" {
		cfg.BundledFaceTriggerURL = v
	}
	if tf := os.Getenv("ATTEST_BUNDLED_VOICE_TOKEN_FILE"); tf != "" {
		tok, err := readTrimmedSecretFile(tf)
		if err != nil {
			log.Fatalf("read ATTEST_BUNDLED_VOICE_TOKEN_FILE: %v", err)
		}
		if cfg.Tokens == nil {
			cfg.Tokens = map[string]server.Principal{}
		}
		cfg.Tokens[tok] = server.Principal{Kind: server.KindProducer, ID: "bundled-voice"}
		if cfg.Enroll.VoiceProducer == "" {
			cfg.Enroll.VoiceProducer = "bundled-voice"
		}
	}
	if tf := os.Getenv("ATTEST_BUNDLED_FACE_TOKEN_FILE"); tf != "" {
		tok, err := readTrimmedSecretFile(tf)
		if err != nil {
			log.Fatalf("read ATTEST_BUNDLED_FACE_TOKEN_FILE: %v", err)
		}
		if cfg.Tokens == nil {
			cfg.Tokens = map[string]server.Principal{}
		}
		cfg.Tokens[tok] = server.Principal{Kind: server.KindProducer, ID: "bundled-face"}
		if cfg.Enroll.FaceProducer == "" {
			cfg.Enroll.FaceProducer = "bundled-face"
		}
		cfg.BundledFaceTriggerToken = tok
	}
	if rawInterval := os.Getenv("ATTEST_DISCOVERY_INTERVAL"); rawInterval != "" {
		d, err := time.ParseDuration(rawInterval)
		if err != nil || d <= 0 {
			log.Fatalf("invalid ATTEST_DISCOVERY_INTERVAL %q: must be a positive duration", rawInterval)
		}
		cfg.DiscoveryInterval = d
	}

	srv, err := server.New(cfg, time.Now)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.StartDiscovery(ctx)
	go srv.StartStreams(ctx)
	go srv.StartDirectorySync(ctx)
	log.Printf("attest listening on %s", cfg.Listen)
	log.Fatal(http.ListenAndServe(cfg.Listen, srv.Handler()))
}

// stateDir is $XDG_STATE_HOME/attest, else ~/.local/state/attest.
func stateDir() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "attest"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "attest"), nil
}

func readTrimmedSecretFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return tok, nil
}

func initBundledTokens(dir string) error {
	// Do not chmod the mounted emptyDir root (fsGroup owns group, not owner, under non-root UID 65532).
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"voice.token", "face.token"} {
		path := filepath.Join(dir, name)
		if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) != "" {
			continue
		}
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		data := []byte(hex.EncodeToString(b) + "\n")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return err
		}
	}
	return nil
}
