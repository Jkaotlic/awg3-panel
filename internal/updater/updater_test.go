package updater

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func installFakeHostUnits(t *testing.T) (systemdDir, libexecDir string) {
	t.Helper()
	systemdDir = filepath.Join(t.TempDir(), "systemd")
	libexecDir = filepath.Join(t.TempDir(), "libexec")
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(libexecDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"awg3panel-updater.path", "awg3panel-updater.service"} {
		if err := os.WriteFile(filepath.Join(systemdDir, name), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(libexecDir, "updater"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return systemdDir, libexecDir
}

func TestValidTagAndIsNewer(t *testing.T) {
	t.Parallel()
	valid := []string{"v0.5.4", "v1.0.0", "v10.20.30"}
	for _, tag := range valid {
		if !ValidTag(tag) {
			t.Errorf("ValidTag(%q) = false, want true", tag)
		}
	}
	invalid := []string{"", "0.5.4", "v0.5", "v0.5.4-rc1", "v0.5.4+1", "../v0.5.4", "v0.5.4/extra"}
	for _, tag := range invalid {
		if ValidTag(tag) {
			t.Errorf("ValidTag(%q) = true, want false", tag)
		}
	}

	cases := []struct {
		cur, lat string
		want     bool
	}{
		{"v0.5.4", "v0.5.5", true},
		{"0.5.4", "v0.5.5", true},
		{"v0.5.4", "v0.6.0", true},
		{"v0.5.4", "v1.0.0", true},
		{"v0.5.4+build1", "v0.5.5", true},
		{"v0.5.4", "v0.5.4", false},
		{"v0.5.5", "v0.5.4", false},
		{"v0.6.0", "v0.5.99", false},
		{"dev", "v0.5.5", false},
		{"", "v0.5.5", false},
		{"v0.5.4", "invalid", false},
	}
	for _, tc := range cases {
		if got := IsNewer(tc.cur, tc.lat); got != tc.want {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.cur, tc.lat, got, tc.want)
		}
	}
}

func TestStatusCacheBuildInfoAndErrorFallback(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	var failMode atomic.Bool
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Jkaotlic/awg3-panel/releases/latest":
			hits.Add(1)
			if failMode.Load() {
				http.Error(w, "rate limit", http.StatusTooManyRequests)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":     "v0.5.5",
				"name":         "Release v0.5.5",
				"html_url":     "https://github.com/Jkaotlic/awg3-panel/releases/tag/v0.5.5",
				"published_at": "2026-12-11T10:00:00Z",
				"body":         "Автообновление в 1 клик",
				"assets": []map[string]any{
					{
						"name":                 "BUILD_INFO",
						"browser_download_url": srvURL + "/assets/BUILD_INFO",
					},
				},
			})
		case "/assets/BUILD_INFO":
			_, _ = w.Write([]byte("panel_version=v0.5.5\ngo_toolchain=go version go1.27.5 linux/amd64\nengine_version=v3.1.20261116\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	systemdDir, libexecDir := installFakeHostUnits(t)
	mgr := New(Options{
		CurrentVersion: "v0.5.4",
		APIBase:        srv.URL,
		StateDir:       t.TempDir(),
		SystemdDir:     systemdDir,
		LibexecDir:     libexecDir,
		HTTPClient:     srv.Client(),
		CacheTTL:       6 * time.Hour,
		Now:            func() time.Time { return now },
	})

	rep, err := mgr.Status(context.Background(), false)
	if err != nil {
		t.Fatalf("Status() error: %v", err)
	}
	if !rep.UpdateAvailable || rep.LatestTag != "v0.5.5" || !rep.UpdaterInstalled {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.EngineVersion != "v3.1.20261116" || rep.GoToolchain != "go version go1.27.5 linux/amd64" {
		t.Fatalf("BUILD_INFO not parsed: %+v", rep)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 GitHub request, got %d", hits.Load())
	}

	// Within TTL, Status(false) uses cache.
	now = now.Add(time.Hour)
	if _, err := mgr.Status(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit (still 1 request), got %d", hits.Load())
	}

	// Force refresh with failing GitHub keeps stale release info and surfaces check_error.
	failMode.Store(true)
	rep, err = mgr.Status(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 GitHub requests after refresh, got %d", hits.Load())
	}
	if rep.LatestTag != "v0.5.5" || rep.CheckError == "" {
		t.Fatalf("expected stale release + check_error, got %+v", rep)
	}
}

func TestApplyValidationLockAndStatusFiles(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	systemdDir, libexecDir := installFakeHostUnits(t)
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	// Missing updater on host.
	notInstalled := New(Options{
		CurrentVersion: "v0.5.4",
		StateDir:       stateDir,
		SystemdDir:     t.TempDir(),
		LibexecDir:     t.TempDir(),
	})
	if _, err := notInstalled.Apply(context.Background(), "v0.5.5", "admin"); !errors.Is(err, ErrUpdaterNotInstalled) {
		t.Fatalf("expected ErrUpdaterNotInstalled, got %v", err)
	}

	mgr := New(Options{
		CurrentVersion: "v0.5.4",
		StateDir:       stateDir,
		SystemdDir:     systemdDir,
		LibexecDir:     libexecDir,
		Now:            func() time.Time { return now },
	})

	if _, err := mgr.Apply(context.Background(), "../bad", "admin"); !errors.Is(err, ErrInvalidTag) {
		t.Fatalf("expected ErrInvalidTag, got %v", err)
	}

	rep, err := mgr.Apply(context.Background(), "v0.5.5", "admin")
	if err != nil {
		t.Fatalf("Apply() error: %v", err)
	}
	if rep.State != "queued" || rep.TargetTag != "v0.5.5" {
		t.Fatalf("unexpected queued state: %+v", rep)
	}

	reqPath := filepath.Join(stateDir, requestFilename)
	info, err := os.Stat(reqPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("update.request.json mode = %o, want 0600", info.Mode().Perm())
	}

	// Second Apply while request exists returns ErrUpdateInProgress.
	if _, err := mgr.Apply(context.Background(), "v0.5.5", "admin"); !errors.Is(err, ErrUpdateInProgress) {
		t.Fatalf("expected ErrUpdateInProgress, got %v", err)
	}

	// Remove request, write running status -> still ErrUpdateInProgress.
	if err := os.Remove(reqPath); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(stateDir, statusFilename)
	if err := os.WriteFile(statusPath, []byte(`{"state":"running","target_tag":"v0.5.5","step":"download","updated_at":"2026-12-11T12:01:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Apply(context.Background(), "v0.5.5", "admin"); !errors.Is(err, ErrUpdateInProgress) {
		t.Fatalf("expected ErrUpdateInProgress for running status, got %v", err)
	}

	// Symlink request must be rejected cleanly.
	_ = os.Remove(statusPath)
	if err := os.Symlink("/etc/passwd", reqPath); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Apply(context.Background(), "v0.5.5", "admin"); err == nil {
		t.Fatal("expected symlink rejection on Apply")
	}
}
