//go:build !readonly

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Jkaotlic/awg3-panel/internal/config"
	"github.com/Jkaotlic/awg3-panel/internal/issuer"
	"github.com/Jkaotlic/awg3-panel/internal/updater"
	"golang.org/x/crypto/bcrypt"
)

type stubUpdater struct {
	statusFunc func(ctx context.Context, refresh bool) (updater.StatusReport, error)
	applyFunc  func(ctx context.Context, targetTag, requestedBy string) (updater.StatusReport, error)
}

func (s *stubUpdater) Status(ctx context.Context, refresh bool) (updater.StatusReport, error) {
	return s.statusFunc(ctx, refresh)
}

func (s *stubUpdater) Apply(ctx context.Context, targetTag, requestedBy string) (updater.StatusReport, error) {
	return s.applyFunc(ctx, targetTag, requestedBy)
}

type stubUpdateReg struct{}

func (stubUpdateReg) Metas() []issuer.IfaceMeta        { return nil }
func (stubUpdateReg) Lister(string) (PeerLister, bool) { return nil, false }

type stubUpdateMutReg struct{}

func (stubUpdateMutReg) Mutator(string) (PeerMutator, bool) { return nil, false }

func newUpdateHTTPHandler(t *testing.T, u updateManager) http.Handler {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Auth: config.Auth{
			User:   "admin",
			Bcrypt: string(hash),
		},
	}
	srv := NewServerWithMutator(cfg, stubUpdateReg{}, stubUpdateMutReg{})
	srv.SetUpdater(u)
	return srv.Handler()
}

func TestUpdateStatusAndApplyHandlers(t *testing.T) {
	t.Parallel()
	var gotRefresh bool
	var gotTag, gotUser string
	var applyErr error

	h := newUpdateHTTPHandler(t, &stubUpdater{
		statusFunc: func(_ context.Context, refresh bool) (updater.StatusReport, error) {
			gotRefresh = refresh
			return updater.StatusReport{
				CurrentVersion:   "v0.5.4",
				LatestTag:        "v0.5.5",
				UpdateAvailable:  true,
				UpdaterInstalled: true,
				State:            "idle",
			}, nil
		},
		applyFunc: func(_ context.Context, targetTag, requestedBy string) (updater.StatusReport, error) {
			gotTag = targetTag
			gotUser = requestedBy
			if applyErr != nil {
				return updater.StatusReport{}, applyErr
			}
			return updater.StatusReport{
				CurrentVersion:   "v0.5.4",
				TargetTag:        targetTag,
				UpdaterInstalled: true,
				State:            "queued",
			}, nil
		},
	})

	// Unauthenticated request fails with 401.
	req := httptest.NewRequest(http.MethodGet, "/api/update/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET = %d, want 401", rec.Code)
	}

	// Authenticated status with ?refresh=1.
	req = httptest.NewRequest(http.MethodGet, "/api/update/status?refresh=1", nil)
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !gotRefresh {
		t.Fatalf("GET status?refresh=1 = %d (refresh=%v), want 200 (refresh=true)", rec.Code, gotRefresh)
	}
	var rep updater.StatusReport
	if err := json.NewDecoder(rec.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if rep.LatestTag != "v0.5.5" || !rep.UpdateAvailable {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Cross-site POST is blocked before auth/handler with 403.
	req = httptest.NewRequest(http.MethodPost, "/api/update/apply", strings.NewReader(`{"target_tag":"v0.5.5"}`))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST = %d, want 403", rec.Code)
	}

	// Unknown JSON field rejected with 400.
	req = httptest.NewRequest(http.MethodPost, "/api/update/apply", strings.NewReader(`{"target_tag":"v0.5.5","extra":1}`))
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field POST = %d, want 400", rec.Code)
	}

	// Error status mappings.
	for _, tc := range []struct {
		err  error
		want int
	}{
		{updater.ErrInvalidTag, http.StatusBadRequest},
		{updater.ErrUpdaterNotInstalled, http.StatusPreconditionFailed},
		{updater.ErrUpdateInProgress, http.StatusConflict},
	} {
		applyErr = tc.err
		req = httptest.NewRequest(http.MethodPost, "/api/update/apply", strings.NewReader(`{"target_tag":"v0.5.5"}`))
		req.SetBasicAuth("admin", "secret")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("Apply(%v) HTTP = %d, want %d", tc.err, rec.Code, tc.want)
		}
	}

	// Success returns 202 Accepted and passes user.
	applyErr = nil
	req = httptest.NewRequest(http.MethodPost, "/api/update/apply", strings.NewReader(`{"target_tag":"v0.5.5"}`))
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("Apply valid HTTP = %d, want 202", rec.Code)
	}
	if gotTag != "v0.5.5" || gotUser != "admin" {
		t.Fatalf("Apply args = (%q, %q), want (v0.5.5, admin)", gotTag, gotUser)
	}

	// Index HTML places #updatedlg outside tab-specific <section data-tab="peers">.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	html := rec.Body.String()
	dlgIdx := strings.Index(html, `id="updatedlg"`)
	peersIdx := strings.Index(html, `<section data-tab="peers">`)
	if dlgIdx < 0 || peersIdx < 0 || dlgIdx > peersIdx {
		t.Fatalf("expected #updatedlg before peers tab section (dlgIdx=%d peersIdx=%d)", dlgIdx, peersIdx)
	}
}
