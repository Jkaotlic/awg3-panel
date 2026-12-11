//go:build readonly

package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Jkaotlic/awg3-panel/internal/config"
	"github.com/Jkaotlic/awg3-panel/internal/issuer"
	"golang.org/x/crypto/bcrypt"
)

type roStubReg struct{}

func (roStubReg) Metas() []issuer.IfaceMeta        { return nil }
func (roStubReg) Lister(string) (PeerLister, bool) { return nil, false }

func TestReadOnlyRejectsUpdateRoutesAndHTML(t *testing.T) {
	t.Parallel()
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(&config.Config{
		Auth: config.Auth{User: "admin", Bcrypt: string(hash)},
	}, roStubReg{})
	h := srv.Handler()

	for _, tc := range []struct {
		method, path string
		wantStatus   int
	}{
		{http.MethodGet, "/api/update/status", http.StatusNotFound},
		{http.MethodPost, "/api/update/apply", http.StatusNotFound},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.SetBasicAuth("admin", "secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 404/405", tc.method, tc.path, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{`id="updatebtn"`, `id="updatedlg"`, "/api/update/"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("readonly HTML leaked %q", forbidden)
		}
	}
}
