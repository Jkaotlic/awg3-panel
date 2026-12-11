//go:build !readonly

package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/Jkaotlic/awg3-panel/internal/updater"
)

type updateManager interface {
	Status(ctx context.Context, refresh bool) (updater.StatusReport, error)
	Apply(ctx context.Context, targetTag, requestedBy string) (updater.StatusReport, error)
}

// SetUpdater attaches the release checker / update request writer used by
// /api/update/* in full builds.
func (s *Server) SetUpdater(u updateManager) {
	s.updater = u
}

func (s *Server) registerUpdate(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/update/status", s.handleUpdateStatus)
	mux.HandleFunc("POST /api/update/apply", s.handleUpdateApply)
}

func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if s.updater == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("менеджер обновлений не настроен"))
		return
	}
	refresh := r.URL.Query().Get("refresh") == "1"
	rep, err := s.updater.Status(r.Context(), refresh)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if s.updater == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("менеджер обновлений не настроен"))
		return
	}
	var req struct {
		TargetTag string `json:"target_tag"`
	}
	if err := decodeJSONObject(w, r, 4096, &req); err != nil {
		writeJSONRequestError(w, err)
		return
	}
	user, _, _ := r.BasicAuth()
	rep, err := s.updater.Apply(r.Context(), req.TargetTag, user)
	if err != nil {
		switch {
		case errors.Is(err, updater.ErrInvalidTag):
			writeError(w, http.StatusBadRequest, err)
		case errors.Is(err, updater.ErrUpdaterNotInstalled):
			writeError(w, http.StatusPreconditionFailed, err)
		case errors.Is(err, updater.ErrUpdateInProgress):
			writeError(w, http.StatusConflict, err)
		default:
			writeError(w, http.StatusInternalServerError, err)
		}
		return
	}
	writeJSON(w, http.StatusAccepted, rep)
}
