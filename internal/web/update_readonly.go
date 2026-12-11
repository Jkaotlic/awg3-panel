//go:build readonly

package web

import "net/http"

// updateManager в read-only сборке пуст — пакет internal/updater не линкуется
// и не попадает в readonly-бинарь.
type updateManager interface{}

func (s *Server) registerUpdate(*http.ServeMux) {}
