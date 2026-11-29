package master

import (
	"net/http"
	"time"

	"atoll/pkg/types"
)

func (s *Server) handleWriteShardCoverage(w http.ResponseWriter, r *http.Request) {
	var report types.WriteShardCoverageReport
	if err := decodeJSON(w, r, &report); err != nil {
		httpError(w, http.StatusBadRequest, "invalid shard coverage")
		return
	}
	if err := s.store.RecordWriteShardCoverage(report, time.Now()); err != nil {
		httpError(w, http.StatusConflict, "shard coverage rejected")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"recorded": true})
}
