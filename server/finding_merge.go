package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// mergeFinding marks finding {id} as a duplicate of another finding and folds
// its evidence into that canonical finding (S4). Body: {"duplicate_of": <canonical finding id>}.
//
//	POST /api/exploration/findings/{id}/merge
//
// Both ids are findings-table ids (the ones in the findings list), not
// exploration node ids.
func (s *Server) mergeFinding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		DuplicateOf int64 `json:"duplicate_of"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.DuplicateOf <= 0 {
		writeErr(w, 400, "duplicate_of (canonical finding id) is required")
		return
	}
	res, err := s.m.pg.MergeFinding(id, body.DuplicateOf)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrFindingNotFound):
			writeErr(w, 404, err.Error())
		case errors.Is(err, db.ErrFindingMergeInvalid):
			writeErr(w, 400, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, res)
}
