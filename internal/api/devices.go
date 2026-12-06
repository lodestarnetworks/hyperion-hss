package api

import (
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/hyperion/internal/store"
)

func (s *Server) searchTAC(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	items, total, err := s.c.Store.SearchTACs(r.Context(), q.Get("q"), limit, offset)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Server) lookupTAC(w http.ResponseWriter, r *http.Request, p *Principal) {
	t, err := s.c.Store.LookupTAC(r.Context(), r.PathValue("tac"))
	if err != nil {
		writeErr(w, 404, "unknown TAC")
		return
	}
	writeJSON(w, 200, t)
}

// importTAC loads a device database from CSV (tac,make,model), the format
// VectorCore and PyHSS exports and the GSMA TAC files use. A header row is
// skipped automatically.
func (s *Server) importTAC(w http.ResponseWriter, r *http.Request, p *Principal) {
	cr := csv.NewReader(http.MaxBytesReader(w, r.Body, 256<<20))
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	var batch []store.TAC
	total, skipped := 0, 0
	flush := func() error {
		n, err := s.c.Store.PutTACs(r.Context(), batch)
		total += n
		skipped += len(batch) - n
		batch = batch[:0]
		return err
	}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeErr(w, 422, "CSV: "+err.Error())
			return
		}
		if len(rec) < 3 {
			skipped++
			continue
		}
		tac := strings.TrimSpace(rec[0])
		if strings.EqualFold(tac, "tac") {
			continue
		}
		batch = append(batch, store.TAC{TAC: tac, Make: strings.TrimSpace(rec[1]), Model: strings.TrimSpace(rec[2])})
		if len(batch) >= 5000 {
			if err := flush(); err != nil {
				s.fail(w, err)
				return
			}
		}
	}
	if err := flush(); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(r.Context(), p.Name, "", "import", "tac", "", strconv.Itoa(total)+" devices")
	writeJSON(w, 200, map[string]int{"imported": total, "skipped": skipped})
}

// sightings lists which subscribers used an IMEI (stolen device tracing),
// limited to the caller's member.
func (s *Server) sightings(w http.ResponseWriter, r *http.Request, p *Principal) {
	imei := r.URL.Query().Get("imei")
	if len(imei) < 8 {
		writeErr(w, 422, "imei is required")
		return
	}
	items, err := s.c.Store.IMEIHistory(r.Context(), "", imei, 200)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := items[:0]
	for _, x := range items {
		if p.Member == "" {
			out = append(out, x)
			continue
		}
		if sub, err := s.c.Store.Subscriber(r.Context(), x.IMSI); err == nil && sub.MemberID == p.Member {
			out = append(out, x)
		}
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

func (s *Server) subscriberIMEIs(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	items, err := s.c.Store.IMEIHistory(r.Context(), sub.IMSI, "", 100)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
