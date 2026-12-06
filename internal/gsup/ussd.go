package gsup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// ussdSession is one USSD dialogue between a handset (through its MSC/VLR)
// and the handler its code was routed to.
type ussdSession struct {
	mu       sync.Mutex
	key      string
	imsi     string
	sid      []byte
	origin   string // IPA name of the MSC/VLR
	route    *model.USSDRoute
	sub      *model.Subscriber
	member   *model.Member
	code     string
	invokeID int // invoke id of the handset's processUnstructuredSS-Request
	pending  int // invoke id of our open unstructuredSS-Request
	nextID   int
	last     time.Time
	req      *Message // the BEGIN message, for reply routing IEs
}

func ssKey(imsi string, sid []byte) string { return imsi + "/" + hex.EncodeToString(sid) }

func (s *Server) ssSession(key string) *ussdSession {
	s.ussdMu.Lock()
	defer s.ussdMu.Unlock()
	return s.ussd[key]
}

func (s *Server) ssStore(sess *ussdSession) {
	s.ussdMu.Lock()
	s.ussd[sess.key] = sess
	s.ussdMu.Unlock()
}

func (s *Server) ssDrop(key string) {
	s.ussdMu.Lock()
	delete(s.ussd, key)
	s.ussdMu.Unlock()
}

// USSDSessions reports open dialogues for the console.
func (s *Server) USSDSessions() int {
	s.ussdMu.Lock()
	defer s.ussdMu.Unlock()
	return len(s.ussd)
}

// ssSend answers the handset side with a session state and SS info.
func (s *Server) ssSend(c *Conn, req *Message, typ, state byte, info []byte) {
	r := s.reply(req, typ)
	r.Add(IESessionState, []byte{state})
	if info != nil {
		r.Add(IESSInfo, info)
	}
	if !r.Has(IEMessageClass) {
		r.Add(IEMessageClass, []byte{ClassUSSD})
	}
	_ = c.send(r)
}

// ssEndError closes a dialogue with a ReturnError component.
func (s *Server) ssEndError(c *Conn, req *Message, invokeID, code int) {
	s.ssSend(c, req, MsgProcSSRes, SessionEnd, ReturnError(invokeID, code))
}

func sessionState(m *Message) byte {
	if v := m.Get(IESessionState); len(v) == 1 {
		return v[0]
	}
	return SessionNone
}

// procSS handles Process-SS messages from MSCs and from EUSEs.
func (s *Server) procSS(ctx context.Context, c *Conn, m *Message) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	sid := m.Get(IESessionID)
	if imsi == "" || len(sid) == 0 {
		if m.Type == MsgProcSSReq {
			s.fail(c, m, CauseProtoErrUnspec)
		}
		return
	}
	key := ssKey(imsi, sid)
	state := sessionState(m)
	sess := s.ssSession(key)
	if sess == nil {
		if m.Type != MsgProcSSReq || state != SessionBegin {
			if state != SessionEnd && m.Type == MsgProcSSReq {
				s.ssSend(c, m, MsgProcSSErr, SessionEnd, nil)
			}
			return
		}
		s.ussdBegin(ctx, c, m, imsi, sid, key)
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.last = time.Now()
	if sess.route.Action == model.USSDEUSE {
		dest := sess.route.EUSE
		if c.Name() == sess.route.EUSE {
			dest = sess.origin
		}
		if to := s.conn(dest); to != nil {
			_ = to.send(m)
		}
		if state == SessionEnd || m.Type == MsgProcSSErr {
			s.ssDrop(key)
		}
		return
	}
	if c.Name() != sess.origin {
		return
	}
	if state == SessionEnd || m.Type == MsgProcSSErr {
		s.ssDrop(key)
		if sess.route.Action == model.USSDHTTP {
			go s.ussdApp(context.Background(), sess, "", "abort")
		}
		return
	}
	if sess.route.Action != model.USSDHTTP {
		return
	}
	comps, err := ParseComponents(m.Get(IESSInfo))
	if err != nil || len(comps) == 0 {
		s.ssDrop(key)
		s.ssEndError(c, sess.req, sess.invokeID, ErrUnexpectedDataValue)
		return
	}
	cp := comps[0]
	if cp.Type != CompReturnResult || cp.InvokeID != sess.pending {
		s.ssDrop(key)
		s.ssEndError(c, sess.req, sess.invokeID, ErrSystemFailure)
		go s.ussdApp(context.Background(), sess, "", "abort")
		return
	}
	s.ussdHTTPStep(ctx, c, sess, cp.Text(), "continue")
}

func (s *Server) ussdBegin(ctx context.Context, c *Conn, m *Message, imsi string, sid []byte, key string) {
	comps, err := ParseComponents(m.Get(IESSInfo))
	var inv *Component
	for i := range comps {
		if comps[i].Type == CompInvoke && comps[i].OpCode == OpProcessUSSRequest && comps[i].HasUSSD {
			inv = &comps[i]
			break
		}
	}
	if err != nil || inv == nil {
		s.log.Info("USSD request without a processUnstructuredSS-Request", "imsi", imsi, "unit", c.Name())
		invoke := 1
		if len(comps) > 0 && comps[0].InvokeID >= 0 {
			invoke = comps[0].InvokeID
		}
		s.ssEndError(c, m, invoke, ErrUnexpectedDataValue)
		return
	}
	code := inv.Text()
	sub, mem, err := s.c.Load(ctx, imsi)
	if err != nil {
		s.ssEndError(c, m, inv.InvokeID, ErrUnknownSubscriber)
		return
	}
	route := s.ussdRoute(ctx, mem.ID, code)
	s.c.Metrics.Series.Add("gsup", 1)
	if route == nil {
		s.log.Info("no USSD route", "imsi", imsi, "code", code)
		s.ssEndError(c, m, inv.InvokeID, ErrUnexpectedDataValue)
		return
	}
	s.c.Emit(ctx, model.Event{Type: "ussd", IMSI: imsi, MemberID: mem.ID, Interface: "GSUP", Node: c.Name(),
		Data: map[string]any{"code": code, "route": route.ID, "action": route.Action}})
	sess := &ussdSession{key: key, imsi: imsi, sid: append([]byte(nil), sid...), origin: c.Name(), route: route,
		sub: sub, member: mem, code: code, invokeID: inv.InvokeID, nextID: 1, last: time.Now(), req: m}
	switch route.Action {
	case model.USSDInternal:
		s.ssSend(c, m, MsgProcSSRes, SessionEnd, USSDResult(inv.InvokeID, OpProcessUSSRequest, internalUSSD(route.Handler, sub, mem, code)))
	case model.USSDEUSE:
		to := s.conn(route.EUSE)
		if to == nil {
			s.log.Warn("USSD entity not connected", "euse", route.EUSE, "code", code)
			s.ssEndError(c, m, inv.InvokeID, ErrSystemFailure)
			return
		}
		s.ssStore(sess)
		_ = to.send(m)
	case model.USSDHTTP:
		s.ssStore(sess)
		sess.mu.Lock()
		defer sess.mu.Unlock()
		s.ussdHTTPStep(ctx, c, sess, "", "begin")
	default:
		s.ssEndError(c, m, inv.InvokeID, ErrSystemFailure)
	}
}

// ussdRoute picks the route for a code: member routes before
// federation-wide ones, the longest prefix first.
func (s *Server) ussdRoute(ctx context.Context, member, code string) *model.USSDRoute {
	routes, _, err := store.List[model.USSDRoute](ctx, s.c.Store, store.Filter{})
	if err != nil {
		return nil
	}
	sort.SliceStable(routes, func(i, j int) bool {
		mi, mj := routes[i].MemberID == member, routes[j].MemberID == member
		if mi != mj {
			return mi
		}
		return len(routes[i].Prefix) > len(routes[j].Prefix)
	})
	for _, r := range routes {
		if !r.Enabled || r.MemberID != "" && r.MemberID != member {
			continue
		}
		if strings.HasPrefix(code, r.Prefix) {
			return r
		}
	}
	return nil
}

func internalUSSD(handler string, sub *model.Subscriber, mem *model.Member, code string) string {
	number := "none assigned"
	if sub.MSISDN != "" {
		number = "+" + sub.MSISDN
	}
	switch handler {
	case "own-msisdn":
		return "Your number is " + number
	case "own-imsi":
		return "Your IMSI is " + sub.IMSI
	case "own-info":
		return fmt.Sprintf("Number %s\nIMSI %s\nNetwork %s", number, sub.IMSI, mem.Name)
	case "echo":
		return "You sent " + code
	}
	return "Service unavailable"
}

// USSDAppRequest is the JSON body sent to an HTTP USSD application.
type USSDAppRequest struct {
	SessionID string `json:"session_id"`
	IMSI      string `json:"imsi"`
	MSISDN    string `json:"msisdn,omitempty"`
	Member    string `json:"member"`
	Code      string `json:"code"`
	Input     string `json:"input,omitempty"`
	State     string `json:"state"` // begin | continue | abort
	VLR       string `json:"vlr"`
}

// USSDAppResponse is the application's answer. Applications may instead
// answer text/plain in the "CON text" / "END text" convention used by
// common USSD gateways.
type USSDAppResponse struct {
	Text string `json:"text"`
	End  bool   `json:"end"`
}

// Sign returns the X-Hyperion-Signature value for a body.
func Sign(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) ussdApp(ctx context.Context, sess *ussdSession, input, state string) (*USSDAppResponse, error) {
	r := sess.route
	timeout := time.Duration(r.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > 15*time.Second {
		timeout = 5 * time.Second
	}
	body, _ := json.Marshal(USSDAppRequest{SessionID: hex.EncodeToString(sess.sid), IMSI: sess.imsi, MSISDN: sess.sub.MSISDN,
		Member: sess.member.ID, Code: sess.code, Input: input, State: state, VLR: sess.origin})
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Hyperion-HSS")
	if r.Secret != "" {
		ts := time.Now().Unix()
		req.Header.Set("X-Hyperion-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-Hyperion-Signature", Sign(r.Secret, ts, body))
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("ussd app answered %s", resp.Status)
	}
	if state == "abort" {
		return nil, nil
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		var out USSDAppResponse
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, fmt.Errorf("ussd app: %w", err)
		}
		return &out, nil
	}
	text := strings.TrimSpace(string(b))
	switch {
	case strings.HasPrefix(text, "CON "):
		return &USSDAppResponse{Text: text[4:]}, nil
	case strings.HasPrefix(text, "END "):
		return &USSDAppResponse{Text: text[4:], End: true}, nil
	}
	return &USSDAppResponse{Text: text, End: true}, nil
}

// ussdHTTPStep calls the application and shows its answer: a menu that
// waits for input, or the final text. sess.mu is held.
func (s *Server) ussdHTTPStep(ctx context.Context, c *Conn, sess *ussdSession, input, state string) {
	resp, err := s.ussdApp(ctx, sess, input, state)
	if err != nil {
		s.log.Warn("USSD application failed", "route", sess.route.ID, "err", err)
		s.ssDrop(sess.key)
		s.ssEndError(c, sess.req, sess.invokeID, ErrSystemFailure)
		return
	}
	if resp.End {
		s.ssDrop(sess.key)
		s.ssSend(c, sess.req, MsgProcSSRes, SessionEnd, USSDResult(sess.invokeID, OpProcessUSSRequest, resp.Text))
		return
	}
	sess.nextID++
	sess.pending = (sess.invokeID + sess.nextID) % 128
	s.ssSend(c, sess.req, MsgProcSSReq, SessionContinue, USSDInvoke(sess.pending, OpUSSRequest, resp.Text))
}

// reapUSSD ends dialogues nobody has answered within the timeout.
func (s *Server) reapUSSD(done <-chan struct{}) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		limit := s.cfg.USSDTimeout.Duration
		if limit <= 0 {
			limit = 60 * time.Second
		}
		var stale []*ussdSession
		s.ussdMu.Lock()
		for k, sess := range s.ussd {
			if time.Since(sess.last) > limit {
				stale = append(stale, sess)
				delete(s.ussd, k)
			}
		}
		s.ussdMu.Unlock()
		for _, sess := range stale {
			if c := s.conn(sess.origin); c != nil {
				s.ssEndError(c, sess.req, sess.invokeID, ErrSystemFailure)
			}
			if sess.route.Action == model.USSDHTTP {
				go s.ussdApp(context.Background(), sess, "", "abort")
			}
		}
	}
}
