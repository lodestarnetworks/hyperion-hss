package hss

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

// An open console event stream must not hold shutdown until its deadline.
func TestShutdownEndsEventStreams(t *testing.T) {
	s := startHSS(t)
	cl := login(t, s)
	req, _ := http.NewRequest("GET", "http://"+s.HTTPAddr.String()+"/api/v1/events/stream", nil)
	stream, err := cl.Do(req)
	if err != nil || stream.StatusCode != 200 {
		t.Fatalf("event stream: %v %v", err, stream)
	}
	defer stream.Body.Close()
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, stream.Body); close(ended) }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	s.Shutdown(ctx)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("shutdown took %v with an event stream open", d)
	}
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("event stream still open after shutdown")
	}
	s.Shutdown(ctx) // a second call is harmless
}
