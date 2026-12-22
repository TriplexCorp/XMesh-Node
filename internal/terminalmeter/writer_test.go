package terminalmeter

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"testing"
	"time"
)

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestFinishWaitsForBothWriterResults(t *testing.T) {
	r := New()
	id := scope()
	cancelled := make(chan struct{})
	s, err := r.Admit(id, func() { close(cancelled) })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 2)
	block := func(release chan struct{}, n int) writerFunc {
		return func([]byte) (int, error) {
			started <- struct{}{}
			select {
			case <-release:
				return n, io.ErrClosedPipe
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
	}
	up, down := make(chan struct{}), make(chan struct{})
	run := func(w io.Writer, want int) chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if n, err := w.Write(make([]byte, 4096)); n != want || err != io.ErrClosedPipe {
				t.Errorf("write = %d, %v", n, err)
			}
		}()
		return done
	}
	upDone := run(s.UplinkWriter(block(up, 137)), 137)
	downDone := run(s.DownlinkWriter(block(down, 4096)), 4096)
	wait := func(ch chan struct{}) {
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	wait(started)
	wait(started)
	fenced, stop := context.WithCancel(ctx)
	stop()
	if _, err := r.FenceAndWait(fenced, id); err != context.Canceled {
		t.Fatalf("drained despite blocked writes: %v", err)
	}
	wait(cancelled)
	if _, err := s.UplinkWriter(io.Discard).Write([]byte("x")); err != ErrRevoked {
		t.Fatalf("write after fence: %v", err)
	}
	s.Finish()
	s.Finish()
	close(up)
	wait(upDone)
	got, err := r.Inspect(id)
	if err != nil || got.ActiveSessions != 1 || got.Bytes != (Bytes{Uplink: 137}) || got.Refundable {
		t.Fatalf("premature drain: %+v %v", got, err)
	}
	close(down)
	wait(downDone)
	for i := 0; i < 2; i++ {
		got, err := r.FenceAndWait(ctx, id)
		if err != nil || got.ActiveSessions != 0 || got.Bytes != (Bytes{Uplink: 137, Downlink: 4096}) || got.Refundable {
			t.Fatalf("lost writer result: %+v %v", got, err)
		}
	}
}

func TestWriterFailureIsSticky(t *testing.T) {
	for _, tc := range []struct {
		name string
		dst  writerFunc
		want error
	}{
		{"negative", func([]byte) (int, error) { return -1, nil }, ErrInvalidWrite},
		{"excess", func([]byte) (int, error) { return 2, nil }, ErrInvalidWrite},
		{"panic", func([]byte) (int, error) { panic("transport") }, ErrInvalidWrite},
		{"overflow", func([]byte) (int, error) { return 1, nil }, ErrOverflow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New()
			s, err := r.Admit(scope(), func() {})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Account(0, math.MaxUint64); err != nil {
				t.Fatal(err)
			}
			func() {
				if tc.name == "panic" {
					defer func() {
						if recover() != "transport" {
							t.Fatal("lost transport panic")
						}
					}()
				}
				if _, err := s.DownlinkWriter(tc.dst).Write([]byte{1}); !errors.Is(err, tc.want) {
					t.Fatalf("write error: %v", err)
				}
			}()
			s.Finish()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := r.Inspect(scope()); err != tc.want {
				t.Fatalf("invalid counters visible: %v", err)
			}
			if _, err := r.FenceAndWait(ctx, scope()); err != tc.want {
				t.Fatalf("invalid observation: %v", err)
			}
		})
	}
}

func TestShortWriteAndCopiedSession(t *testing.T) {
	r := New()
	s, err := r.Admit(scope(), func() {})
	if err != nil {
		t.Fatal(err)
	}
	copyOfSession := *s
	w := s.UplinkWriter(writerFunc(func([]byte) (int, error) { return 3, nil }))
	if n, err := w.Write([]byte("abcd")); n != 3 || err != io.ErrShortWrite {
		t.Fatalf("short write = %d %v", n, err)
	}
	s.Finish()
	if err := copyOfSession.Account(9, 0); err != ErrFinished {
		t.Fatalf("stale handle changed counters: %v", err)
	}
	if _, err := w.Write([]byte("abcd")); err != ErrFinished {
		t.Fatalf("late write: %v", err)
	}
	if got, err := r.Inspect(scope()); err != nil || got.Bytes != (Bytes{Uplink: 3}) {
		t.Fatalf("incorrect prefix: %+v %v", got, err)
	}
}

func TestPipeReceiverClosesAfterPrefix(t *testing.T) {
	r := New()
	tx, rx := net.Pipe()
	defer tx.Close()
	defer rx.Close()
	if err := tx.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	s, err := r.Admit(scope(), func() { tx.Close() })
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		n   int
		err error
	}
	result := make(chan outcome, 1)
	go func() {
		n, err := s.UplinkWriter(tx).Write(make([]byte, 4096))
		result <- outcome{n, err}
	}()
	if _, err := io.ReadFull(rx, make([]byte, 137)); err != nil {
		t.Fatal(err)
	}
	s.Finish()
	got, err := r.Inspect(scope())
	if err != nil || got.ActiveSessions != 1 || got.Bytes != (Bytes{}) {
		t.Fatalf("unfinished pipe write: %+v %v", got, err)
	}
	rx.Close()
	if out := <-result; out.n != 137 || !errors.Is(out.err, io.ErrClosedPipe) {
		t.Fatalf("pipe write = %d, %v", out.n, out.err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err = r.FenceAndWait(ctx, scope())
	if err != nil || got.Bytes != (Bytes{Uplink: 137}) || got.ActiveSessions != 0 || got.Refundable {
		t.Fatalf("pipe prefix: %+v %v", got, err)
	}
}
