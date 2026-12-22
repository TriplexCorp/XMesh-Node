package terminalmeter

import (
	"errors"
	"io"
)

// ErrInvalidWrite permanently disqualifies this user's observation.
var ErrInvalidWrite = errors.New("terminalmeter: indeterminate writer result")

func (u *userState) meterErrorLocked() error {
	if u.invalidWrite {
		return ErrInvalidWrite
	}
	if u.overflow {
		return ErrOverflow
	}
	return nil
}

// UplinkWriter and DownlinkWriter count the prefix accepted by dst, even
// on error. Use exactly one accounting layer per byte. A successful Write
// says nothing about delivery to the receiving application.
func (s *Session) UplinkWriter(dst io.Writer) io.Writer {
	return trackedWriter{session: s, dst: dst, uplink: true}
}

func (s *Session) DownlinkWriter(dst io.Writer) io.Writer {
	return trackedWriter{session: s, dst: dst}
}

type trackedWriter struct {
	session *Session
	dst     io.Writer
	uplink  bool
}

func (w trackedWriter) Write(p []byte) (n int, err error) {
	s := w.session
	r, u := s.registry, s.user
	r.mu.Lock()
	if _, active := u.sessions[s]; !active || s.finished {
		r.mu.Unlock()
		return 0, ErrFinished
	}
	if u.fenced {
		r.mu.Unlock()
		return 0, ErrRevoked
	}
	if failure := u.meterErrorLocked(); failure != nil {
		r.mu.Unlock()
		return 0, failure
	}
	s.pending++
	r.mu.Unlock()

	// Never hold the registry lock across transport I/O. A panic or
	// Goexit must invalidate the observation before releasing the slot.
	returned := false
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !returned || n < 0 || n > len(p) {
			u.invalidWrite = true
			n, err = 0, ErrInvalidWrite
		} else {
			up, down := uint64(n), uint64(0)
			if !w.uplink {
				up, down = down, up
			}
			if failure := u.accountLocked(up, down); failure != nil {
				err = failure
			} else if err == nil && n < len(p) {
				err = io.ErrShortWrite
			}
		}
		s.pending--
		s.completeLocked()
	}()
	n, err = w.dst.Write(p)
	returned = true
	return n, err
}
