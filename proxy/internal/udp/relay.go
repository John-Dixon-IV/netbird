package udp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/netbirdio/netbird/proxy/internal/netutil"
	"github.com/netbirdio/netbird/proxy/internal/types"
)

const (
	// sessionTTL is the idle timeout for UDP sessions before cleanup.
	sessionTTL = 30 * time.Second
	// cleanupInterval is how often the cleaner goroutine runs.
	cleanupInterval = time.Minute
	// maxPacketSize is the maximum UDP packet size we'll handle.
	maxPacketSize = 65535
	// DefaultMaxSessions is the default cap on concurrent UDP sessions per relay.
	DefaultMaxSessions = 1024
	// sessionCreateRate limits new session creation per second.
	sessionCreateRate = 50
	// sessionCreateBurst is the burst allowance for session creation.
	sessionCreateBurst = 100
)

// clientAddr is a typed key for UDP session lookups.
type clientAddr = string

// Relay listens for incoming UDP packets on a dedicated port and
// maintains per-client sessions that relay packets to a backend
// through the WireGuard tunnel.
type Relay struct {
	logger      *log.Entry
	listener    net.PacketConn
	target      string
	dialFunc    types.DialContextFunc
	maxSessions int

	mu       sync.RWMutex
	sessions map[clientAddr]*session

	bufPool     sync.Pool
	sessLimiter *rate.Limiter
	ctx         context.Context
	cancel      context.CancelFunc
}

type session struct {
	backend net.Conn
	addr    net.Addr
	// lastSeen stores the last activity timestamp as unix nanoseconds.
	lastSeen atomic.Int64
	cancel   context.CancelFunc
}

func (s *session) updateLastSeen() {
	s.lastSeen.Store(time.Now().UnixNano())
}

func (s *session) idleDuration() time.Duration {
	return time.Since(time.Unix(0, s.lastSeen.Load()))
}

// NewRelay creates a UDP relay for the given listener and backend target.
// maxSessions caps the number of concurrent sessions; use 0 for DefaultMaxSessions.
func NewRelay(
	parentCtx context.Context,
	logger *log.Entry,
	listener net.PacketConn,
	target string,
	dialFunc types.DialContextFunc,
	maxSessions int,
) *Relay {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	ctx, cancel := context.WithCancel(parentCtx)
	return &Relay{
		logger:      logger,
		listener:    listener,
		target:      target,
		dialFunc:    dialFunc,
		maxSessions: maxSessions,
		sessions:    make(map[clientAddr]*session),
		bufPool: sync.Pool{
			New: func() any {
				buf := make([]byte, maxPacketSize)
				return &buf
			},
		},
		sessLimiter: rate.NewLimiter(sessionCreateRate, sessionCreateBurst),
		ctx:         ctx,
		cancel:      cancel,
	}
}

// Serve starts the relay loop. It blocks until the context is canceled
// or the listener is closed.
func (r *Relay) Serve() {
	go r.cleanupLoop()

	for {
		bufp := r.bufPool.Get().(*[]byte)
		buf := *bufp

		n, addr, err := r.listener.ReadFrom(buf)
		if err != nil {
			r.bufPool.Put(bufp)
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.logger.Debugf("UDP read: %v", err)
			continue
		}

		data := buf[:n]
		sess, err := r.getOrCreateSession(addr)
		if err != nil {
			r.bufPool.Put(bufp)
			r.logger.Debugf("create UDP session for %s: %v", addr, err)
			continue
		}

		sess.updateLastSeen()

		if _, err := sess.backend.Write(data); err != nil {
			r.bufPool.Put(bufp)
			if !netutil.IsExpectedError(err) {
				r.logger.Debugf("UDP write to backend for %s: %v", addr, err)
			}
			continue
		}

		r.bufPool.Put(bufp)
	}
}

// getOrCreateSession returns an existing session or creates a new one.
func (r *Relay) getOrCreateSession(addr net.Addr) (*session, error) {
	key := addr.String()

	r.mu.RLock()
	sess, ok := r.sessions[key]
	r.mu.RUnlock()
	if ok {
		return sess, nil
	}

	// Create new session under write lock with double-check.
	r.mu.Lock()
	defer r.mu.Unlock()

	if sess, ok = r.sessions[key]; ok {
		return sess, nil
	}

	if len(r.sessions) >= r.maxSessions {
		return nil, fmt.Errorf("session limit reached (%d)", r.maxSessions)
	}

	if !r.sessLimiter.Allow() {
		return nil, fmt.Errorf("session creation rate limited")
	}

	backend, err := r.dialFunc(r.ctx, "udp", r.target)
	if err != nil {
		return nil, fmt.Errorf("dial backend %s: %w", r.target, err)
	}

	sessCtx, sessCancel := context.WithCancel(r.ctx)
	sess = &session{
		backend: backend,
		addr:    addr,
		cancel:  sessCancel,
	}
	sess.updateLastSeen()
	r.sessions[key] = sess

	// Start goroutine to relay packets from backend back to client.
	go r.relayBackendToClient(sessCtx, sess)

	r.logger.Debugf("UDP session created for %s", addr)
	return sess, nil
}

// relayBackendToClient reads packets from the backend and writes them
// back to the client through the public-facing listener.
func (r *Relay) relayBackendToClient(ctx context.Context, sess *session) {
	bufp := r.bufPool.Get().(*[]byte)
	defer r.bufPool.Put(bufp)
	buf := *bufp

	defer r.removeSession(sess)

	for {
		if ctx.Err() != nil {
			return
		}

		if err := sess.backend.SetDeadline(time.Now().Add(sessionTTL)); err != nil {
			r.logger.Debugf("set backend deadline for %s: %v", sess.addr, err)
			return
		}

		n, err := sess.backend.Read(buf)
		if err != nil {
			if netutil.IsTimeout(err) {
				if sess.idleDuration() > sessionTTL {
					r.logger.Debugf("UDP session %s idle timeout", sess.addr)
					return
				}
				continue
			}
			if !netutil.IsExpectedError(err) {
				r.logger.Debugf("UDP read from backend for %s: %v", sess.addr, err)
			}
			return
		}

		sess.updateLastSeen()

		if _, err := r.listener.WriteTo(buf[:n], sess.addr); err != nil {
			if !netutil.IsExpectedError(err) {
				r.logger.Debugf("UDP write to client %s: %v", sess.addr, err)
			}
			return
		}
	}
}

// cleanupLoop periodically removes idle sessions.
func (r *Relay) cleanupLoop() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			r.cleanupIdleSessions()
		}
	}
}

// cleanupIdleSessions closes sessions that have been idle for too long.
func (r *Relay) cleanupIdleSessions() {
	r.mu.Lock()
	defer r.mu.Unlock()

	for key, sess := range r.sessions {
		idle := sess.idleDuration()
		if idle > sessionTTL {
			r.logger.Debugf("UDP session %s idle for %s, closing", sess.addr, idle)
			// Delete before closing so getOrCreateSession never returns
			// a stale entry whose backend is being torn down.
			delete(r.sessions, key)
			sess.cancel()
			_ = sess.backend.Close()
		}
	}
}

// removeSession removes a session from the map if it still matches the
// given pointer. This is safe to call concurrently with cleanupIdleSessions
// because the identity check prevents double-close when both paths race.
func (r *Relay) removeSession(sess *session) {
	r.mu.Lock()
	key := sess.addr.String()
	if r.sessions[key] == sess {
		delete(r.sessions, key)
		sess.cancel()
		_ = sess.backend.Close()
	}
	r.mu.Unlock()
}

// Close stops the relay and all active sessions.
func (r *Relay) Close() {
	r.cancel()
	_ = r.listener.Close()

	r.mu.Lock()
	defer r.mu.Unlock()

	for key, sess := range r.sessions {
		sess.cancel()
		_ = sess.backend.Close()
		delete(r.sessions, key)
	}
}
