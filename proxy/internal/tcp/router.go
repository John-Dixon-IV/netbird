package tcp

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/proxy/internal/types"
)

// sniHost is a typed key for SNI hostname lookups.
type sniHost = string

// RouteType specifies how a connection should be handled.
type RouteType int

const (
	// RouteHTTP routes the connection through the HTTP reverse proxy.
	RouteHTTP RouteType = iota
	// RouteTCP relays the connection directly to the backend (TLS passthrough).
	RouteTCP
)

const (
	// sniPeekTimeout is the deadline for reading the TLS ClientHello.
	sniPeekTimeout = 5 * time.Second
	// DefaultDrainTimeout is the default grace period for in-flight relay
	// connections to finish during shutdown.
	DefaultDrainTimeout = 30 * time.Second
	// DefaultMaxRelayConns is the default cap on concurrent TCP relay connections per router.
	DefaultMaxRelayConns = 4096
)

// DialResolver returns a DialContextFunc for the given account.
type DialResolver func(accountID types.AccountID) (types.DialContextFunc, error)

// Route describes where a connection for a given SNI should be sent.
type Route struct {
	Type      RouteType
	AccountID types.AccountID
	ServiceID string
	// Target is the backend address for TCP relay (e.g. "10.0.0.5:5432").
	Target string
	// ProxyProtocol enables sending a PROXY protocol v2 header to the backend.
	ProxyProtocol bool
}

// Router accepts raw TCP connections on a shared listener, peeks at
// the TLS ClientHello to extract the SNI, and routes the connection
// to either the HTTP reverse proxy or a direct TCP relay.
type Router struct {
	logger       *log.Logger
	// httpCh is immutable after construction — set only in NewRouter, nil in NewPortRouter.
	httpCh       chan net.Conn
	httpListener *chanListener
	mu           sync.RWMutex
	routes       map[sniHost]Route
	fallback     *Route
	dialResolve  DialResolver
	activeRelays sync.WaitGroup
	relaySem     chan struct{}
	drainDone    chan struct{}
}

// NewRouter creates a new SNI-based connection router.
func NewRouter(logger *log.Logger, dialResolve DialResolver, addr net.Addr) *Router {
	httpCh := make(chan net.Conn, 256)
	return &Router{
		logger:       logger,
		httpCh:       httpCh,
		httpListener: newChanListener(httpCh, addr),
		routes:       make(map[sniHost]Route),
		dialResolve:  dialResolve,
		relaySem:     make(chan struct{}, DefaultMaxRelayConns),
	}
}

// NewPortRouter creates a Router for a dedicated port without an HTTP
// channel. Connections that don't match any SNI route fall through to
// the fallback relay (if set) or are closed.
func NewPortRouter(logger *log.Logger, dialResolve DialResolver) *Router {
	return &Router{
		logger:      logger,
		routes:      make(map[sniHost]Route),
		dialResolve: dialResolve,
		relaySem:    make(chan struct{}, DefaultMaxRelayConns),
	}
}

// HTTPListener returns a net.Listener that yields connections routed
// to the HTTP handler. Use this with http.Server.ServeTLS.
func (r *Router) HTTPListener() net.Listener {
	return r.httpListener
}

// AddRoute registers or updates an SNI route.
// HTTP routes take precedence: a TCP route cannot overwrite an existing HTTP route.
func (r *Router) AddRoute(host string, route Route) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.routes[host]; ok && existing.Type == RouteHTTP && route.Type == RouteTCP {
		return
	}
	r.routes[host] = route
}

// RemoveRoute removes an SNI route.
func (r *Router) RemoveRoute(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.routes, host)
}

// SetFallback registers a catch-all route for connections that don't
// match any SNI route. On a port router this handles plain TCP relay;
// on the main router it takes priority over the HTTP channel.
func (r *Router) SetFallback(route Route) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fallback = &route
}

// RemoveFallback clears the catch-all fallback route.
func (r *Router) RemoveFallback() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fallback = nil
}

// IsEmpty returns true when the router has no SNI routes and no fallback.
func (r *Router) IsEmpty() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.routes) == 0 && r.fallback == nil
}

// Serve accepts connections from ln and routes them based on SNI.
// It blocks until ctx is canceled or ln is closed, then drains
// active relay connections up to DefaultDrainTimeout.
func (r *Router) Serve(ctx context.Context, ln net.Listener) error {
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
			if r.httpListener != nil {
				r.httpListener.Close()
			}
		case <-done:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				if ok := r.Drain(DefaultDrainTimeout); !ok {
					r.logger.Warn("timed out waiting for relay connections to drain")
				}
				return nil
			}
			r.logger.Debugf("SNI router accept: %v", err)
			continue
		}
		go r.handleConn(ctx, conn)
	}
}

// handleConn peeks at the TLS ClientHello and routes the connection.
func (r *Router) handleConn(ctx context.Context, conn net.Conn) {
	// Fast path: when no SNI routes and no HTTP channel exist (pure TCP
	// fallback port), skip the TLS peek entirely to avoid read errors on
	// non-TLS connections and reduce latency.
	if r.isFallbackOnly() {
		r.handleUnmatched(ctx, conn)
		return
	}

	if err := conn.SetReadDeadline(time.Now().Add(sniPeekTimeout)); err != nil {
		r.logger.Debugf("set SNI peek deadline: %v", err)
		_ = conn.Close()
		return
	}

	sni, wrapped, err := PeekClientHello(conn)
	if err != nil {
		r.logger.Debugf("SNI peek: %v", err)
		if wrapped != nil {
			r.handleUnmatched(ctx, wrapped)
		} else {
			_ = conn.Close()
		}
		return
	}

	// Clear the deadline for subsequent reads.
	if err := wrapped.SetReadDeadline(time.Time{}); err != nil {
		r.logger.Debugf("clear SNI peek deadline: %v", err)
		_ = wrapped.Close()
		return
	}

	route, ok := r.lookupRoute(sni)
	if !ok {
		r.handleUnmatched(ctx, wrapped)
		return
	}

	if route.Type == RouteHTTP {
		r.sendToHTTP(wrapped)
		return
	}

	r.relayTCP(ctx, wrapped, sni, route)
}

// isFallbackOnly returns true when the router has no SNI routes and no HTTP
// channel, meaning all connections should go directly to the fallback relay.
func (r *Router) isFallbackOnly() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.routes) == 0 && r.httpCh == nil
}

// handleUnmatched routes a connection that didn't match any SNI route.
// This includes ECH/ESNI connections where the cleartext SNI is empty.
// It tries the fallback relay first, then the HTTP channel, and closes
// the connection if neither is available.
func (r *Router) handleUnmatched(ctx context.Context, conn net.Conn) {
	r.mu.RLock()
	fb := r.fallback
	r.mu.RUnlock()

	if fb != nil {
		r.relayTCP(ctx, conn, "fallback", *fb)
		return
	}
	r.sendToHTTP(conn)
}

// lookupRoute returns the route for the given SNI host.
func (r *Router) lookupRoute(sni string) (Route, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	route, ok := r.routes[sni]
	return route, ok
}

// sendToHTTP feeds the connection to the HTTP handler via the channel.
// If no HTTP channel is configured (port router) or the listener is
// already closed, the connection is closed immediately.
func (r *Router) sendToHTTP(conn net.Conn) {
	if r.httpCh == nil || r.httpListener.IsClosed() {
		_ = conn.Close()
		return
	}
	select {
	case r.httpCh <- conn:
	default:
		r.logger.Warn("HTTP channel full, dropping connection")
		_ = conn.Close()
	}
}

// Drain waits for all active relay connections to finish, up to the given
// timeout. It returns true if all relays completed, false on timeout.
// A single background goroutine is created on first call and reused; it
// will exit once activeRelays reaches zero (guaranteed when the context
// is canceled, which closes all relay connections).
func (r *Router) Drain(timeout time.Duration) bool {
	r.mu.Lock()
	if r.drainDone == nil {
		done := make(chan struct{})
		go func() {
			r.activeRelays.Wait()
			close(done)
		}()
		r.drainDone = done
	}
	done := r.drainDone
	r.mu.Unlock()

	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// relayTCP dials the backend and starts a bidirectional relay.
func (r *Router) relayTCP(ctx context.Context, conn net.Conn, sni string, route Route) {
	select {
	case r.relaySem <- struct{}{}:
	default:
		r.logger.Warn("TCP relay connection limit reached, rejecting connection")
		_ = conn.Close()
		return
	}
	r.activeRelays.Add(1)
	defer func() {
		<-r.relaySem
		r.activeRelays.Done()
	}()

	entry := r.logger.WithFields(log.Fields{
		"sni":        sni,
		"service_id": route.ServiceID,
		"target":     route.Target,
	})

	dialFn, err := r.dialResolve(route.AccountID)
	if err != nil {
		entry.Warnf("failed to resolve dialer: %v", err)
		_ = conn.Close()
		return
	}

	backend, err := dialFn(ctx, "tcp", route.Target)
	if err != nil {
		entry.Warnf("failed to dial backend: %v", err)
		_ = conn.Close()
		return
	}

	if route.ProxyProtocol {
		if err := writeProxyProtoV2(conn, backend); err != nil {
			entry.Warnf("failed to write PROXY protocol header: %v", err)
			_ = conn.Close()
			_ = backend.Close()
			return
		}
	}

	entry.Debug("TCP relay started")
	s2d, d2s := Relay(ctx, entry, conn, backend, DefaultIdleTimeout)
	entry.Debugf("TCP relay ended (client→backend: %d bytes, backend→client: %d bytes)", s2d, d2s)
}
