// Package types defines common types used across the proxy package.
package types

import (
	"context"
	"net"
)

// AccountID represents a unique identifier for a NetBird account.
type AccountID string

// DialContextFunc dials a backend through the WireGuard tunnel.
type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)
