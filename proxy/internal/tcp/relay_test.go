package tcp

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/proxy/internal/netutil"
)

func TestRelay_BidirectionalCopy(t *testing.T) {
	srcClient, srcServer := net.Pipe()
	dstClient, dstServer := net.Pipe()

	logger := log.NewEntry(log.StandardLogger())
	ctx := context.Background()

	srcData := []byte("hello from src")
	dstData := []byte("hello from dst")

	// dst side: write response first, then read + close.
	go func() {
		_, _ = dstClient.Write(dstData)
		buf := make([]byte, 256)
		_, _ = dstClient.Read(buf)
		dstClient.Close()
	}()

	// src side: read the response, then send data + close.
	go func() {
		buf := make([]byte, 256)
		_, _ = srcClient.Read(buf)
		_, _ = srcClient.Write(srcData)
		srcClient.Close()
	}()

	s2d, d2s := Relay(ctx, logger, srcServer, dstServer, 0)

	assert.Equal(t, int64(len(srcData)), s2d, "bytes src→dst")
	assert.Equal(t, int64(len(dstData)), d2s, "bytes dst→src")
}

func TestRelay_ContextCancellation(t *testing.T) {
	srcClient, srcServer := net.Pipe()
	dstClient, dstServer := net.Pipe()
	defer srcClient.Close()
	defer dstClient.Close()

	logger := log.NewEntry(log.StandardLogger())
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		Relay(ctx, logger, srcServer, dstServer, 0)
		close(done)
	}()

	// Cancel should cause Relay to return.
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Relay did not return after context cancellation")
	}
}

func TestRelay_OneSideClosed(t *testing.T) {
	srcClient, srcServer := net.Pipe()
	dstClient, dstServer := net.Pipe()
	defer dstClient.Close()

	logger := log.NewEntry(log.StandardLogger())
	ctx := context.Background()

	// Close src immediately — relay should complete without hanging.
	srcClient.Close()

	done := make(chan struct{})
	go func() {
		Relay(ctx, logger, srcServer, dstServer, 0)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Relay did not return after one side closed")
	}
}

func TestRelay_LargeTransfer(t *testing.T) {
	srcClient, srcServer := net.Pipe()
	dstClient, dstServer := net.Pipe()

	logger := log.NewEntry(log.StandardLogger())
	ctx := context.Background()

	// 1MB of data.
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i % 256)
	}

	go func() {
		_, _ = srcClient.Write(data)
		srcClient.Close()
	}()

	go func() {
		received, _ := io.ReadAll(dstClient)
		assert.Equal(t, data, received)
		dstClient.Close()
	}()

	s2d, _ := Relay(ctx, logger, srcServer, dstServer, 0)
	assert.Equal(t, int64(len(data)), s2d, "should transfer all bytes")
}

func TestIsExpectedError(t *testing.T) {
	assert.True(t, netutil.IsExpectedError(net.ErrClosed))
	assert.True(t, netutil.IsExpectedError(context.Canceled))
	assert.True(t, netutil.IsExpectedError(io.EOF))
	assert.False(t, netutil.IsExpectedError(io.ErrUnexpectedEOF))
}
