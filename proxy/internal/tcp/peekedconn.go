package tcp

import (
	"bytes"
	"io"
	"net"
)

// peekedConn wraps a net.Conn and prepends previously peeked bytes
// so that readers see the full original stream transparently.
type peekedConn struct {
	net.Conn
	reader io.Reader
}

func newPeekedConn(conn net.Conn, peeked []byte) *peekedConn {
	return &peekedConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(peeked), conn),
	}
}

// Read replays the peeked bytes first, then reads from the underlying conn.
func (c *peekedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}
