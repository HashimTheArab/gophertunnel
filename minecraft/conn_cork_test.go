package minecraft

import (
	"log/slog"
	"net"
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/internal"
)

// corkRecorder is a transport that records Cork and Uncork calls.
type corkRecorder struct {
	net.Conn
	calls []string
}

func (c *corkRecorder) Cork()   { c.calls = append(c.calls, "cork") }
func (c *corkRecorder) Uncork() { c.calls = append(c.calls, "uncork") }

// Cork and Uncork reach a transport that supports them and are no-ops on one that does not.
func TestConnCorkReachesTransport(t *testing.T) {
	client, peer := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })

	transport := &corkRecorder{Conn: client}
	conn := newConn(transport, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	conn.Cork()
	conn.Uncork()
	if len(transport.calls) != 2 || transport.calls[0] != "cork" || transport.calls[1] != "uncork" {
		t.Fatalf("transport saw %v, want [cork uncork]", transport.calls)
	}

	plain := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	plain.Cork()
	plain.Uncork()
}
