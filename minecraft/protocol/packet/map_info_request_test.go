package packet

import (
	"bytes"
	"encoding/binary"
	"image/color"
	"reflect"
	"strings"
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

// TestMapInfoRequest_FullMapRoundTrips encodes a MapInfoRequest carrying a full 128x128 map worth
// of client pixels and decodes it with limits enabled. The default slice cap (4096) rejected this,
// so a real client reporting more than 4096 missing pixels had its map request silently dropped.
func TestMapInfoRequest_FullMapRoundTrips(t *testing.T) {
	t.Parallel()

	pixels := make([]protocol.PixelRequest, protocol.MaxMapInfoRequestClientPixels)
	for i := range pixels {
		pixels[i] = protocol.PixelRequest{Colour: color.RGBA{R: byte(i), G: byte(i >> 8), B: 1, A: 255}, Index: uint16(i)}
	}
	want := MapInfoRequest{MapID: -42, ClientPixels: pixels}

	var buf bytes.Buffer
	want.Marshal(protocol.NewWriter(&buf, 0))

	var got MapInfoRequest
	got.Marshal(protocol.NewReader(bytes.NewBuffer(buf.Bytes()), 0, true))

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-tripped MapInfoRequest mismatch:\n got %d pixels, mapID %d\nwant %d pixels, mapID %d",
			len(got.ClientPixels), got.MapID, len(want.ClientPixels), want.MapID)
	}
}

// TestMapInfoRequest_RejectsOverMapSize keeps a hard cap: a count beyond a 128x128 map is refused
// before any allocation, so a malformed or hostile peer cannot force an oversized ClientPixels slice.
func TestMapInfoRequest_RejectsOverMapSize(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if err := protocol.WriteVarint64(&buf, 0); err != nil { // MapID.
		t.Fatalf("write map id: %v", err)
	}
	count := make([]byte, 4)
	binary.LittleEndian.PutUint32(count, protocol.MaxMapInfoRequestClientPixels+1)
	buf.Write(count)

	err := recoverMarshalError(func() {
		var pk MapInfoRequest
		pk.Marshal(protocol.NewReader(bytes.NewBuffer(buf.Bytes()), 0, true))
	})
	if err == nil || !strings.Contains(err.Error(), "slice length was too long") {
		t.Fatalf("expected slice length limit error, got %v", err)
	}
}

func recoverMarshalError(f func()) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err, _ = recovered.(error)
		}
	}()
	f()
	return nil
}
