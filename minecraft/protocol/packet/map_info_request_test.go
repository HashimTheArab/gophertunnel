package packet

import (
	"bytes"
	"fmt"
	"image/color"
	"reflect"
	"strings"
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

func TestMapInfoRequestReadsFullMapFromClient(t *testing.T) {
	want := mapInfoRequest(128 * 128)
	got, err := decodeMapInfoRequest(encodeMapInfoRequest(want))
	if err != nil {
		t.Fatalf("decode full map: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("decoded map request differs from the one sent")
	}
}

func TestMapInfoRequestRejectsMorePixelsThanAMapHolds(t *testing.T) {
	_, err := decodeMapInfoRequest(encodeMapInfoRequest(mapInfoRequest(128*128 + 1)))
	if err == nil || !strings.Contains(err.Error(), "slice length was too long") {
		t.Fatalf("expected slice length limit error, got %v", err)
	}
}

func TestMapInfoRequestReservesNothingForATruncatedMap(t *testing.T) {
	buf := encodeMapInfoRequest(mapInfoRequest(128 * 128))
	buf.Truncate(buf.Len() - 1)
	pk, err := decodeMapInfoRequest(buf)
	if err == nil {
		t.Fatal("expected a truncated map to be rejected")
	}
	if reserved := cap(pk.ClientPixels); reserved != 0 {
		t.Fatalf("reserved %v pixels for a truncated map", reserved)
	}
}

func TestMapInfoRequestWireFormat(t *testing.T) {
	pk := &MapInfoRequest{MapID: -2, ClientPixels: []protocol.PixelRequest{
		{Colour: color.RGBA{R: 1, G: 2, B: 3, A: 4}, Index: 0x0506},
	}}
	want := []byte{3, 1, 0, 0, 0, 1, 2, 3, 4, 6, 5}
	if got := encodeMapInfoRequest(pk).Bytes(); !bytes.Equal(got, want) {
		t.Fatalf("encoded %v, want %v", got, want)
	}
}

func mapInfoRequest(pixels int) *MapInfoRequest {
	pk := &MapInfoRequest{MapID: -4294967295, ClientPixels: make([]protocol.PixelRequest, pixels)}
	for i := range pk.ClientPixels {
		pk.ClientPixels[i] = protocol.PixelRequest{
			Colour: color.RGBA{R: byte(i), G: byte(i >> 8), B: 0x7f, A: 0xff},
			Index:  uint16(i),
		}
	}
	return pk
}

func encodeMapInfoRequest(pk *MapInfoRequest) *bytes.Buffer {
	buf := new(bytes.Buffer)
	pk.Marshal(protocol.NewWriter(buf, 0))
	return buf
}

func decodeMapInfoRequest(buf *bytes.Buffer) (pk *MapInfoRequest, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	pk = new(MapInfoRequest)
	pk.Marshal(protocol.NewReader(buf, 0, true))
	return pk, nil
}
