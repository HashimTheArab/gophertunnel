package protocol

import (
	"bytes"
	"strings"
	"testing"
)

func TestSliceUint32LengthKeepsElementAddresses(t *testing.T) {
	const count = maxSliceLength + 1
	var buf bytes.Buffer
	values := make([]addressTrackingElement, count)
	SliceUint32Length(NewWriter(&buf, 0), &values)

	var got []addressTrackingElement
	r := NewReader(bytes.NewReader(buf.Bytes()), 0, true)
	err := recoverReaderError(func() { SliceUint32Length(r, &got) })
	if err == nil || !strings.Contains(err.Error(), "slice length was too long") {
		t.Fatalf("expected the default slice length limit error, got %v", err)
	}

	SliceUint32Length(NewReader(&buf, 0, false), &got)
	if len(got) != count {
		t.Fatalf("decoded %d elements, want %d", len(got), count)
	}
	for i := range got {
		if got[i].address != &got[i] {
			t.Fatalf("element %d moved after being unmarshaled", i)
		}
	}
}

type addressTrackingElement struct {
	address *addressTrackingElement
	value   uint8
}

func (x *addressTrackingElement) Marshal(r IO) {
	r.Uint8(&x.value)
	x.address = x
}
