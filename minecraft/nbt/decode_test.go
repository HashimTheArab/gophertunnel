package nbt

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestDecode_RejectsNestedListsPastDepthLimit(t *testing.T) {
	t.Parallel()

	raw := []byte{byte(tagStruct), 0x00, byte(tagSlice), 0x01, 'x'}
	for range maximumNestingDepth {
		raw = append(raw, byte(tagSlice), 0x02)
	}
	raw = append(raw, byte(tagByte), 0x00, byte(tagEnd))

	stream := bytes.NewBuffer(raw)
	d := NewDecoderWithEncoding(stream, NetworkLittleEndian)
	var v map[string]any
	err := d.Decode(&v)
	var depthErr MaximumDepthReachedError
	if !errors.As(err, &depthErr) {
		t.Fatalf("Decode() error = %v, want MaximumDepthReachedError", err)
	}

	next, err := MarshalEncoding(map[string]any{"y": byte(1)}, NetworkLittleEndian)
	if err != nil {
		t.Fatalf("MarshalEncoding() error = %v", err)
	}
	stream.Reset()
	stream.Write(next)
	if err := d.Decode(&v); err != nil {
		t.Fatalf("Decode() of the next record error = %v", err)
	}
	if v["y"] != byte(1) {
		t.Fatalf("next record = %v, want y=1", v)
	}
}

func TestEncode_RejectsNestedListsPastDepthLimit(t *testing.T) {
	t.Parallel()

	var list any = []byte{}
	for range maximumNestingDepth {
		list = []any{list}
	}
	_, err := MarshalEncoding(map[string]any{"x": list}, NetworkLittleEndian)
	var depthErr MaximumDepthReachedError
	if !errors.As(err, &depthErr) {
		t.Fatalf("MarshalEncoding() error = %v, want MaximumDepthReachedError", err)
	}
}

func TestDecode_SiblingNumericListsDoNotAccumulateDepth(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		list any
	}{
		{name: "byte", list: []byte{1}},
		{name: "int32", list: []int32{1}},
		{name: "int64", list: []int64{1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			m := make(map[string]any, 2*maximumNestingDepth)
			for i := range 2 * maximumNestingDepth {
				m[fmt.Sprint(i)] = test.list
			}
			raw, err := MarshalEncoding(m, NetworkLittleEndian)
			if err != nil {
				t.Fatalf("MarshalEncoding() error = %v", err)
			}
			var v map[string]any
			if err := UnmarshalEncoding(raw, &v, NetworkLittleEndian); err != nil {
				t.Fatalf("UnmarshalEncoding() error = %v", err)
			}
			if len(v) != len(m) {
				t.Fatalf("decoded %d entries, want %d", len(v), len(m))
			}
		})
	}
}
