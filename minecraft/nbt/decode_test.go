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

	next, err := MarshalEncoding(map[string]any{"y": byte(1)}, NetworkLittleEndian)
	if err != nil {
		t.Fatalf("MarshalEncoding() error = %v", err)
	}

	for _, test := range []struct {
		name string
		read func(d *Decoder) error
	}{
		{name: "Decode", read: func(d *Decoder) error {
			var v map[string]any
			if err := d.Decode(&v); err != nil {
				return err
			}
			if v["y"] != byte(1) {
				return fmt.Errorf("next record = %v, want y=1", v)
			}
			return nil
		}},
		{name: "Skip", read: func(d *Decoder) error { return d.Skip() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			stream := bytes.NewBuffer(append([]byte(nil), raw...))
			d := NewDecoderWithEncoding(stream, NetworkLittleEndian)
			var v map[string]any
			err := d.Decode(&v)
			var depthErr MaximumDepthReachedError
			if !errors.As(err, &depthErr) {
				t.Fatalf("Decode() error = %v, want MaximumDepthReachedError", err)
			}

			stream.Reset()
			stream.Write(next)
			if err := test.read(d); err != nil {
				t.Fatalf("%s() of the next record error = %v", test.name, err)
			}
		})
	}
}

func TestEncode_RejectsNestedListsPastDepthLimit(t *testing.T) {
	t.Parallel()

	var list any = []byte{}
	for range maximumNestingDepth {
		list = []any{list}
	}
	var buf bytes.Buffer
	e := NewEncoderWithEncoding(&buf, NetworkLittleEndian)
	err := e.Encode(map[string]any{"x": list})
	var depthErr MaximumDepthReachedError
	if !errors.As(err, &depthErr) {
		t.Fatalf("Encode() error = %v, want MaximumDepthReachedError", err)
	}

	buf.Reset()
	if err := e.Encode(map[string]any{"y": byte(1)}); err != nil {
		t.Fatalf("Encode() of the next record error = %v", err)
	}
	var v map[string]any
	if err := UnmarshalEncoding(buf.Bytes(), &v, NetworkLittleEndian); err != nil {
		t.Fatalf("UnmarshalEncoding() error = %v", err)
	}
	if v["y"] != byte(1) {
		t.Fatalf("next record = %v, want y=1", v)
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
