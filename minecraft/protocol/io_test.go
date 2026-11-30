package protocol

import (
	"bytes"
	"testing"
)

func panics(f func()) (p bool) {
	defer func() { p = recover() != nil }()
	f()
	return false
}

// An enum with a value that has no name, a numeric name or a name used twice panics when declared.
func TestNewStringEnumPanics(t *testing.T) {
	for name, names := range map[string][]string{
		"missing first": {"", "b", "c"},
		"missing last":  {"a", "b"},
		"gap":           {"a", "", "c"},
		"number":        {"a", "-1", "c"},
		"duplicate":     {"a", "b", "a"},
	} {
		if !panics(func() { NewStringEnum[uint8]("test", 0, 3, names) }) {
			t.Errorf("%v: no panic", name)
		}
	}
	if !panics(func() { NewStringEnum[uint8]("test", 1, 3, []string{"x", "a", "b"}) }) {
		t.Error("name before first: no panic")
	}
	if !panics(func() { NewStringEnum[uint8]("test", 3, 3, []string{"a", "b", "c"}) }) {
		t.Error("first == end: no panic")
	}
}

// Valid values round-trip by name; unnamed values and unknown names fail.
func TestStringEnumMarshal(t *testing.T) {
	e := NewStringEnum[uint8]("test", 1, 3, []string{"", "a", "b"})
	write := func(v uint8) []byte {
		buf := new(bytes.Buffer)
		e.Marshal(NewWriter(buf, 0), &v)
		return buf.Bytes()
	}
	read := func(s string) (v uint8) {
		buf := new(bytes.Buffer)
		NewWriter(buf, 0).String(&s)
		e.Marshal(NewReader(buf, 0, false), &v)
		return v
	}

	if got := write(2); !bytes.Equal(got, []byte{1, 'b'}) {
		t.Errorf("write(2) = %x, want 0162", got)
	}
	if got := read("b"); got != 2 {
		t.Errorf("read(b) = %v, want 2", got)
	}
	for _, v := range []uint8{0, 3} {
		if !panics(func() { write(v) }) {
			t.Errorf("write(%v): no panic", v)
		}
	}
	for _, s := range []string{"", "0", "c", "B"} {
		if !panics(func() { read(s) }) {
			t.Errorf("read(%q): no panic", s)
		}
	}
}
