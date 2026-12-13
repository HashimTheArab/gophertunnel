package resource

import "testing"

func TestChunkCount(t *testing.T) {
	for _, test := range []struct {
		name      string
		size      uint64
		chunkSize uint32
		want      uint32
		wantOK    bool
	}{
		{name: "empty", chunkSize: 16, wantOK: true},
		{name: "exact", size: 32, chunkSize: 16, want: 2, wantOK: true},
		{name: "partial", size: 33, chunkSize: 16, want: 3, wantOK: true},
		{name: "zero chunk size", size: 32},
		{name: "max index", size: 1 << 31, chunkSize: 1, want: 1 << 31, wantOK: true},
		{name: "index overflows int32", size: 1<<31 + 1, chunkSize: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := ChunkCount(test.size, test.chunkSize)
			if ok != test.wantOK {
				t.Fatalf("ok = %v, want %v", ok, test.wantOK)
			}
			if got != test.want {
				t.Fatalf("count = %d, want %d", got, test.want)
			}
		})
	}
}
