package resource

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// packArchive builds a pack whose manifest sits in a subdirectory, as servers ship them.
func packArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const testManifest = `{"format_version": 2, "header": {"name": "t", "uuid": "0b5b8f8e-5c5e-4c43-8f3e-0d2f6f5a1b01", "version": [1, 0, 0]},
"modules": [{"type": "resources", "uuid": "0b5b8f8e-5c5e-4c43-8f3e-0d2f6f5a1b02", "version": [1, 0, 0]}]}`

// zipFile is one archive member; sizes says where the writer put its sizes.
type zipFile struct {
	name, content string
	stored        bool
	sizes         string
}

// Where a zip writer put a member's sizes: the local header, a data descriptor after the data
// with or without its signature, or both.
const (
	inHeader     = "header"
	inDescriptor = "descriptor"
	inBare       = "bare descriptor"
	inBoth       = "both"
)

func zipArchive(files ...zipFile) []byte {
	var buf bytes.Buffer
	le := binary.LittleEndian
	for _, f := range files {
		data, method := []byte(f.content), uint16(0)
		if !f.stored {
			var packed bytes.Buffer
			w, _ := flate.NewWriter(&packed, flate.BestSpeed)
			_, _ = w.Write(data)
			_ = w.Close()
			data, method = packed.Bytes(), 8
		}
		sizes := le.AppendUint32(nil, crc32.ChecksumIEEE([]byte(f.content)))
		sizes = le.AppendUint32(sizes, uint32(len(data)))
		sizes = le.AppendUint32(sizes, uint32(len(f.content)))

		buf.WriteString("PK\x03\x04\x14\x00")
		var flags uint16
		if f.sizes != inHeader {
			flags = descriptorFlag
		}
		buf.Write(le.AppendUint16(le.AppendUint16(nil, flags), method))
		buf.Write(make([]byte, 4))
		if f.sizes == inHeader || f.sizes == inBoth {
			buf.Write(sizes)
		} else {
			buf.Write(make([]byte, 12))
		}
		buf.Write(le.AppendUint16(le.AppendUint16(nil, uint16(len(f.name))), 0))
		buf.WriteString(f.name)
		buf.Write(data)
		if f.sizes == inDescriptor || f.sizes == inBoth {
			buf.WriteString("PK\x07\x08")
		}
		if f.sizes != inHeader {
			buf.Write(sizes)
		}
	}
	buf.WriteString("PK\x01\x02 the rest of the central directory")
	return buf.Bytes()
}

func inOrder(n int) []int {
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	return order
}

// addChunks adds data to a matcher in chunks of size, in the order of a permutation.
func addChunks(t testing.TB, data []byte, size int, order func(n int) []int, match func([]byte) bool) *ChunkMatcher {
	t.Helper()
	chunks := slices.Collect(slices.Chunk(data, size))
	m := NewChunkMatcher("entity", uint32(len(chunks)), match)
	for _, i := range order(len(chunks)) {
		m.Add(uint32(i), chunks[i])
		m.Add(uint32(i), chunks[i])
	}
	if m.Missing() != 0 {
		t.Fatalf("%d chunks missing after adding all", m.Missing())
	}
	return m
}

// TestChunkMatcher_ZipLayouts finds a file however a zip writer marks where members end, wherever it
// crosses chunks and in whatever order those arrive.
func TestChunkMatcher_ZipLayouts(t *testing.T) {
	for _, sizes := range []string{inHeader, inDescriptor, inBare, inBoth} {
		for _, stored := range []bool{false, true} {
			data := zipArchive(
				zipFile{"sounds/", "", true, inHeader},
				zipFile{"empty.txt", "", stored, sizes},
				zipFile{"textures/a.png", strings.Repeat("PK\x03PK", 300) + "PK\x03\x04" + strings.Repeat("\xff", 40), stored, sizes},
				zipFile{"entity/a.json", "match", stored, sizes},
				zipFile{"entity/b.json", strings.Repeat("other", 20), stored, sizes},
				zipFile{"manifest.json", testManifest, stored, sizes},
			)
			at := bytes.Index(data, []byte("entity/a.json")) - localHeaderSize
			for size := 200; size < at+100; size++ {
				for _, order := range []func(int) []int{rand.Perm, inOrder} {
					calls := 0
					m := addChunks(t, data, size, order, func(data []byte) bool { calls++; return string(data) == "match" })
					if !m.Matched() || calls != 2 || m.Held() > 2*len(localHeader)*len(data)/size+matcherHeadSize {
						t.Fatalf("sizes in %s, stored %v, chunks of %d: matched %v, read %d files, held %d", sizes, stored, size, m.Matched(), calls, m.Held())
					}
				}
			}
		}
	}
}

// TestChunkMatcher_PackRoot matches only files below the directory beside the pack's manifest.
func TestChunkMatcher_PackRoot(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files []string
		want  bool
	}{
		{"root", []string{"entity/a.json", "manifest.json"}, true},
		{"deeper file", []string{"entity/mobs/a.JSON", "manifest.json"}, true},
		{"pack folder", []string{"My Pack/Entity/a.json", "my pack/manifest.json"}, true},
		{"Windows separators", []string{`Pack\entity\a.json`, `Pack\manifest.json`}, true},
		{"root manifest wins", []string{"entity/a.json", "textures/manifest.json", "manifest.json"}, true},
		{"subpack", []string{"manifest.json", "subpacks/low/entity/a.json"}, false},
		{"other folder", []string{"manifest.json", "textures/entity/a.json"}, false},
		{"not JSON", []string{"manifest.json", "entity/a.png"}, false},
		{"no manifest", []string{"entity/a.json"}, false},
		{"two manifests", []string{"a/entity/a.json", "a/manifest.json", "b/manifest.json"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var files []zipFile
			for _, name := range tt.files {
				files = append(files, zipFile{name, "{}", false, inDescriptor})
			}
			m := addChunks(t, zipArchive(files...), 1<<20, rand.Perm, func([]byte) bool { return true })
			if m.Matched() != tt.want {
				t.Fatalf("matched %v, want %v", m.Matched(), tt.want)
			}
		})
	}
}

// TestChunkMatcher_HoldsLittle keeps a large or hostile pack from growing the matcher.
func TestChunkMatcher_HoldsLittle(t *testing.T) {
	const size, count = 100 << 10, 300
	m := NewChunkMatcher("entity", count, func([]byte) bool { return true })
	// Every second chunk leaves each one waiting for both neighbours.
	for i := uint32(1); i < count; i += 2 {
		m.Add(i, make([]byte, size))
	}
	if limit := count / 2 * (matcherHeadSize + len(localHeader)); m.Held() > limit {
		t.Fatalf("held %d bytes, want at most %d", m.Held(), limit)
	}
	for i := uint32(0); i < count+10; i++ {
		m.Add(i, make([]byte, size))
	}
	if m.Missing() != 0 || m.Held() > len(localHeader) {
		t.Fatalf("held %d bytes with %d chunks missing after the last chunk", m.Held(), m.Missing())
	}

	bomb := zipArchive(zipFile{"entity/a.json", strings.Repeat("a", maxMatcherFile+1), false, inDescriptor})
	m = addChunks(t, bytes.Repeat(bomb, 1000), 1<<20, rand.Perm, func([]byte) bool { t.Error("read an oversized file"); return false })
	if m.work > maxMatcherWork+2*maxMatcherFile+matcherFileWork+1 {
		t.Fatalf("read %d bytes", m.work)
	}

	// Each of these makes the matcher look for its end in everything after it.
	endless := zipArchive(zipFile{"entity/a.json", "", true, inBare})[:localHeaderSize+len("entity/a.json")]
	read := 0
	hostile := slices.Concat(bytes.Repeat(endless, 1000), make([]byte, maxMatcherFile), zipArchive(zipFile{"entity/a.json", "{}", false, inHeader}))
	addChunks(t, hostile, 1<<20, inOrder, func([]byte) bool { read++; return false })
	if read != 0 {
		t.Fatal("kept reading files past the work limit")
	}
}

func BenchmarkChunkMatcher(b *testing.B) {
	content := make([]byte, 30<<20)
	for i := range content {
		content[i] = byte(rand.Uint32())
	}
	data := zipArchive(zipFile{"textures/a.png", string(content), true, inDescriptor}, zipFile{"manifest.json", testManifest, false, inDescriptor})
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		addChunks(b, data, 100<<10, rand.Perm, nil)
	}
}

// TestReadFile_ArchiveSeparators reads Windows-authored archives through slash paths.
func TestReadFile_ArchiveSeparators(t *testing.T) {
	for _, prefix := range []string{"", `MyPack\`} {
		t.Run(prefix, func(t *testing.T) {
			pack, err := ReadBytes(packArchive(t, map[string]string{
				prefix + "manifest.json":      testManifest,
				prefix + `Entity\player.json`: `{"test":true}`,
			}))
			if err != nil {
				t.Fatal(err)
			}
			if !pack.HasResourceFile("entity/player.json") {
				t.Fatal("slash path did not find Windows archive member")
			}
			data, err := pack.ReadFile("entity/player.json")
			if err != nil || string(data) != `{"test":true}` {
				t.Fatalf("ReadFile = %q, %v", data, err)
			}
			if pack.HasResourceFile("entity/../manifest.json") {
				t.Fatal("resource lookup accepted traversal")
			}
		})
	}
}
