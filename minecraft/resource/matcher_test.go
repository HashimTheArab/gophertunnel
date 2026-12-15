package resource

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"math"
	"math/rand/v2"
	"runtime"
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
	buf.WriteString("PK\x01\x02 the rest of the central directory PK\x05\x06")
	var end [18]byte
	le.PutUint16(end[4:], uint16(len(files)))
	le.PutUint16(end[6:], uint16(len(files)))
	buf.Write(end[:])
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
					if matched, _ := m.Matched(); !matched || calls != 2 || m.Held() != len(m.chunks)*matcherChunkCost {
						t.Fatalf("sizes in %s, stored %v, chunks of %d: matched %v, read %d files, held %d", sizes, stored, size, matched, calls, m.Held())
					}
				}
			}
		}
	}
}

// TestChunkMatcher_PackRoot matches only files below the directory beside the pack's manifest, and has no
// answer without one.
func TestChunkMatcher_PackRoot(t *testing.T) {
	for _, tt := range []struct {
		name     string
		files    []string
		want, ok bool
	}{
		{"root", []string{"entity/a.json", "manifest.json"}, true, true},
		{"deeper file", []string{"entity/mobs/a.JSON", "manifest.json"}, true, true},
		{"pack folder", []string{"My Pack/Entity/a.json", "my pack/manifest.json"}, true, true},
		{"pack folder named like the directory", []string{"Entity/entity/a.json", "Entity/manifest.json"}, true, true},
		{"Windows separators", []string{`Pack\entity\a.json`, `Pack\manifest.json`}, true, true},
		{"root manifest wins", []string{"entity/a.json", "textures/manifest.json", "manifest.json"}, true, true},
		{"subpack", []string{"manifest.json", "subpacks/low/entity/a.json"}, false, true},
		{"other folder", []string{"manifest.json", "textures/entity/a.json"}, false, true},
		{"not JSON", []string{"manifest.json", "entity/a.png"}, false, true},
		{"no manifest", []string{"entity/a.json"}, false, false},
		{"two manifests", []string{"a/entity/a.json", "a/manifest.json", "b/manifest.json"}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var files []zipFile
			for _, name := range tt.files {
				files = append(files, zipFile{name, "{}", false, inDescriptor})
			}
			for size := 120; size < 400; size++ {
				m := addChunks(t, zipArchive(files...), size, rand.Perm, func([]byte) bool { return true })
				if matched, ok := m.Matched(); matched != tt.want || ok != tt.ok {
					t.Fatalf("chunks of %d: matched %v, %v, want %v, %v", size, matched, ok, tt.want, tt.ok)
				}
			}
		})
	}
}

// TestChunkMatcher_CutOffPack has an answer only once the archive's end passed, wherever it crosses chunks.
func TestChunkMatcher_CutOffPack(t *testing.T) {
	data := packArchive(t, map[string]string{"manifest.json": testManifest})
	comment := "notePK\x05\x06"
	binary.LittleEndian.PutUint16(data[len(data)-2:], uint16(len(comment)))
	data = append(data, comment...)
	for size := 4; size <= len(data); size++ {
		for _, order := range [][2]int{{0, 1}, {1, 0}} {
			m := NewChunkMatcher("entity", 2, nil)
			for _, i := range order {
				m.Add(uint32(i), [][]byte{data[:size], data[size:]}[i])
			}
			if _, ok := m.Matched(); !ok {
				t.Fatalf("no answer for a whole pack split at %d", size)
			}
		}
	}
	for size := bytes.Index(data, centralHeader); size < len(data); size++ {
		m := NewChunkMatcher("entity", 1, nil)
		m.Add(0, data[:size])
		if _, ok := m.Matched(); ok {
			t.Fatalf("answered for a pack cut off at %d of %d bytes", size, len(data))
		}
	}
}

// Only the real end record reaches the end of the archive in either chunk order.
func TestChunkMatcher_EndRecordSignatures(t *testing.T) {
	fake := make([]byte, endRecordSize)
	copy(fake, endRecord)
	binary.LittleEndian.PutUint16(fake[20:], 0xffff)
	for _, tc := range []struct {
		name, payload, comment string
	}{
		{"payload", string(fake), "a comment"},
		{"comment", "", string(fake) + "more"},
		{"chunk end", "", string(fake[:20]) + "\x00\x00more"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := zipArchive(zipFile{"manifest.json", testManifest, true, inHeader},
				zipFile{"data.bin", tc.payload, true, inHeader})
			binary.LittleEndian.PutUint16(data[len(data)-2:], uint16(len(tc.comment)))
			start := len(data) - endRecordSize
			data = append(data, tc.comment...)
			for cut := start; cut <= len(data); cut++ {
				chunks := [][]byte{data[:cut], data[cut:]}
				for _, first := range []uint32{0, 1} {
					m := NewChunkMatcher("entity", 2, nil)
					m.TrackIdentity()
					m.Add(first, chunks[first])
					m.Add(1-first, chunks[1-first])
					_, ok := m.Matched()
					_, version, identified := m.Identity()
					if !ok || !identified || version != "1.0.0" {
						t.Errorf("cut %d, first %d: resolved %v, identified %v, version %q", cut-start, first, ok, identified, version)
					}
				}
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
	if limit := count * (matcherHeadSize/2 + len(localHeader) + matcherChunkCost); m.Held() > limit {
		t.Fatalf("held %d bytes, want at most %d", m.Held(), limit)
	}
	for i := uint32(0); i < count+10; i++ {
		m.Add(i, make([]byte, size))
	}
	if m.Missing() != 0 || m.Held() != count*matcherChunkCost {
		t.Fatalf("held %d bytes with %d chunks missing after the last chunk", m.Held(), m.Missing())
	}

	bomb := zipArchive(zipFile{"entity/a.json", strings.Repeat("a", maxMatcherFile+1), false, inDescriptor})
	m = addChunks(t, bytes.Repeat(bomb, 1000), 1<<20, rand.Perm, func([]byte) bool { t.Error("read an oversized file"); return false })
	if m.work[0] > maxMatcherWork+2*maxMatcherFile+matcherFileWork+1 {
		t.Fatalf("read %d bytes", m.work[0])
	}

	// Each of these makes the matcher look for its end in everything after it.
	endless := zipArchive(zipFile{"entity/a.json", "", true, inBare})[:localHeaderSize+len("entity/a.json")]
	read := 0
	hostile := slices.Concat(bytes.Repeat(endless, 1000), make([]byte, maxMatcherFile), zipArchive(zipFile{"entity/a.json", "{}", false, inHeader}))
	addChunks(t, hostile, 1<<20, inOrder, func([]byte) bool { read++; return false })
	if read != 0 {
		t.Fatal("kept reading files past the work limit")
	}

	// Hostile fake end-record signatures must stay bounded per chunk and be reflected in Held.
	fakeEndChunk := bytes.Repeat([]byte("PK\x05\x06\xff\xff\xff\xff"), size/8)
	m = NewChunkMatcher("entity", count, nil)
	for i := uint32(0); i < count; i++ {
		m.Add(i, fakeEndChunk)
	}
	baseHeld := count * matcherChunkCost
	maxHeld := baseHeld + count*(maxMatcherEnds-1)*8
	if m.Held() <= baseHeld || m.Held() > maxHeld {
		t.Fatalf("held %d bytes on fake end records, want (%d, %d]", m.Held(), baseHeld, maxHeld)
	}
}

// TestChunkMatcher_HeldCountsTinyChunks keeps a server from filling memory with chunks of almost no data.
func TestChunkMatcher_HeldCountsTinyChunks(t *testing.T) {
	const count = 1 << 16
	heap := func() int64 {
		var stats runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	before := heap()
	m := NewChunkMatcher("entity", count, nil)
	for i := uint32(1); i < count; i += 2 {
		m.Add(i, []byte{0})
	}
	// The slack covers what the runtime itself allocates meanwhile.
	if used := heap() - before; used > int64(m.Held())+256<<10 {
		t.Fatalf("uses %d bytes, reports %d", used, m.Held())
	}
	runtime.KeepAlive(m)
}

// TestChunkMatcher_OtherFoldersKeepWork finds a file after more models in models/entity than the matcher reads.
func TestChunkMatcher_OtherFoldersKeepWork(t *testing.T) {
	for _, root := range []string{"", "My Pack/"} {
		model := zipArchive(zipFile{root + "models/entity/a.json", strings.Repeat("a", maxMatcherFile), false, inHeader})
		data := append(bytes.Repeat(model, 2*maxMatcherWork/maxMatcherFile), zipArchive(
			zipFile{root + "entity/a.json", "match", false, inHeader},
			zipFile{root + "manifest.json", testManifest, false, inHeader},
		)...)
		m := addChunks(t, data, 100<<10, inOrder, func(data []byte) bool { return string(data) == "match" })
		if matched, _ := m.Matched(); !matched {
			t.Fatalf("models in %q hid the file", root)
		}
	}
}

// TestChunkMatcher_BoundsOverlappingFiles sends stored files that all contain the ones after them.
func TestChunkMatcher_BoundsOverlappingFiles(t *testing.T) {
	file := zipArchive(zipFile{"entity/a.json", "", true, inHeader})
	binary.LittleEndian.PutUint32(file[18:], maxMatcherFile)
	data := append(bytes.Repeat(file, 1000), make([]byte, maxMatcherFile)...)
	var read int
	addChunks(t, data, len(data), inOrder, func(data []byte) bool {
		read += len(data)
		return false
	})
	if read == 0 || read > maxMatcherWork {
		t.Fatalf("read %d bytes of a %d byte pack, want at most %d", read, len(data), maxMatcherWork)
	}
}

// TestChunkMatcher_HugeSizes survives sizes that don't fit an int. Run it with GOARCH=386: 64-bit ints fit them all.
func TestChunkMatcher_HugeSizes(t *testing.T) {
	inLocal := zipArchive(zipFile{"entity/a.json", "{}", true, inHeader})
	binary.LittleEndian.PutUint32(inLocal[18:], 1<<32-1)
	// The descriptor's size, -4 as an int32, is the next header's offset less 16.
	after := zipArchive(zipFile{"entity/a.json", "1234\xfc\xff\xff\xff5678PK\x03\x04", true, inBare})
	for _, data := range [][]byte{inLocal, after} {
		addChunks(t, data, 1<<20, inOrder, func([]byte) bool { return false })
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

// Small stored entries can carry ZIP64 sizes in a local extra field or a trailing descriptor.
func TestChunkMatcher_StoredZIP64(t *testing.T) {
	const name = "entity/a.json"
	for _, layout := range []string{inHeader, inDescriptor, inBare} {
		data := zipArchive(zipFile{name, "match", true, layout}, zipFile{"manifest.json", "{}", true, inHeader})
		le := binary.LittleEndian
		le.PutUint16(data[4:], 45)
		start := localHeaderSize + len(name)
		sizes := le.AppendUint64(le.AppendUint64(nil, 5), 5)
		if layout == inHeader {
			le.PutUint64(data[18:], ^uint64(0))
			extra := append([]byte{1, 0, 16, 0}, sizes...)
			le.PutUint16(data[28:], uint16(len(extra)))
			data = slices.Insert(data, start, extra...)
		} else {
			at := bytes.Index(data[start:], localHeader) + start
			data = slices.Replace(data, at-8, at, sizes...)
		}
		for size := start; size < start+45; size++ {
			m := addChunks(t, data, size, rand.Perm, func(b []byte) bool { return string(b) == "match" })
			if matched, ok := m.Matched(); !matched || !ok {
				t.Errorf("ZIP64 %s, chunk size %d: matched %v, ok %v", layout, size, matched, ok)
				break
			}
		}
	}
}

// A streaming download can finish a file beyond the out-of-order prefix without retaining more bytes.
func TestChunkMatcher_SequentialLongEntry(t *testing.T) {
	const size = 128 << 10
	body := strings.Repeat("x", 64<<10)
	data := zipArchive(zipFile{"pad", strings.Repeat(" ", size-24<<10), true, inHeader},
		zipFile{"entity/a.json", body, true, inHeader}, zipFile{"manifest.json", testManifest, true, inHeader})
	m := addChunks(t, data, size, inOrder, func(b []byte) bool { return string(b) == body })
	if matched, ok := m.Matched(); !matched || !ok {
		t.Fatal("lost an in-order file across the download boundary")
	}
}

// A file outside the retained edges leaves a miss undecided, even with every chunk present.
func TestChunkMatcher_IncompleteMiss(t *testing.T) {
	data := zipArchive(zipFile{"manifest.json", "{}", true, inHeader},
		zipFile{"entity/a.json", strings.Repeat("a", 112<<10), true, inHeader})
	reverse := func(n int) []int { order := inOrder(n); slices.Reverse(order); return order }
	for _, tc := range []struct {
		size  int
		order func(int) []int
	}{
		{64 << 10, reverse}, {48 << 10, inOrder},
	} {
		m := addChunks(t, data, tc.size, tc.order, func([]byte) bool { return true })
		if matched, ok := m.Matched(); matched || ok {
			t.Errorf("size %d: got (%v,%v) for unfinished file", tc.size, matched, ok)
		}
	}
	data = zipArchive(zipFile{"manifest.json", "{}", true, inHeader}, zipFile{"entity/hit.json", "match", true, inHeader}, zipFile{"entity/large.json", strings.Repeat("a", 112<<10), true, inHeader})
	m := addChunks(t, data, 48<<10, inOrder, func(b []byte) bool { return string(b) == "match" })
	if matched, ok := m.Matched(); !matched || !ok {
		t.Fatal("unfinished file discarded a confirmed match")
	}
}

func TestChunkMatcher_UnreadableCandidate(t *testing.T) {
	data := packArchive(t, map[string]string{"manifest.json": testManifest, "entity/player.json": strings.Repeat("x", maxMatcherFile+1)})
	m := addChunks(t, data, len(data), inOrder, func([]byte) bool { return true })
	if _, ok := m.Matched(); ok {
		t.Fatal("an oversized file produced a cacheable negative")
	}
}

func TestChunkMatcherSizeLargeCount(t *testing.T) {
	const count = 1 << 27
	if got, want := ChunkMatcherSize(count), int(min(uint64(count)*matcherChunkCost, math.MaxInt)); got != want {
		t.Fatalf("size = %d, want %d", got, want)
	}
}

func TestChunkMatcher_SplitManifestIdentity(t *testing.T) {
	for _, stored := range []bool{false, true} {
		data := zipArchive(zipFile{"pack/manifest.json", testManifest, stored, inDescriptor}, zipFile{"pack/entity/a.json", "hit", stored, inHeader})
		for _, cut := range []int{1, localHeaderSize + len("pack/manifest.json") + 6} {
			chunks := [][]byte{data[:cut], data[cut:]}
			for _, first := range []uint32{0, 1} {
				m := NewChunkMatcher("entity", 2, func(b []byte) bool { return string(b) == "hit" })
				m.TrackIdentity()
				m.Add(first, chunks[first])
				if _, _, ok := m.Identity(); ok {
					t.Fatal("identified unfinished pack")
				}
				m.Add(1-first, chunks[1-first])
				id, version, ok := m.Identity()
				if !ok || id.String() != "0b5b8f8e-5c5e-4c43-8f3e-0d2f6f5a1b01" || version != "1.0.0" {
					t.Fatalf("stored=%v cut=%d first=%d: got %v %q %v", stored, cut, first, id, version, ok)
				}
				if hit, ok := m.Matched(); !ok || !hit {
					t.Fatal("lost entity match")
				}
			}
		}
	}
}

func TestChunkMatcher_RootIdentity(t *testing.T) {
	root := zipFile{"manifest.json", strings.ReplaceAll(testManifest, "[1, 0, 0]", `"2.0"`), true, inHeader}
	nested := zipFile{"pack/manifest.json", testManifest, true, inHeader}
	for _, tc := range []struct {
		name  string
		files []zipFile
		want  string
	}{
		{"shallower last", []zipFile{nested, root}, "2.0.0"},
		{"shallower first", []zipFile{root, nested}, "2.0.0"},
		{"duplicate", []zipFile{root, root}, ""},
		{"invalid duplicate last", []zipFile{root, {"manifest.json", "{", false, inHeader}}, ""},
		{"invalid duplicate first", []zipFile{{"manifest.json", "{", false, inHeader}, root}, ""},
		{"two roots", []zipFile{nested, {"other/manifest.json", testManifest, true, inHeader}}, ""},
		{"missing version", []zipFile{nested, {"manifest.json", `{"header":{"uuid":"0b5b8f8e-5c5e-4c43-8f3e-0d2f6f5a1b01"}}`, true, inHeader}}, ""},
		{"oversize", []zipFile{nested, {"manifest.json", testManifest + strings.Repeat(" ", maxMatcherFile), true, inHeader}}, ""},
		{"invalid", []zipFile{nested, {"manifest.json", "{", false, inHeader}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewChunkMatcher("entity", 1, nil)
			m.TrackIdentity()
			m.Add(0, zipArchive(tc.files...))
			if _, version, ok := m.Identity(); ok != (tc.want != "") || version != tc.want {
				t.Fatalf("got %q, %v", version, ok)
			}
		})
	}
}

// A duplicate root manifest too large to finish from the held head still makes the identity ambiguous.
func TestChunkMatcher_UnfinishedDuplicateIdentity(t *testing.T) {
	dup := zipFile{"manifest.json", testManifest + strings.Repeat(" ", 48<<10), true, inHeader}
	data := zipArchive(zipFile{"manifest.json", testManifest, true, inHeader}, dup)
	cut := bytes.LastIndex(data, localHeader) + 100
	for _, first := range []uint32{0, 1} {
		m := NewChunkMatcher("entity", 2, nil)
		m.TrackIdentity()
		chunks := [][]byte{data[:cut], data[cut:]}
		m.Add(first, chunks[first])
		m.Add(1-first, chunks[1-first])
		if _, version, ok := m.Identity(); ok {
			t.Fatalf("first %d: identified duplicate manifests as %q", first, version)
		}
	}
}

// TestChunkMatcher_TruncatedIdentity leaves a pack cut off before its end record unidentified.
func TestChunkMatcher_TruncatedIdentity(t *testing.T) {
	data := zipArchive(zipFile{"manifest.json", testManifest, true, inHeader})
	m := NewChunkMatcher("entity", 1, nil)
	m.TrackIdentity()
	m.Add(0, data[:bytes.Index(data, centralHeader)])
	if _, _, ok := m.Identity(); ok {
		t.Fatal("identified truncated pack")
	}
}

// The shallowest manifest must be an entry of the pack itself.
func TestChunkMatcher_EmbeddedManifest(t *testing.T) {
	v2 := strings.ReplaceAll(testManifest, "[1, 0, 0]", "[2, 0, 0]")
	inner := packArchive(t, map[string]string{"manifest.json": v2, "entity/player.json": "hit"})
	for _, tc := range []struct{ name, file, content, want string }{
		{"outer", "manifest.json", v2, "2.0.0"},
		{"embedded", "pack/backup.zip", string(inner), ""},
		{"local record only", "pack/data.bin", string(inner[:bytes.Index(inner, centralHeader)]), ""},
		{"dot segments", "misc/other/../../manifest.json", v2, ""},
		{"trailing dot", "manifest.json/.", v2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := zip.NewWriter(&buf)
			for _, f := range [][2]string{{"a/b/manifest.json", testManifest}, {tc.file, tc.content}} {
				entry, err := w.CreateHeader(&zip.FileHeader{Name: f[0], Method: zip.Store})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = entry.Write([]byte(f[1])); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			data := buf.Bytes()
			outer, err := ReadBytes(data)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && outer.Version() != "1.0.0" || tc.want != "" && outer.Version() != tc.want {
				t.Fatal("invalid outer pack fixture")
			}
			for cut := 0; cut <= len(data); cut++ {
				chunks := [][]byte{data[:cut], data[cut:]}
				for _, first := range []uint32{0, 1} {
					m := NewChunkMatcher("entity", 2, func(b []byte) bool { return string(b) == "hit" })
					m.TrackIdentity()
					m.Add(first, chunks[first])
					m.Add(1-first, chunks[1-first])
					id, version, ok := m.Identity()
					if ok != (tc.want != "") || ok && (id != outer.UUID() || version != outer.Version()) {
						t.Fatalf("cut %d first %d: streamed %q, %v, outer %q", cut, first, version, ok, outer.Version())
					}
				}
			}
		})
	}
}

// Count each signature once even when its four bytes arrive separately.
func TestChunkMatcher_HeaderEdges(t *testing.T) {
	data := []byte("PK\x03\x04PK\x03\x04")
	m := NewChunkMatcher("entity", uint32(len(data)), nil)
	m.TrackIdentity()
	for i := len(data) - 1; i >= 0; i-- {
		m.Add(uint32(i), data[i:i+1])
	}
	if got := m.localHeaders(); got != 2 {
		t.Fatalf("counted %d headers, want 2", got)
	}
}

// TestChunkRuleMatcher_Names matches a file by name only directly in the directory beside the pack's
// manifest, without reading it, in the same pass as a content rule.
func TestChunkRuleMatcher_Names(t *testing.T) {
	page := strings.Repeat("\x89PNG", 5000)
	for _, tt := range []struct {
		name             string
		files            []string
		want, entity, ok bool
	}{
		{"root", []string{"font/glyph_E3.png", "manifest.json"}, true, false, true},
		{"pack folder", []string{"My Pack/FONT/glyph_e3.png", "my pack/manifest.json"}, true, false, true},
		{"Windows separators", []string{`Pack\font\glyph_E3.png`, `Pack\manifest.json`}, true, false, true},
		{"other name", []string{"font/glyph_E5.png", "manifest.json"}, false, false, true},
		{"deeper file", []string{"font/old/glyph_E3.png", "manifest.json"}, false, false, true},
		{"other folder", []string{"textures/font/glyph_E3.png", "manifest.json"}, false, false, true},
		{"both rules", []string{"entity/a.json", "font/glyph_E3.png", "manifest.json"}, true, true, true},
		{"subpack", []string{"manifest.json", "subpacks/low/font/glyph_E3.png"}, true, false, true},
		{"pack folder subpack", []string{"pack/manifest.json", "pack/Subpacks/low/font/glyph_E3.png"}, true, false, true},
		{"subpack's deeper file", []string{"manifest.json", "subpacks/low/font/old/glyph_E3.png"}, false, false, true},
		{"no manifest", []string{"font/glyph_E3.png"}, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var files []zipFile
			for _, name := range tt.files {
				content := "{}"
				if strings.HasSuffix(name, ".png") {
					content = page
				}
				files = append(files, zipFile{name, content, true, inDescriptor})
			}
			data := zipArchive(files...)
			for _, size := range []int{100, 333, 4096, len(data)} {
				chunks := slices.Collect(slices.Chunk(data, size))
				m := NewChunkRuleMatcher(uint32(len(chunks)),
					MatchRule{Dir: "entity", Content: func([]byte) bool { return true }},
					MatchRule{Dir: "font", Name: func(base string) bool { return strings.EqualFold(base, "glyph_E3.png") }},
				)
				for _, i := range rand.Perm(len(chunks)) {
					m.Add(uint32(i), chunks[i])
				}
				if matched, ok := m.MatchedRule(1); matched != tt.want || ok != tt.ok {
					t.Fatalf("chunks of %d: matched %v, %v, want %v, %v", size, matched, ok, tt.want, tt.ok)
				}
				if matched, ok := m.Matched(); matched != tt.entity || ok != tt.ok {
					t.Fatalf("chunks of %d: entity rule matched %v, %v, want %v, %v", size, matched, ok, tt.entity, tt.ok)
				}
				if m.Held() != len(chunks)*matcherChunkCost {
					t.Fatalf("chunks of %d: held %d after the last chunk", size, m.Held())
				}
			}
		})
	}
}
