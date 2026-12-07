package resource

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"path"
	"strings"
)

const (
	// matcherHeadSize is how much of a chunk a ChunkMatcher holds until the chunk before it arrives.
	matcherHeadSize = 32 << 10
	// maxMatcherFile bounds one file a ChunkMatcher reads, compressed or not.
	maxMatcherFile = 256 << 10
	// maxMatcherName and maxMatcherExtra bound a file's name and extra header fields.
	maxMatcherName, maxMatcherExtra = 1 << 10, 4 << 10
	// maxMatcherWork bounds the bytes a ChunkMatcher reads and inflates from one pack's files, each counting as
	// at least matcherFileWork.
	maxMatcherWork, matcherFileWork = 32 << 20, 1 << 10
	// maxMatcherRoots bounds the matches kept until the manifest is known.
	maxMatcherRoots = 16

	localHeaderSize = 30
	descriptorFlag  = 1 << 3
)

var (
	localHeader   = []byte("PK\x03\x04")
	centralHeader = []byte("PK\x01\x02")

	errUnfinished = errors.New("file continues in the next chunk")
)

// ChunkMatcher looks for a matching JSON file in one directory of a pack while the pack's chunks pass in
// any order, such as through a proxy between a server and its client. It never holds the pack: it searches
// each chunk for local file headers, and keeps only the edges that a file may cross.
//
// It can't read an archive whose local file headers are wrong, or a file that continues more than 32 KiB
// into the next chunk.
type ChunkMatcher struct {
	dir   string
	match func(data []byte) bool

	seen    []uint64 // bit set of added chunks
	count   uint32
	missing uint32
	heads   map[uint32][]byte // starts of the chunks whose previous chunk hasn't been added, by index
	tails   map[uint32][]byte // unfinished ends of chunks, by the next chunk's index
	held    int
	work    int

	manifestDir       string
	manifestDepth     int
	manifestAmbiguous bool
	roots             map[string]struct{} // lower-case parents of the directories with a match
}

// NewChunkMatcher returns a ChunkMatcher for a pack of count chunks. It looks at the JSON files below dir, a
// single directory name relative to the pack's manifest. Names match case-insensitively. match must not
// retain its argument.
func NewChunkMatcher(dir string, count uint32, match func(data []byte) bool) *ChunkMatcher {
	return &ChunkMatcher{
		dir: dir, match: match, count: count, missing: count, seen: make([]uint64, (uint64(count)+63)/64),
		heads: map[uint32][]byte{}, tails: map[uint32][]byte{}, roots: map[string]struct{}{},
	}
}

// Matched reports whether a file in the chunks added so far matched. It is final once Missing returns 0.
func (m *ChunkMatcher) Matched() bool {
	_, matched := m.roots[strings.ToLower(m.manifestDir)]
	return matched && m.manifestDepth > 0 && !m.manifestAmbiguous
}

// Missing returns how many chunks haven't been added.
func (m *ChunkMatcher) Missing() uint32 { return m.missing }

// Held returns how many bytes of chunks m holds.
func (m *ChunkMatcher) Held() int { return m.held }

// Add searches one chunk. It doesn't retain data, and ignores repeated chunks and ones past the count.
func (m *ChunkMatcher) Add(index uint32, data []byte) {
	if index >= m.count || m.added(index) {
		return
	}
	m.seen[index/64] |= 1 << (index % 64)
	m.missing--

	tail := m.search(data, len(data))
	if head, ok := m.heads[index+1]; ok {
		m.held -= len(head)
		delete(m.heads, index+1)
		m.search(append(bytes.Clone(tail), head...), len(tail))
	} else if len(tail) <= maxMatcherFile {
		m.tails[index+1] = bytes.Clone(tail)
		m.held += len(tail)
	}

	head := data[:min(len(data), matcherHeadSize)]
	if tail, ok := m.tails[index]; ok {
		m.held -= len(tail)
		delete(m.tails, index)
		m.search(append(tail, head...), len(tail))
	} else if index > 0 && !m.added(index-1) {
		m.heads[index] = bytes.Clone(head)
		m.held += len(head)
	}
}

func (m *ChunkMatcher) added(index uint32) bool { return m.seen[index/64]&(1<<(index%64)) != 0 }

// search reads the files whose header starts in data[:limit], and returns the part of data that may belong
// to a file continuing after it.
func (m *ChunkMatcher) search(data []byte, limit int) (tail []byte) {
	for at := 0; ; at++ {
		i := bytes.Index(data[at:], localHeader)
		if i < 0 || at+i >= limit {
			return data[max(len(data)-len(localHeader)+1, 0):]
		}
		at += i
		if m.readFile(data[at:]) != nil {
			return data[at:]
		}
	}
}

// readFile reads the file whose local header starts data. It fails only if the file doesn't end in data.
func (m *ChunkMatcher) readFile(data []byte) error {
	if len(data) < localHeaderSize {
		return errUnfinished
	}
	le := binary.LittleEndian
	nameEnd := localHeaderSize + int(le.Uint16(data[26:]))
	start := nameEnd + int(le.Uint16(data[28:]))
	// Other files' data may hold the signature by chance.
	if nameEnd-localHeaderSize > maxMatcherName || start-nameEnd > maxMatcherExtra {
		return nil
	}
	if len(data) < start {
		return errUnfinished
	}
	name := path.Clean(resourceArchivePath(string(data[localHeaderSize:nameEnd])))
	segments := pathSegments(name)
	if path.Base(name) == "manifest.json" {
		switch depth := len(segments); {
		case m.manifestDepth == 0 || depth < m.manifestDepth:
			m.manifestDir, m.manifestDepth, m.manifestAmbiguous = path.Dir(name), depth, false
		case depth == m.manifestDepth:
			m.manifestAmbiguous = true
		}
	}
	if !strings.EqualFold(path.Ext(name), ".json") || len(m.roots) == maxMatcherRoots || m.work >= maxMatcherWork {
		return nil
	}
	for i, segment := range segments[:len(segments)-1] {
		if !strings.EqualFold(segment, m.dir) {
			continue
		}
		content, err := m.readContent(data, start)
		if err == nil && content != nil && m.match(content) {
			m.roots[strings.ToLower(path.Join(".", strings.Join(segments[:i], "/")))] = struct{}{}
		}
		return err
	}
	return nil
}

// readContent returns the content, starting at start, of the file whose local header starts data, or nil if
// it can't be read.
func (m *ChunkMatcher) readContent(data []byte, start int) ([]byte, error) {
	le := binary.LittleEndian
	content := data[start:]
	m.work += matcherFileWork
	switch method, size := le.Uint16(data[8:]), int(le.Uint32(data[18:])); {
	case method == 8:
		// Deflated data marks its own end, so it needs no size.
		compressed := bytes.NewReader(content[:min(len(content), maxMatcherFile)])
		inflated, err := io.ReadAll(io.LimitReader(flate.NewReader(compressed), maxMatcherFile+1))
		m.work += len(inflated) + int(compressed.Size()) - compressed.Len()
		switch {
		case errors.Is(err, io.ErrUnexpectedEOF) && len(content) < maxMatcherFile:
			return nil, errUnfinished
		case err != nil || len(inflated) > maxMatcherFile:
			return nil, nil
		}
		return inflated, nil
	case method != 0 || size > maxMatcherFile:
		return nil, nil
	case le.Uint16(data[6:])&descriptorFlag == 0 || size > 0:
		if len(content) < size {
			return nil, errUnfinished
		}
		return content[:size], nil
	}
	// The size follows the data, in a descriptor with or without a signature, before the next header.
	for at := 12; at+len(localHeader) <= len(content) && at <= maxMatcherFile; at++ {
		m.work++
		if next := content[at : at+len(localHeader)]; !bytes.Equal(next, localHeader) && !bytes.Equal(next, centralHeader) {
			continue
		}
		switch size := int(le.Uint32(content[at-8:])); size {
		case at - 12, at - 16:
			return content[:size], nil
		}
	}
	if len(content) > maxMatcherFile {
		return nil, nil
	}
	return nil, errUnfinished
}
