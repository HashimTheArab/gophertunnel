package resource

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"path"
	"slices"
	"strings"

	"github.com/df-mc/jsonc"
	"github.com/google/uuid"
)

const (
	// matcherHeadSize is how much of a chunk a ChunkMatcher holds until the chunk before it arrives.
	matcherHeadSize = 32 << 10
	// maxMatcherFile bounds one file a ChunkMatcher reads, compressed or not.
	maxMatcherFile = 256 << 10
	// maxMatcherName and maxMatcherExtra bound a file's name and extra header fields.
	maxMatcherName, maxMatcherExtra = 1 << 10, 4 << 10
	// matcherChunkCost includes space for one ZIP end record per chunk.
	matcherChunkCost = 96
	// maxMatcherWork bounds the bytes a ChunkMatcher reads and inflates from the files at one depth, each
	// counting as at least matcherFileWork.
	maxMatcherWork, matcherFileWork = 32 << 20, 1 << 10
	// maxMatcherRoots bounds the matches kept until the manifest is known.
	maxMatcherRoots = 16
	// maxMatcherEnds bounds the ZIP end-record candidates kept per chunk.
	maxMatcherEnds = 8

	localHeaderSize = 30
	endRecordSize   = 22
	descriptorFlag  = 1 << 3
)

var (
	localHeader   = []byte("PK\x03\x04")
	centralHeader = []byte("PK\x01\x02")
	endRecord     = []byte("PK\x05\x06")

	errUnfinished = errors.New("file continues in the next chunk")
)

// ChunkMatcher looks for a matching JSON file in one directory of a pack while the pack's chunks pass in
// any order, such as through a proxy between a server and its client. It never holds the pack: it searches
// each chunk for local file headers, and keeps only the edges that a file may cross.
//
// It can't read an archive whose local file headers are wrong, or a file spanning three chunks. If the next
// chunk arrives first, only its first 32 KiB are available to finish the file.
type ChunkMatcher struct {
	rules []MatchRule

	chunks  []matcherChunk
	missing uint32
	held    int
	// work is kept per depth of dir, so files in folders like models/entity can't use up what the pack's own
	// dir needs. The last one covers everything deeper.
	work [4]int

	headers           uint64 // complete local signatures within individual chunks
	identity          *manifestIdentity
	manifestDir       string
	manifestDepth     int
	manifestAmbiguous bool
	incomplete        bool                  // a candidate exceeded a scan limit
	roots             []map[string]struct{} // per rule, lower-case parents of the directories with a match
}

// MatchRule is one question a ChunkMatcher answers about a pack: whether a file in Dir, a single directory
// name relative to the pack's manifest, matches. Names match case-insensitively.
type MatchRule struct {
	Dir string
	// Name, if set, matches a file directly in Dir, or in Dir of one of the pack's subpacks, by its base name.
	// The file is never read, so it can be of any type and size.
	Name func(base string) bool
	// Content matches a JSON file below Dir by its content when Name is nil. It must not retain its argument.
	Content func(data []byte) bool
}

type manifestIdentity struct {
	chunk   *matcherChunk
	offset  int
	id      uuid.UUID
	version string
}

// TrackIdentity enables manifest decoding for transfers identified by UUID alone. Call it before Add.
func (m *ChunkMatcher) TrackIdentity() { m.identity = &manifestIdentity{} }

// Identity returns the root manifest's UUID and version after all chunks arrive with tracking enabled.
// Extra local headers, including those inside a stored ZIP, leave the identity unresolved.
func (m *ChunkMatcher) Identity() (uuid.UUID, string, bool) {
	if m.identity == nil || m.missing != 0 || m.manifestAmbiguous || m.identity.id == uuid.Nil {
		return uuid.Nil, "", false
	}
	end := m.endRecord()
	if end == nil || m.localHeaders() != uint64(end.entries) {
		return uuid.Nil, "", false
	}
	return m.identity.id, m.identity.version, true
}

// Count split signatures in archive order, independently of which files the matcher could read.
func (m *ChunkMatcher) localHeaders() uint64 {
	count := m.headers
	var edge [6]byte
	for i := range m.chunks {
		chunk := &m.chunks[i]
		n := min(3, chunk.size)
		copy(edge[3:], chunk.first[:n])
		count += uint64(bytes.Count(edge[:3+n], localHeader))
		if n == 3 {
			copy(edge[:3], chunk.last[:])
		} else {
			copy(edge[:3], edge[n:n+3])
		}
	}
	return count
}

type matcherChunk struct {
	added       bool
	first, last [3]byte
	size        int
	ends        []matcherEnd
	head        []byte // the chunk's start, until the chunk before it is added
	tail        []byte // the unfinished end of the chunk before it, until this one is added
}

type matcherEnd struct {
	after   uint32 // bytes from the chunk boundary to the end of the ZIP comment
	entries uint16
}

// ChunkMatcherSize returns the initial Held value, capped at math.MaxInt.
func ChunkMatcherSize(count uint32) int {
	return int(min(uint64(count)*matcherChunkCost, math.MaxInt))
}

// NewChunkMatcher returns a ChunkMatcher for a pack of count chunks. It looks at the JSON files below dir, a
// single directory name relative to the pack's manifest. Names match case-insensitively. match must not
// retain its argument. It allocates memory for every chunk, so callers must bound the count a server claims.
func NewChunkMatcher(dir string, count uint32, match func(data []byte) bool) *ChunkMatcher {
	return NewChunkRuleMatcher(count, MatchRule{Dir: dir, Content: match})
}

// NewChunkRuleMatcher returns a ChunkMatcher that answers every rule in one pass over a pack of count chunks.
func NewChunkRuleMatcher(count uint32, rules ...MatchRule) *ChunkMatcher {
	roots := make([]map[string]struct{}, len(rules))
	for i := range roots {
		roots[i] = map[string]struct{}{}
	}
	return &ChunkMatcher{
		rules: rules, chunks: make([]matcherChunk, count), missing: count,
		held: ChunkMatcherSize(count), roots: roots,
	}
}

// Matched reports whether a file matched the first rule. An ambiguous root, truncated archive or
// incomplete search without a match leaves ok false.
func (m *ChunkMatcher) Matched() (matched, ok bool) { return m.MatchedRule(0) }

// MatchedRule reports, like Matched, whether a file matched the rule at index rule.
func (m *ChunkMatcher) MatchedRule(rule int) (matched, ok bool) {
	if m.manifestDepth == 0 || m.manifestAmbiguous || m.endRecord() == nil {
		return false, false
	}
	_, matched = m.roots[rule][strings.ToLower(m.manifestDir)]
	return matched, matched || !m.incomplete
}

// The end record and its declared comment must reach the end of the received bytes.
func (m *ChunkMatcher) endRecord() *matcherEnd {
	size := 0
	for i := len(m.chunks) - 1; i >= 0 && size <= endRecordSize+65535; i-- {
		chunk := &m.chunks[i]
		for j, end := range chunk.ends {
			if int(end.after) == size {
				return &chunk.ends[j]
			}
		}
		size += chunk.size
	}
	return nil
}

// Missing returns how many chunks haven't been added.
func (m *ChunkMatcher) Missing() uint32 { return m.missing }

// Held returns how many bytes of memory m holds.
func (m *ChunkMatcher) Held() int { return m.held }

// Add searches one chunk. It doesn't retain data, and ignores repeated chunks and ones past the count.
func (m *ChunkMatcher) Add(index uint32, data []byte) {
	if index >= uint32(len(m.chunks)) || m.chunks[index].added {
		return
	}
	chunk := &m.chunks[index]
	chunk.added = true
	chunk.size = len(data)
	if m.identity != nil {
		m.headers += uint64(bytes.Count(data, localHeader))
		copy(chunk.first[:], data)
		copy(chunk.last[:], data[max(0, len(data)-3):])
	}
	m.missing--

	tail := m.search(chunk, data, len(data))
	if index+1 < uint32(len(m.chunks)) {
		if next := &m.chunks[index+1]; next.added {
			if len(tail) != 0 {
				m.join(chunk, bytes.Clone(tail), next.head)
			}
			m.held -= len(next.head)
			next.head = nil
		} else if len(tail) <= maxMatcherFile {
			next.tail = bytes.Clone(tail)
			m.held += len(tail)
		} else {
			m.incomplete = true
		}
	}

	head := data[:min(len(data), matcherHeadSize)]
	if index > 0 && !m.chunks[index-1].added {
		chunk.head = bytes.Clone(head)
		m.held += len(head)
	} else if len(chunk.tail) > 0 {
		m.held -= len(chunk.tail)
		m.join(&m.chunks[index-1], chunk.tail, data[:min(len(data), maxMatcherFile)])
		chunk.tail = nil
	}
}

// Only an unfinished file makes a miss inconclusive. ZIP comments can contain partial end records.
func (m *ChunkMatcher) join(chunk *matcherChunk, tail, head []byte) {
	if rest := m.search(chunk, append(tail, head...), len(tail)); bytes.HasPrefix(rest, localHeader) {
		m.incomplete = true
	}
}

// search reads the files whose header starts in data[:limit], and returns the part of data that may belong
// to a file continuing after it.
func (m *ChunkMatcher) search(chunk *matcherChunk, data []byte, limit int) (tail []byte) {
	// A ZIP comment can contain the end signature, including at the very end.
	for end := min(len(data), limit+len(endRecord)-1); end >= len(endRecord) && len(chunk.ends) < maxMatcherEnds; {
		at := bytes.LastIndex(data[:end], endRecord)
		// A join only needs records whose fixed header crossed the boundary.
		if at < 0 || limit < len(data) && at+endRecordSize <= limit {
			break
		}
		end = at
		if len(data)-at < endRecordSize {
			tail = data[at:]
			continue
		}
		stop := at + endRecordSize + int(binary.LittleEndian.Uint16(data[at+20:]))
		if stop >= len(data) {
			// Later chunks can arrive out of order, so any of these lengths may be right.
			old := max(1, cap(chunk.ends))
			chunk.ends = append(chunk.ends, matcherEnd{uint32(stop - limit), binary.LittleEndian.Uint16(data[at+10:])})
			m.held += (cap(chunk.ends) - old) * 8
		}
	}
	for at := 0; ; at++ {
		i := bytes.Index(data[at:], localHeader)
		if i < 0 || at+i >= limit {
			if tail != nil {
				return tail
			}
			// Only a split signature can start a new record here.
			for n := min(len(data), len(localHeader)-1); n > len(data)-limit; n-- {
				suffix := data[len(data)-n:]
				if bytes.HasPrefix(localHeader, suffix) || bytes.HasPrefix(endRecord, suffix) {
					return suffix
				}
			}
			return nil
		}
		at += i
		if m.readFile(data[at:], chunk, chunk.size-limit+at) != nil {
			return data[at:]
		}
	}
}

// readFile reads the file whose local header starts data. It fails only if the file doesn't end in data.
func (m *ChunkMatcher) readFile(data []byte, chunk *matcherChunk, offset int) error {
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
	stored := resourceArchivePath(string(data[localHeaderSize:nameEnd]))
	name := path.Clean(stored)
	segments := pathSegments(name)
	if path.Base(name) == "manifest.json" {
		depth, identity := len(segments), m.identity
		switch {
		case m.manifestDepth == 0 || depth < m.manifestDepth:
			m.manifestDir, m.manifestDepth, m.manifestAmbiguous = path.Dir(name), depth, false
			if identity != nil {
				*identity = manifestIdentity{chunk: chunk, offset: offset}
			}
		case depth == m.manifestDepth:
			// A split header is visited again when its successor arrives.
			if path.Dir(name) != m.manifestDir || identity != nil && (identity.chunk != chunk || identity.offset != offset) {
				m.manifestAmbiguous = true
			}
		}
		// ReadBytes ranks names as stored, so an unclean root name leaves the identity unresolved.
		if identity != nil && depth == m.manifestDepth && !m.manifestAmbiguous && name == stored {
			work := &m.work[min(depth-1, len(m.work)-1)]
			if err := identity.read(data, nameEnd, start, work); err != nil {
				return err
			}
		}
	}
	isJSON := strings.EqualFold(path.Ext(name), ".json")
	for i, rule := range m.rules {
		switch {
		case rule.Name != nil:
			m.matchName(i, segments)
		case isJSON:
			if err := m.matchContent(i, segments, data, nameEnd, start); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *ChunkMatcher) matchName(rule int, segments []string) {
	n := len(segments)
	if n < 2 || !strings.EqualFold(segments[n-2], m.rules[rule].Dir) || !m.rules[rule].Name(segments[n-1]) {
		return
	}
	dirs := segments[:n-2]
	if k := len(dirs); k >= 2 && strings.EqualFold(dirs[k-2], "subpacks") {
		dirs = dirs[:k-2]
	}
	root := strings.ToLower(path.Join(".", strings.Join(dirs, "/")))
	if _, ok := m.roots[rule][root]; !ok && len(m.roots[rule]) == maxMatcherRoots {
		m.incomplete = true
		return
	}
	m.roots[rule][root] = struct{}{}
}

func (m *ChunkMatcher) matchContent(rule int, segments []string, data []byte, nameEnd, start int) error {
	dir, roots := m.rules[rule].Dir, m.roots[rule]
	dirs := segments[:len(segments)-1]
	if m.manifestDepth > 0 {
		// The pack's root is never deeper than a manifest.
		dirs = dirs[:min(len(dirs), m.manifestDepth)]
	}
	depth := slices.IndexFunc(dirs, func(d string) bool { return strings.EqualFold(d, dir) })
	if depth < 0 {
		return nil
	}
	work := &m.work[min(depth, len(m.work)-1)]
	if *work >= maxMatcherWork || len(roots) == maxMatcherRoots {
		m.incomplete = true
		return nil
	}
	content, err := readContent(data, nameEnd, start, work)
	if err != nil || content == nil {
		m.incomplete = m.incomplete || err == nil
		return err
	}
	if !m.rules[rule].Content(content) {
		return nil
	}
	// The pack's folder may have dir's name too, so each one may be below the root.
	for i := depth; i < len(dirs) && len(roots) < maxMatcherRoots; i++ {
		if strings.EqualFold(dirs[i], dir) {
			roots[strings.ToLower(path.Join(".", strings.Join(dirs[:i], "/")))] = struct{}{}
		}
	}
	return nil
}

func (identity *manifestIdentity) read(data []byte, nameEnd, start int, work *int) error {
	if *work >= maxMatcherWork {
		return nil
	}
	content, err := readContent(data, nameEnd, start, work)
	if content == nil {
		return err
	}
	var manifest struct {
		Header struct {
			UUID    uuid.UUID
			Version *Version
		}
	}
	if jsonc.UnmarshalLenient(content, &manifest) == nil && manifest.Header.Version != nil {
		identity.id, identity.version = manifest.Header.UUID, versionString(*manifest.Header.Version)
	}
	return nil
}

// readContent returns the content, starting at start, of the file whose local header starts data, or nil if
// it can't be read. It adds what it read to work.
func readContent(data []byte, nameEnd, start int, work *int) ([]byte, error) {
	le := binary.LittleEndian
	content := data[start:]
	*work += matcherFileWork
	switch le.Uint16(data[8:]) {
	case 8:
		// Deflated data marks its own end, so it needs no size.
		compressed := bytes.NewReader(content[:min(len(content), maxMatcherFile)])
		inflated, err := io.ReadAll(io.LimitReader(flate.NewReader(compressed), maxMatcherFile+1))
		*work += len(inflated) + int(compressed.Size()) - compressed.Len()
		switch {
		case errors.Is(err, io.ErrUnexpectedEOF) && len(content) < maxMatcherFile:
			return nil, errUnfinished
		case err != nil || len(inflated) > maxMatcherFile:
			return nil, nil
		}
		return inflated, nil
	case 0:
	default:
		return nil, nil
	}
	size := uint64(le.Uint32(data[18:]))
	descriptor := le.Uint16(data[6:])&descriptorFlag != 0
	if size == 1<<32-1 {
		size = storedZIP64Size(data[nameEnd:start])
		if descriptor && size == 1<<32-1 {
			size = 0
		}
	}
	if size > maxMatcherFile {
		return nil, nil
	}
	if !descriptor || size > 0 {
		if uint64(len(content)) < size {
			return nil, errUnfinished
		}
		*work += int(size)
		return content[:size], nil
	}
	// The size follows the data, in a descriptor with or without a signature, before the next header.
	for at := 12; at+len(localHeader) <= len(content) && at <= maxMatcherFile; at++ {
		*work++
		if next := content[at : at+len(localHeader)]; !bytes.Equal(next, localHeader) && !bytes.Equal(next, centralHeader) {
			continue
		}
		if at >= 20 && le.Uint16(data[4:]) >= 45 {
			// ZIP64 descriptors use two 64-bit sizes, even for small entries.
			size := le.Uint64(content[at-16:])
			if size == le.Uint64(content[at-8:]) && (size == uint64(at-20) || at >= 24 && size == uint64(at-24)) {
				return content[:size], nil
			}
		}
		switch size := int64(le.Uint32(content[at-8:])); size {
		case int64(at) - 12, int64(at) - 16:
			return content[:size], nil
		}
	}
	if len(content) > maxMatcherFile {
		return nil, nil
	}
	return nil, errUnfinished
}

// Stored entries have equal sizes, so the first ZIP64 size suffices whichever field overflowed.
func storedZIP64Size(extra []byte) uint64 {
	le := binary.LittleEndian
	for len(extra) >= 4 {
		id, n := le.Uint16(extra), int(le.Uint16(extra[2:]))
		extra = extra[4:]
		if n > len(extra) {
			break
		}
		if id == 1 && n >= 8 {
			return le.Uint64(extra)
		}
		extra = extra[n:]
	}
	return 1<<32 - 1
}
