package resource

// ChunkCount returns how many chunks of chunkSize carry a pack of size bytes.
// It reports false for a zero chunk size or a count the protocol cannot index.
func ChunkCount(size uint64, chunkSize uint32) (uint32, bool) {
	if chunkSize == 0 {
		return 0, false
	}
	count := size / uint64(chunkSize)
	if size%uint64(chunkSize) != 0 {
		count++
	}
	if count > uint64(1)<<31 {
		return 0, false
	}
	return uint32(count), true
}
