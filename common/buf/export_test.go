package buf

// BufferReleasedForTest reports whether w holds no buffer.
func (w *BufferedWriter) BufferReleasedForTest() bool {
	w.Lock()
	defer w.Unlock()
	return w.buffer == nil
}
