package buf

// BufferForTest returns the buffer w holds, nil for none.
func (w *BufferedWriter) BufferForTest() *Buffer {
	w.Lock()
	defer w.Unlock()
	return w.buffer
}
