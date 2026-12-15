package buf

import (
	"io"
	"time"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/signal"
)

type dataHandler func(MultiBuffer)

type copyHandler struct {
	onData []dataHandler
}

// SizeCounter is for counting bytes copied by Copy().
type SizeCounter struct {
	Size int64
}

// CopyOption is an option for copying data.
type CopyOption func(*copyHandler)

// UpdateActivity is a CopyOption to update activity on each data copy operation.
func UpdateActivity(timer signal.ActivityUpdater) CopyOption {
	return func(handler *copyHandler) {
		handler.onData = append(handler.onData, func(MultiBuffer) {
			timer.Update()
		})
	}
}

// CountSize is a CopyOption that sums the total size of data copied into the given SizeCounter.
func CountSize(sc *SizeCounter) CopyOption {
	return func(handler *copyHandler) {
		handler.onData = append(handler.onData, func(b MultiBuffer) {
			sc.Size += int64(b.Len())
		})
	}
}

// AddToStatCounter a CopyOption add to stat counter
func AddToStatCounter(sc stats.Counter) CopyOption {
	return func(handler *copyHandler) {
		handler.onData = append(handler.onData, func(b MultiBuffer) {
			if sc != nil {
				sc.Add(int64(b.Len()))
			}
		})
	}
}

type readError struct {
	error
}

func (e readError) Error() string {
	return e.error.Error()
}

func (e readError) Unwrap() error {
	return e.error
}

// IsReadError returns true if the error in Copy() comes from reading.
func IsReadError(err error) bool {
	_, ok := err.(readError)
	return ok
}

type writeError struct {
	error
}

func (e writeError) Error() string {
	return e.error.Error()
}

func (e writeError) Unwrap() error {
	return e.error
}

// IsWriteError returns true if the error in Copy() comes from writing.
func IsWriteError(err error) bool {
	_, ok := err.(writeError)
	return ok
}

func copyInternal(reader Reader, writer Writer, handler *copyHandler) error {
	for {
		buffer, err := reader.ReadMultiBuffer()
		if !buffer.IsEmpty() {
			for _, handler := range handler.onData {
				handler(buffer)
			}

			if werr := writer.WriteMultiBuffer(buffer); werr != nil {
				return writeError{werr}
			}
		} else {
			// A batch of empty buffers goes back to the pool (docs/FORK.md).
			ReleaseMulti(buffer)
		}

		if err != nil {
			return readError{err}
		}
	}
}

// Copy dumps all payload from reader to writer or stops when an error occurs. It returns nil when EOF.
func Copy(reader Reader, writer Writer, options ...CopyOption) error {
	var handler copyHandler
	for _, option := range options {
		option(&handler)
	}
	err := copyInternal(reader, writer, &handler)
	if err != nil && errors.Cause(err) != io.EOF {
		return err
	}
	return nil
}

var ErrNotTimeoutReader = errors.New("not a TimeoutReader")

// CopyFirstTimeout copies what reader has within timeout, as the first
// payload of a request. ended reports an input that ended (io.EOF) with that
// read, its batch written; err is then nil. A write error is returned as is,
// never as ended, also when it wraps io.EOF; another read error comes as a
// read error (IsReadError), after its batch was written (docs/FORK.md).
func CopyFirstTimeout(reader Reader, writer Writer, timeout time.Duration) (ended bool, err error) {
	timeoutReader, ok := reader.(TimeoutReader)
	if !ok {
		return false, ErrNotTimeoutReader
	}
	mb, readErr := timeoutReader.ReadMultiBufferTimeout(timeout)
	if readErr == nil || !mb.IsEmpty() {
		if err := writer.WriteMultiBuffer(mb); err != nil {
			return false, err
		}
	} else {
		ReleaseMulti(mb)
	}
	switch {
	case readErr == nil, readErr == ErrReadTimeout:
		return false, readErr
	case errors.Cause(readErr) == io.EOF:
		return true, nil
	default:
		return false, readError{readErr}
	}
}

func CopyOnceTimeout(reader Reader, writer Writer, timeout time.Duration) error {
	timeoutReader, ok := reader.(TimeoutReader)
	if !ok {
		return ErrNotTimeoutReader
	}
	mb, err := timeoutReader.ReadMultiBufferTimeout(timeout)
	if err != nil {
		// A read may return its last batch with the error, such as EOF:
		// the batch goes out before the error (docs/FORK.md).
		if mb.IsEmpty() {
			ReleaseMulti(mb)
		} else if werr := writer.WriteMultiBuffer(mb); werr != nil {
			return werr
		}
		return err
	}
	return writer.WriteMultiBuffer(mb)
}
