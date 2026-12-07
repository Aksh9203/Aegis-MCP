package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// DefaultMaxFrameSize is the default upper bound for a single newline-delimited JSON-RPC frame (10MB).
const DefaultMaxFrameSize = 10 * 1024 * 1024

const defaultReaderBufSize = 64 * 1024

var (
	// ErrFrameTooLarge is returned when a frame exceeds the configured maximum size.
	ErrFrameTooLarge = errors.New("protocol: JSON-RPC frame exceeds maximum size")
	// ErrMalformedJSON is returned when a frame cannot be decoded as a valid JSON-RPC 2.0 object.
	ErrMalformedJSON = errors.New("protocol: malformed JSON-RPC frame")
	// ErrEmbeddedNewline is returned if a raw outgoing frame contains newline characters.
	ErrEmbeddedNewline = errors.New("protocol: raw frame contains embedded newline")
)

// FrameReader reads newline-delimited JSON-RPC 2.0 frames from an io.Reader
// using bufio.Reader (never bufio.Scanner) to avoid 64KB truncation while
// strictly bounding memory per frame.
type FrameReader struct {
	br      *bufio.Reader
	maxSize int
}

// NewFrameReader creates a FrameReader with the given maximum frame size in bytes.
// If maxSize <= 0, DefaultMaxFrameSize (10MB) is used.
func NewFrameReader(r io.Reader, maxSize int) *FrameReader {
	if maxSize <= 0 {
		maxSize = DefaultMaxFrameSize
	}
	bufSize := defaultReaderBufSize
	if maxSize < bufSize {
		bufSize = maxSize
	}
	if bufSize < 16 {
		bufSize = 16
	}
	return &FrameReader{
		br:      bufio.NewReaderSize(r, bufSize),
		maxSize: maxSize,
	}
}

// ReadRawFrame reads the next non-empty newline-delimited frame up to maxSize bytes.
// Trailing \r and \n are stripped. Returns io.EOF when the stream ends cleanly.
func (fr *FrameReader) ReadRawFrame() ([]byte, error) {
	for {
		line, err := fr.readBoundedLine()
		if err != nil {
			return nil, err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		return trimmed, nil
	}
}

// ReadMessage reads and decodes the next JSON-RPC 2.0 Message from the stream.
func (fr *FrameReader) ReadMessage() (*Message, error) {
	raw, err := fr.ReadRawFrame()
	if err != nil {
		return nil, err
	}
	var msg Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedJSON, err)
	}
	if msg.JSONRPC != JSONRPCVersion {
		return nil, fmt.Errorf("%w: unsupported jsonrpc version %q", ErrMalformedJSON, msg.JSONRPC)
	}
	return &msg, nil
}

func (fr *FrameReader) readBoundedLine() ([]byte, error) {
	var buf []byte
	for {
		frag, err := fr.br.ReadSlice('\n')
		if len(frag) > 0 {
			// Exclude trailing delimiter bytes from the payload size check.
			payloadFrag := frag
			if err == nil && payloadFrag[len(payloadFrag)-1] == '\n' {
				payloadFrag = payloadFrag[:len(payloadFrag)-1]
				if len(payloadFrag) > 0 && payloadFrag[len(payloadFrag)-1] == '\r' {
					payloadFrag = payloadFrag[:len(payloadFrag)-1]
				}
			}
			if len(buf)+len(payloadFrag) > fr.maxSize {
				// Drain remaining bytes of the oversized line so subsequent reads stay aligned.
				if errors.Is(err, bufio.ErrBufferFull) {
					fr.drainLine()
				}
				return nil, fmt.Errorf("%w: limit %d bytes", ErrFrameTooLarge, fr.maxSize)
			}
			buf = append(buf, payloadFrag...)
		}

		switch {
		case err == nil:
			return buf, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return buf, nil
		default:
			return nil, err
		}
	}
}

func (fr *FrameReader) drainLine() {
	for {
		_, err := fr.br.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

// FrameWriter writes newline-delimited JSON-RPC 2.0 frames safely across goroutines.
type FrameWriter struct {
	mu      sync.Mutex
	w       io.Writer
	maxSize int
}

// NewFrameWriter creates a mutex-protected FrameWriter with the given max frame size.
// If maxSize <= 0, DefaultMaxFrameSize (10MB) is used.
func NewFrameWriter(w io.Writer, maxSize int) *FrameWriter {
	if maxSize <= 0 {
		maxSize = DefaultMaxFrameSize
	}
	return &FrameWriter{
		w:       w,
		maxSize: maxSize,
	}
}

// WriteMessage marshals msg as compact single-line JSON followed by '\n'.
func (fw *FrameWriter) WriteMessage(msg *Message) error {
	if msg == nil {
		return fmt.Errorf("protocol: cannot write nil message")
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("protocol: marshal message: %w", err)
	}
	return fw.WriteRawFrame(data)
}

// WriteRawFrame writes a single JSON frame followed by '\n' atomically under a mutex.
func (fw *FrameWriter) WriteRawFrame(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("protocol: cannot write empty frame")
	}
	if len(trimmed) > fw.maxSize {
		return fmt.Errorf("%w: %d > %d bytes", ErrFrameTooLarge, len(trimmed), fw.maxSize)
	}
	if bytes.IndexByte(trimmed, '\n') >= 0 || bytes.IndexByte(trimmed, '\r') >= 0 {
		return ErrEmbeddedNewline
	}

	frame := make([]byte, len(trimmed)+1)
	copy(frame, trimmed)
	frame[len(trimmed)] = '\n'

	fw.mu.Lock()
	defer fw.mu.Unlock()

	_, err := fw.w.Write(frame)
	return err
}
