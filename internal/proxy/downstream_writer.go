package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"
)

// downstreamWriter consolidates response header tracking, context and deadline
// enforcement, first-write notification, upstream header staging/rollback, and
// write/flush error capture into a single http.ResponseWriter layer.
//
// It implements http.Flusher only through downstreamFlusher when the underlying
// ResponseWriter implements http.Flusher, while always exposing Unwrap and
// FlushError for http.ResponseController callers.
type downstreamWriter struct {
	http.ResponseWriter
	controller      *http.ResponseController
	contextErr      func() error
	headerSent      bool
	bytesWritten    int64
	err             error
	failedOperation string
	// onFirstWrite runs once, before the first body bytes are written to
	// the client; nil for none.
	onFirstWrite    func()
	upstreamHeaders http.Header
}

// downstreamFlusher exposes http.Flusher only when the underlying writer does.
type downstreamFlusher struct {
	*downstreamWriter
}

func (f *downstreamFlusher) Flush() {
	_ = f.FlushError()
}

// newDownstreamWriter wraps w in a single downstreamWriter. The returned writer
// satisfies http.Flusher only if w does.
func newDownstreamWriter(w http.ResponseWriter) (*downstreamWriter, http.ResponseWriter) {
	dw := &downstreamWriter{
		ResponseWriter: w,
		controller:     http.NewResponseController(w),
	}
	if _, ok := w.(http.Flusher); ok {
		return dw, &downstreamFlusher{downstreamWriter: dw}
	}
	return dw, dw
}

// asDownstreamWriter returns the existing downstreamWriter when w is already
// wrapped (production handleAuthorizedEndpoint path), or wraps w once (direct
// unit-test callers).
func asDownstreamWriter(w http.ResponseWriter) (*downstreamWriter, http.ResponseWriter) {
	switch existing := w.(type) {
	case *downstreamWriter:
		return existing, existing
	case *downstreamFlusher:
		return existing.downstreamWriter, existing
	default:
		return newDownstreamWriter(w)
	}
}

// Unwrap lets http.ResponseController reach the underlying server writer.
func (w *downstreamWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *downstreamWriter) WriteHeader(code int) {
	if w.check() != nil {
		return
	}
	if !w.headerSent {
		w.headerSent = true
		if code < http.StatusOK || code >= http.StatusMultipleChoices {
			w.rollbackUpstreamHeaders()
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *downstreamWriter) Write(body []byte) (int, error) {
	if err := w.check(); err != nil {
		return 0, err
	}
	if !w.headerSent {
		w.WriteHeader(http.StatusOK)
	}
	// Mark content before the write: a client that closes while it reads
	// these bytes must find the stream marked. If the write fails, the
	// stream is still read to its end and checked.
	if len(body) > 0 && w.onFirstWrite != nil {
		w.onFirstWrite()
		w.onFirstWrite = nil
	}
	n, err := w.ResponseWriter.Write(body)
	w.bytesWritten += int64(n)
	if err == nil && n != len(body) {
		err = io.ErrShortWrite
	}
	w.err = err
	if err != nil {
		w.failedOperation = "downstream_write"
	}
	return n, w.check()
}

// FlushError commits headers as HTTP 200 if not yet sent and preserves
// downstream flush failures for http.ResponseController callers.
func (w *downstreamWriter) FlushError() error {
	if err := w.check(); err != nil {
		return err
	}
	if !w.headerSent {
		w.WriteHeader(http.StatusOK)
	}
	err := w.controller.Flush()
	if err != nil {
		w.err = err
		w.failedOperation = "downstream_flush"
	}
	return err
}

// startAttempt binds one relay attempt's client and attempt contexts, write
// deadline, and first-write callback to this writer.
func (w *downstreamWriter) startAttempt(clientCtx, ctx context.Context, onFirstWrite func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !w.headerSent {
		w.rollbackUpstreamHeaders()
	}
	w.err = nil
	w.failedOperation = ""
	w.onFirstWrite = onFirstWrite
	w.contextErr = func() error {
		if clientCtx != nil {
			if err := clientCtx.Err(); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := w.controller.SetWriteDeadline(deadline); err != nil {
			return err
		}
	}
	return nil
}

// endAttempt detaches the completed relay attempt's context, first-write
// callback, and (when headers were not committed) staged upstream headers
// and write deadline so subsequent proxy responses write cleanly.
func (w *downstreamWriter) endAttempt() {
	w.contextErr = nil
	w.onFirstWrite = nil
	if !w.headerSent {
		w.rollbackUpstreamHeaders()
		_ = w.controller.SetWriteDeadline(time.Time{})
	}
}

// stageUpstreamHeaders copies permitted upstream headers onto the client
// response before relay so relay code can override them while preserving media
// types it sets only when absent. Any non-2xx WriteHeader rolls back headers
// that still hold their staged upstream values.
func (w *downstreamWriter) stageUpstreamHeaders(src http.Header) {
	copied := http.Header{}
	copyAuthorizedHeaders(copied, src)
	dst := w.Header()
	for name, values := range copied {
		dst[name] = slices.Clone(values)
	}
	w.upstreamHeaders = copied
}

func (w *downstreamWriter) rollbackUpstreamHeaders() {
	if len(w.upstreamHeaders) == 0 {
		return
	}
	dst := w.Header()
	for name, values := range w.upstreamHeaders {
		if slices.Equal(dst[name], values) {
			delete(dst, name)
		}
	}
	w.upstreamHeaders = nil
}

func (w *downstreamWriter) check() error {
	if w.contextErr != nil {
		if err := w.contextErr(); err != nil && !errors.Is(w.err, err) {
			if w.err == nil {
				return err
			}
			return errors.Join(w.err, err)
		}
	}
	return w.err
}

type responseLifetimeReader struct {
	io.Reader
	check func() error
}

func (r responseLifetimeReader) Read(p []byte) (int, error) {
	if err := r.check(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
