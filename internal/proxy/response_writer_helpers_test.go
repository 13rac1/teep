package proxy

import (
	"io"
	"net/http"
)

type failingResponseWriter struct {
	http.ResponseWriter
}

func (failingResponseWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
