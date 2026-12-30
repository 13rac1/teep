package testtls

import (
	"crypto/tls"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// ResetConsumedPosts resets each complete POST. A concurrent bodyless request
// receives headers immediately and finishes only after the first reset.
func ResetConsumedPosts(t *testing.T, conn *tls.Conn, consumed *atomic.Int32, code http2.ErrCode) {
	t.Helper()
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Error(err)
		return
	}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		t.Error(err)
		return
	}
	if string(preface) != http2.ClientPreface {
		t.Error("invalid HTTP/2 preface")
		return
	}
	framer := http2.NewFramer(conn, conn)
	framer.SetMaxReadFrameSize(1 << 20)
	if err := framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 32}); err != nil {
		t.Error(err)
		return
	}
	var sibling uint32
	total := 0
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := framer.WriteSettingsAck(); err != nil {
					return
				}
			}
		case *http2.HeadersFrame:
			if f.StreamEnded() {
				sibling = f.StreamID
				// HPACK static table index 8 is :status 200.
				if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: sibling, BlockFragment: []byte{0x88}, EndHeaders: true}); err != nil {
					return
				}
			}
		case *http2.DataFrame:
			total += len(f.Data())
			if total > 2<<20 {
				t.Error("request exceeds test bound")
				return
			}
			if f.StreamEnded() {
				if total == 0 {
					t.Error("empty encrypted POST")
				}
				total = 0
				if consumed.Add(1) > 1 {
					// End a replay immediately so a regression cannot start an unbounded retry loop.
					if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: []byte{0x8e}, EndHeaders: true, EndStream: true}); err != nil {
						return
					}
					continue
				}
				if err := framer.WriteRSTStream(f.StreamID, code); err != nil {
					return
				}
				if sibling != 0 {
					if err := framer.WriteData(sibling, true, []byte("ok")); err != nil {
						return
					}
					sibling = 0
				}
			}
		}
	}
}
