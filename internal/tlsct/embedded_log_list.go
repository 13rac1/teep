package tlsct

import (
	_ "embed"
	"sync"

	"github.com/google/certificate-transparency-go/loglist3"
)

// Embedded snapshot of Google's CT all-logs list
// (https://www.gstatic.com/ct/log_list/v3/all_logs_list.json,
// version 105.5, log_list_timestamp 2026-12-29T13:42:05Z).
//
//go:embed all_logs_list.json
var embeddedAllLogsListJSON []byte

var embeddedLogList struct {
	once sync.Once
	list *loglist3.LogList
	err  error
}

// loadEmbeddedLogList parses and validates the embedded Google CT all-logs
// list once. Used by offline CT checkers so --offline enforces CT without
// fetching the log list over the network.
func loadEmbeddedLogList() (*loglist3.LogList, error) {
	embeddedLogList.once.Do(func() {
		ll, err := loglist3.NewFromJSON(embeddedAllLogsListJSON)
		if err != nil {
			embeddedLogList.err = err
			return
		}
		if err := checkLogListEntries(ll); err != nil {
			embeddedLogList.err = err
			return
		}
		embeddedLogList.list = ll
	})
	return embeddedLogList.list, embeddedLogList.err
}

// NewOfflineChecker returns a CT checker that validates SCTs against the
// embedded Google CT all-logs list snapshot without making external network
// requests.
func NewOfflineChecker() *Checker {
	c := &Checker{
		entries: make(map[string]certCacheEntry),
		offline: true,
	}
	c.enabled.Store(ctEnabledDefault)
	return c
}
