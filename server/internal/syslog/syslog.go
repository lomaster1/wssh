// Package syslog writes authpriv log lines with UTC timestamps in the message
// body (SPEC 3.1.1, 4.7).
package syslog

import (
	"fmt"
	"io"
	gosyslog "log/syslog"
	"os"
	"sort"
	"strings"
	"time"
)

// Logger writes one line per event as key=value pairs.
type Logger struct {
	w   io.Writer // syslog writer, or stderr when syslog is unavailable
	sys *gosyslog.Writer
	now func() time.Time
}

// New connects to the local syslog with facility authpriv and the given tag.
// If /dev/log is unavailable it falls back to stderr.
func New(tag string) *Logger {
	l := &Logger{now: time.Now}
	if w, err := gosyslog.New(gosyslog.LOG_AUTHPRIV|gosyslog.LOG_INFO, tag); err == nil {
		l.sys = w
	} else {
		l.w = os.Stderr
	}
	return l
}

// NewWriter logs to w; for tests.
func NewWriter(w io.Writer, now func() time.Time) *Logger {
	return &Logger{w: w, now: now}
}

// Fields are key=value pairs of one event. Values must already be safe for a
// log line (see pamio.SanitizeForLog); they are quoted if they hold spaces.
type Fields map[string]string

func (l *Logger) format(f Fields) string {
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("ts=")
	b.WriteString(l.now().UTC().Format(time.RFC3339))
	for _, k := range keys {
		v := f[k]
		if v == "" || strings.ContainsAny(v, " \t\"=") {
			v = fmt.Sprintf("%q", v)
		}
		fmt.Fprintf(&b, " %s=%s", k, v)
	}
	return b.String()
}

// Info logs a successful event (authpriv.info).
func (l *Logger) Info(f Fields) { l.emit(false, f) }

// Warning logs a denial or a problem (authpriv.warning).
func (l *Logger) Warning(f Fields) { l.emit(true, f) }

func (l *Logger) emit(warn bool, f Fields) {
	line := l.format(f)
	if l.sys != nil {
		if warn {
			_ = l.sys.Warning(line)
		} else {
			_ = l.sys.Info(line)
		}
		return
	}
	fmt.Fprintln(l.w, line)
}

// Close releases the syslog connection.
func (l *Logger) Close() {
	if l.sys != nil {
		_ = l.sys.Close()
	}
}
