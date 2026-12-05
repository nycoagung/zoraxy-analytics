package main

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Zoraxy access log line (src/mod/info/logger/trafficlog.go):
// [2006-01-02 15:04:05.000000] [router:CLASS] [origin:HOST] [client: IP] [useragent: UA] METHOD URI STATUS
// The client field is optional so older releases still parse. After a month
// change Zoraxy's logger also prefixes each line with "2006/01/02 15:04:05 ",
// so that prefix is optional too.
//
// The user agent and the URI are attacker-controlled and the format does not
// escape them. The strict pattern (URI without spaces, greedy user agent)
// reads every normal line correctly even when the user agent imitates the end
// of a line. Only a URI that itself contains a space (possible over HTTP/2)
// falls to the lenient pattern, where the split between user agent and URI
// cannot be known for certain; such events are marked Odd.
const logHead = `^(?:\d{4}/\d\d/\d\d \d\d:\d\d:\d\d )?\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\] \[router:([^\]]*)\] \[origin:([^\]]*)\](?: \[client: ?([^\]]*)\])? \[useragent: ?`

// The method is any HTTP token, as Go's server accepts: a narrower pattern
// would let a visitor hide a request by sending an unusual method.
const logMethod = "([!#$%&'*+.^_`|~0-9A-Za-z-]{1,40})"

var (
	logLineRe      = regexp.MustCompile(logHead + `(.*)\] ` + logMethod + ` (\S+) (\d{3})$`)
	logLineLenient = regexp.MustCompile(logHead + `(.*?)\] ` + logMethod + ` (.*) (\d{3})$`)
)

const (
	maxField  = 512
	maxMethod = 20
	// Longer log lines are shortened before parsing: the start and the end
	// (which holds the status) are kept.
	maxLogLine = 16 << 10
)

// clip cuts s to n bytes and returns a copy. The copy matters: s is usually a
// piece of a whole log line or request header, and a plain slice would keep
// all of that in memory for as long as the event is remembered.
func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.Clone(s)
}

// parseLogLine returns nil for lines that are not access log lines.
func parseLogLine(line string, loc *time.Location) *Event {
	if !strings.Contains(line, "] [router:") {
		return nil
	}
	odd := false
	if len(line) > maxLogLine {
		line = line[:maxLogLine-64] + line[len(line)-64:]
		odd = true
	}
	m := logLineRe.FindStringSubmatch(line)
	if m == nil {
		if m = logLineLenient.FindStringSubmatch(line); m == nil {
			return nil
		}
		odd = true
	} else if strings.Contains(m[5], "] ") {
		// The user agent holds something shaped like the end of a line. Either it
		// imitates one (harmless: the real end was used) or the URI has a space
		// and its tail was read as the request; the two cannot be told apart.
		if l := logLineLenient.FindStringSubmatch(line); l != nil && l[5] != m[5] {
			odd = true
		}
	}
	ts, err := time.ParseInLocation("2006-01-02 15:04:05.000000", m[1], loc)
	if err != nil {
		if ts, err = time.ParseInLocation("2006-01-02 15:04:05", m[1], loc); err != nil {
			return nil
		}
	}
	status, _ := strconv.Atoi(m[8])
	e := &Event{
		T: ts.UnixMilli(), Class: clip(m[2], 96), Method: strings.ToUpper(clip(m[6], maxMethod)),
		Status: status, UA: clip(m[5], maxField), Src: "log", Odd: odd,
	}
	e.Host, e.Port = splitHostPort(m[3])
	e.IP = cleanIP(m[4])
	e.Path, e.Query = splitURI(m[7])
	return e
}

func splitHostPort(h string) (string, int) {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, port, err := net.SplitHostPort(h); err == nil {
		p, _ := strconv.Atoi(port)
		return clip(host, 255), p
	}
	return clip(strings.Trim(h, "[]"), 255), 0
}

func cleanIP(s string) string {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if i := strings.IndexByte(s, '%'); i >= 0 { // zone
		s = s[:i]
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return clip(s, 64)
}

func splitURI(uri string) (path, query string) {
	// absolute-form request targets (open proxy probes) keep their full form
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		path, query = uri[:i], uri[i+1:]
	} else {
		path = uri
	}
	if path == "" {
		path = "/"
	}
	return clip(path, maxField), clip(query, maxField)
}

var sensitiveKey = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|sig|auth|session|sid|code|otp|credential|jwt|bearer|nonce|email|state|saml|ticket|hmac|assertion)`)

// maskQuery keeps parameter names and masks values whose name looks secret.
// Parameters may be separated by & or ; and the separators are kept. It works
// by name only: a secret under a harmless name, or one in the path, is stored.
func maskQuery(q string) string {
	var b strings.Builder
	for q != "" {
		end := strings.IndexAny(q, "&;")
		p, sep := q, ""
		if end >= 0 {
			p, sep = q[:end], q[end:end+1]
		}
		q = q[len(p)+len(sep):]
		if k, _, has := strings.Cut(p, "="); has {
			name, err := url.QueryUnescape(k)
			if err != nil {
				name = k
			}
			if sensitiveKey.MatchString(name) {
				p = k + "=***"
			}
		}
		b.WriteString(p)
		b.WriteString(sep)
	}
	return b.String()
}
