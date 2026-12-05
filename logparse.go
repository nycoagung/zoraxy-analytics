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

var (
	logLineRe      = regexp.MustCompile(logHead + `(.*)\] ([A-Za-z-]{1,20}) (\S+) (\d{3})$`)
	logLineLenient = regexp.MustCompile(logHead + `(.*?)\] ([A-Za-z-]{1,20}) (.*) (\d{3})$`)
)

const maxField = 512

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// parseLogLine returns nil for lines that are not access log lines.
func parseLogLine(line string, loc *time.Location) *Event {
	if !strings.Contains(line, "] [router:") {
		return nil
	}
	odd := false
	m := logLineRe.FindStringSubmatch(line)
	if m == nil {
		if m = logLineLenient.FindStringSubmatch(line); m == nil {
			return nil
		}
		odd = true
	}
	ts, err := time.ParseInLocation("2006-01-02 15:04:05.000000", m[1], loc)
	if err != nil {
		if ts, err = time.ParseInLocation("2006-01-02 15:04:05", m[1], loc); err != nil {
			return nil
		}
	}
	status, _ := strconv.Atoi(m[8])
	e := &Event{
		T: ts.UnixMilli(), Class: clip(m[2], 96), Method: strings.ToUpper(m[6]),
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

var sensitiveKey = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|sig|auth|session|sid|code|otp|credential|jwt|bearer|nonce|email)`)

// maskQuery keeps parameter names and masks values whose name looks secret.
func maskQuery(q string) string {
	if q == "" {
		return ""
	}
	parts := strings.Split(q, "&")
	for i, p := range parts {
		k, _, has := strings.Cut(p, "=")
		if !has {
			continue
		}
		name, err := url.QueryUnescape(k)
		if err != nil {
			name = k
		}
		if sensitiveKey.MatchString(name) {
			parts[i] = k + "=***"
		}
	}
	return strings.Join(parts, "&")
}
