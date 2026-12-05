package main

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Zoraxy access log line (src/mod/info/logger/trafficlog.go):
// [2006-01-02 15:04:05.000000] [router:CLASS] [origin:HOST] [client: IP] [useragent: UA] METHOD URI STATUS
// The client field is optional so older releases still parse. After a month
// change Zoraxy's logger also prefixes each line with "2006/01/02 15:04:05 ",
// so that prefix is optional too.
//
// The host, the user agent and the URI are attacker-controlled and the format
// does not escape them. The start of the line is matched by logHead; the rest
// is read from the right, where the fields are certain: the status is the
// last word, the URI the word before it and the method the word before that.
// Read this way a user agent may hold anything, even an imitation of the end
// of a line, and no line is too long or too strange to be recorded. Only a
// URI that itself contains a space (possible over HTTP/2) cannot be split
// from the user agent for certain; such events are marked Odd.
var logHead = regexp.MustCompile(`^(?:\d{4}/\d\d/\d\d \d\d:\d\d:\d\d )?\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\] \[router:([^\]]*)\] \[origin:(.*?)\](?: \[client: ?([^\]]*)\])? \[useragent: ?`)

const (
	maxField  = 512
	maxMethod = 20
	accessTag = "] [router:" // every access log line has it
)

// validText returns s with every byte that is not UTF-8 replaced by U+FFFD,
// which is what a JSON encoder does. Zoraxy sends the sniffed request as JSON
// and writes the log line raw; both must come out the same to be joined.
func validText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b.WriteRune(utf8.RuneError)
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// cutLen returns how many bytes of s to keep for a limit of n, never ending
// inside a character.
func cutLen(s string, n int) int {
	if len(s) <= n {
		return len(s)
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

// clip cuts s to n bytes and returns a copy. The copy matters: s is usually a
// piece of a whole log line or request header, and a plain slice would keep
// all of that in memory for as long as the event is remembered.
func clip(s string, n int) string {
	s = validText(s)
	return strings.Clone(s[:cutLen(s, n)])
}

// isToken reports whether s is an HTTP token, which is what Go's server
// accepts as a method. Any length: a narrower rule would let a visitor hide a
// request by sending an unusual method.
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return s != ""
}

// splitTail splits "UA] METHOD URI" from the right. ok is false when the
// last two words are not a method after "] " and a URI.
func splitTail(s string) (ua, method, uri string, ok bool) {
	j := strings.LastIndexByte(s, ' ')
	if j < 2 || j == len(s)-1 {
		return
	}
	k := strings.LastIndexByte(s[:j], ' ')
	if k < 1 || s[k-1] != ']' || !isToken(s[k+1:j]) {
		return
	}
	return s[:k-1], s[k+1 : j], s[j+1:], true
}

// splitTailLoose takes the first "] METHOD " as the end of the user agent, so
// a URI with spaces stays whole. A user agent that imitates that is believed.
func splitTailLoose(s string) (ua, method, uri string, ok bool) {
	for from := 0; ; {
		i := strings.Index(s[from:], "] ")
		if i < 0 {
			return
		}
		i += from
		rest := s[i+2:]
		if sp := strings.IndexByte(rest, ' '); sp > 0 && sp < len(rest)-1 && isToken(rest[:sp]) {
			return s[:i], rest[:sp], rest[sp+1:], true
		}
		from = i + 2
	}
}

// parseLogLine returns nil for lines that are not access log lines.
func parseLogLine(line string, loc *time.Location) *Event {
	if !strings.Contains(line, accessTag) {
		return nil
	}
	m := logHead.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	rest := line[len(m[0]):]
	sp := strings.LastIndexByte(rest, ' ')
	if sp < 0 || len(rest)-sp != 4 {
		return nil
	}
	status := 0
	for _, c := range []byte(rest[sp+1:]) {
		if c < '0' || c > '9' {
			return nil
		}
		status = status*10 + int(c-'0')
	}
	rest = rest[:sp]
	ua, method, uri, ok := splitTail(rest)
	odd := false
	if !ok {
		if ua, method, uri, ok = splitTailLoose(rest); !ok {
			return nil
		}
		odd = true
	} else if strings.Contains(ua, "] ") {
		// The user agent holds something shaped like the end of a line. Either it
		// imitates one (harmless: the real end was used) or the URI has a space
		// and its tail was read as the request; the two cannot be told apart.
		if u, _, _, ok := splitTailLoose(rest); ok && u != ua {
			odd = true
		}
	}
	// Go accepts a fraction after the seconds though the layout has none
	ts, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], loc)
	if err != nil {
		return nil
	}
	e := &Event{
		T: ts.UnixMilli(), Class: clip(m[2], 96), Method: strings.ToUpper(clip(method, maxMethod)),
		Status: status, UA: clip(ua, maxField), Src: "log", Odd: odd,
	}
	e.Host, e.Port = splitHostPort(m[3])
	e.IP = cleanIP(m[4])
	e.Path, e.Query = splitURI(uri)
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
// Parameters may be separated by & or ; and the separators are kept. A masked
// value ends at the next &, since a secret may itself hold a semicolon. It
// works by name only: a secret under a harmless name, or one in the path, is
// stored.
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
				if sep == ";" { // the rest up to the next & belongs to the value
					if amp := strings.IndexByte(q, '&'); amp >= 0 {
						q, sep = q[amp+1:], "&"
					} else {
						q, sep = "", ""
					}
				}
			}
		}
		b.WriteString(p)
		b.WriteString(sep)
	}
	return b.String()
}
