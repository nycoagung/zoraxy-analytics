package main

import (
	"strings"
	"sync"
)

// Small user agent classifier. It is deliberately simple: the user agent is
// client-supplied, so the result is a label, never a security decision.

type uaInfo struct {
	Dev, OS, Br, Bot string
	probe            *probeRule // it names a scanner tool, or holds code: see probes.go
}

// substring (lower case) -> display name. Order matters: first match wins.
var botSigs = [][2]string{
	{"googlebot", "Googlebot"}, {"google-inspectiontool", "Google Inspection"}, {"adsbot-google", "Google AdsBot"},
	{"mediapartners-google", "Google AdSense"}, {"google-extended", "Google-Extended"}, {"googleother", "GoogleOther"},
	{"storebot-google", "Google StoreBot"}, {"feedfetcher-google", "Google Feedfetcher"}, {"google-read-aloud", "Google Read Aloud"},
	{"bingbot", "Bingbot"}, {"bingpreview", "Bing Preview"}, {"adidxbot", "Bing AdIdx"}, {"msnbot", "MSNBot"},
	{"duckduckbot", "DuckDuckBot"}, {"duckassistbot", "DuckAssistBot"}, {"yandex", "Yandex"}, {"baiduspider", "Baiduspider"},
	{"applebot", "Applebot"}, {"slurp", "Yahoo Slurp"}, {"sogou", "Sogou"}, {"petalbot", "PetalBot"}, {"seznambot", "SeznamBot"},
	{"gptbot", "GPTBot"}, {"chatgpt-user", "ChatGPT-User"}, {"oai-searchbot", "OAI-SearchBot"},
	{"claudebot", "ClaudeBot"}, {"claude-user", "Claude-User"}, {"claude-searchbot", "Claude-SearchBot"}, {"anthropic-ai", "Anthropic"},
	{"perplexitybot", "PerplexityBot"}, {"perplexity-user", "Perplexity-User"}, {"bytespider", "Bytespider"},
	{"ccbot", "CCBot"}, {"amazonbot", "Amazonbot"}, {"meta-externalagent", "Meta ExternalAgent"},
	{"facebookexternalhit", "Facebook"}, {"facebot", "Facebook"}, {"twitterbot", "Twitterbot"}, {"linkedinbot", "LinkedInBot"},
	{"slackbot", "Slackbot"}, {"discordbot", "Discordbot"}, {"telegrambot", "TelegramBot"}, {"whatsapp", "WhatsApp"},
	{"pinterest", "Pinterest"}, {"redditbot", "Redditbot"}, {"mastodon", "Mastodon"},
	{"ahrefsbot", "AhrefsBot"}, {"ahrefssiteaudit", "Ahrefs Site Audit"}, {"semrushbot", "SemrushBot"}, {"mj12bot", "MJ12bot"},
	{"dotbot", "DotBot"}, {"dataforseobot", "DataForSeoBot"}, {"blexbot", "BLEXBot"}, {"barkrowler", "Barkrowler"},
	{"serpstatbot", "SerpstatBot"}, {"seokicks", "SEOkicks"}, {"rogerbot", "Rogerbot"}, {"screaming frog", "Screaming Frog"},
	{"uptimerobot", "UptimeRobot"}, {"uptime-kuma", "Uptime Kuma"}, {"pingdom", "Pingdom"}, {"statuscake", "StatusCake"},
	{"betteruptime", "Better Uptime"}, {"site24x7", "Site24x7"}, {"gtmetrix", "GTmetrix"}, {"lighthouse", "Lighthouse"},
	{"pagespeed", "PageSpeed"}, {"cloudflare", "Cloudflare"}, {"letsencrypt", "Let's Encrypt"},
	{"censysinspect", "Censys"}, {"censys", "Censys"}, {"shodan", "Shodan"}, {"zgrab", "zgrab"}, {"masscan", "masscan"},
	{"nmap", "Nmap"}, {"nuclei", "Nuclei"}, {"nikto", "Nikto"}, {"sqlmap", "sqlmap"}, {"wpscan", "WPScan"},
	{"expanse", "Palo Alto Expanse"}, {"internet-measurement", "InternetMeasurement"}, {"netcraft", "Netcraft"},
	{"l9explore", "LeakIX"}, {"leakix", "LeakIX"}, {"onyphe", "Onyphe"}, {"binaryedge", "BinaryEdge"},
	{"project-resonance", "Project Resonance"}, {"odin", "Odin"}, {"modatscanner", "Modat"},
	{"freshrss", "FreshRSS"}, {"feedly", "Feedly"}, {"tiny tiny rss", "Tiny Tiny RSS"}, {"wordpress", "WordPress"},
	{"jetpack", "Jetpack"}, {"nextcloud", "Nextcloud client"}, {"homeassistant", "Home Assistant"},
	{"curl/", "curl"}, {"wget/", "Wget"}, {"python-requests", "python-requests"}, {"python-urllib", "python-urllib"},
	{"python-httpx", "python-httpx"}, {"aiohttp", "aiohttp"}, {"go-http-client", "Go http client"}, {"okhttp", "okhttp"},
	{"java/", "Java"}, {"apache-httpclient", "Apache HttpClient"}, {"node-fetch", "node-fetch"}, {"axios", "axios"},
	{"undici", "undici"}, {"got (", "got"}, {"libwww-perl", "libwww-perl"}, {"guzzlehttp", "Guzzle"}, {"php/", "PHP"},
	{"ruby", "Ruby"}, {"postmanruntime", "Postman"}, {"insomnia", "Insomnia"}, {"httpie", "HTTPie"},
	{"headlesschrome", "Headless Chrome"}, {"phantomjs", "PhantomJS"}, {"puppeteer", "Puppeteer"}, {"playwright", "Playwright"},
	{"scrapy", "Scrapy"}, {"httrack", "HTTrack"},
	{"bot", "Other bot"}, {"crawler", "Other bot"}, {"spider", "Other bot"}, {"scan", "Other scanner"}, {"monitor", "Other monitor"},
}

// The same few hundred user agents make most of the requests, and looking
// one up is far quicker than trying every signature on it again. The table
// is emptied when full: user agents are free text, and a visitor can send
// any number of different ones.
const uaCacheMax = 4096

var uaCache = struct {
	sync.Mutex
	m map[string]uaInfo
}{m: map[string]uaInfo{}}

func parseUA(ua string) uaInfo {
	uaCache.Lock()
	info, ok := uaCache.m[ua]
	uaCache.Unlock()
	if ok {
		return info
	}
	info = classifyUA(ua)
	info.probe = uaProbe(strings.ToLower(ua))
	uaCache.Lock()
	if len(uaCache.m) >= uaCacheMax {
		clear(uaCache.m)
	}
	uaCache.m[strings.Clone(ua)] = info
	uaCache.Unlock()
	return info
}

func classifyUA(ua string) uaInfo {
	if strings.TrimSpace(ua) == "" {
		return uaInfo{Dev: "bot", OS: "Unknown", Br: "(no user agent)", Bot: "(no user agent)"}
	}
	l := strings.ToLower(ua)
	for _, s := range botSigs {
		if strings.Contains(l, s[0]) {
			return uaInfo{Dev: "bot", OS: uaOS(l), Br: s[1], Bot: s[1]}
		}
	}
	info := uaInfo{OS: uaOS(l), Br: uaBrowser(l)}
	switch {
	// before the tablets: a television with Android says "Android" and not "Mobile", as a tablet does
	case strings.Contains(l, "smart-tv") || strings.Contains(l, "smarttv") || strings.Contains(l, "bravia") ||
		strings.Contains(l, "appletv") || strings.Contains(l, "crkey") || strings.Contains(l, "tizen") || strings.Contains(l, "web0s") ||
		strings.Contains(l, "android tv") || strings.Contains(l, "googletv") || strings.Contains(l, "; aft"):
		info.Dev = "tv"
	case strings.Contains(l, "ipad") || strings.Contains(l, "tablet") ||
		(strings.Contains(l, "android") && !strings.Contains(l, "mobile")):
		info.Dev = "tablet"
	case strings.Contains(l, "mobi") || strings.Contains(l, "iphone") || strings.Contains(l, "ipod") || strings.Contains(l, "android"):
		info.Dev = "mobile"
	case strings.HasPrefix(l, "mozilla/") || strings.HasPrefix(l, "opera/"):
		info.Dev = "desktop"
	default:
		info.Dev = "unknown"
		if info.Br == "Other" { // not a browser: show the product token
			tok := ua
			if i := strings.IndexAny(tok, " /("); i > 0 {
				tok = tok[:i]
			}
			info.Br = clip(tok, 40)
		}
	}
	return info
}

func uaOS(l string) string {
	switch {
	case strings.Contains(l, "windows phone"):
		return "Windows Phone"
	case strings.Contains(l, "windows") ||
		// parts of Windows that do not name it: a mapped WebDAV share, certificate checks, background transfers
		strings.Contains(l, "microsoft-webdav") || strings.Contains(l, "microsoft-cryptoapi") || strings.Contains(l, "microsoft bits"):
		return "Windows"
	case strings.Contains(l, "iphone") || strings.Contains(l, "ipad") || strings.Contains(l, "ipod"):
		return "iOS"
	case strings.Contains(l, "android"):
		return "Android"
	case strings.Contains(l, "cros "): // "CrOS x86_64"; without the space it is also in "Microsoft"
		return "ChromeOS"
	case strings.Contains(l, "mac os x") || strings.Contains(l, "macintosh"):
		return "macOS"
	case strings.Contains(l, "tizen"):
		return "Tizen"
	case strings.Contains(l, "web0s"):
		return "webOS"
	case strings.Contains(l, "linux") || strings.Contains(l, "x11"):
		return "Linux"
	case strings.Contains(l, "freebsd") || strings.Contains(l, "openbsd"):
		return "BSD"
	}
	return "Unknown"
}

func uaBrowser(l string) string {
	switch {
	case strings.Contains(l, "edg/") || strings.Contains(l, "edga/") || strings.Contains(l, "edgios/") || strings.Contains(l, "edge/"):
		return "Edge"
	case strings.Contains(l, "opr/") || strings.Contains(l, "opera"):
		return "Opera"
	case strings.Contains(l, "samsungbrowser"):
		return "Samsung Internet"
	case strings.Contains(l, "vivaldi"):
		return "Vivaldi"
	case strings.Contains(l, "yabrowser"):
		return "Yandex Browser"
	case strings.Contains(l, "duckduckgo"):
		return "DuckDuckGo"
	case strings.Contains(l, "firefox/") || strings.Contains(l, "fxios/"):
		return "Firefox"
	case strings.Contains(l, "crios/") || strings.Contains(l, "chrome/") || strings.Contains(l, "chromium/"):
		return "Chrome"
	case strings.Contains(l, "safari/") && strings.Contains(l, "version/"):
		return "Safari"
	case strings.Contains(l, "applewebkit") && (strings.Contains(l, "iphone") || strings.Contains(l, "ipad")):
		return "iOS WebView"
	case strings.Contains(l, "msie") || strings.Contains(l, "trident/"):
		return "Internet Explorer"
	}
	return "Other"
}
