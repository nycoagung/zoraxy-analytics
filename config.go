package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config is read from config.json in the plugin folder, which is where Zoraxy
// starts the plugin. Every field is optional.
type Config struct {
	LogDir            string   `json:"log_dir"`            // Zoraxy log folder; default ../../log
	LogPrefix         string   `json:"log_prefix"`         // default "zr"
	DataDir           string   `json:"data_dir"`           // default ./data
	RetentionDays     int      `json:"retention_days"`     // default 90
	StoreQuery        bool     `json:"store_query"`        // keep query strings (sensitive values masked); default true
	CloudflareCountry bool     `json:"cloudflare_country"` // prefer Cloudflare's country over the database; default false
	MaskIPs           bool     `json:"mask_ips"`           // store /24 and /48 prefixes only; default false
	TrustedProxies    []string `json:"trusted_proxies"`    // CIDRs whose CF-Connecting-IP / X-Forwarded-For is believed; default Cloudflare
	Backfill          bool     `json:"backfill"`           // read existing log files on first start; default true
	IgnoreHosts       []string `json:"ignore_hosts"`       // hostnames never recorded
	IgnoreIPs         []string `json:"ignore_ips"`         // addresses / CIDRs never recorded
	OwnIPs            []string `json:"own_ips"`            // addresses / CIDRs of the owner: never counted as suspicious
	CityUpdate        bool     `json:"city_update"`        // download the city database and check weekly for a newer one; default true
	AutoBan           bool     `json:"auto_ban"`           // refuse addresses that send probes; default true
	BanProbes         int      `json:"ban_probes"`         // this many different ones; default 3
	BanMinutes        int      `json:"ban_minutes"`        // within so many minutes; default 10
	BanHours          int      `json:"ban_hours"`          // for so many hours; default 24
	BanSkipHosts      []string `json:"ban_skip_hosts"`     // sites where nobody is refused

	// Err is set when config.json is there but cannot be used. Nothing is
	// recorded then: the file may hold privacy settings (mask_ips,
	// store_query, the ignore lists) that the defaults would silently undo.
	Err string `json:"-"`
	// Warn names a setting the plugin does not know, which is ignored.
	Warn string `json:"-"`
}

func loadConfig(dir string) Config {
	c := Config{
		LogDir: filepath.Join(dir, "..", "..", "log"), LogPrefix: "zr",
		DataDir: filepath.Join(dir, "data"), RetentionDays: 90,
		StoreQuery: true, Backfill: true, CityUpdate: true,
		AutoBan: true, BanProbes: banN.usual, BanMinutes: banMin.usual, BanHours: banH.usual,
	}
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &c); err != nil {
			c.Err = err.Error()
		} else {
			c.Err = badAddress("ignore_ips", c.IgnoreIPs)
			if c.Err == "" {
				c.Err = badAddress("trusted_proxies", c.TrustedProxies)
			}
			if c.Err == "" {
				c.Err = badAddress("own_ips", c.OwnIPs)
			}
			if c.Err == "" {
				c.Err = cmp.Or(badHost("ignore_hosts", c.IgnoreHosts), badHost("ban_skip_hosts", c.BanSkipHosts))
			}
			if c.Err == "" {
				c.Err = cmp.Or(banN.bad("ban_probes", c.BanProbes), banMin.bad("ban_minutes", c.BanMinutes), banH.bad("ban_hours", c.BanHours))
			}
			strict := json.NewDecoder(bytes.NewReader(b))
			strict.DisallowUnknownFields()
			if err := strict.Decode(&Config{}); err != nil {
				c.Warn = strings.TrimPrefix(err.Error(), "json: ")
			}
		}
	case !os.IsNotExist(err):
		c.Err = err.Error()
	}
	if c.Err != "" {
		c.BanProbes, c.BanMinutes, c.BanHours = banN.usual, banMin.usual, banH.usual // for the preview
		logf("config.json cannot be used (%s): nothing is recorded until it is fixed", c.Err)
	} else if c.Warn != "" {
		logf("config.json: %s, ignored", c.Warn)
	}
	if c.RetentionDays < 1 {
		c.RetentionDays = 90
	}
	if c.LogPrefix == "" {
		c.LogPrefix = "zr"
	}
	if !filepath.IsAbs(c.LogDir) {
		c.LogDir = filepath.Join(dir, c.LogDir)
	}
	if !filepath.IsAbs(c.DataDir) {
		c.DataDir = filepath.Join(dir, c.DataDir)
	}
	return c
}

func (c *Config) banRule() banRule {
	return banRule{limit: c.BanProbes, window: int64(c.BanMinutes) * 60000, ban: int64(c.BanHours) * hourMs}
}

// hostSet holds the names of a host list as splitHostPort writes a request's
// host: lower case, an address without its brackets.
func hostSet(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, h := range list {
		set[strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")] = true
	}
	return set
}

// badHost names the first entry of a host list that can never be a request's
// host, or returns "". A host is compared as it is recorded: the name alone,
// without scheme, port or path, and no "*" stands for other names. An entry
// written otherwise would be left out of nothing, and say so nowhere.
func badHost(setting string, list []string) string {
	for _, s := range list {
		h := strings.TrimSpace(s)
		if _, isIP := parsePrefix(strings.Trim(h, "[]")); isIP && !strings.Contains(h, "/") {
			continue
		}
		if strings.ContainsAny(h, "/:* \t") {
			return fmt.Sprintf("%s: %q is not a host name (write the name alone: no scheme, port, path or *)", setting, s)
		}
	}
	return ""
}

// badAddress names the first entry of an address list that is neither an
// address nor a CIDR, or returns "". Such a config.json cannot be used: the
// address the entry was meant to name would be recorded, or its headers
// believed or not, against what the owner asked for.
func badAddress(setting string, list []string) string {
	for _, s := range list {
		if _, ok := parsePrefix(s); !ok && strings.TrimSpace(s) != "" {
			return fmt.Sprintf("%s: %q is not an address or CIDR", setting, s)
		}
	}
	return ""
}
