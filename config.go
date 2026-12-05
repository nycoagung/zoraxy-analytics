package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Config is read from config.json beside the binary. Every field is optional.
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
	CityUpdate        bool     `json:"city_update"`        // download the city database and check weekly for a newer one; default true
}

func loadConfig(dir string) Config {
	c := Config{
		LogDir: filepath.Join(dir, "..", "..", "log"), LogPrefix: "zr",
		DataDir: filepath.Join(dir, "data"), RetentionDays: 90,
		StoreQuery: true, Backfill: true, CityUpdate: true,
	}
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err == nil {
		if err := json.Unmarshal(b, &c); err != nil {
			logf("config.json ignored: %v", err)
		}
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
