# Zoraxy Traffic Analytics

A Zoraxy plugin that shows every request reaching the reverse proxy: a realtime
view (last 30 minutes, live request feed) and history by hour, day, week and month.

A world map shades each country by its requests in the selected period, and in
the realtime view draws a ring where each new request comes from. Click a
country to filter by it. Hover a country to see its last 10 requests (time,
IP, host and path).

Per request it records: time, host (origin), client IP, country, method, path,
query (secret-looking values masked), status, Zoraxy rule (served, blacklist,
rate limit, ...), user agent, device, OS, browser, bot or tool name. With the
plugin assigned to a host it adds: referrer, HTTP protocol, scheme, destination
port, source port, connecting address, real visitor IP behind Cloudflare,
Cloudflare edge and language.

Written against Zoraxy 3.3.6. Standard library only, no outside requests, no
CDN, data stays in the plugin folder.

## How it gets the data

| Source | Covers | Gives |
|---|---|---|
| Zoraxy access log (`log/zr_YYYY-M.log`) | Every request Zoraxy logs, including blocked ones | time, host, client IP, user agent, method, URI, status, rule |
| Sniff hook (dynamic capture) | Requests to hosts whose tag has this plugin, after access rules pass | request headers: referrer, language, Cloudflare headers, protocol, ports |

The plugin always answers the hook with "skip", so it never handles or changes
traffic. The two sources are joined per request. Without the tag you still get
everything in the first row.

## Build

Needs Docker only.

```sh
./build.sh        # dist/trafficanalytics_linux_amd64 and _arm64
./build.sh test   # unit tests
```

## Install from the Zoraxy plugin store

In the Zoraxy admin UI open **Plugins → Plugin Store**, add this store source,
resync and install **Traffic Analytics**:

```
https://raw.githubusercontent.com/nycoagung/zoraxy-analytics/main/index.json
```

Zoraxy does not verify downloads; compare the installed binary with
`SHA256SUMS` in the release if you want to check it.

## Install by hand

On the Zoraxy host, in Zoraxy's working folder (the one holding `log/` and `plugins/`):

1. Check the CPU type with `uname -m` (`x86_64` = amd64, `aarch64` = arm64).
2. Create `plugins/trafficanalytics/` and copy the matching binary into it,
   named exactly `trafficanalytics` (Zoraxy requires folder name = file name).
   `chmod 755` it.
3. Restart Zoraxy, then open **Plugins** in the admin UI and enable
   **Traffic Analytics**. Its page appears in the plugin menu.
4. For the header details: give your HTTP proxy rules a tag (for example
   `analytics`) and assign this plugin to that tag in the plugin manager.

On first start it reads the existing log files (within the retention), so
history appears straight away.

## Settings

Optional `config.json` in the plugin folder (see `config.example.json`); restart
the plugin after changing it.

| Key | Default | Meaning |
|---|---|---|
| `log_dir` | `../../log` | Zoraxy log folder, relative to the plugin folder or absolute |
| `retention_days` | 90 | Days of requests kept |
| `store_query` | true | Keep query strings (values of names like token, key, password are masked) |
| `mask_ips` | false | Store only /24 (IPv4) and /48 (IPv6) prefixes |
| `backfill` | true | Read existing log files on first start |
| `trusted_proxies` | Cloudflare's ranges | Addresses whose forwarding headers are believed |
| `ignore_hosts`, `ignore_ips` | empty | Never recorded |

## Security notes

- The plugin listens on 127.0.0.1 only; the page is reached through Zoraxy's
  admin login.
- Cookies, Authorization and all other headers are dropped in memory and never
  written. Referrer query strings are dropped.
- Forwarding headers (CF-Connecting-IP, X-Forwarded-For, CF-IPCountry) are used
  only when the connection came from a trusted proxy address.
- All displayed values are attacker-controlled; the page writes them as text
  only and a strict Content-Security-Policy allows no inline or outside script.
- Data files are created with owner-only permissions in `data/`.

## Limits

- Hosts with request logging switched off in Zoraxy appear only if tagged, about
  five minutes late, with no status.
- Zoraxy's log has no response size, response time or upstream, so those are not shown.
- Compressed, rotated-away log files are not read for backfill.
- Zoraxy writes a log line when the response ends, so a long download or stream
  appears when it finishes.
- A URI containing a space (possible over HTTP/2) makes Zoraxy's log line
  ambiguous; such requests are kept and marked in their detail view.
- Zoraxy shows plugins in a sandboxed frame that blocks downloads: for Export
  CSV, open the plugin page in its own tab (the page shows the address).
- Aggregates keep at most a fixed number of distinct values per hour (for
  example 1,000 paths, 5,000 IPs); the rest are counted as "(other)".
- Stream (TCP/UDP) proxies are not HTTP requests and are not covered.

Map outlines: Natural Earth (public domain), built into `ui/world.json` by
`tools/build_world.py`. The location is the country only, not a city.

Country data: IP Geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), embedded.
Newer `geoipv4.csv` / `geoipv6.csv` files placed in `geo/` in the plugin folder are used instead.

## Licence

The code is under the MIT licence, see [LICENSE](LICENSE). The embedded DB-IP
country data stays under CC BY 4.0, and the Natural Earth map outlines are
public domain.
