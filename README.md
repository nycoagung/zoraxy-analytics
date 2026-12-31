# Zoraxy Traffic Analytics

[![Install: Zoraxy plugin store](https://img.shields.io/badge/Install-Zoraxy%20plugin%20store-2ea44f)](#install-from-the-zoraxy-plugin-store) [![Latest release](https://img.shields.io/github/v/release/nycoagung/zoraxy-analytics?label=release)](https://github.com/nycoagung/zoraxy-analytics/releases/latest)

A Zoraxy plugin that shows every request reaching the reverse proxy: a realtime
view (last 30 minutes, live request feed) and history by hour, day, week and month.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-dark.png">
  <img src="docs/screenshot-light.png" alt="The dashboard's Week view: key figures, requests per hour by outcome, a world map shaded by country with city dots, and the busiest hosts, paths and countries">
</picture>

*The Week view, with demo traffic.*

A world map shades each country by its requests in the selected period, and in
the realtime view draws a ring where each new request comes from. Click a
country to filter by it. Hover a country to see its last 10 requests (time,
IP, city, host and path). With the city database (see below) each city gets a
dot at its own position, new requests ring at the city, and there is a Cities
breakdown. Zoom the map with the buttons, Ctrl/Cmd + scroll or a pinch, and
drag to move it.

Click a bar of the chart to see only its time: every figure, the map, the
breakdowns, the request list and Export CSV then cover that bar, shown as a
"Time" filter that you remove to go back. Bars can be clicked again to go
further in, down to one second (on a touch screen, tap once for the numbers
and again to go in; with the keyboard, focus the chart, choose a bar with the
arrow keys and press Enter). **Dates** chooses a range of whole days, up to
31. It stays open with the dates on show until you close it or pick Realtime,
Hour, Day, Week or Month; the arrows then move by the same length.

The page has four tabs. **Traffic** is the one above. **Suspicious** shows who
is looking for weaknesses in your sites and whether a probe got an answer; see
[Suspicious visitors](#suspicious-visitors). An address that sends several such
probes is refused for a day on every site whose tag has this plugin, unless you
switch that off. **Banned** lists these addresses and lets one in again; see
[Automatic ban](#automatic-ban). **Settings** is where you change how all this
works; see [Settings](#settings).

Per request it records: time, host (origin), client IP, country, method, path,
query (secret-looking values masked), status, Zoraxy rule (served, blacklist,
rate limit, ...), user agent, device, OS, browser, bot or tool name. With the
plugin assigned to a host it adds: referrer, HTTP protocol, scheme, destination
port, source port, connecting address, real visitor IP behind Cloudflare,
Cloudflare edge and language.

Written against Zoraxy 3.3.6, for Linux hosts. Standard library only, no CDN,
and data stays in the plugin folder. The only outside request is the optional
[city database](#city-database) download.

## How it gets the data

| Source | Covers | Gives |
|---|---|---|
| Zoraxy access log (`log/zr_YYYY-M.log`) | Every request Zoraxy logs, including blocked ones | time, host, client IP, user agent, method, URI, status, rule |
| Sniff hook (dynamic capture) | Requests to hosts whose tag has this plugin, after access rules pass | request headers: referrer, language, Cloudflare headers, protocol, ports |

The plugin answers the hook with "skip", and the request goes on as if the
plugin were not there. The one exception is a request of a
[banned address](#automatic-ban), which Zoraxy then refuses. The two sources are joined per request. Without the tag you still get
everything in the first row.

## Build

Needs Docker only.

```sh
./build.sh        # tests, then dist/trafficanalytics_linux_amd64 and _arm64
./build.sh test   # gofmt check, go vet and the unit tests only
./build.sh fuzz   # the fuzzer on each reader of outside input (FUZZTIME=30s each)
```

The page has tests of its own, which need Node 22 and Chrome instead of Docker:
`node --test tools/page_test.mjs`.

Every pull request and every push to `main` runs the tests (also under the
race detector), those of the page, the build and a short fuzz on GitHub
(`.github/workflows/ci.yml`). `go test -run '^$' -bench . -benchmem` measures
the paths that do the most work.

## Install from the Zoraxy plugin store

In the Zoraxy admin UI open **Plugins → Plugin Store**, add this store source,
resync and install **Traffic Analytics**:

```
https://raw.githubusercontent.com/nycoagung/zoraxy-analytics/main/index.json
```

Zoraxy does not verify downloads; see [Checking a download](#checking-a-download)
if you want to check the installed binary.

## Checking a download

From 1.7.0 on, pushing a version tag builds the binaries on
GitHub from that commit (`.github/workflows/release.yml`) and signs a statement
of that. With the GitHub CLI:

```sh
gh attestation verify trafficanalytics_linux_amd64 --repo nycoagung/zoraxy-analytics
```

This says the file was built by this repository's release workflow, which a
checksum beside the download cannot. `SHA256SUMS` in the release still tells
you the download is whole. The build is repeatable: `./build.sh` on the same
commit gives the same two files.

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

Open the **Settings** tab, change what you like and press **Save**. It is in
force at once, without a restart. What you change waits at the bottom of the page
until you save it, also while you look at another tab. The page asks first when a
save would delete stored requests or let banned addresses in again, also when the
reason is something you changed in the file by hand.

The page writes into `config.json` in the plugin folder and leaves everything
else in the file as it is, also the entries of a list that you did not touch (a
list that you change there is written in one line); Zoraxy must be allowed to
write there. You can also edit the file by hand (see `config.example.json`) and
restart the plugin. Without a restart, your changes there take effect with the
next Save on the page. Five settings are only in the file, and always need a
restart: `log_dir`, `log_prefix`, `data_dir`, `backfill` and `trusted_proxies`.
A wrong value there stops the recording, or lets visitors pose as somebody else.

If the file is there but cannot be read (a typing mistake in the JSON, a wrong
kind of value), the plugin records nothing and the page says so: the file may
hold privacy settings that the defaults would undo. Nor does it delete old
requests or download the city database, as it cannot tell what you chose. The
same goes for an entry of `ignore_ips`, `trusted_proxies` or `own_ips` that is
not an address or a CIDR. While that lasts nobody is banned either. A mistake in
a setting of the ban (`auto_ban` and those that begin with `ban_`) switches off
the ban alone; the Settings tab says which one it is, and can put it right. A
setting the plugin does not know is ignored, with a note on the page.

| Key | Default | Meaning |
|---|---|---|
| `log_dir` | `../../log` | Zoraxy log folder, relative to the plugin folder or absolute |
| `log_prefix` | `zr` | Start of the log file names (`zr_YYYY-M.log`) |
| `data_dir` | `data` | Where requests are stored, relative to the plugin folder or absolute |
| `retention_days` | 90 | Days of requests kept. With fewer days, older requests are deleted at once. The page takes up to 3650 |
| `store_query` | true | Keep query strings (values of names like token, key, password are masked). A change does not touch requests that are already stored |
| `mask_ips` | false | Store only /24 (IPv4) and /48 (IPv6) prefixes, and no source port. A change does not touch requests that are already stored |
| `backfill` | true | Read existing log files on first start |
| `trusted_proxies` | Cloudflare's ranges | Addresses or CIDRs whose forwarding headers are believed. An empty list means Cloudflare's ranges; a list you give replaces them, so add Cloudflare's again if you still use it. The `CF-*` headers are believed only from Cloudflare's own ranges either way. See [Client address](#client-address) |
| `ignore_hosts`, `ignore_ips` | empty | Never recorded. A host is written as its name alone: no scheme, port or path, and no `*` |
| `own_ips` | empty | Your own addresses or CIDRs. They are never banned (adding one lifts its ban), and the Suspicious view shows them apart and never counts them as suspicious. They are recorded like all others |
| `auto_ban` | true | Refuse addresses that probe your sites, see [Automatic ban](#automatic-ban). `false` switches it off and lifts every ban |
| `ban_probes`, `ban_minutes`, `ban_hours` | 3, 10, 24 | So many different probes within so many minutes bring a ban of so many hours. At most 20, 60 and 168 (a week) |
| `ban_skip_hosts` | empty | Sites without the ban: nobody is refused there, and probes there do not count. Written like `ignore_hosts` |
| `cloudflare_country` | false | For requests that come through Cloudflare, take the country from Cloudflare's header instead of the built-in database. Either way the header is used when the database has no answer |
| `city_update` | true | Download the city database and check weekly for a newer one |

## Suspicious visitors

The Suspicious view goes through the stored requests of the chosen period and
filters, and shows:

- **Probes that got an answer**, at the top: a request for something no site
  should give away that got a success status (2xx), by site and path.
- **Who is looking for weaknesses**: each address with its country, first and
  last probe, number of probes, sites tried and the kinds of probe (secret files,
  WordPress, code injection, path tricks, control pages, back doors, scanner
  tools). **Banned** beside one leads to its ban.
- **Your own addresses** (`own_ips`), counted nowhere else in this view. When a
  probe from one of them got an answer, a note at the top says so. The list as it
  is now is used for older days too.

Nothing is changed in Zoraxy, and no request is made to your sites.

A probe is known by what it asks for, from a list of patterns that is part of
the plugin and changes only with a new version. Errors alone never count,
however many: programs that sync files or poll a home server cause thousands.
A path is read up to three encodings deep (`%252e%252e%252f` is `../`), and a
WordPress route in both of its forms (`/wp-json/...` and `?rest_route=/...`).
Some requests are ordinary where the software is installed, such as
`/wp-login.php`; they count only where the site answers "not found". Back
doors are scripts that intruders leave on a server; the list has only names
that no ordinary site gives a page, so not every such scan is seen. What a
user agent claims to be ("Googlebot") excuses nothing. Services that look at
the whole internet, such as Censys and Shodan, are not counted: they ask for
the front page.

What it cannot know:

- **Whether an answer was a leak.** Zoraxy's log has no response size. A page
  that builds itself in the browser answers every address with 200, `/.env`
  too. The plugin compares the answers of each site over the last week: a
  site that says yes to probes for three or more unrelated programs, and more
  often than it says "not found", is taken to send its normal page, and is
  listed apart. That is likely, not certain, and a real file on such a site
  would look the same. Open the path yourself to be sure. Many servers say
  "not found" only to `.php` paths, so those are not held against the others.
  A back door that answers is not counted as one of the programs.
- Whether a probe in the query or the user agent did anything, or a call to
  `/wp-json/batch/v1`, which answers 207 also on a patched site. These are
  listed apart as well.
- `/wp-json/batch/v1` and the list of WordPress users are also asked for by
  WordPress's own pages. They count only when the referrer is known and is not
  the site itself, so only on hosts with the tag. A forged referrer hides such
  a call, and a browser that sends none can be counted.
- With `store_query` off, a request is checked before its query is dropped,
  and only the name of the pattern is stored. Of requests recorded before
  1.9.0 only the path and the user agent can be checked.
- With `mask_ips` on, a row stands for a whole /24 or /48, also in the preview
  of a ban. The real ban is of single addresses. Your own
  addresses are told apart when a request is recorded, so an address added to
  `own_ips` later is not found in older days.

The first look at a long period after an update reads each day once, about
half a second for 200,000 requests; the plugin also does this by itself, one
day a minute. With a filter or a search the requests are read from the files
each time, so Realtime is then renewed twice a minute instead of every five
seconds.

## Automatic ban

**It is on from the first start, on every site whose tag has this plugin.** To
switch it off, open **Settings**, clear the box under "Automatic ban" and press
Save. That lifts every ban.

An address that sends 3 different [probes](#suspicious-visitors) within 10
minutes is refused for 24 hours on all these sites. Zoraxy answers it with a
plain "Forbidden" (403), and the site behind it never sees the request. The
third probe is refused as well. The same probe counts once, however often it is
sent.

Pages such as `/wp-login.php` or `/phpmyadmin/` are ordinary on some sites.
They count only when the site says "not found", and all pages of one kind of
software count as one probe, on however many sites. So do paths that lead out
of the site (`/../`), which careless programs ask for too. The plugin learns the
answer from Zoraxy's log, about a second later, so the ban then begins a little
after the third probe. On a host whose log is switched off they never count.

It needs Zoraxy 3.3.6 or newer. An older one cannot refuse a request for a
plugin; the page then says so, and everything else works as before.

Who is never banned:

- Your `own_ips`, and `ignore_ips`.
- Addresses of private networks: devices at home, a VPN, the gateway of a
  container network. If Zoraxy sees every visitor under such an address, nobody
  is ever banned. A device at home that reaches your site through the internet,
  for example by way of Cloudflare, has your public address: put that one in
  `own_ips`, and the new one whenever it changes. With IPv6 each device at home
  has a public address of its own: put in the prefix of your network, such as
  `2001:db8:1::/48`.
- Trusted proxies and Cloudflare itself. Behind them the visitor is banned, not
  the proxy; see [Client address](#client-address).

What never counts:

- Errors, however many.
- WordPress's list of users, which its own pages ask for.
- WordPress's batch calls (`/wp-json/batch/v1`) of somebody who is signed in, or
  that come from the site's own pages. Any other `POST` there is an attempt to
  write without a login. Each one counts, also when it is the same again: that is
  how the attack on CVE-2026-63030 looks. The ban only stops the later tries; what
  protects a site is an up-to-date WordPress.
- A request that a web page made the browser send: a link, or a picture in a
  forum post that points to `/.env`. Otherwise whoever can write there could
  get your readers banned. Browsers have marked such requests since 2021
  (Safari since 2023), but **only on https**. On a site that people open with
  plain http this protection is missing.
- Requests that sign in with a header (`Authorization`), and those that store or
  list files (`PUT`, `PROPFIND` and the like). Backups and network drives do
  that, and a folder of code has a `.git` in it. Some programs send a request
  without the password first; that one counts only until the second follows.
- An address that is not in `trusted_proxies` and says that it passes on
  requests of others (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`), whether it
  connects directly or through one of your trusted proxies.
- Requests sent by a Cloudflare Worker (`CF-Worker`). Whoever writes a Worker
  can put any visitor address into them.
- Requests seen only in the access log, on hosts without the tag.

An attacker can make a request look like one of these, and is then not banned
for it. That is on purpose: a scanner that is missed does less harm than a
visitor, or everybody behind a proxy, locked out. A site in `ban_skip_hosts` or
`ignore_hosts` lets everybody in, and probes there do not count.

**To let somebody in again**, open **Banned**, find the address and press
**Unban**. The list shows 200 at most; the search looks at all of them, for an
address, a country, a site, a path or a kind of probe. A click on the address
shows what led to its ban. One that keeps coming back for ordinary pages (at
least 5 for each probe, in three or more different quarters of an hour) stands
at the top of the list with a note, since it is likely a person or a monitor. If
it is yours or one you trust, add it to your own addresses, or it will be banned
again for the same.
**If you are banned yourself**, open Zoraxy's admin page from your own network.

**Other numbers** can be tried under Settings before you save them. The page says
what they would have done in the last 7 days: the addresses banned, the probes
stopped and the ordinary requests lost. It names the addresses that would lose at
least 30 for each probe they sent, in three or more different quarters of an hour.
Those are likely people: a scanner reads a whole site in one go, or keeps sending
probes. This preview

- reckons with bans of a day at most, because ordinary requests are kept for no
  longer after a probe;
- knows less than the ban about requests stored before version 2.3.0: not that a
  web page made the browser send one, that it signs in, or that an unknown proxy
  or a Cloudflare Worker passed it on. It counts such probes, so it may show more
  bans than there would be;
- cannot tell apart several people who share one address, and counts the harmless
  part of a scan as ordinary requests, so the number lost is the highest it can be.

What to know:

- **Is there another server in front of Zoraxy**, for example a rented one that
  forwards its ports to your home? If it has a public address and adds no
  header, all visitors look like that one address, and the first scanner gets
  everybody refused. Put it in `own_ips`: then nobody is banned who comes that
  way, and their probes are listed under "Your own addresses", and the
  Suspicious page says when one got an answer. Do **not** put it in
  `trusted_proxies`. It passes on what the visitor wrote, so a visitor could
  pose as anybody, and get them banned.
- **Zoraxy does not ask plugins about every request.** On a site that may be
  opened with plain http while the others need https, and on additional
  listening ports of a site, it asks about none that comes in that way. A banned
  address still gets in there, and its probes do not count.
- **With PROXY protocol switched on**, Zoraxy believes the visitor address that
  each connection begins with, whoever sends it. Let nobody but your own proxy
  reach that port. Anybody else could pose as others, and get them banned.
- Several people can share one address (a company, a school, a mobile network, a
  VPN). A scanner among them gets them all refused for the time of the ban. That
  also goes for a proxy behind Cloudflare, which names only the proxy.
- Downloading three or more such files counts, also when they are meant to be
  there: `docker-compose.yml`, `.git/...`, `db.sql.gz`. For a site from which
  programs fetch these, use `ban_skip_hosts`.
- A search engine that follows links to probe addresses on other people's pages
  can be banned like anybody else.
- An IPv6 address is banned alone, not its whole network. A scanner that
  changes its address starts anew.
- A ban is no replacement for updates. It stops lists of known weak spots being
  tried one after the other, and not one well-aimed request. Whoever knows how
  it works can stay below it.
- The ban comes after Zoraxy's own checks (access rules, rate limit, login).
  What Zoraxy refuses there never reaches the plugin and does not count. Pages
  that Cloudflare has in its cache are still sent to a banned address by
  Cloudflare.
- Bans are kept in `data/bans.json` and survive a restart. With `mask_ips` on
  they are kept in memory only, because the ban needs the full address, and a
  restart lifts them. At most 20,000 addresses are banned at a time; after that
  the ban that would end first gives way.
- When the plugin is stopped or does not answer, Zoraxy lets everybody through.
- In Traffic, refused requests count as blocked, with the rule "banned by this
  plugin". In the access log Zoraxy names them
  `plugin-deny:local.zoraxy.trafficanalytics:banned`.

## Client address

For a request seen through the hook, the plugin works out the visitor's
address itself:

- It starts from the address that connected to Zoraxy.
- If that address is in `trusted_proxies`, the visitor is taken from
  `CF-Connecting-IP` (Cloudflare's ranges only) or else from the last entry of
  `X-Forwarded-For` that is not itself a trusted proxy. The header is read
  from its end, over all its lines; an entry may carry a port.
- If the trusted proxy does not name the visitor (no `X-Forwarded-For`, or an
  entry that is not an address), the request shows the proxy's address,
  marked "proxy (client hidden)", and gets no country.
- No other header is used, and none from an address that is not in the list.

Zoraxy's own "trust proxy headers" option is not followed here, because it
takes the first of several headers and a visitor can send one (`X-Real-IP`)
that Cloudflare passes on untouched. So if you run your own proxy in front of
Zoraxy, put its address in `trusted_proxies` too; until then its requests show
the proxy's address, marked "proxy (not in trusted_proxies)", and the page
reminds you. Your proxy must append to `X-Forwarded-For`, which is the usual
behaviour.

A request seen only in the access log (host without the tag) has the address
Zoraxy wrote there.

## City database

Cities and exact map positions come from a city-level IP database, which is
too large to build in (about 130 MB on disk). The plugin fetches it itself:

- On first start, and then once a week, it asks `registry.npmjs.org` for the
  current `@ip-location-db/dbip-city-mmdb` package (DB-IP "IP to City Lite"
  data, CC BY 4.0) and downloads it (about 65 MB) when it is newer. The
  download is checked against the registry's SHA-512 before it is used.
- This is the plugin's only outbound connection. No visitor data is sent;
  every lookup is local.
- The files are kept in `geo/` in the plugin folder (`city-ipv4.mmdb`,
  `city-ipv6.mmdb`). Switch it off under Settings to stop the downloads, also
  one that is running. Any other `.mmdb` city database you put in `geo/` (DB-IP's
  own file, GeoLite2-City) is read as well at the next start. To replace such a
  file while the plugin runs, copy the new one beside it and `mv` it over the old
  name; do not overwrite it in place.
- A request gets a city when it is recorded. Requests recorded before the
  database was loaded have none, and a city is left out when the city and
  country databases disagree about the country.
- The position is the database's point for the city (often a suburb or the
  provider's location), not the visitor's address.

## Security notes

- The plugin listens on 127.0.0.1 only; the page is reached through Zoraxy's
  admin login. A request that names the plugin's own port under a host name
  is refused, so a web page elsewhere that points its name at the Zoraxy host
  cannot read the dashboard from a browser running there. A call for data
  that the browser marks as made by another site's page is refused too.
- Cookies, Authorization and all other headers are dropped in memory and never
  written. Referrer query strings are dropped. For a probe that does not count for
  a ban, one word says why (`ex` in the events files): `page`, `password`,
  `worker`, `proxy`, `wordpress` or `method`. After `page` stands what the browser
  said about it (`Sec-Fetch-Site`, `-Dest` and `-Mode`), such as
  `cross-site/image/no-cors`.
- Forwarding headers (CF-Connecting-IP, X-Forwarded-For, CF-IPCountry) are used
  only when the connection came from a trusted proxy address, see
  [Client address](#client-address).
- All displayed values are attacker-controlled; the page writes them as text
  only and a strict Content-Security-Policy allows no inline or outside script.
- Data files are created with owner-only permissions in `data/`: one
  `events-YYYYMMDD.jsonl` per day with every request, and beside it
  `hours-YYYYMMDD.json.gz` with that day's hourly totals (busiest addresses,
  paths and so on) and `probes-YYYYMMDD.json.gz` with its probes and what
  their addresses asked for in the 24 hours after. All go when the day passes
  `retention_days`. `bans.json` holds the addresses banned now.
- The local port has no login of its own. Another user or program on the
  Zoraxy host can read the dashboard's data through it, and can post made-up
  requests to the hook, also to get an address banned, lift a ban, or change the
  settings, with which it can delete stored requests. Treat the host as trusted,
  as Zoraxy itself does for its plugins. A web page open in a browser on that host
  can do none of this.
- The page can change two things: it lifts bans, and it writes settings into
  `config.json`. It takes only `true`, `false`, numbers within their limits,
  addresses and host names. The folders and the trusted proxies are not among
  them.
- Query masking goes by parameter name. A secret under a harmless name, or one
  that is part of the path (a share link, a webhook address), is stored as it
  is; set `store_query` to false or use `ignore_hosts` where that matters. A
  masked value ends at the next `&`.
- With `mask_ips` on, the city found for the full address is still stored.
- A request with a very long address or user agent is cut to 512 bytes per
  field. No request line is too long or too oddly shaped to be recorded; the
  page footer says so if Zoraxy ever writes one the plugin cannot read. A
  stretch of the log of more than 8 MB without a line end is no request (the
  headers of one are far smaller); it is passed over and counted there too.

## Limits

- Hosts with request logging switched off in Zoraxy appear only if tagged, about
  five minutes late, with no status.
- Zoraxy's log has no response size, response time or upstream, so those are not shown.
- Compressed, rotated-away log files are not read for backfill.
- Zoraxy writes a log line when the response ends, so a long download or stream
  appears when it finishes.
- A URI containing a space (possible over HTTP/2) makes Zoraxy's log line
  ambiguous; such requests are kept and marked in their detail view.
- Zoraxy writes two log lines for a request it refuses for the rate limit.
  The plugin joins them into one; if the second line is missing for three
  seconds, the first is recorded alone.
- Zoraxy shows plugins in a sandboxed frame that blocks downloads: for Export
  CSV, open the plugin page in its own tab (the page shows the address).
- Hourly totals are saved per day (`data/hours-*.json.gz`), so Day, Week and
  Month open quickly after a restart. They are only a shortcut: each is
  checked against its events file, completed from it when requests arrived
  later, and counted again from it when the two do not fit. Deleting them is
  safe, and if you go back to 1.6.2 or older you should delete them: those
  releases do not remove them when their day passes `retention_days`. After
  an update from 1.6.2 or older they are written over the first
  half hour or so, or when a view first needs them, which is slow once. A
  day's totals leave memory ten minutes after the last view that used them.
- Aggregates keep at most a fixed number of distinct values per hour (for
  example 1,000 paths, 5,000 IPs), first come first kept; the rest are counted
  as "(other)". A result for a longer period holds up to eight times that.
  When the limit is reached, "Unique client IPs" shows a `+`.
- The summaries for the Suspicious view (`data/probes-*.json.gz`) work the same
  way. If you go back to 1.8.1 or older, delete them: those releases do not
  remove them. A summary holds at most 50,000 probes of 10,000 addresses, 1,000
  sites and 5,000 paths a day (twice as many sites and paths where they gave an
  answer), and 50,000 ordinary requests, 10,000 of one address. A view follows
  at most 50,000 addresses. Past a limit the figures it changes show a `+`.
- A connection open for more than six hours (a long websocket) is counted
  twice: once when the wait for its log line ends, once when the line arrives.
- Export CSV stops at 1,000,000 rows.
- In time zones on a half hour, hours are UTC hours: in Day, Week and a
  chosen period shown by hours each bar runs from half past to half past, and
  a chosen day runs from 00:30 to 00:30. Month and periods shown by days are
  counted in whole UTC hours when no filter is set, so they and each daily
  bar run that half hour late. Every request is still counted in exactly one
  bar and one period.
- Events are written to disk about once a second and are not synced: a crash
  of the plugin loses nothing that is in the access log, a power cut can lose
  the last seconds. Requests of a host that writes no log lines wait up to
  five minutes in memory before they are recorded; a normal stop records
  them, a crash loses them.
- Stream (TCP/UDP) proxies are not HTTP requests and are not covered.

Map outlines: Natural Earth (public domain), built into `ui/world.json` by
`tools/build_world.py`.

Country data: IP Geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), embedded.
Newer `geoipv4.csv` / `geoipv6.csv` files placed in `geo/` in the plugin folder are used instead.

## More from the author

- [Top Devices for OPNsense](https://windows-hq.com/opnsense-topdevices/): a
  dashboard widget that shows which devices use your bandwidth.
- [Parental Control for OPNsense](https://windows-hq.com/opnsense-parentalcontrol/):
  switch a device's internet off, on a schedule or on demand.
- [FoyerLauncher](https://windows-hq.com/foyerlauncher/): an ad-free home screen
  for smart TVs.
- [Windows-HQ](https://windows-hq.com/): hardware reviews, tech news and guides.

## Licence

The code is under the MIT licence, see [LICENSE](LICENSE). The embedded DB-IP
country data stays under CC BY 4.0, and the Natural Earth map outlines are
public domain.
