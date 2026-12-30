# Changelog

## 2.3.0

- **Repeated attacks on WordPress's batch calls now lead to a ban**
  (CVE-2026-63030, "wp2shell"). Until now they were only shown. A `POST` to
  `/wp-json/batch/v1` counts when nobody is signed in and it does not come from
  the site's own pages; each try counts, also when it is the same again. Writing
  in WordPress is not affected. Keep WordPress up to date all the same: the ban
  stops only the later tries.
- **For a probe that did not count, the reason is stored**, for example that a web
  page made the browser send it. This tells why the ban let a scanner through.
- The preview of other numbers for the ban uses that reason, so for requests
  stored from this version on it shows what the ban would really do.

## 2.2.0

- **The page has four tabs: Traffic, Suspicious, Banned and Settings.**
- **Banned** is a page of its own. Each address has one row: what it was looking
  for, where, how often it was refused and how long its ban still runs, with
  **Unban** always in sight. A click on the address shows what led to the ban.
  You can search all bans, and the tab shows how many there are.
- **Settings** is new. All everyday settings can be changed there and are in
  force at once, without a restart: the ban, your own addresses, what is not
  recorded, the days kept, the two privacy settings, the city database and
  Cloudflare's country. The page writes them into `config.json`; the rest of the
  file stays as you wrote it. It asks first when a change would delete stored
  requests or let banned addresses in again. The folders, the log prefix, the
  trusted proxies and `backfill` are shown, but changed only in the file.
- The preview of other numbers for the ban is now under Settings. It always looks
  at the last 7 days.
- An address that you add to your own or to the ignored ones is let in again if
  it was banned. After **Unban** the page offers to do that.
- Suspicious only shows now, and says first whether there is something to do, also
  when a probe from one of your own addresses got an answer. An address that is
  banned has a mark that leads to its ban.
- Traffic is a third as long: the six lists that matter most come first, the other
  15 can be opened below them, and so can the requests after the first 50.
- On a phone the buttons fit the screen and are easier to hit.
- Fixed: while `config.json` could not be read, the plugin kept the usual 90 days
  and deleted older requests, also when you had chosen more. Now it deletes
  nothing until the file is repaired. Nor does it download the city database then.

## 2.1.0

- **The ban can be set on the page**, under Suspicious, and without a restart.
  "Use these numbers" saves the numbers you try out under "What a ban would have
  done", and a button switches the ban on and off. Both are written into
  `config.json`; the rest of the file stays as you wrote it.
- `ban_hours` can be up to 168 (a week); it was 24. The preview still reckons
  with a day at most.
- A mistake in a setting of the ban, such as a number outside its limits, now
  switches off the ban alone. Before, nothing was recorded until it was fixed.
  The page says which setting it is.
- The page says so when you are no longer signed in to Zoraxy, instead of
  reporting that a ban was lifted.
- Do you go back to 2.0.0? Then set `ban_hours` to 24 or less first, or it
  records nothing. It lifts bans that have more than a day to go.

## 2.0.0

- **This version refuses requests, and does so without being asked.** Until now
  the plugin only watched. An address that sends 3 different probes within 10
  minutes is now refused (403) for 24 hours, on every site whose tag has this
  plugin. Before you update, put your own addresses in `own_ips`. To keep the
  plugin as it was, set `"auto_ban": false` in `config.json`. It needs Zoraxy
  3.3.6; on an older one nothing is refused.
- Never banned: `own_ips`, `ignore_ips`, private networks, trusted proxies and
  Cloudflare. Errors never count, nor does what a web page made a browser ask
  for, a program that signs in or stores files, or a proxy that is not in the
  list. **If another server forwards its ports to Zoraxy, put it in `own_ips`
  first**, or the first scanner gets everybody behind it refused. The
  README has the details and the limits under "Automatic ban".
- Suspicious: new list of the addresses banned now, with what led to it and a
  button that lifts the ban. Addresses that are likely a person or a monitor
  stand first.
- New settings `auto_ban`, `ban_probes`, `ban_minutes`, `ban_hours` and
  `ban_skip_hosts` (sites without the ban). A number outside its limits makes
  `config.json` unusable.
- Suspicious: "What a ban would have done" counts as the ban does, as far as
  the stored requests tell. It takes different probes; before, one page loaded
  three times was enough. The probe that completes a ban counts as stopped.
  Private addresses and proxies are never banned. WordPress's batch calls and
  list of users, requests that store files and sites without the tag do not
  count. Its numbers start from those in `config.json`.
- Suspicious: files that GitLab's own interface for programs hands out
  (`/api/v4/projects/`) are no probes.
- After the update each stored day is read once more, the first time the
  Suspicious view needs it.
- New file `data/bans.json`. Delete it if you go back to an older version.

## 1.9.2

- Suspicious: "Look at these first" asks for 30 lost ordinary requests for
  each probe, not 10. Scanners that came back for a day or two, and asked for
  the front page each time, were still listed as likely people. Both are now
  counted from up to a day before the period, so that a monitor is listed for
  an hour as it is for a day.
- Suspicious: a back door that an intruder uses no longer makes its site look
  like one that answers everything. In 1.9.1 that could move real answers out
  of "Check these paths".
- Suspicious: "not found" to pages such as `/wp-login.php` or `/phpmyadmin/`
  now also shows that a site does not answer everything.

## 1.9.1

- Suspicious: "not found" to a `.php` path is no longer held against other
  paths. Many servers send their start page for every address except those,
  and such a page for `/.env` was listed under "Check these paths".
- Suspicious: new kind **back doors**, scripts that intruders leave on a
  server and that scanners look for by name. Stored days are counted again,
  so the first look at a long period takes longer once.
- Suspicious: "Look at these first" lists only addresses whose ordinary
  requests came in three or more different quarters of an hour. Scanners that
  also read the whole site in one go were listed too.

## 1.9.0

- New view **Suspicious**, beside the title: who is probing your sites for
  weaknesses, which probes got a success status, what a ban would have done,
  and your own addresses apart from the rest. It uses the same periods,
  filters and search as Traffic. It only watches: nothing is blocked, and the
  hook is still answered with "skip". What it counts, and what it cannot know,
  is in the README under "Suspicious visitors".
- New setting `own_ips`: your own addresses, never counted as suspicious. An
  entry that is not an address or a CIDR makes `config.json` unusable, as in
  `ignore_ips`.
- With `store_query` off or a value masked, the name of the pattern that the
  whole query fitted is stored with the request (never the query itself).
- New files `data/probes-YYYYMMDD.json.gz`, one per day, so that a month opens
  quickly. They are made from the stored requests, also for days before this
  version, and go with their day. Delete them if you go back to an older
  version.

## 1.8.1

- A host with two or more tags that all have this plugin was counted twice or
  more: Zoraxy offers each of its requests to the plugin once per tag, and
  every call after the first was stored as a request without an access log
  line ("unlogged"). It is now one request. Days stored before keep the
  double entries until they are older than `retention_days`.

## 1.8.0

A review of the whole project: what it found, fixed.

- **Check `ignore_hosts` before you update.** An entry there that can never
  be a request's host (with a scheme, a port, a path, a `*` or a space) now
  makes `config.json` unusable, like a bad address in `ignore_ips`: nothing
  is recorded and the page names the entry. Before, the entry matched
  nothing and its host went on being recorded without a word.
- Client address behind your own proxy (`trusted_proxies`):
  - `X-Forwarded-For` is read from its end, over all its lines. Before, only
    the first line and its first 8 KB were looked at, so a visitor who sent a
    long header of their own, or a header line of their own in front of a
    proxy that adds a second one, chose the address they were recorded
    under, or one in `ignore_ips` to not be recorded at all. Requests
    through Cloudflare were not affected.
  - An entry with a port (`192.0.2.1:4711`) is read.
  - When the proxy does not name the visitor, the request is marked "proxy
    (client hidden)" and gets no country, instead of counting the proxy as a
    visitor.
  - A visitor inside a trusted range is shown by their own address, not the
    proxy's.
  - `CF-Visitor` is believed only from Cloudflare, as the README says.
- When the clocks go back, the hour that comes twice is read right. The
  access log does not say which of the two a line is from, and one of them
  was taken an hour off: its requests stood in the wrong hour, and in time
  zones behind UTC those of tagged hosts were recorded twice, once without
  their headers.
- A stop of the plugin (an update, a restart of Zoraxy) no longer loses the
  last five minutes of requests on hosts that write no log lines.
- Windows clients that do not name Windows (a mapped WebDAV share,
  `Microsoft-CryptoAPI`, BITS) were shown as ChromeOS; televisions with
  Android as tablets.
- A request with very long headers is still read with them: the hook's limit
  is 8 MB instead of 1 MB, which a visitor could pass on purpose to be
  recorded without headers. A call that cannot be read is counted
  (`bad_sniffs` on the status).
- Equal requests of several visitors behind one address are joined with the
  right headers more often: the log line takes the waiting request with its
  user agent.
- Made-up host names can no longer fill the table of hosts known to write log
  lines and so have long requests of real hosts recorded twice.
- A call for data that a browser marks as made by another site's page is
  refused, and an export whose reader stops reading is given up after two
  minutes instead of holding the one export for ever.
- Export CSV: a formula sign after a `;` inside a value gets a quote as well,
  for spreadsheets that take `;` as the separator.
- Month and Week views hold up new requests for less long (the totals are
  added up a day at a time, about a fifth faster), and so do the request list
  and a filtered Realtime view. A view over old days that another view took
  out of memory counts them again instead of showing too little. Past its
  limit, a long card keeps the same rows from one refresh to the next.
- A saved file of this plugin that is damaged in two more ways (hourly totals
  without hours, a log position with an impossible length) is passed over
  instead of stopping the plugin; a log folder on a share that went away and
  came back is read on where it was, not from the start of the month; a city
  package cannot name the same file twice.
- Page:
  - The request list of Day, Week, Month and a chosen period is no longer
    built anew at every refresh. That threw away a text selection, the
    keyboard's place and a click that fell in that moment. It now stays
    while the answer is the same, while text in it is selected and while the
    keyboard is in it; when it cannot be loaded it says so and tries again.
  - In a Month view across a clock change the date fields named a day too
    early or too late.
  - Earlier and Later held down no longer stop working in Safari.
  - Hour and Realtime, paged back, no longer say "Last hour" and "Last 30
    minutes".
  - The chart's popup goes when the view changes, and is not read out again
    by a screen reader at every mouse move; the chart is announced as
    something the keyboard works; the "filter" buttons of a request's
    details say what they filter by; after a chip is removed the keyboard
    stays with the chips.
  - A filter on a value longer than the server counts (a very long path) is
    shown as the row it is.
  - In time zones where the clocks change at midnight, the day marks on the
    chart's axis were missing on that day.
  - Inside Zoraxy the "IP Geolocation by DB-IP" link, which cannot open
    there, is plain text; while Zoraxy shows another of its pages the
    dashboard asks for nothing.
- Release: a tag pushed again from another commit cannot replace the files
  of a release that has them.

## 1.7.0

- **Check `ignore_ips` and `trusted_proxies` before you update.** An entry
  there that is not an address or a CIDR (a typing mistake, a host name) now
  makes `config.json` unusable, like any other mistake in it: nothing is
  recorded and the page names the entry. Before, the entry was skipped with a
  line in Zoraxy's log, so an address meant to be left out was recorded.
- An IPv4 address or range written the IPv6 way (`::ffff:10.0.0.1`,
  `::ffff:10.0.0.0/104`) in those two lists now matches; before it never did.
- Day, Week and Month open quickly after a restart. The hourly totals of each
  day are now saved beside its events (`data/hours-YYYYMMDD.json.gz`) and read
  back instead of counting every request again: about 20 times faster per
  day in the benchmark, for under 1% more disk there. No figure on the page
  changes: a saved file is checked against its events file, completed from it
  when requests arrived later, and ignored when the two do not fit. The files
  are written in the background after the update, are owner-only, go with
  their day at `retention_days`, and can be deleted at any time.
- The totals of a day leave memory ten minutes after the last view that used
  them. Before, a day stayed in memory for up to a month once a Week or Month
  view had asked for it.
- Less work per request and per view, with the same figures: recording a
  request takes less than half the time (the user agent and the city are
  looked up once and remembered, in tables of fixed size); a filtered Day,
  Week or Month view reads its files about three times faster, by passing
  over lines that cannot match before decoding them; and the Realtime summary
  is counted in about half the time, without holding up new requests while it
  is.
- When the disk refuses writes for so long that waiting requests are given
  up, that day's totals are counted again from its file, so they no longer
  include requests that Export CSV cannot show.
- A line in a day's events file that belongs to another day (a file put there
  by hand) no longer replaces that other day's hourly totals.

- A stretch of the access log of more than 8 MB without a line end (a damaged
  file) is passed over instead of being read into memory whole. It counts as
  one log line not understood, and the lines after it are recorded.
- Releases are built on GitHub from the tagged commit and carry a signed
  statement of that; see "Checking a download" in the README. The build image
  is fixed by its digest.
- A response is no longer compressed for a client that refuses gzip
  (`Accept-Encoding: gzip;q=0`).
- For development: the page's script is six files by subject instead of one
  (same code, loaded in order); the table of city positions belongs to the
  store instead of the whole program; `go.mod` names the Go release the
  build uses.
- For development: every pull request and push to `main` runs the tests
  (also under the race detector), the build and a short fuzz;
  fuzz targets for the access log, the hook payload, the city database and
  query masking (`./build.sh fuzz`); benchmarks of the busiest paths.

## 1.6.2

- **Dates** stays open after Show, so other dates can be chosen straight
  away. Its dates follow the period on show (Show, the arrows, a click on a
  bar) until it is closed with Close (was Cancel), Escape or the Dates
  button, or Realtime, Hour, Day, Week or Month is picked. Dates being typed
  there are left alone while the page refreshes.

## 1.6.1

- **Dates**: Show did nothing inside Zoraxy. Zoraxy shows plugin pages in a
  frame that does not allow forms, so the browser dropped the date range
  before the page saw it. Show, and Enter in a date field, now work there.

## 1.6.0

- Click a bar of the chart to see only its time: the figures, map,
  breakdowns, request list and Export CSV then cover that day, hour, minute
  or second. It shows as a "Time" filter; remove it to go back to the view
  you came from. Bars can be clicked again to go further in, down to one
  second. On a touch screen the first tap shows the bar's numbers and a
  second tap goes in. With the keyboard, the arrow keys go from bar to bar
  on the focused chart and Enter goes in.
- **Dates** chooses a range of whole days (up to 31, both included). The
  arrows then move by the same length.
- A chosen period gets bars that fit its length (seconds, 10 seconds,
  minutes, 5 minutes, hours or days), and its export file is named by its
  start and end.
- A period that has ended, chosen or paged back to, keeps refreshing for
  about five minutes after its end, until requests seen only through the
  hook on hosts without request logging are in, and then stops. A long
  download or stream that ends later still is not waited for.
- Unfiltered periods read from memory are now counted in whole UTC hours, as
  they already were when read from the hourly totals, so in a time zone on a
  half hour the answer no longer depends on where it was read from.
- API: `summary`, `events` and `export.csv` take `from` and `to`
  (milliseconds since 1970, `to` not included) instead of `range`. A longer
  span than 31 days is cut to its last 31 days, a period still to come is
  empty, and `from`/`to` that make no sense get a 400. `summary` says
  `final` once the period is over and the usual late requests are in.

## 1.5.1

- The map's zoom-out and reset buttons were see-through while they could
  not be used, so the map showed through them. Now only their sign fades.

## 1.5.0

Result of a second full review (security, performance, clean-up).

### Security

- The log reader no longer drops a line it finds odd. Before, a visitor could
  keep a request out of the dashboard with a `]` in the host name, a method
  longer than 40 characters, or a user agent long enough to push the line over
  16 KB. Lines are now read from the right, where the fields are certain, at
  any length. If Zoraxy ever writes an access line the plugin cannot read, the
  page footer counts it.
- The visitor's address is worked out by the plugin alone, from the connecting
  address and `trusted_proxies`. Before, Zoraxy's own answer was used as the
  starting point, and with Zoraxy's "trust proxy headers" option on, a visitor
  behind Cloudflare could choose it with an `X-Real-IP` header. **If you run
  your own proxy in front of Zoraxy, add its address to `trusted_proxies`**;
  until then its requests show the proxy's address and the page says so.
- A `config.json` that cannot be read now stops recording, with a notice,
  instead of silently running on the defaults (which would undo `mask_ips`,
  `store_query` and the ignore lists). An unknown setting gets a notice.
- A request with bytes that are not UTF-8 in its address is joined with its
  headers; before, it was counted twice and its headers waited six hours.
- The dashboard refuses a request that names its own port under a host name
  (DNS rebinding from a browser on the Zoraxy host).
- With `mask_ips` on, the source port is no longer stored.
- A masked query value now ends at the next `&`, so a secret with a `;` in it
  is masked whole.
- Header values waiting for their log line are kept shorter, API queries are
  given up after 60 seconds, the export has its own queue so it cannot hold up
  the dashboard, and the data folder is set to owner-only also when it was
  there already.

### Fixed

- A request refused for the rate limit was counted twice (as a 429 without a
  host and as a 307). The two log lines are now joined into one.
- A request that gave way in a full table of waiting requests was lost when
  its host writes no log lines; it is now recorded.
- An event is no longer lost when its day file cannot be opened: it waits and
  is written when the disk allows, and the hourly views count it meanwhile.
- Half a line left at the end of a day file by a crash no longer swallows the
  next request, and one damaged line no longer hides the rest of the day.
- After a restart, a log file that was replaced by another of the same name is
  read from its start. A damaged position file no longer makes every request
  count twice.
- In time zones on a half hour, two months next to each other both counted
  the hour between them, and a month's total was more than its bars.
- The time of a log line keeps its milliseconds whatever the number of digits.
- Dashboard: the selected country no longer jumps in front of the city dots;
  an opened card keeps its place while it reloads; a list row that is open
  stays open; the chart tooltip follows the newest data; "not connected" is
  not shown for an answer to an older view.

### Faster

- The request list of Day, Week and Month reads the end of the newest file
  instead of the whole day.
- An opened card asks for its extra rows with the regular summary, one request
  instead of two, and requests for a view the user has left are cancelled.
- Old waiting requests are cleared in one pass.
- The page's files are revalidated by content, so an update never serves a
  stale script.

### Changed

- Builds use Go 1.27.4 (was 1.23.12, which no longer gets security fixes).
- Keyboard and screen reader: the range buttons, Pause and the request rows
  say their state; the map and chart have a text description.

## 1.4.1

- The country of a request that comes through Cloudflare is now taken from the
  built-in database, as for every other request, so one address has one
  country. Before, Cloudflare's header won and could disagree. Set
  `"cloudflare_country": true` for the old behaviour. Requests already stored
  keep the country they were given.

## 1.4.0

Result of a full review (security, performance, clean-up).

### Security

- Long request addresses and user agents no longer keep the whole log line or
  header in memory (a few thousand such requests could exhaust it).
- A request with an unusual method (`M_SEARCH`, `X1`) is recorded; before, its
  log line was dropped.
- Long paths and queries are joined with their headers correctly instead of
  being counted twice.
- Filling the table of waiting requests no longer switches header details off
  for everyone: the oldest entry gives way.
- The hook accepts only calls shaped like Zoraxy's, so a web page open on the
  proxy host cannot post made-up requests.
- A URI whose end imitates a request line is marked as uncertain.
- The city database reader refuses oversized strings.
- More parameter names are masked (`state`, `SAMLResponse`, `ticket`, `hmac`),
  and `;` separators are understood.

### Fixed

- Earlier months showed only part of their data, or none.
- After a failed disk write nothing was saved until the next day, and the lines
  were lost; they are now kept and written when the disk accepts them again.
- Values that first appear late in a long period no longer all fall under
  "(other)".
- Day, Week and Month refresh their request list; expanded cards no longer
  re-open by themselves; card rows keep keyboard focus.
- The live list recovers cleanly after the plugin restarts.
- Nothing is written after the final save on shutdown.

### Faster

- Realtime and Hour on a busy proxy read only the part of the day file they
  need instead of all of it, and skip lines outside the period before decoding.
- Abandoned and repeated scans stop early; at most two run at once.
- Responses are compressed; the page's own files are kept by the browser.
- Month in half-hour time zones uses the hourly totals.

### Other

- `build.sh` pins the Go image, checks formatting and runs the tests before a
  release build.
- The version number is written in one place in the code.
- README: settings `log_prefix` and `data_dir`, how `trusted_proxies` works, and
  the limits that were not written down.

## 1.3.1

- Map: zoom and drag.

## 1.3.0

- Cities: city database (downloaded by the plugin), Cities card, map points at
  the city.

## 1.2.1

- Chart popup also shows over the bars.

## 1.2.0

- Map popup with the last 10 requests of a country.
- MIT licence.

## 1.1.0

- Live world map of traffic by country.
