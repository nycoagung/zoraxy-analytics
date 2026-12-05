# Changelog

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
