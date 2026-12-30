# url-peek

**Where does this link really go, and what is it carrying?** A
zero-dependency Node CLI (Node ≥ 18) that parses and health-checks URLs
locally. The URL is never fetched — safe for suspicious links from logs,
chat messages, and phishing reports.

A shared link hides a lot: `utm_*`/`fbclid`/`spm` tracking baggage, a
punycode host that decodes to a look-alike brand, a `google.com@` userinfo
prefix that makes the real host something else entirely, a raw private IP,
or a `javascript:`/`data:` payload. Pasting it into a browser to find out
is exactly what the sender wants. url-peek answers offline, in batch, with
a CI gate mode.

## What it reports

- **Components**: protocol, host, port (explicit vs default), path (plus
  percent-decoded path), query, hash, origin, embedded username/password.
- **IDN / punycode**: `xn--…` hosts decoded to Unicode via Node's built-in
  `url.domainToUnicode` (`xn--wgv71a119e.jp` → `日本語.jp`), with a
  homograph-risk flag when a label mixes Latin with Cyrillic/Greek/Armenian
  look-alikes.
- **Query table**: every parameter in order, duplicates kept and counted,
  empty values shown as `(empty)`.
- **Tracking parameters**: `utm_*`, `fbclid`, `gclid`, `gbraid`, `msclkid`,
  `spm`/`spm_id_from`, `vd_source`, `ref`, `igshid`, `mc_cid`, … are named,
  and `--strip-tracking` prints the cleaned URL (other parameters, order,
  and hash preserved).
- **Suspicious flags** (`!!` danger / `!` warn / `i` info): userinfo
  @-spoofing and embedded passwords, multiple/encoded `@`, raw IP hosts,
  private/loopback/link-local IPs, numeric-IP obfuscation (`0x7f000001`,
  `2130706433`), `javascript:`/`data:`/`file:`/`vbscript:` schemes, other
  non-http(s) schemes, double percent-encoding (`%25xx`), encoded `..`
  traversal, malformed `%`, backslashes, non-standard ports, deep subdomain
  chains, localhost, missing scheme / scheme-relative URLs, and URLs over
  2048 chars.

## Install / usage

No dependencies and no build step. Clone and run, or link it onto your PATH:

```bash
git clone https://github.com/regret-1029/url-peek.git
cd url-peek
node bin/url-peek.js <url ...>
npm link        # optional: makes `url-peek` available everywhere
```

```bash
url-peek [--json] [--check] <url ...>
url-peek [--json] [--check] --file urls.txt   # one URL per line, # comments ok
cat urls.txt | url-peek [--json] [--check]    # batch from stdin
url-peek --strip-tracking <url ...>           # print only the cleaned URL(s)
```

| Option | Meaning |
| --- | --- |
| `--json` | Machine-readable JSON array, one object per input (components, `query[]`, `trackingParams`, `cleanUrl`, `flags[]`, `suspicious`) |
| `--check` | Exit 1 if any URL is invalid or suspicious — a CI / log-audit gate. Tracking parameters and plain http are info-only and do not trip it |
| `--strip-tracking` | Print only the URL with tracking parameters removed, one per line (pipe-friendly) |
| `--file <path>` | Batch input from a file (`-` = stdin); one URL per line, whitespace also separates, `#` comment lines allowed |
| `-h`, `--help` / `--version` | Help / version |

Exit codes: `0` ok · `1` `--check` failure · `2` usage or I/O error.
Without `--check`, suspicious/invalid inputs are reported but the exit
code stays `0`. With no arguments on a terminal it prints the usage help.

## Examples (real output)

```console
$ node bin/url-peek.js 'https://github.com/regret-1029/uuid-peek?utm_source=newsletter&utm_medium=email&ref=hn#readme' \
    'https://www.google.com@evil.example/signin' 'https://xn--wgv71a119e.jp/'
[ok] https://github.com/regret-1029/uuid-peek?utm_source=newsletter&utm_medium=email&ref=hn#readme
  protocol: https: · host: github.com · port: (default) · path: /regret-1029/uuid-peek
  query:
    utm_source = newsletter [tracking]
    utm_medium = email [tracking]
    ref = hn [tracking]
  hash: #readme
  clean: https://github.com/regret-1029/uuid-peek#readme
  [ i] 3 tracking parameter(s): utm_source, utm_medium, ref — use --strip-tracking for a clean link

[suspicious] https://www.google.com@evil.example/signin
  protocol: https: · host: evil.example · port: (default) · path: /signin
  username: www.google.com
  [!!] userinfo "www.google.com" looks like a domain, but the real host is "evil.example" — classic @-spoof (everything before @ is just a username)

[ok] https://xn--wgv71a119e.jp/
  protocol: https: · host: xn--wgv71a119e.jp (日本語.jp) · port: (default) · path: /
  [ i] punycode (IDN) host decodes to "日本語.jp" — check it really is the brand it resembles

3 URL(s) checked, 2 ok, 1 invalid/suspicious
```

Strip the tracking baggage off a share link:

```console
$ node bin/url-peek.js --strip-tracking 'https://www.bilibili.com/video/BV1xx411c7mD/?spm_id_from=333.337.search-card.all.click&vd_source=abc123'
https://www.bilibili.com/video/BV1xx411c7mD/
```

Audit a batch in CI — a loopback admin URL trips the gate:

```console
$ printf 'https://example.com/?gclid=xyz&id=7\nhttp://127.0.0.1:8080/admin\n' | node bin/url-peek.js --check
[ok] https://example.com/?gclid=xyz&id=7
  protocol: https: · host: example.com · port: (default) · path: /
  query:
    gclid = xyz [tracking]
    id = 7
  clean: https://example.com/?id=7
  [ i] 1 tracking parameter(s): gclid — use --strip-tracking for a clean link

[suspicious] http://127.0.0.1:8080/admin
  protocol: http: · host: 127.0.0.1:8080 · port: 8080 · path: /admin
  [ i] plain http (not https): traffic is unencrypted
  [!!] host is a raw IPv4 address (loopback) instead of a domain name
  [!!] loopback address — points inside a local/private network (SSRF / intranet target if fetched server-side)
  [ !] explicit non-standard port 8080 for http:

2 URL(s) checked, 1 ok, 1 invalid/suspicious
$ echo $?
1
```

## Library use

```js
const { inspect, stripTracking, isTrackingParam } = require('./src/url');
inspect('https://google.com@evil.example/').suspicious; // true
stripTracking('https://shop.example/i?id=42&utm_source=x'); // 'https://shop.example/i?id=42'
```

## Tests

```bash
npm test   # node:test, 30 tests — components, query/tracking, IDN,
           # @-spoof, IP kinds, obfuscation, schemes, encoding, CLI exit codes
```

## Caveats

Structural analysis only: url-peek never resolves DNS, follows redirects,
or fetches the page, so a clean report does not prove a destination is
safe (shorteners and open redirects still hide the final hop), and the
homograph check is a script-mixing heuristic, not a confusables database.
Tracking-parameter lists are necessarily incomplete; unknown parameters are
kept, never silently dropped.

## License

MIT
