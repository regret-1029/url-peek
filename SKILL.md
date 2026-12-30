---
name: url-peek
description: Parse and health-check URLs locally — break a link into protocol/host/port/path/query/hash, decode punycode (IDN) hosts to Unicode, list query parameters including duplicates and empty values, identify tracking parameters (utm_*, fbclid, gclid, spm, ref) and strip them for a clean link, and flag suspicious links (userinfo @-spoofing, embedded passwords, raw/private/loopback IPs, numeric-IP obfuscation, javascript:/data:/file: schemes, double encoding, homograph-risk hostnames). Use when a user asks where a link really goes, whether a URL is suspicious/phishing, what tracking a shared link carries, or wants a cleaned URL. Supports batch stdin/file input, --json and --check (exit 1 on invalid/suspicious). Never fetches the URL.
---

# url-peek

Zero-dependency Node (>= 18) CLI. No install, no network — the URL is
parsed, never fetched, so it is safe for suspicious/phishing links.

## Usage

```bash
node bin/url-peek.js [--json] [--check] <url ...>
node bin/url-peek.js [--json] [--check] --file urls.txt
cat urls.txt | node bin/url-peek.js [--json] [--check]
node bin/url-peek.js --strip-tracking <url ...>   # only the cleaned URL(s)
```

- Default output: one block per input — `[ok]` / `[suspicious]` /
  `[invalid]` tag, components line, query table (duplicates counted,
  `(empty)` values, `[tracking]` marks), hash, `clean:` URL when tracking
  params exist, then flags marked `[!!]` danger / `[ !]` warn / `[ i]`
  info; a summary line for batches.
- Punycode hosts are shown decoded (`xn--wgv71a119e.jp (日本語.jp)`);
  userinfo @-spoofing names the real host; private/loopback IPs,
  `javascript:`/`data:` schemes, double encoding and Latin+Cyrillic/Greek
  homograph-risk labels are danger/warn flags.
- `--json` for machine-readable results (`protocol`, `hostname`,
  `unicodeHost`, `port`, `pathname`, `query[]`, `trackingParams`,
  `cleanUrl`, `flags[]` with `code`/`level`/`message`, `suspicious`).
- `--check` exits 1 if any input is invalid or suspicious (tracking
  params and plain http are info-only and do not trip it); without it,
  problems are reported but exit stays 0. Exit codes: 0 ok, 1 `--check`
  failure, 2 usage/I/O error.
- Batch input (`--file` / stdin) is one URL per line (whitespace also
  separates), `#` comment lines allowed.

## Caveats to relay

Structural analysis only — no DNS, redirects, or fetching, so a clean
report does not prove the destination is safe (shorteners/open redirects
hide the final hop). Homograph detection is a script-mixing heuristic,
and the tracking-parameter list is best-effort: unknown params are kept.
