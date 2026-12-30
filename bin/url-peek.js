#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const { inspect, splitBatch } = require('../src/url');
const pkg = require('../package.json');

const HELP = `url-peek ${pkg.version} — parse and health-check URLs locally

Usage:
  url-peek [--json] [--check] <url ...>
  url-peek [--json] [--check] --file <path>    batch: one URL per line (# comments ok)
  cat urls.txt | url-peek [--json] [--check]   batch from stdin
  url-peek --strip-tracking <url ...>          print only the cleaned URL(s)

Breaks a URL into protocol / host / port / path / query / hash, decodes
punycode (IDN) hosts to Unicode, lists query parameters (duplicates and
empty values included), names tracking parameters (utm_*, fbclid, gclid,
spm, ref, …) and flags the suspicious stuff: userinfo @-spoofing, raw or
private IPs, javascript:/data: schemes, double encoding, homograph-risk
hostnames, non-standard ports and very long URLs. Fully offline — the URL
is never fetched.

Options:
  --json            machine-readable JSON array, one object per input
  --check           exit 1 if any URL is invalid or suspicious (CI gate)
  --strip-tracking  print only the URL with tracking parameters removed
  --file <path>     read batch input from a file ("-" = stdin)
  -h, --help        this help
  --version         print version

Exit codes: 0 ok · 1 --check failure · 2 usage or I/O error`;

function fail(msg) { console.error(`url-peek: ${msg}`); process.exit(2); }

const LEVEL_MARK = { danger: '!!', warn: ' !', info: ' i' };

function printHuman(r) {
  if (!r.href) {
    console.log(`[invalid] ${r.input}`);
    if (r.error) console.log(`  error: ${r.error}`);
    for (const f of r.flags) console.log(`  [${LEVEL_MARK[f.level]}] ${f.message}`);
    return;
  }
  const tag = r.suspicious ? 'suspicious' : 'ok';
  console.log(`[${tag}] ${r.href}`);
  const hostPart = r.host
    ? `host: ${r.host}${r.unicodeHost && r.unicodeHost !== r.hostname ? ` (${r.unicodeHost})` : ''}`
    : 'host: —';
  console.log(`  protocol: ${r.protocol} · ${hostPart} · port: ${r.port ?? '(default)'} · path: ${r.pathname}`);
  if (r.decodedPath && r.decodedPath !== r.pathname) console.log(`  decoded path: ${r.decodedPath}`);
  if (r.username) console.log(`  username: ${r.username}${r.hasPassword ? ' · password: (embedded)' : ''}`);
  if (r.query.length) {
    console.log('  query:');
    for (const q of r.query) {
      const dup = q.occurrences > 1 ? ` (×${q.occurrences})` : '';
      const trk = q.tracking ? ' [tracking]' : '';
      console.log(`    ${q.key} = ${q.value === '' ? '(empty)' : q.value}${dup}${trk}`);
    }
  }
  if (r.hash) console.log(`  hash: ${r.hash}`);
  if (r.trackingParams.length && r.cleanUrl) console.log(`  clean: ${r.cleanUrl}`);
  for (const f of r.flags) console.log(`  [${LEVEL_MARK[f.level]}] ${f.message}`);
}

async function main(argv) {
  const args = { json: false, check: false, strip: false, file: null, inputs: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') args.json = true;
    else if (a === '--check') args.check = true;
    else if (a === '--strip-tracking') args.strip = true;
    else if (a === '-h' || a === '--help') { console.log(HELP); return 0; }
    else if (a === '--version') { console.log(pkg.version); return 0; }
    else if (a === '--file') { if (!argv[i + 1]) fail('--file needs a path'); args.file = argv[++i]; }
    else if (a === '--') { args.inputs.push(...argv.slice(i + 1)); break; }
    else if (a.startsWith('-') && a !== '-') fail(`unknown option ${a} (see --help)`);
    else args.inputs.push(a);
  }

  let inputs = [...args.inputs];
  if (args.file) {
    let text;
    try { text = args.file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(args.file, 'utf8'); }
    catch (e) { fail(`cannot read ${args.file}: ${e.message}`); }
    inputs.push(...splitBatch(text));
  } else if (inputs.length === 0) {
    if (process.stdin.isTTY) { console.log(HELP); return 2; }
    inputs = splitBatch(fs.readFileSync(0, 'utf8'));
  }
  if (inputs.length === 0) fail('no URLs given (see --help)');

  const results = inputs.map((u) => inspect(u));
  if (args.json) {
    console.log(JSON.stringify(results, null, 2));
  } else if (args.strip) {
    for (const r of results) console.log(r.cleanUrl ?? r.input);
  } else {
    results.forEach((r, i) => { if (i) console.log(''); printHuman(r); });
    if (results.length > 1) {
      const bad = results.filter((r) => !r.valid || r.suspicious).length;
      console.log(`\n${results.length} URL(s) checked, ${results.length - bad} ok, ${bad} invalid/suspicious`);
    }
  }
  if (args.check && results.some((r) => !r.valid || r.suspicious)) return 1;
  return 0;
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
