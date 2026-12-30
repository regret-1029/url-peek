'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const BIN = path.join(__dirname, '..', 'bin', 'url-peek.js');
const run = (args, input) => spawnSync(process.execPath, [BIN, ...args],
  { encoding: 'utf8', input });

test('human output shows components, query table and clean URL', () => {
  const r = run(['https://shop.example/item?id=42&utm_source=x#reviews']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /\[ok\] https:\/\/shop\.example/);
  assert.match(r.stdout, /id = 42/);
  assert.match(r.stdout, /utm_source = x \[tracking\]/);
  assert.match(r.stdout, /clean: https:\/\/shop\.example\/item\?id=42#reviews/);
});

test('--json emits a parseable array with flags', () => {
  const r = run(['--json', 'https://google.com@evil.example/']);
  assert.equal(r.status, 0);
  const [obj] = JSON.parse(r.stdout);
  assert.equal(obj.hostname, 'evil.example');
  assert.equal(obj.suspicious, true);
  assert.ok(obj.flags.some((f) => f.code === 'userinfo' && f.level === 'danger'));
});

test('--check exits 1 on suspicious/invalid, 0 on clean', () => {
  assert.equal(run(['--check', 'https://example.com/']).status, 0);
  assert.equal(run(['--check', 'https://google.com@evil.example/']).status, 1);
  assert.equal(run(['--check', 'javascript:alert(1)']).status, 1);
  assert.equal(run(['--check', 'example.com/no-scheme']).status, 1);
  // tracking params alone do not trip the gate
  assert.equal(run(['--check', 'https://example.com/?utm_source=x']).status, 0);
});

test('--strip-tracking prints only cleaned URLs, one per line', () => {
  const r = run(['--strip-tracking',
    'https://a.example/?utm_source=x&id=1', 'https://b.example/?fbclid=Z']);
  assert.equal(r.status, 0);
  assert.deepEqual(r.stdout.trim().split('\n'),
    ['https://a.example/?id=1', 'https://b.example/']);
});

test('batch from stdin and from --file (with comments)', () => {
  const viaStdin = run([], 'https://a.example/\n# note\nhttps://b.example/\n');
  assert.equal(viaStdin.status, 0);
  assert.match(viaStdin.stdout, /2 URL\(s\) checked, 2 ok/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'url-peek-'));
  const file = path.join(tmp, 'urls.txt');
  fs.writeFileSync(file, 'https://a.example/\njavascript:alert(1)\n');
  const viaFile = run(['--check', '--file', file]);
  assert.equal(viaFile.status, 1);
  assert.match(viaFile.stdout, /1 ok, 1 invalid\/suspicious/);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('usage errors exit 2; --help and --version exit 0', () => {
  assert.equal(run(['--nope']).status, 2);
  assert.equal(run(['--file', '/nonexistent/urls.txt']).status, 2);
  const help = run(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage:/);
  assert.match(run(['--version']).stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test('no arguments on a TTY prints help (exit 2) — via empty stdin it errors', () => {
  const r = run([], '');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /no URLs given/);
});

test('invalid URL is reported, exit stays 0 without --check', () => {
  const out = execFileSync(process.execPath, [BIN, 'not a url'], { encoding: 'utf8' });
  assert.match(out, /\[invalid\] not a url/);
});
