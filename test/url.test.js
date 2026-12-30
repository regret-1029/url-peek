'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { inspect, stripTracking, splitBatch, isTrackingParam, ipv4Kind, ipv6Kind } = require('../src/url');

const codes = (r) => r.flags.map((f) => f.code);

test('parses all components of a normal https URL', () => {
  const r = inspect('https://www.example.com:8443/a/b?x=1#frag');
  assert.equal(r.valid, true);
  assert.equal(r.protocol, 'https:');
  assert.equal(r.scheme, 'https');
  assert.equal(r.hostname, 'www.example.com');
  assert.equal(r.host, 'www.example.com:8443');
  assert.equal(r.port, 8443);
  assert.equal(r.pathname, '/a/b');
  assert.equal(r.hash, '#frag');
  assert.equal(r.origin, 'https://www.example.com:8443');
});

test('clean https URL has no flags and is not suspicious', () => {
  const r = inspect('https://example.com/page?a=1');
  assert.deepEqual(r.flags, []);
  assert.equal(r.suspicious, false);
  assert.equal(r.cleanUrl, 'https://example.com/page?a=1');
});

test('query table keeps duplicates and empty values, in order', () => {
  const r = inspect('https://example.com/?x=1&x=2&empty=&flag');
  assert.deepEqual(r.query.map((q) => [q.key, q.value]),
    [['x', '1'], ['x', '2'], ['empty', ''], ['flag', '']]);
  assert.equal(r.query[0].occurrences, 2);
  assert.ok(codes(r).includes('duplicate-params'));
});

test('tracking params are named; utm_ prefix and known click ids', () => {
  const r = inspect('https://example.com/?utm_source=n&utm_medium=c&fbclid=A&gclid=B&spm=a2c&ref=home&keep=1');
  assert.deepEqual(r.trackingParams.sort(), ['fbclid', 'gclid', 'ref', 'spm', 'utm_medium', 'utm_source']);
  assert.equal(isTrackingParam('UTM_CAMPAIGN'), true);
  assert.equal(isTrackingParam('page'), false);
  assert.equal(r.suspicious, false); // tracking alone is info, not suspicious
});

test('--strip-tracking equivalent removes only tracking, keeps order/hash', () => {
  assert.equal(
    stripTracking('https://shop.example/item?id=42&utm_source=x&color=red&fbclid=Z#reviews'),
    'https://shop.example/item?id=42&color=red#reviews');
  assert.equal(stripTracking('https://example.com/?utm_source=x'), 'https://example.com/');
  assert.equal(stripTracking('not a url'), null);
});

test('punycode host is decoded to Unicode', () => {
  const r = inspect('https://xn--mnchen-3ya.de/path');
  assert.equal(r.isPunycode, true);
  assert.equal(r.unicodeHost, 'münchen.de');
  assert.ok(codes(r).includes('punycode'));
  assert.equal(r.suspicious, false);
});

test('Unicode host input is normalized and noted', () => {
  const r = inspect('https://münchen.de/');
  assert.equal(r.hostname, 'xn--mnchen-3ya.de');
  assert.equal(r.unicodeHost, 'münchen.de');
});

test('userinfo @-spoof is danger and names the real host', () => {
  const r = inspect('https://google.com@evil.example/login');
  assert.equal(r.hostname, 'evil.example');
  assert.equal(r.username, 'google.com');
  assert.equal(r.suspicious, true);
  const f = r.flags.find((x) => x.code === 'userinfo');
  assert.equal(f.level, 'danger');
  assert.match(f.message, /evil\.example/);
});

test('embedded password is flagged', () => {
  const r = inspect('https://user:secret@example.com/');
  assert.equal(r.hasPassword, true);
  assert.ok(codes(r).includes('embedded-password'));
});

test('multiple @ and encoded %40 in authority are flagged', () => {
  assert.ok(codes(inspect('https://a@b@example.com/')).includes('multiple-at'));
  assert.ok(codes(inspect('https://google.com%40evil.example/')).includes('encoded-at'));
});

test('private / loopback IPv4 hosts are danger', () => {
  for (const ip of ['192.168.1.1', '10.0.0.5', '172.16.3.4', '127.0.0.1', '169.254.1.1']) {
    const r = inspect(`http://${ip}/admin`);
    assert.equal(r.isIpHost, true, ip);
    assert.ok(codes(r).includes('private-ip'), ip);
    assert.equal(r.suspicious, true, ip);
  }
  assert.equal(ipv4Kind('8.8.8.8'), 'public');
  assert.equal(ipv4Kind('172.32.0.1'), 'public');
});

test('public IP host is warn, IPv6 loopback/link-local are private', () => {
  const pub = inspect('https://8.8.8.8/');
  assert.equal(pub.ipKind, 'public');
  assert.equal(pub.flags.find((f) => f.code === 'ip-host').level, 'warn');
  assert.ok(codes(inspect('http://[::1]/')).includes('private-ip'));
  assert.equal(ipv6Kind('fe80::1'), 'link-local');
  assert.equal(ipv6Kind('fd00::1'), 'private (unique local)');
});

test('numeric-IP obfuscation is caught (hex and decimal forms)', () => {
  const hex = inspect('http://0x7f000001/admin');
  assert.equal(hex.hostname, '127.0.0.1');
  assert.ok(codes(hex).includes('obfuscated-ip'));
  const dec = inspect('http://2130706433/');
  assert.equal(dec.hostname, '127.0.0.1');
  assert.ok(codes(dec).includes('obfuscated-ip'));
});

test('dangerous and non-http schemes', () => {
  for (const u of ['javascript:alert(1)', 'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==', 'file:///etc/passwd', 'vbscript:msgbox']) {
    const r = inspect(u);
    assert.ok(codes(r).includes('dangerous-scheme'), u);
    assert.equal(r.suspicious, true, u);
  }
  const ftp = inspect('ftp://example.com/file');
  assert.ok(codes(ftp).includes('non-http-scheme'));
});

test('plain http is info only; non-standard port is warn', () => {
  const http = inspect('http://example.com/');
  assert.ok(codes(http).includes('plain-http'));
  assert.equal(http.suspicious, false);
  assert.ok(codes(inspect('https://example.com:8443/')).includes('nonstandard-port'));
  assert.ok(!codes(inspect('https://example.com:443/')).includes('nonstandard-port'));
});

test('double encoding, traversal, bad percent', () => {
  assert.ok(codes(inspect('https://example.com/%252e%252e/admin')).includes('double-encoding'));
  assert.ok(codes(inspect('https://example.com/a/%2e%2e/b')).includes('path-traversal'));
  assert.ok(codes(inspect('https://example.com/100%off')).includes('bad-percent'));
});

test('homograph risk: Cyrillic look-alike inside a Latin label', () => {
  // "аpple" with Cyrillic а (U+0430)
  const r = inspect('https://аpple.example.com/');
  assert.ok(codes(r).includes('homograph-risk'));
  assert.equal(r.suspicious, true);
  // pure-IDN label (all Han) is not a homograph risk
  const ok = inspect('https://中文.example.com/');
  assert.ok(!codes(ok).includes('homograph-risk'));
});

test('very long URL and backslashes are flagged', () => {
  const long = inspect('https://example.com/' + 'a'.repeat(2100));
  assert.ok(codes(long).includes('very-long'));
  assert.ok(codes(inspect('https:\\\\example.com\\path')).includes('backslash'));
});

test('invalid inputs: missing scheme, scheme-relative, garbage, empty', () => {
  const noScheme = inspect('example.com/path');
  assert.equal(noScheme.valid, false);
  assert.ok(codes(noScheme).includes('missing-scheme'));
  const rel = inspect('//example.com/path');
  assert.equal(rel.valid, false);
  assert.ok(codes(rel).includes('scheme-relative'));
  assert.equal(rel.hostname, 'example.com'); // still inspected as https:
  assert.equal(inspect('').valid, false);
  assert.equal(inspect('https://').valid, false);
});

test('localhost and deep subdomains', () => {
  assert.ok(codes(inspect('http://localhost:3000/')).includes('localhost'));
  assert.ok(codes(inspect('https://a.b.c.d.e.example.com/')).includes('deep-subdomains'));
});

test('decoded path is shown for percent-encoded segments', () => {
  const r = inspect('https://example.com/%E4%B8%AD%E6%96%87/page');
  assert.equal(r.decodedPath, '/中文/page');
});

test('splitBatch: lines, comments, whitespace-separated', () => {
  assert.deepEqual(
    splitBatch('# comment\nhttps://a.example/\n\nhttps://b.example/ https://c.example/\n'),
    ['https://a.example/', 'https://b.example/', 'https://c.example/']);
  // a # fragment inside a URL is not a comment
  assert.deepEqual(splitBatch('https://a.example/#frag'), ['https://a.example/#frag']);
});
