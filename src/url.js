'use strict';

const { domainToUnicode } = require('node:url');
const net = require('node:net');

/** Exact-match tracking parameter names (lowercase). Prefix rules below. */
const TRACKING_PARAMS = new Set([
  'fbclid', 'gclid', 'gbraid', 'wbraid', 'dclid', 'msclkid', 'yclid',
  'twclid', 'ttclid', 'li_fat_id', 'igshid', 'mc_cid', 'mc_eid',
  '_hsenc', '_hsmi', 'vero_id', 'oly_anon_id', 'oly_enc_id', '__s',
  'rb_clickid', 's_cid', 'spm', 'scm', 'ref', 'ref_src', 'ref_url',
  'share_source', 'share_medium', 'from_source',
  'gclsrc', 'gad_source', 'gad_medium', 'srsltid', 'pk_campaign',
  'pk_kwd', 'piwik_campaign', 'matomo_campaign', 'matomo_kwd',
  'hsa_acc', 'hsa_cam', 'hsa_grp', 'hsa_ad', 'hsa_src', 'hsa_tgt',
  'hsa_kw', 'hsa_mt', 'hsa_net', 'hsa_ver', 'trk',
  '_openstat', 'ymclid', 'openstat', 'fb_action_ids',
  'fb_action_types', 'fb_ref', 'fb_source', 'action_object_map',
  'action_type_map', 'action_ref_map', 'mkt_tok', 'wickedid',
  // common on Chinese platforms (Bilibili / Taobao / WeChat shares)
  'spm_id_from', 'vd_source', 'share_plat', 'share_session_id',
  'share_tag', 'unique_k', 'csource', 'from_spmid', 'seid',
  'msource', 'bsource', 'ssource', 'buvid', 'is_story_h5',
]);

const TRACKING_PREFIXES = ['utm_', 'pk_', 'piwik_', 'matomo_', 'hsa_', 'mtm_'];

function isTrackingParam(key) {
  const k = String(key).toLowerCase();
  if (TRACKING_PARAMS.has(k)) return true;
  return TRACKING_PREFIXES.some((p) => k.startsWith(p));
}

const DANGEROUS_SCHEMES = new Set(['javascript:', 'vbscript:', 'data:', 'file:', 'blob:']);

/** Private / loopback / link-local / reserved IPv4 check. */
function ipv4Kind(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  const [a, b] = parts;
  if (a === 127) return 'loopback';
  if (a === 10) return 'private';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  if (a === 169 && b === 254) return 'link-local';
  if (a === 0) return 'reserved (this network)';
  if (a === 100 && b >= 64 && b <= 127) return 'shared address space (CGNAT)';
  if (a >= 224) return 'multicast/reserved';
  if (a === 192 && b === 0) return 'reserved';
  if (a === 198 && (b === 18 || b === 19)) return 'benchmarking/reserved';
  return 'public';
}

function ipv6Kind(ip) {
  const s = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (s === '::1') return 'loopback';
  if (s === '::') return 'unspecified/reserved';
  if (/^fe[89ab]/.test(s)) return 'link-local';
  if (/^f[cd]/.test(s)) return 'private (unique local)';
  if (s.startsWith('ff')) return 'multicast';
  if (s.startsWith('2001:db8')) return 'documentation/reserved';
  // IPv4-mapped ::ffff:a.b.c.d (URL parser may keep the dotted form)
  const mapped = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return `IPv4-mapped, ${ipv4Kind(mapped[1])}`;
  return 'public';
}

// Unicode script buckets good enough for homograph heuristics.
const SCRIPTS = [
  ['Latin', /[A-Za-zÀ-ÖØ-öø-ÿĀ-ſ]/],
  ['Cyrillic', /[Ѐ-ӿ]/],
  ['Greek', /[Ͱ-Ͽ]/],
  ['Han', /[一-鿿]/],
  ['Hiragana', /[぀-ゟ]/],
  ['Katakana', /[゠-ヿ]/],
  ['Hangul', /[가-힯]/],
  ['Arabic', /[؀-ۿ]/],
  ['Hebrew', /[֐-׿]/],
  ['Armenian', /[԰-֏]/],
  ['Georgian', /[Ⴀ-ჿ]/],
];

function scriptsIn(label) {
  const found = new Set();
  for (const ch of label) {
    for (const [name, re] of SCRIPTS) {
      if (re.test(ch)) { found.add(name); break; }
    }
  }
  return [...found];
}

/** Raw authority (between // and the next /, ? or #), or '' if none. */
function rawAuthority(input) {
  const m = input.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(.*)$/) || input.match(/^\/\/(.*)$/);
  if (!m) return '';
  return m[1].split(/[/?#]/)[0];
}

function rawHost(input) {
  const auth = rawAuthority(input);
  const afterAt = auth.includes('@') ? auth.slice(auth.lastIndexOf('@') + 1) : auth;
  return afterAt.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
}

function looksLikeObfuscatedIp(host) {
  if (!host) return false;
  if (/^0x[0-9a-f]+$/i.test(host)) return true;               // 0x7f000001
  if (/^\d+$/.test(host) && host.length >= 7) return true;    // 2130706433
  if (/^0\d+\./.test(host) || /\.\d+$/.test(host) && /^[\d.]+$/.test(host) && host.split('.').length !== 4) return true;
  return false;
}

/**
 * Inspect one URL string. Never throws.
 * Returns a plain object; `suspicious` is true when any danger/warn flag fired
 * (info flags — tracking params, IDN, plain http — do not make it suspicious).
 */
function inspect(input) {
  const raw = String(input);
  const trimmed = raw.trim();
  const flags = [];
  const flag = (code, level, message) => flags.push({ code, level, message });

  const base = {
    input: raw,
    valid: false,
    error: null,
    href: null,
    protocol: null,
    scheme: null,
    origin: null,
    host: null,
    hostname: null,
    unicodeHost: null,
    isPunycode: false,
    isIpHost: false,
    ipVersion: null,
    ipKind: null,
    port: null,
    explicitPort: false,
    pathname: null,
    decodedPath: null,
    search: null,
    hash: null,
    username: null,
    hasPassword: false,
    query: [],
    trackingParams: [],
    cleanUrl: null,
    length: trimmed.length,
    flags,
    suspicious: false,
  };

  if (!trimmed) {
    base.error = 'empty input';
    flag('empty', 'danger', 'empty input');
    base.suspicious = true;
    return base;
  }
  if (raw !== trimmed) flag('whitespace', 'warn', 'leading/trailing whitespace (copy-paste artifact or obfuscation)');
  if (/[\u0000-\u0020\u007f]/.test(trimmed)) flag('control-chars', 'danger', 'contains spaces or control characters');
  if (trimmed.includes('\\')) flag('backslash', 'warn', 'contains backslash(es); browsers treat \\ as / in special schemes, other parsers may not');
  if (trimmed.length > 2048) flag('very-long', 'warn', `very long URL (${trimmed.length} chars > 2048); may hide the real destination or break in some clients`);
  else if (trimmed.length > 1000) flag('long', 'info', `long URL (${trimmed.length} chars)`);

  let url;
  try {
    url = new URL(trimmed);
  } catch (e) {
    base.error = e.message;
    if (trimmed.startsWith('//')) {
      flag('scheme-relative', 'warn', 'scheme-relative URL (//host/…): inherits the page scheme; add https: to inspect fully');
      try { url = new URL('https:' + trimmed); } catch { /* keep invalid */ }
    } else if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
      flag('missing-scheme', 'warn', 'no scheme (e.g. example.com/path is not an absolute URL); browsers may treat it as a relative path');
    } else {
      flag('invalid', 'danger', `not a parseable URL: ${e.message}`);
    }
    if (!url) {
      // Still surface raw-authority tricks (e.g. %40 in the host makes
      // Node's parser reject the URL outright — that itself is a tell).
      const auth0 = rawAuthority(trimmed);
      if (/%40/i.test(auth0)) flag('encoded-at', 'warn', 'percent-encoded @ (%40) in the authority — some parsers decode it, others do not');
      if ((auth0.match(/@/g) || []).length > 1) flag('multiple-at', 'warn', 'multiple "@" signs in the authority — only the last one separates userinfo from host');
      base.suspicious = flags.some((f) => f.level !== 'info');
      return base;
    }
    // scheme-relative: continue inspecting the https: interpretation, but stay invalid
    base.error = 'scheme-relative URL (no scheme)';
  }

  base.valid = !base.error;
  base.href = url.href;
  base.protocol = url.protocol;
  base.scheme = url.protocol.replace(/:$/, '');
  base.origin = url.origin === 'null' ? null : url.origin;
  base.host = url.host || null;
  base.hostname = url.hostname || null;
  base.port = url.port ? Number(url.port) : null;
  base.explicitPort = Boolean(url.port);
  base.pathname = url.pathname;
  try { base.decodedPath = decodeURIComponent(url.pathname); } catch { base.decodedPath = null; }
  base.search = url.search || null;
  base.hash = url.hash || null;
  base.username = url.username ? safeDecode(url.username) : null;
  base.hasPassword = Boolean(url.password);

  // ---- scheme ----
  if (DANGEROUS_SCHEMES.has(url.protocol)) {
    flag('dangerous-scheme', 'danger',
      url.protocol === 'data:'
        ? 'data: URL — embeds its payload inline; can carry a full HTML page/phishing form'
        : `${url.protocol} URL — executes or reads local content when clicked/opened in some contexts`);
  } else if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    flag('non-http-scheme', 'warn', `non-http(s) scheme "${url.protocol}" — opens another app/handler, not a web page`);
  } else if (url.protocol === 'http:') {
    flag('plain-http', 'info', 'plain http (not https): traffic is unencrypted');
  }

  // ---- userinfo / @ confusion ----
  const auth = rawAuthority(trimmed);
  const atCount = (auth.match(/@/g) || []).length;
  if (url.username || url.password) {
    const looksLikeDomain = /\./.test(base.username || '') && !/\s/.test(base.username || '');
    flag('userinfo', 'danger',
      looksLikeDomain
        ? `userinfo "${base.username}" looks like a domain, but the real host is "${url.hostname}" — classic @-spoof (everything before @ is just a username)`
        : `URL carries userinfo (username${url.password ? ' + password' : ''}); the real host is "${url.hostname}", not what precedes the @`);
    if (url.password) flag('embedded-password', 'danger', 'password embedded in the URL — it leaks into logs, history and screenshots');
  }
  if (atCount > 1) flag('multiple-at', 'warn', `${atCount} "@" signs in the authority — only the last one separates userinfo from host`);
  if (/%40/i.test(auth)) flag('encoded-at', 'warn', 'percent-encoded @ (%40) in the authority — some parsers decode it, others do not');

  // ---- host ----
  if (url.hostname) {
    const host = url.hostname;
    base.unicodeHost = domainToUnicode(host);
    base.isPunycode = host.split('.').some((l) => l.toLowerCase().startsWith('xn--'));
    const bareHost = host.replace(/^\[|\]$/g, '');
    const ipVer = net.isIP(bareHost);
    if (ipVer) {
      base.isIpHost = true;
      base.ipVersion = ipVer;
      base.ipKind = ipVer === 4 ? ipv4Kind(bareHost) : ipv6Kind(bareHost);
      flag('ip-host', base.ipKind === 'public' ? 'warn' : 'danger',
        `host is a raw IPv${ipVer} address (${base.ipKind}) instead of a domain name`);
      if (base.ipKind !== 'public') {
        flag('private-ip', 'danger', `${base.ipKind} address — points inside a local/private network (SSRF / intranet target if fetched server-side)`);
      }
    }
    const rHost = rawHost(trimmed);
    if (looksLikeObfuscatedIp(rHost) && rHost.toLowerCase() !== bareHost.toLowerCase()) {
      flag('obfuscated-ip', 'danger', `host written as "${rHost}" but resolves to ${bareHost} — numeric-IP obfuscation`);
    }
    if (base.isPunycode) {
      flag('punycode', 'info', `punycode (IDN) host decodes to "${base.unicodeHost}" — check it really is the brand it resembles`);
    }
    // Homograph heuristic on the decoded host, per label.
    for (const label of (base.unicodeHost || host).split('.')) {
      const scripts = scriptsIn(label);
      const riskyMix = scripts.includes('Latin') && scripts.some((s) => ['Cyrillic', 'Greek', 'Armenian'].includes(s));
      if (riskyMix) {
        flag('homograph-risk', 'danger',
          `label "${label}" mixes ${scripts.join(' + ')} letters — look-alike (homograph) characters can impersonate a Latin brand name`);
      } else if (scripts.length > 1) {
        flag('mixed-scripts', 'warn', `label "${label}" mixes scripts (${scripts.join(' + ')})`);
      }
    }
    if (/[^\x00-\x7f]/.test(rHost) && !base.isPunycode) {
      flag('unicode-host', 'info', `host written in Unicode ("${rHost}"); browsers display it as-is but send punycode`);
    }
    const labels = host.split('.').filter(Boolean);
    if (!ipVer && labels.length >= 6) {
      flag('deep-subdomains', 'warn', `${labels.length} host labels — deep subdomain chains are often used to bury the real registrable domain`);
    }
    if (host === 'localhost' || host.endsWith('.localhost')) {
      flag('localhost', 'danger', 'host is localhost — points at the local machine');
    }
  }

  // ---- port ----
  if (url.port) {
    const standard = (url.protocol === 'https:' && url.port === '443') || (url.protocol === 'http:' && url.port === '80');
    if (!standard) flag('nonstandard-port', 'warn', `explicit non-standard port ${url.port} for ${url.protocol}`);
  }

  // ---- path / encoding ----
  const rawPathAndQuery = trimmed;
  if (/%25[0-9a-f]{2}/i.test(url.pathname + url.search)) {
    flag('double-encoding', 'warn', 'double percent-encoding (%25xx) in path/query — decodes once to another %xx escape; used to slip past filters');
  }
  // Check the raw input too: the URL parser normalizes %2e%2e / .. away.
  if (/%2e%2e|%252e/i.test(url.pathname) || /%2e%2e/i.test(trimmed) || /(^|\/)\.\.(\/|$)/.test(base.decodedPath || '')) {
    flag('path-traversal', 'warn', 'path contains ".." (possibly encoded) — directory-traversal flavor');
  }
  if (/%(?![0-9a-f]{2})/i.test(url.pathname + url.search)) {
    flag('bad-percent', 'warn', 'stray "%" not followed by two hex digits — malformed percent-encoding');
  }
  if (/%2f|%5c/i.test(url.pathname)) {
    flag('encoded-slash', 'info', 'encoded slash/backslash (%2F/%5C) inside a path segment');
  }

  // ---- query ----
  const counts = new Map();
  for (const [key, value] of url.searchParams) {
    counts.set(key, (counts.get(key) || 0) + 1);
    base.query.push({ key, value, tracking: isTrackingParam(key) });
  }
  for (const q of base.query) q.occurrences = counts.get(q.key);
  base.trackingParams = [...new Set(base.query.filter((q) => q.tracking).map((q) => q.key))];
  if (base.trackingParams.length) {
    flag('tracking-params', 'info',
      `${base.trackingParams.length} tracking parameter(s): ${base.trackingParams.join(', ')} — use --strip-tracking for a clean link`);
  }
  const dupes = [...counts.entries()].filter(([, n]) => n > 1).map(([k]) => k);
  if (dupes.length) flag('duplicate-params', 'info', `duplicate query key(s): ${dupes.join(', ')} (servers disagree on first-vs-last wins)`);

  // ---- clean URL (tracking stripped, everything else preserved in order) ----
  base.cleanUrl = stripTracking(url);

  base.suspicious = flags.some((f) => f.level === 'danger' || f.level === 'warn');
  return base;
}

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

/** Return href with tracking params removed. Accepts a URL object or string. */
function stripTracking(urlOrString) {
  let url;
  try { url = typeof urlOrString === 'string' ? new URL(urlOrString) : new URL(urlOrString.href); }
  catch { return null; }
  const kept = [...url.searchParams.entries()].filter(([k]) => !isTrackingParam(k));
  url.search = '';
  for (const [k, v] of kept) url.searchParams.append(k, v);
  return url.href;
}

/** Split batch text: one URL per line; whitespace also separates; #-lines are comments. */
function splitBatch(text) {
  const out = [];
  for (const line of String(text).split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    out.push(...t.split(/\s+/));
  }
  return out;
}

module.exports = { inspect, stripTracking, splitBatch, isTrackingParam, ipv4Kind, ipv6Kind, TRACKING_PARAMS };
