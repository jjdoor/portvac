'use strict';

/**
 * portvac core - pure listener parsing & selection. No fs, no network, no OS
 * calls, no clock. Everything that touches the OS lives in bin/cli.js.
 *
 * A "listener" is a normalized object:
 *   { port:number, pid:number|null, name:string|null,
 *     address:string, protocol:'tcp', family:'ipv4'|'ipv6' }
 *
 * The parsers turn the raw stdout of platform tools (lsof / ss / netstat) into
 * this shape so the rest of the tool - and the tests - never care which OS
 * produced it.
 */

/**
 * Coerce a port argument into an integer 0-65535. Throws on garbage.
 * @param {string|number} input
 * @returns {number}
 */
function normalizePort(input) {
  if (typeof input === 'number') {
    if (!Number.isInteger(input) || input < 0 || input > 65535) {
      throw new Error(`invalid port: "${input}" (use 0-65535)`);
    }
    return input;
  }
  const s = String(input).trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`invalid port: "${input}" (use 0-65535)`);
  }
  const n = parseInt(s, 10);
  if (n < 0 || n > 65535) {
    throw new Error(`invalid port: "${input}" (use 0-65535)`);
  }
  return n;
}

const SIGNALS = { HUP: 1, INT: 2, QUIT: 3, KILL: 9, USR1: 10, USR2: 12, TERM: 15 };

/**
 * Normalize a signal argument to a canonical uppercase name (without SIG
 * prefix). Accepts "TERM", "SIGTERM", "15". Throws on anything unsupported.
 * Default (null/undefined) is "TERM".
 * @param {string|number|null|undefined} input
 * @returns {string}
 */
function parseSignal(input) {
  if (input == null || input === '') return 'TERM';
  const s = String(input).trim().toUpperCase().replace(/^SIG/, '');
  if (/^\d+$/.test(s)) {
    // accept a numeric signal only if it maps to a known name
    const name = Object.keys(SIGNALS).find((k) => SIGNALS[k] === parseInt(s, 10));
    if (name) return name;
    throw new Error(`unsupported signal: "${input}"`);
  }
  if (SIGNALS[s] !== undefined) return s;
  throw new Error(`unsupported signal: "${input}" (try TERM, KILL, INT, QUIT, HUP)`);
}

// ----- address helpers ------------------------------------------------------

// Split "addr:port" into {address, port}, tolerating IPv6 brackets like
// "[::1]:3000" or "[::]:3000". Returns null if no trailing :port is found.
function splitAddressPort(addrPort) {
  const m = addrPort.match(/^(.*):(\d+)$/);
  if (!m) return null;
  return { address: m[1], port: parseInt(m[2], 10) };
}

function familyOf(address) {
  // anything bracketed or containing multiple colons is IPv6; a bare "*" is
  // reported as ipv4 (lsof emits separate IPv4/IPv6 rows for it anyway)
  if (address.startsWith('[') || (address.includes(':') && !/^\d+\.\d+\.\d+\.\d+$/.test(address))) {
    return 'ipv6';
  }
  return 'ipv4';
}

function normalizeWildcard(address, family) {
  if (address === '*') return family === 'ipv6' ? '[::]' : '0.0.0.0';
  return address;
}

// ----- parsers --------------------------------------------------------------

/**
 * Parse `lsof -iTCP -sTCP:LISTEN -P -n` output (macOS / BSD / Linux).
 * @param {string} raw
 * @returns {Array<object>}
 */
function parseLsof(raw) {
  const out = [];
  const lines = String(raw).split('\n');
  for (let i = 1; i < lines.length; i++) { // skip header
    const t = lines[i].trim();
    if (!t) continue;
    // COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
    const m = t.match(/^(\S+)\s+(\d+)\s+\S+\s+\S+\s+(IPv4|IPv6)\s+\S+\s+\S+\s+\S+\s+(.+)$/);
    if (!m) continue;
    const family = m[3].toLowerCase();
    const addrPart = m[4].replace(/\s*\(LISTEN\)\s*$/, '').trim();
    const sp = splitAddressPort(addrPart);
    if (!sp) continue;
    out.push({
      port: sp.port,
      pid: parseInt(m[2], 10),
      name: m[1],
      address: normalizeWildcard(sp.address, family),
      protocol: 'tcp',
      family,
    });
  }
  return out;
}

/**
 * Parse `ss -tlnp` output (Linux). Handles the optional Process column.
 * @param {string} raw
 * @returns {Array<object>}
 */
function parseSs(raw) {
  const out = [];
  const lines = String(raw).split('\n');
  for (let i = 1; i < lines.length; i++) { // skip header
    const t = lines[i].trim();
    if (!t) continue;
    // State Recv-Q Send-Q Local Address:Port Peer Address:Port Process...
    // Process is optional (ss can't always see it without root).
    const m = t.match(/^LISTEN\s+\S+\s+\S+\s+(\S+)\s+\S+\s*(.*)$/);
    if (!m) continue;
    const sp = splitAddressPort(m[1]);
    if (!sp) continue;
    const family = familyOf(sp.address);
    let pid = null, name = null;
    const pm = m[2].match(/users:\(\("([^"]+)",pid=(\d+)/);
    if (pm) { name = pm[1]; pid = parseInt(pm[2], 10); }
    out.push({
      port: sp.port,
      pid,
      name,
      address: normalizeWildcard(sp.address, family),
      protocol: 'tcp',
      family,
    });
  }
  return out;
}

/**
 * Parse `netstat -tlnp` output (Linux).
 * @param {string} raw
 * @returns {Array<object>}
 */
function parseNetstatLinux(raw) {
  const out = [];
  const lines = String(raw).split('\n');
  for (const line of lines) { // match by pattern; header rows won't match
    const t = line.trim();
    if (!t) continue;
    // Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program
    const m = t.match(/^tcp\S*\s+\S+\s+\S+\s+(\S+)\s+\S+\s+LISTEN\s+(\S+)$/);
    if (!m) continue;
    const sp = splitAddressPort(m[1]);
    if (!sp) continue;
    const family = familyOf(sp.address);
    let pid = null, name = null;
    const pm = m[2].match(/^(\d+)\/(.+)$/);
    if (pm) { pid = parseInt(pm[1], 10); name = pm[2]; }
    out.push({
      port: sp.port,
      pid,
      name,
      address: normalizeWildcard(sp.address, family),
      protocol: 'tcp',
      family,
    });
  }
  return out;
}

/**
 * Parse `netstat -ano` output (Windows). Process names are filled in later
 * from tasklist, so name starts null.
 * @param {string} raw
 * @returns {Array<object>}
 */
function parseNetstatWindows(raw) {
  const out = [];
  const lines = String(raw).split('\n');
  for (const line of lines) {
    const t = line.trim();
    if (!t) continue;
    // Proto Local Address Foreign Address State PID
    const m = t.match(/^TCP\s+(\S+)\s+\S+\s+LISTENING\s+(\d+)$/i);
    if (!m) continue;
    const sp = splitAddressPort(m[1]);
    if (!sp) continue;
    const family = familyOf(sp.address);
    out.push({
      port: sp.port,
      pid: parseInt(m[2], 10),
      name: null,
      address: normalizeWildcard(sp.address, family),
      protocol: 'tcp',
      family,
    });
  }
  return out;
}

/**
 * Dispatch parser by source descriptor.
 * @param {string} raw
 * @param {'lsof'|'ss'|'netstat-linux'|'netstat-windows'} source
 * @returns {Array<object>}
 */
function parseListeners(raw, source) {
  switch (source) {
    case 'lsof': return parseLsof(raw);
    case 'ss': return parseSs(raw);
    case 'netstat-linux': return parseNetstatLinux(raw);
    case 'netstat-windows': return parseNetstatWindows(raw);
    default: throw new Error(`unknown listener source: ${source}`);
  }
}

/**
 * Drop duplicate (port, pid, family) rows - lsof emits one per fd, so a single
 * process on a port can appear several times.
 * @param {Array<object>} listeners
 * @returns {Array<object>}
 */
function dedupListeners(listeners) {
  const seen = new Set();
  const out = [];
  for (const l of listeners) {
    const key = `${l.port}:${l.pid}:${l.family}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(l);
  }
  return out;
}

/**
 * Listeners matching a port, sorted by pid (nulls last).
 * @param {Array<object>} listeners
 * @param {string|number} port
 * @returns {Array<object>}
 */
function selectByPort(listeners, port) {
  const p = normalizePort(port);
  return listeners
    .filter((l) => l.port === p)
    .sort((a, b) => {
      const pa = a.pid == null ? Infinity : a.pid;
      const pb = b.pid == null ? Infinity : b.pid;
      return pa - pb;
    });
}

/**
 * Collect unique pids from a set of listeners (for killing).
 * @param {Array<object>} listeners
 * @returns {Array<number>}
 */
function uniquePids(listeners) {
  const seen = new Set();
  const out = [];
  for (const l of listeners) {
    if (l.pid != null && !seen.has(l.pid)) { seen.add(l.pid); out.push(l.pid); }
  }
  return out.sort((a, b) => a - b);
}

/**
 * Format listeners as a fixed-width human table. Returns '' for empty input.
 * @param {Array<object>} listeners
 * @returns {string}
 */
function formatTable(listeners) {
  if (!listeners.length) return '';
  const cols = ['port', 'pid', 'name', 'address', 'family'];
  const rows = listeners.map((l) => ({
    port: String(l.port),
    pid: l.pid != null ? String(l.pid) : '-',
    name: l.name || '-',
    address: l.address || '*',
    family: (l.family || '').toUpperCase(),
  }));
  const w = {};
  for (const c of cols) w[c] = c.length;
  for (const r of rows) for (const c of cols) w[c] = Math.max(w[c], r[c].length);
  const head = cols.map((c) => c.toUpperCase().padEnd(w[c])).join('  ');
  const sep = cols.map((c) => '-'.repeat(w[c])).join('  ');
  const body = rows.map((r) => cols.map((c) => r[c].padEnd(w[c])).join('  ')).join('\n');
  return `${head}\n${sep}\n${body}`;
}

module.exports = {
  normalizePort,
  parseSignal,
  SIGNALS,
  parseLsof,
  parseSs,
  parseNetstatLinux,
  parseNetstatWindows,
  parseListeners,
  dedupListeners,
  selectByPort,
  uniquePids,
  formatTable,
};
