'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  normalizePort, parseSignal,
  parseLsof, parseSs, parseNetstatLinux, parseNetstatWindows, parseListeners,
  dedupListeners, selectByPort, uniquePids, formatTable,
} = require('../src/core.js');

// ----- normalizePort --------------------------------------------------------

test('normalizePort accepts ints and numeric strings', () => {
  assert.equal(normalizePort(3000), 3000);
  assert.equal(normalizePort('8080'), 8080);
  assert.equal(normalizePort('0'), 0);
  assert.equal(normalizePort('65535'), 65535);
});

test('normalizePort rejects garbage and out-of-range', () => {
  assert.throws(() => normalizePort('abc'));
  assert.throws(() => normalizePort('-1'));
  assert.throws(() => normalizePort('65536'));
  assert.throws(() => normalizePort('3000a'));
});

// ----- parseSignal ----------------------------------------------------------

test('parseSignal defaults to TERM and strips SIG prefix', () => {
  assert.equal(parseSignal(null), 'TERM');
  assert.equal(parseSignal(''), 'TERM');
  assert.equal(parseSignal('TERM'), 'TERM');
  assert.equal(parseSignal('sigkill'), 'KILL');
  assert.equal(parseSignal('KILL'), 'KILL');
  assert.equal(parseSignal('15'), 'TERM');   // numeric -> canonical name
  assert.equal(parseSignal('9'), 'KILL');
});

test('parseSignal rejects unknown signals', () => {
  assert.throws(() => parseSignal('SIGSEGV'));
  assert.throws(() => parseSignal('99'));
});

// ----- parseLsof (real macOS output) ----------------------------------------

const LSOF_SAMPLE = `COMMAND     PID     USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    618 benjamin   11u  IPv4 0x10415ffa2a699725      0t0  TCP *:59505 (LISTEN)
rapportd    618 benjamin   13u  IPv6  0xfd59be99dbab164      0t0  TCP *:59505 (LISTEN)
OrbStack   2529 benjamin   82u  IPv4 0xbf8bb265f3586c58      0t0  TCP 127.0.0.1:32222 (LISTEN)
OrbStack   2529 benjamin   83u  IPv6 0x34f6f7a71ad73a59      0t0  TCP [::1]:32222 (LISTEN)
OrbStack   2529 benjamin  115u  IPv4 0x36e1f1db735e05      0t0  TCP *:5432 (LISTEN)
`;

test('parseLsof parses real macOS lsof output, all address shapes', () => {
  const ls = parseLsof(LSOF_SAMPLE);
  assert.equal(ls.length, 5);
  assert.deepEqual(ls[0], { port: 59505, pid: 618, name: 'rapportd', address: '0.0.0.0', protocol: 'tcp', family: 'ipv4' });
  assert.deepEqual(ls[1], { port: 59505, pid: 618, name: 'rapportd', address: '[::]', protocol: 'tcp', family: 'ipv6' });
  assert.deepEqual(ls[2], { port: 32222, pid: 2529, name: 'OrbStack', address: '127.0.0.1', protocol: 'tcp', family: 'ipv4' });
  assert.deepEqual(ls[3], { port: 32222, pid: 2529, name: 'OrbStack', address: '[::1]', protocol: 'tcp', family: 'ipv6' });
  assert.deepEqual(ls[4], { port: 5432, pid: 2529, name: 'OrbStack', address: '0.0.0.0', protocol: 'tcp', family: 'ipv4' });
});

test('parseLsof skips the header and blank lines', () => {
  assert.equal(parseLsof('COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n').length, 0);
  assert.equal(parseLsof('').length, 0);
});

// ----- parseSs (Linux) ------------------------------------------------------

const SS_SAMPLE = `State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
LISTEN  0       128      0.0.0.0:3000          0.0.0.0:*          users:(("node",pid=12345,fd=23))
LISTEN  0       128      127.0.0.1:5432        0.0.0.0:*          users:(("python",pid=12346,fd=4))
LISTEN  0       128      [::]:8080             [::]:*             users:(("nginx",pid=12347,fd=6))
LISTEN  0       128      0.0.0.0:9000          0.0.0.0:*
`;

test('parseSs parses Linux ss output, incl. IPv6 and missing process', () => {
  const ls = parseSs(SS_SAMPLE);
  assert.equal(ls.length, 4);
  assert.deepEqual(ls[0], { port: 3000, pid: 12345, name: 'node', address: '0.0.0.0', protocol: 'tcp', family: 'ipv4' });
  assert.deepEqual(ls[2], { port: 8080, pid: 12347, name: 'nginx', address: '[::]', protocol: 'tcp', family: 'ipv6' });
  assert.deepEqual(ls[3], { port: 9000, pid: null, name: null, address: '0.0.0.0', protocol: 'tcp', family: 'ipv4' });
});

// ----- parseNetstatLinux ----------------------------------------------------

const NETSTAT_LINUX_SAMPLE = `Proto Recv-Q Send-Q Local Address   Foreign Address   State    PID/Program name
tcp   0      128    0.0.0.0:3000    0.0.0.0:*         LISTEN   12345/node
tcp   0      128    127.0.0.1:5432  0.0.0.0:*         LISTEN   12346/python
tcp6  0      128    :::8080         :::*              LISTEN   12347/nginx
`;

test('parseNetstatLinux parses netstat -tlnp output', () => {
  const ls = parseNetstatLinux(NETSTAT_LINUX_SAMPLE);
  assert.equal(ls.length, 3);
  assert.deepEqual(ls[0], { port: 3000, pid: 12345, name: 'node', address: '0.0.0.0', protocol: 'tcp', family: 'ipv4' });
  assert.deepEqual(ls[2], { port: 8080, pid: 12347, name: 'nginx', address: '::', protocol: 'tcp', family: 'ipv6' });
});

// ----- parseNetstatWindows --------------------------------------------------

const NETSTAT_WIN_SAMPLE = `Active Connections

  Proto  Local Address     Foreign Address   State       PID
  TCP    0.0.0.0:3000      0.0.0.0:0         LISTENING   12345
  TCP    127.0.0.1:5432    0.0.0.0:0         LISTENING   12346
  TCP    [::]:8080         [::]:0            LISTENING   12347
`;

test('parseNetstatWindows parses netstat -ano output, name stays null', () => {
  const ls = parseNetstatWindows(NETSTAT_WIN_SAMPLE);
  assert.equal(ls.length, 3);
  assert.deepEqual(ls[0], { port: 3000, pid: 12345, name: null, address: '0.0.0.0', protocol: 'tcp', family: 'ipv4' });
  assert.deepEqual(ls[2], { port: 8080, pid: 12347, name: null, address: '[::]', protocol: 'tcp', family: 'ipv6' });
});

// ----- parseListeners dispatch ---------------------------------------------

test('parseListeners dispatches by source', () => {
  assert.equal(parseListeners(LSOF_SAMPLE, 'lsof').length, 5);
  assert.equal(parseListeners(SS_SAMPLE, 'ss').length, 4);
  assert.throws(() => parseListeners('', 'nope'));
});

// ----- dedupListeners -------------------------------------------------------

test('dedupListeners collapses same port+pid+family (lsof fd repeats)', () => {
  const ls = parseLsof(LSOF_SAMPLE);
  // add a synthetic duplicate fd line for rapportd 59505 ipv4
  const dup = [...ls, { ...ls[0] }];
  assert.equal(dedupListeners(dup).length, ls.length);
});

test('dedupListeners keeps distinct families on the same port', () => {
  const ls = parseLsof(LSOF_SAMPLE);
  const on59505 = dedupListeners(ls).filter((l) => l.port === 59505);
  assert.equal(on59505.length, 2); // ipv4 + ipv6, same pid
});

// ----- selectByPort ---------------------------------------------------------

test('selectByPort filters and sorts by pid', () => {
  const ls = dedupListeners(parseLsof(LSOF_SAMPLE));
  const on32222 = selectByPort(ls, 32222);
  assert.equal(on32222.length, 2);
  assert.deepEqual(on32222.map((l) => l.family), ['ipv4', 'ipv6']);
  assert.equal(selectByPort(ls, 9999).length, 0);
});

test('selectByPort rejects a bad port', () => {
  assert.throws(() => selectByPort([], 'nope'));
});

// ----- uniquePids -----------------------------------------------------------

test('uniquePids dedups and sorts', () => {
  const ls = dedupListeners(parseLsof(LSOF_SAMPLE));
  const on32222 = selectByPort(ls, 32222);
  assert.deepEqual(uniquePids(on32222), [2529]); // both families, one pid
  assert.deepEqual(uniquePids([{ pid: 3 }, { pid: 1 }, { pid: 1 }]), [1, 3]);
  assert.deepEqual(uniquePids([{ pid: null }]), []);
});

// ----- formatTable ----------------------------------------------------------

test('formatTable empty -> empty string', () => {
  assert.equal(formatTable([]), '');
});

test('formatTable renders header, separator, and rows', () => {
  const ls = dedupListeners(parseLsof(LSOF_SAMPLE));
  const table = formatTable(selectByPort(ls, 32222));
  assert.match(table, /PORT/);
  assert.match(table, /----/);
  assert.match(table, /32222/);
  assert.match(table, /OrbStack/);
  // two data rows for the two families
  assert.equal(table.split('\n').length, 4); // header + sep + 2 rows
});
