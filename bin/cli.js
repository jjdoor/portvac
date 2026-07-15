#!/usr/bin/env node
'use strict';

const { spawnSync } = require('child_process');
const readline = require('readline/promises');
const core = require('../src/core.js');

const VERSION = require('../package.json').version;

// ----- tiny color helpers (no dep) -----
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const col = (c, s) => (useColor ? `\x1b[${c}m${s}\x1b[0m` : s);
const red = (s) => col('31', s), green = (s) => col('32', s), yellow = (s) => col('33', s),
  dim = (s) => col('2', s), bold = (s) => col('1', s), cyan = (s) => col('36', s);

const HELP = `${bold('portvac')} - see what's listening on a TCP port and free it. Cross-platform, zero deps.

${bold('Usage')}
  portvac                       List every TCP port currently listening
  portvac <port>                Show what's on <port>, then kill it (asks first)
  portvac <port> --list         Show what's on <port> only, don't kill
  portvac <port> -k             Kill without asking (great for scripts)
  portvac <port> -s KILL        Use KILL instead of the default TERM
  portvac --json [<port>]       Machine-readable output

${bold('Flags')}
  -k, --force         Kill without confirmation
  -l, --list          List only; never kill
  -s, --signal <SIG>  Signal to send (TERM, KILL, INT, QUIT, HUP). Default TERM
      --json          Emit JSON; suppresses colors and prompts
  -h, --help          Show this help
  -v, --version       Show version

${bold('Exit codes')}  0 ok · 1 nothing listening / aborted · 2 error

On macOS/BSD it shells out to ${cyan('lsof')}; on Linux to ${cyan('ss')} (falling back to
${cyan('netstat')}); on Windows to ${cyan('netstat')} + ${cyan('taskkill')}. Nothing is installed
and no data leaves your machine.
`;

function fail(msg) { process.stderr.write(red(`portvac: ${msg}\n`)); process.exit(2); }

function flag(args, name) {
  const i = args.indexOf(name);
  return i !== -1 ? args[i + 1] : undefined;
}
function has(args, name) { return args.includes(name); }

// ----- platform detection & listener collection ----------------------------

function detectSource() {
  const p = process.platform;
  if (p === 'darwin' || p === 'freebsd' || p === 'openbsd') return 'lsof';
  if (p === 'win32') return 'netstat-windows';
  // linux: prefer ss, fall back to netstat
  if (spawnSync('command', ['-v', 'ss'], { shell: true, encoding: 'utf8' }).status === 0) return 'ss';
  return 'netstat-linux';
}

// Run the platform tool and return raw stdout (empty string on failure).
function rawListeners(source) {
  switch (source) {
    case 'lsof':
      return spawnSync('lsof', ['-iTCP', '-sTCP:LISTEN', '-P', '-n'], { encoding: 'utf8' });
    case 'ss':
      return spawnSync('ss', ['-tlnp'], { encoding: 'utf8' });
    case 'netstat-linux':
      return spawnSync('netstat', ['-tlnp'], { encoding: 'utf8' });
    case 'netstat-windows':
      return spawnSync('netstat', ['-ano'], { encoding: 'utf8' });
    default:
      return { error: new Error(`unknown source: ${source}`), stdout: '', stderr: '' };
  }
}

// Collect + parse + dedup listeners. Returns { listeners, source, warning }.
function getListeners() {
  const source = detectSource();
  const res = rawListeners(source);
  if (res.error) {
    return { listeners: [], source, warning: `could not run ${source}: ${res.error.message}. Is the tool installed?` };
  }
  const raw = res.stdout || '';
  let listeners = core.parseListeners(raw, source);
  // Windows netstat gives PIDs only - look up names via a single tasklist call.
  if (source === 'netstat-windows') {
    const names = pidNameMapWindows();
    listeners = listeners.map((l) => ({ ...l, name: names.get(l.pid) || null }));
  }
  listeners = core.dedupListeners(listeners);
  return { listeners, source, warning: null };
}

function pidNameMapWindows() {
  const res = spawnSync('tasklist', ['/FO', 'CSV', '/NH'], { encoding: 'utf8' });
  const map = new Map();
  if (res.error || !res.stdout) return map;
  for (const line of res.stdout.split('\n')) {
    // "Image Name","PID","Session Name","Session#","Mem Usage"
    const m = line.match(/^"([^"]+)","(\d+)"/);
    if (m) map.set(parseInt(m[2], 10), m[1]);
  }
  return map;
}

// ----- killing --------------------------------------------------------------

function killPids(pids, signalName) {
  const results = [];
  if (process.platform === 'win32') {
    // Windows has no POSIX signals; /F forces termination. We honor KILL vs
    // TERM by always forcing - graceful close of console apps isn't reliable.
    for (const pid of pids) {
      const r = spawnSync('taskkill', ['/PID', String(pid), '/F', '/T'], { encoding: 'utf8' });
      results.push({ pid, ok: r.status === 0, error: r.stderr ? r.stderr.trim() : null });
    }
    return results;
  }
  const sig = 'SIG' + signalName;
  for (const pid of pids) {
    try {
      process.kill(pid, sig);
      results.push({ pid, ok: true, error: null });
    } catch (e) {
      results.push({ pid, ok: false, error: e.code === 'ESRCH' ? 'no such process' : e.message });
    }
  }
  return results;
}

// ----- confirmation prompt --------------------------------------------------

async function confirm(question) {
  if (!process.stdin.isTTY) return false; // non-interactive: refuse to guess
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const ans = (await rl.question(question)).trim().toLowerCase();
    return ans === 'y' || ans === 'yes';
  } finally {
    rl.close();
  }
}

// ----- commands -------------------------------------------------------------

async function cmdList(args) {
  const { listeners, warning } = getListeners();
  if (warning) process.stderr.write(yellow(`${warning}\n`));
  if (has(args, '--json')) {
    process.stdout.write(JSON.stringify({ listeners }, null, 2) + '\n');
    return 0;
  }
  if (!listeners.length) {
    process.stdout.write(dim('no TCP ports are listening.\n'));
    return 0;
  }
  process.stdout.write(core.formatTable(listeners) + '\n');
  return 0;
}

async function cmdPort(portArg, args) {
  let port;
  try { port = core.normalizePort(portArg); }
  catch (e) { fail(e.message); }

  const { listeners, warning } = getListeners();
  if (warning) process.stderr.write(yellow(`${warning}\n`));

  const matches = core.selectByPort(listeners, port);

  if (has(args, '--json')) {
    process.stdout.write(JSON.stringify({ port, listeners: matches }, null, 2) + '\n');
    return matches.length ? 0 : 1;
  }

  if (!matches.length) {
    process.stdout.write(dim(`nothing listening on port ${port}.\n`));
    return 1;
  }

  process.stdout.write(`listening on port ${bold(String(port))}:\n`);
  process.stdout.write(core.formatTable(matches) + '\n');

  if (has(args, '--list') || has(args, '-l')) return 0;

  const pids = core.uniquePids(matches);
  if (!pids.length) {
    process.stderr.write(yellow(`found listeners on ${port} but no pid to kill (need root?)\n`));
    return 2;
  }

  const signalName = core.parseSignal(flag(args, '--signal') || flag(args, '-s'));
  const force = has(args, '-k') || has(args, '--force');

  if (!force) {
    const who = pids.map((pid) => {
      const l = matches.find((m) => m.pid === pid);
      return `${cyan(l && l.name ? l.name : '?')} (pid ${pid})`;
    }).join(', ');
    const ok = await confirm(`Kill ${who} on port ${port} with ${signalName}? [y/N] `);
    if (!ok) {
      process.stdout.write(dim('aborted. Use -k to skip the prompt.\n'));
      return 1;
    }
  }

  const results = killPids(pids, signalName);
  const failed = results.filter((r) => !r.ok);
  for (const r of results) {
    const mark = r.ok ? green('✓') : red('✗');
    const tail = r.ok ? '' : ` - ${r.error}`;
    process.stdout.write(`${mark} pid ${r.pid} ${r.ok ? 'killed' : 'failed'}${tail}\n`);
  }
  if (failed.length) {
    process.stderr.write(yellow(`${failed.length} process(es) could not be killed (try -s KILL or run as root).\n`));
    return 2;
  }
  return 0;
}

// ----- main -----------------------------------------------------------------

async function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === '-h' || argv[0] === '--help') { process.stdout.write(HELP); process.exit(0); }
  if (argv[0] === '-v' || argv[0] === '--version') { process.stdout.write(VERSION + '\n'); process.exit(0); }

  try {
    // No args, or a flag-first form like `portvac --json` -> list everything.
    if (argv.length === 0 || argv[0].startsWith('-')) return process.exit(await cmdList(argv));
    const first = argv[0];
    if (first === 'list') return process.exit(await cmdList(argv.slice(1)));
    if (/^\d+$/.test(first)) return process.exit(await cmdPort(first, argv.slice(1)));
    fail(`unknown argument: ${first} (try --help)`);
  } catch (e) {
    fail(e.message);
  }
}

main();
