#!/usr/bin/env node
// Offline: tools/verify.mjs against a canister, a chain and a git it does
// not reach. Its fetch is answered in-process (a preload module), and `git`
// is a stand-in first on PATH that logs every argument it is given and
// answers as a clone of the repo would. What a case controls is what the
// network controls: the served bytes and headers, and the RPC's answer.
//
//   node tools/verify-test.mjs
//
// Cases:
//   - honest: VERIFIED, and git is given the record's commit;
//   - the served X-Ic-Git-Commit an option (`--output=<file>`, which makes
//     `git show` write a file): check A fails, and no argument git is given
//     is the header's;
//   - the RPC's answer not three words of hex (a commit there that is an
//     option): no record, and git is never run;
//   - control characters and direction overrides in what is printed (the
//     served headers, git's output of what a server said): escaped, so the
//     terminal shows them as text.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const VERIFY = fileURLToPath(new URL('./verify.mjs', import.meta.url));
const COMMIT = 'a3f1c0de00112233445566778899aabbccddeeff';
const PAGE = '<!doctype html><html><head><meta charset="utf-8"><title>x</title></head><body><p>hello</p></body></html>';
const sha256 = b => createHash('sha256').update(b).digest('hex');
const word = hex => hex.padEnd(64, '0');

const dir = mkdtempSync(join(tmpdir(), 'verify-test-'));
// The preload: fetch answered from the case in VERIFY_CASE. An eth_call for
// the "#site" key (its ABI data holds "#site" as hex) gets the case's
// record; any other key no record.
writeFileSync(join(dir, 'net.mjs'), `
const c = JSON.parse(process.env.VERIFY_CASE);
globalThis.fetch = async (url, init) => {
  if (init && init.method === 'POST') {
    const { params } = JSON.parse(init.body);
    const site = params[0].data.includes(Buffer.from('#site').toString('hex'));
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: site ? c.record : '0x' + '0'.repeat(192) }));
  }
  return new Response(c.body, { status: 200, headers: c.headers });
};
`);
// The stand-in git: logs its arguments, one JSON array a line; a clone
// succeeds; `show` prints the page, and with GIT_SAY prints that to stderr
// and fails, as git does with an error naming the served path.
const bin = join(dir, 'bin');
mkdirSync(bin);
writeFileSync(join(bin, 'git'), `#!${process.execPath}
const fs = require('fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.GIT_LOG, JSON.stringify(args) + '\\n');
if (args[0] === '--version') process.exit(0);
if (args[0] === 'clone') process.exit(0);
if (args[0] === '-C' && args[2] === 'show') {
  if (process.env.GIT_SAY) { process.stderr.write(process.env.GIT_SAY + '\\n'); process.exit(128); }
  process.stdout.write(process.env.GIT_BLOB);
  process.exit(0);
}
process.exit(1);
`);
chmodSync(join(bin, 'git'), 0o755);

let n = 0;
// Runs verify.mjs on one case: { record, body, headers, say }. Returns
// { status, out, git }: its exit status, what it printed, and each argument
// list git was given.
function run(c) {
  const log = join(dir, `git-${++n}.log`);
  writeFileSync(log, '');
  const r = spawnSync(process.execPath, ['--import', pathToFileURL(join(dir, 'net.mjs')).href, VERIFY, 'ic-git', 'index.html'], {
    env: { ...process.env, PATH: bin + ':' + process.env.PATH, VERIFY_CASE: JSON.stringify(c), GIT_LOG: log, GIT_BLOB: c.body, GIT_SAY: c.say || '' },
    encoding: 'utf8',
  });
  const git = readFileSync(log, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
  return { status: r.status, out: r.stdout + r.stderr, git };
}
const record = (commit, hash) => '0x' + word(commit) + hash + (1764000000).toString(16).padStart(64, '0');
const honest = { record: record(COMMIT, sha256(PAGE)), body: PAGE, headers: { 'x-ic-git-commit': COMMIT, 'x-ic-git-path': 'index.html' } };
const shows = git => git.filter(a => a[0] === '-C' && a[2] === 'show').map(a => a.slice(3));

try {
  {
    const r = run(honest);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /\nVERIFIED\n/, r.out);
    assert.deepEqual(shows(r.git), [[COMMIT + ':index.html']], JSON.stringify(r.git));
    console.log('PASS  honest: VERIFIED, git shown the record\'s commit');
  }
  {
    const target = join(dir, 'planted.pth');
    const evil = '--output=' + target;
    const r = run({ ...honest, headers: { ...honest.headers, 'x-ic-git-commit': evil } });
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /FAIL  A: served commit == registry commit/, r.out);
    assert.ok(!r.git.flat().some(a => a.includes(evil)), 'git was given the header: ' + JSON.stringify(r.git));
    assert.deepEqual(shows(r.git), [[COMMIT + ':index.html']], JSON.stringify(r.git));
    assert.ok(!existsSync(target), 'a file was written at ' + target);
    console.log('PASS  a served commit that is an option: check A fails, and git is never given it');
  }
  {
    const evil = '--output=' + join(dir, 'from-rpc.pth');
    const r = run({ ...honest, record: ('0x' + evil).padEnd(194, ' ') });
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /which is no record/, r.out);
    assert.equal(r.git.length, 0, 'git ran: ' + JSON.stringify(r.git));
    console.log('PASS  an RPC answer that is not three words of hex: no record, git never run');
  }
  {
    const r = run({ ...honest, headers: { 'x-ic-git-commit': COMMIT + '\x1b[2J\x1b[HVERIFIED\x07', 'x-ic-git-path': 'index.html\x9b31m' },
      say: 'remote: \x1b]0;owned\x07\u202eDEIFIREV' });
    assert.ok(!/[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(r.out), 'printed raw: ' + JSON.stringify(r.out));
    assert.match(r.out, /\\u001b\[2J/, r.out);
    console.log('PASS  control characters and direction overrides in what is printed are escaped');
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log('\nall passed');
