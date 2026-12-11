#!/usr/bin/env node
// Holds tools/sync-core.mjs to the release list (core/RELEASES): a change
// to the core is a new version, a listed version never changes, and each
// says what changed. Run on a scratch copy of the files sync-core reads,
// with a git history standing in for main; offline.
//
//   node tools/core-releases-test.mjs
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const repo = new URL('../', import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), 'core-releases-'));
const FILES = ['tools/sync-core.mjs', 'core/verifier.js', 'core/bls12-381.js', 'core/RELEASES', 'loader/index.html',
  'extension/verifier.js', 'extension/bls12-381.js', 'extension/content.js', 'extension/site-hosts.js',
  'extension-firefox/verifier.js', 'extension-firefox/bls12-381.js', 'extension-firefox/content.js', 'extension-firefox/site-hosts.js'];
for (const f of FILES) { mkdirSync(join(dir, f, '..'), { recursive: true }); cpSync(join(repo, f), join(dir, f)); }
const git = (...a) => execFileSync('git', ['-C', dir, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
git('init', '-q', '-b', 'main');
git('-c', 'user.name=t', '-c', 'user.email=t@t', 'add', '-A');
git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'base');
const sync = (...args) => {
  const r = spawnSync('node', [join(dir, 'tools/sync-core.mjs'), ...args], { cwd: dir, encoding: 'utf8' });
  return { code: r.status, out: r.stdout + r.stderr };
};
const read = f => readFileSync(join(dir, f), 'utf8');
const write = (f, t) => writeFileSync(join(dir, f), t);
const setVersion = v => write('core/verifier.js', read('core/verifier.js').replace(/^  const VERSION = '[^']*';$/m, `  const VERSION = '${v}';`));
// The versions in play, from the core as copied, so the test holds after
// any release: the current one, the next, and one older than both.
const [, MAJ, MIN, PAT] = /^  const VERSION = '(\d+)\.(\d+)\.(\d+)';$/m.exec(read('core/verifier.js'));
const CUR = `${MAJ}.${MIN}.${PAT}`, NEXT = `${MAJ}.${+MIN + 1}.0`, OLDER = '0.0.0';
const re = v => v.replace(/\./g, '\\.');
const change = () => write('core/verifier.js', read('core/verifier.js').replace('// === end core ===', '// one more line\n// === end core ==='));

let failed = 0;
const step = (name, fn) => {
  try { fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + e.message.split('\n')[0]); }
};

step('the core as committed is the version its list names', () => {
  const r = sync('--check', '--base', 'main');
  assert.equal(r.code, 0, r.out);
});

step('a change to the core under the same version fails the check', () => {
  change(); sync();
  const r = sync('--check');
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /a change to the core is a new version/);
});

step('...and so does rewriting that listed version\'s hashes, against the base that lists it', () => {
  assert.equal(sync('--release').code, 0);
  assert.equal(sync('--check').code, 0, 'the list names the files again');
  const r = sync('--check', '--base', 'main');
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`${re(CUR)}, listed at main, was changed or dropped`));
});

step('a new version is listed, and says nothing until its notes are written', () => {
  git('checkout', '-q', '--', 'core/RELEASES');
  setVersion(NEXT); sync();
  assert.equal(sync('--release').code, 0);
  const r = sync('--check', '--base', 'main');
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`${re(NEXT)} says nothing of what changed`));
  write('core/RELEASES', read('core/RELEASES').replace('  (what changed: say it here)', '  A line more.'));
  const ok = sync('--check', '--base', 'main');
  assert.equal(ok.code, 0, ok.out);
});

step('a version not newer than the last is refused', () => {
  setVersion(OLDER); sync();
  const r = sync('--release');
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, new RegExp(`not newer than ${re(NEXT)}`));
  assert.match(sync('--check').out, /not the newest in core\/RELEASES/);
  setVersion(NEXT); sync();
});

step('a version listed at the base cannot be dropped', () => {
  const t = read('core/RELEASES');
  write('core/RELEASES', t.replace(new RegExp(`^${re(CUR)} .*\\n(  .*\\n)*`, 'm'), ''));
  const r = sync('--check', '--base', 'main');
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`${re(CUR)}, listed at main, was changed or dropped`));
  write('core/RELEASES', t);
});

step('a base that names no commit fails the check, not skips it', () => {
  for (const base of ['definitely-not-a-real-ref', 'main~5']) {
    const r = sync('--check', '--base', base);
    assert.equal(r.code, 1, `${base}: ${r.out}`);
    assert.match(r.out, new RegExp(`--base ${base.replace(/~/g, '~')} names no commit`));
  }
});

step('...while a commit from before the release list is an empty one', () => {
  const empty = git('hash-object', '-t', 'tree', '/dev/null').trim();
  const before = git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit-tree', empty, '-m', 'before the list').trim();
  git('update-ref', 'refs/heads/before', before);
  const r = sync('--check', '--base', 'before');
  assert.equal(r.code, 0, r.out);
});

step('a core that names no version, or two, fails', () => {
  const t = read('core/verifier.js');
  write('core/verifier.js', t.replace(/^  const VERSION = '[^']*';\n/m, '')); sync();
  assert.match(sync('--check').out, /must name its version once/);
  write('core/verifier.js', t); sync();
});

rmSync(dir, { recursive: true, force: true });
if (failed) { console.log(`\n${failed} failed`); process.exit(1); }
console.log('\nall passed');
