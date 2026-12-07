#!/usr/bin/env node
// Holds both extension packages to what they promise about the two hosts
// and a tab's badge, offline (review of 2026-12-05, H3 first half and the
// lows that go with it):
//   - no document of either host runs script: every page and frame, at
//     every path, with or without a user name in the URL, gets the
//     no-script policy (Chrome's static rules, Firefox's HOST_DOCS
//     listener); pages under /site/ are typed HTML too, and nothing else
//     is retyped (a blob read as text/plain stays text);
//   - Chrome's /site/<repo> redirect takes a URL with a user name too;
//   - a page's calls to the IC's API are judged whatever kind of request
//     carries them: Chrome's static block takes every resource type, a
//     beacon and a form's navigation among them, and Firefox's listener
//     holds every kind that can carry a call;
//   - each worker's own badge logic, run here over stubbed browser APIs:
//     a page that moves its own address keeps OK only at its site's
//     entrypoint, and loses it anywhere else; and Chrome clears a tab's
//     verdict when the tab leaves for an address it does not cover.
// The rules are read as in tools/extension-domains-test.mjs: a regexFilter
// as a regular expression, case-insensitively unless the rule says
// otherwise, against the URL as the browser presents it.
//
//   node tools/extension-hosts-test.mjs [repo root]   # default: this repo
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const root = new URL((process.argv[2] ? process.argv[2].replace(/\/?$/, '/') : new URL('../', import.meta.url).pathname), 'file://');
const read = p => readFileSync(new URL(p, root), 'utf8');
const Verifier = new Function(read('core/verifier.js') + '\nreturn Verifier;')();
const HOSTS = [Verifier.DEFAULTS.canister, Verifier.DEFAULTS.git].map(h => h + '.raw.icp0.io');
const BLOCK = "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'";
const TYPES = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];
let failed = 0;
const step = (name, fn) => {
  try { fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + e.message.split('\n')[0]); }
};
const stepAsync = async (name, fn) => {
  try { await fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + e.message.split('\n')[0]); }
};

const canon = url => new URL(url).href;
const applies = (rule, url, type) => {
  const c = rule.condition;
  url = canon(url);
  const types = c.resourceTypes || TYPES.filter(t => t !== 'main_frame' && !(c.excludedResourceTypes || []).includes(t));
  if (!types.includes(type)) return false;
  const host = new URL(url).hostname;
  const under = (h, list) => (list || []).some(x => h === x || h.endsWith('.' + x));
  if (c.requestDomains && !under(host, c.requestDomains)) return false;
  if (c.excludedRequestDomains && under(host, c.excludedRequestDomains)) return false;
  if (c.regexFilter) return new RegExp(c.regexFilter, c.isUrlFilterCaseSensitive ? '' : 'i').test(url);
  if (c.urlFilter && c.urlFilter.startsWith('|')) return url.toLowerCase().startsWith(c.urlFilter.slice(1).toLowerCase());
  throw new Error('rule ' + rule.id + ': a condition this test does not read');
};
const sets = (rule, header, value) => rule.action.type === 'modifyHeaders'
  && (rule.action.responseHeaders || []).some(h => h.header.toLowerCase() === header.toLowerCase() && h.operation === 'set' && (value === undefined || h.value === value));

const chromeRules = JSON.parse(read('extension/rules.json'));

step('Chrome: every document of both hosts gets the no-script policy, a user name in the URL or not', () => {
  for (const h of HOSTS) {
    for (const path of ['/', '/api/r/raw/main/x.svg', '/x.html', '/site', '/site/a/', '/site/a/sub.html', '/ic-git.git/info/refs']) {
      for (const pre of ['', 'u@', 'u:p@']) {
        const url = 'https://' + pre + h + path;
        for (const type of ['main_frame', 'sub_frame']) {
          const hit = chromeRules.filter(r => sets(r, 'Content-Security-Policy') && applies(r, url, type));
          assert.ok(hit.length > 0, url + ' (' + type + ') has no static policy');
          for (const r of hit) assert.ok(sets(r, 'Content-Security-Policy', BLOCK), 'rule ' + r.id + ' sets another policy on ' + url);
        }
      }
    }
  }
});

step('Chrome: pages under /site/ are typed HTML, a user name or not; the hosts\' other documents keep their type', () => {
  for (const h of HOSTS) {
    for (const url of ['https://' + h + '/site/a/', 'https://u@' + h + '/site/a/x.html', 'https://u:p@' + h + '/site/a/']) {
      assert.ok(chromeRules.some(r => sets(r, 'Content-Type', 'text/html; charset=utf-8') && applies(r, url, 'main_frame')), url + ' is not typed HTML');
    }
    for (const url of ['https://' + h + '/', 'https://' + h + '/api/r/raw/main/x.svg', 'https://u@' + h + '/api/x']) {
      for (const type of ['main_frame', 'sub_frame']) assert.ok(!chromeRules.some(r => sets(r, 'Content-Type') && applies(r, url, type)), url + ' (' + type + ') is retyped');
    }
  }
});

step('Chrome: /site/<repo> without the slash is redirected with a user name in the URL too, query and fragment kept', () => {
  for (const h of HOSTS) {
    const rule = chromeRules.find(r => r.action.type === 'redirect' && r.action.redirect.regexSubstitution.startsWith('https://' + h + '/site/'));
    assert.ok(rule, 'no redirect rule for ' + h);
    const re = new RegExp(rule.condition.regexFilter, rule.condition.isUrlFilterCaseSensitive ? '' : 'i');
    const sub = rule.action.redirect.regexSubstitution.replace(/\\(\d)/g, '$$$1');
    for (const [from, to] of [
      ['https://' + h + '/site/a', 'https://' + h + '/site/a/'],
      ['https://u@' + h + '/site/a?q=1#f', 'https://' + h + '/site/a/?q=1#f'],
      ['https://u:p@' + h + '/site/a#f', 'https://' + h + '/site/a/#f'],
    ]) {
      const u = canon(from);
      assert.ok(re.test(u), from + ' is not redirected');
      assert.equal(u.replace(re, sub), to, from);
    }
    for (const url of ['https://' + h + '/site/a/', 'https://u@' + h + '/site/a/x']) assert.ok(!re.test(canon(url)), url + ' is redirected');
  }
});

step('Chrome: calls to the IC\'s API from a page are blocked whatever kind of request carries them', () => {
  const api = chromeRules.find(r => r.action.type === 'block' && /\/api\/v\[0-9\]\+\//.test(r.condition.regexFilter || ''));
  assert.ok(api, 'no IC API block rule');
  for (const h of HOSTS) assert.ok(api.condition.initiatorDomains.includes(h), h + ' is not an initiator the block covers');
  for (const type of TYPES) assert.ok(applies(api, 'https://icp-api.io/api/v2/canister/aaaaa-aa/call', type), type + ' is not blocked');
});

// A browser API that records every call and answers each with a promise,
// enough for a worker's top level to run and its listeners to be called.
function api(log) {
  const make = path => new Proxy(function () {}, {
    get: (_, k) => (k === 'then' ? undefined : make(path + '.' + String(k))),
    apply: (_, __, args) => { log.push([path, args]); return Promise.resolve({}); },
  });
  return make('api');
}
const lastBadge = (log, tabId) => {
  const text = log.filter(([p, a]) => p === 'api.action.setBadgeText' && a[0].tabId === tabId).pop();
  const title = log.filter(([p, a]) => p === 'api.action.setTitle' && a[0].tabId === tabId).pop();
  return text ? { text: text[1][0].text, title: title[1][0].title } : null;
};
const load = (file, names) => {
  const log = [];
  const src = read(file);
  const ret = '\nreturn { ' + names.map(n => n + ': typeof ' + n + ' === "undefined" ? undefined : ' + n).join(', ') + ' };';
  const w = new Function('Verifier', 'chrome', 'browser', 'importScripts', src + ret)(Verifier, api(log), api(log), () => {});
  return { w, log };
};
const git = Verifier.DEFAULTS.git + '.raw.icp0.io';
const A = 'https://' + git + '/site/a/', B = 'https://' + git + '/site/b/';

await stepAsync('Chrome: a page moving its own address keeps OK only at its entrypoint; leaving for an address not covered clears the verdict', async () => {
  const { w, log } = load('extension/background.js', ['moved', 'given', 'keyOf']);
  assert.equal(typeof w.moved, 'function', 'the worker has no handler for a tab\'s address changing');
  assert.ok(log.some(([p, a]) => p === 'api.tabs.onUpdated.addListener' && a[0] === w.moved), 'the handler does not listen to tabs.onUpdated');
  const give = () => w.given.set(7, { key: w.keyOf(Verifier.DEFAULTS.git, 'a'), navStart: 1, written: true });
  // The same site's entrypoint, another query or fragment: still the page.
  give(); log.length = 0;
  for (const url of [A + '?x=1', A + '#/r', A + 'index.html', 'https://u@' + git + '/site/a/']) w.moved(7, { url }, { url });
  w.moved(7, { status: 'complete' }, { url: A });
  assert.ok(w.given.has(7), 'a move within the entrypoint took the verdict back');
  assert.equal(lastBadge(log, 7), null, 'the badge changed');
  // Another site's address, or a page of the site no record covers.
  for (const url of [B, A + 'sub.html', 'https://' + git + '/', 'https://' + Verifier.DEFAULTS.canister + '.raw.icp0.io/site/a/']) {
    give(); log.length = 0;
    w.moved(7, { url }, { url });
    assert.ok(!w.given.has(7), 'a move to ' + url + ' kept the verdict');
    const b = lastBadge(log, 7);
    assert.ok(b && b.text === '!' && /moved the tab/.test(b.title), 'a move to ' + url + ' left the badge ' + JSON.stringify(b));
  }
  // Leaving for an address of no origin of ours: Chrome shows no URL.
  give(); log.length = 0;
  w.moved(7, { status: 'loading' }, {});
  assert.ok(!w.given.has(7), 'a load elsewhere kept the verdict');
  assert.deepEqual(lastBadge(log, 7) && lastBadge(log, 7).text, '', 'a load elsewhere kept the badge');
  // A load at an origin of ours, of the same site: visit() answers it.
  give(); log.length = 0;
  w.moved(7, { status: 'loading', url: A }, { url: A });
  assert.ok(w.given.has(7)); assert.equal(lastBadge(log, 7), null);
});

await stepAsync('Firefox: a page moving its own address keeps OK only at its entrypoint', async () => {
  const { w, log } = load('extension-firefox/background.js', ['moved', 'results']);
  assert.equal(typeof w.moved, 'function', 'the worker has no handler for a tab\'s address changing');
  const reg = log.find(([p, a]) => p === 'api.tabs.onUpdated.addListener' && a[0] === w.moved);
  assert.ok(reg, 'the handler does not listen to tabs.onUpdated');
  assert.deepEqual(reg[1][1], { properties: ['url'] }, 'the handler hears more than address changes');
  const give = () => w.results.set(7, { url: A, status: 'verified', site: { repo: 'a' } });
  give(); log.length = 0;
  for (const url of [A + '?x=1', A + '#/r', A + 'index.html']) w.moved(7, { url });
  assert.ok(w.results.has(7)); assert.equal(lastBadge(log, 7), null);
  for (const url of [B, A + 'sub.html', 'https://' + git + '/']) {
    give(); log.length = 0;
    w.moved(7, { url });
    assert.ok(!w.results.has(7), 'a move to ' + url + ' kept the verdict');
    const b = lastBadge(log, 7);
    assert.ok(b && b.text === '!' && /moved the tab/.test(b.title), 'a move to ' + url + ' left the badge ' + JSON.stringify(b));
  }
  // A tab whose page did not verify has no OK to lose.
  w.results.set(7, { url: A, status: 'failed' }); log.length = 0;
  w.moved(7, { url: B });
  assert.equal(lastBadge(log, 7), null);
});

await stepAsync('Firefox: the hosts\' other documents get the no-script policy, and every kind of call is held', async () => {
  const { w, log } = load('extension-firefox/background.js', ['HOST_DOCS', 'API_FILTER', 'BLOCK']);
  assert.ok(w.HOST_DOCS, 'no listener for the hosts\' other documents');
  assert.deepEqual([...w.HOST_DOCS.types].sort(), ['main_frame', 'sub_frame']);
  for (const h of HOSTS) assert.ok(w.HOST_DOCS.urls.includes('https://' + h + '/*'), h);
  const reg = log.find(([p, a]) => p === 'api.webRequest.onHeadersReceived.addListener' && a[1] === w.HOST_DOCS);
  assert.ok(reg, 'HOST_DOCS has no onHeadersReceived listener');
  const listener = reg[1][0];
  const out = d => listener({ responseHeaders: [{ name: 'Content-Security-Policy', value: "script-src 'unsafe-inline'" }, { name: 'Content-Type', value: 'text/plain' }], ...d });
  for (const d of [{ type: 'main_frame', url: 'https://' + git + '/' }, { type: 'main_frame', url: 'https://' + git + '/api/r/raw/main/x.svg' }, { type: 'sub_frame', url: 'https://' + git + '/site/a/' }]) {
    const h = out(d).responseHeaders;
    assert.deepEqual(h.filter(x => x.name.toLowerCase() === 'content-security-policy').map(x => x.value), [w.BLOCK], JSON.stringify(d));
    assert.ok(h.some(x => x.name === 'Content-Type' && x.value === 'text/plain'), 'retyped ' + JSON.stringify(d));
  }
  assert.deepEqual(out({ type: 'main_frame', url: A }), {}, 'a page under /site/ is the page listener\'s');
  for (const t of ['xmlhttprequest', 'beacon', 'ping', 'main_frame', 'sub_frame', 'websocket', 'other']) assert.ok(w.API_FILTER.types.includes(t), t + ' is not held');
});

if (failed) { console.log('\n' + failed + ' failed'); process.exit(1); }
console.log('\nall passed');
