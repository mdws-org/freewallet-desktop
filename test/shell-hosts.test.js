import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import { ROOT } from '../tools/csp.mjs';
import { shellPolicy, servedHtmlFiles, HOSTS_NOT_FETCHED } from '../src-tauri/scripts/stage.mjs';

const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');
const app = read('js', 'freewallet-desktop.js');
// Every js/ file index.html loads. The bundled libraries among them name hosts
// only in comments and package metadata, so they are checked for making no
// request at all; the rest are the app's own scripts.
const LOADED = [...read('index.html').matchAll(/<script[^>]*\ssrc="js\/([^"]+)"/g)].map(m => m[1]);
const BUNDLED = /\.min\.js$|^jquery\.|^mnemonic\.js$/;
const APP_SCRIPTS = LOADED.filter(f => !BUNDLED.test(f));

function connectHosts() {
    const part = shellPolicy(ROOT).split('; ').find(d => d.startsWith('connect-src '));
    return new Set(part.split(' ').filter(s => s.startsWith('https://')).map(s => new URL(s).hostname));
}

// Quoted dotted names in the app's code that are not hosts: event names, selectors, a module name.
const NOT_HOSTS = new Set(['changed.bs.select', 'shown.bs.select', 'shown.bs.tab', 'resize.fw', 'li.tab', 'nw.gui']);
const FILE_NAME = /\.(?:html|js|json|png|jpe?g|gif|css|mp[34]|wav|mov|wmv|m4a|svg|txt)$/i;

// Every outside host written into the app's own scripts and pages: as a URL,
// or as a quoted bare name, which is how a URL assembled at run time names its host.
function namedHosts() {
    assert.ok(APP_SCRIPTS.includes('freewallet-desktop.js') && APP_SCRIPTS.length >= 4, 'app script list looks wrong');
    const sources = APP_SCRIPTS.map(f => read('js', f)).concat(servedHtmlFiles(ROOT).map(f => read(f)));
    const hosts = new Set();
    for (const text of sources) {
        for (const m of text.matchAll(/https?:\/\/([a-z0-9][a-z0-9.-]*\.[a-z]{2,})/gi)) hosts.add(m[1].toLowerCase());
        for (const m of text.matchAll(/['"]([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})['"]/g))
            if (!NOT_HOSTS.has(m[1]) && !FILE_NAME.test(m[1])) hosts.add(m[1]);
    }
    return hosts;
}

function appFunction(name) {
    const start = app.indexOf('function ' + name + '(');
    assert.notEqual(start, -1, name + ' not found');
    return app.slice(start, app.indexOf('\n}\n', start) + 3);
}

test('every outside host the app names is either allowed for requests or listed as never requested', () => {
    const allowed = connectHosts();
    const named = namedHosts();
    assert.ok(named.size > 10, 'host scan found too little');
    for (const host of named)
        assert.ok(allowed.has(host) || host in HOSTS_NOT_FETCHED, host + ' is named in the app but is in neither list');
    for (const host of Object.keys(HOSTS_NOT_FETCHED)) {
        assert.ok(named.has(host), host + ' is listed as never requested but the app no longer names it');
        assert.ok(!allowed.has(host), host + ' is in both lists');
        assert.ok(HOSTS_NOT_FETCHED[host].length > 10, host + ' has no reason');
    }
});

test('the bundled libraries make no network request', () => {
    const libs = LOADED.filter(f => BUNDLED.test(f));
    assert.ok(libs.length >= 8, 'library list looks wrong');
    for (const f of libs)
        // DataTables requests only a URL the app hands it, and the app hands it none it does not name itself.
        if (f !== 'jquery.dataTables.min.js')
            assert.doesNotMatch(read('js', f), /XMLHttpRequest|\bfetch\(|WebSocket|\.(?:ajax|getJSON)\(/, f + ' can make a request');
});

test('a URL passed straight to a jQuery request is on an allowed host', () => {
    const allowed = connectHosts();
    const hosts = [...app.matchAll(/\$\.(?:getJSON|ajax|get|post)\(\s*'https?:\/\/([^/':]+)/g)].map(m => m[1]);
    assert.ok(hosts.length >= 4, 'request scan found too little');
    for (const host of hosts) assert.ok(allowed.has(host), host + ' is requested but not allowed');
});

test('the shell may reach the testnet broadcast host, the price oracle, the arweave gateway and the transaction decoder', () => {
    const allowed = connectHosts();
    for (const host of ['mempool.space', 'xcp.finance', 'arweave.net', 'tokenscan.io', 'testnet.tokenscan.io']) assert.ok(allowed.has(host), host);
});

test('the shell may not reach freewallet.io', () => {
    assert.ok(!connectHosts().has('freewallet.io'));
});

// The lines of a page's inline script that run only under the shell.
function shellOnlyBlock(html) {
    const start = html.indexOf('if(builtInServersOnly()){');
    assert.notEqual(start, -1, 'no shell-only block');
    return html.slice(start, html.indexOf('}', start));
}

