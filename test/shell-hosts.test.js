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

test('a URL passed straight to a jQuery request is on an allowed host, apart from the donation list', () => {
    const allowed = connectHosts();
    const hosts = [...app.matchAll(/\$\.(?:getJSON|ajax|get|post)\(\s*'https?:\/\/([^/':]+)/g)].map(m => m[1]);
    assert.ok(hosts.length >= 5, 'request scan found too little');
    for (const host of hosts)
        if (host !== 'freewallet.io') assert.ok(allowed.has(host), host + ' is requested but not allowed');
    // The one freewallet.io request is the donation list, which the next test shows is not made under the shell.
    assert.equal(hosts.filter(h => h === 'freewallet.io').length, 1);
    assert.match(appFunction('updateDonationList'), /\$\.getJSON\('https:\/\/freewallet\.io\//);
});

test('the shell may reach the testnet broadcast host, the price oracle, the arweave gateway and the transaction decoder', () => {
    const allowed = connectHosts();
    for (const host of ['mempool.space', 'xcp.finance', 'arweave.net', 'tokenscan.io', 'testnet.tokenscan.io']) assert.ok(allowed.has(host), host);
});

test('the shell may not reach freewallet.io, and the app does not ask it to', () => {
    assert.ok(!connectHosts().has('freewallet.io'));
    const run = (shell) => {
        const calls = [];
        const context = { $: { getJSON: (url) => { calls.push(url); } }, builtInServersOnly: () => shell, FW: {} };
        vm.runInNewContext(appFunction('updateDonationList'), context);
        context.updateDonationList();
        return calls;
    };
    assert.deepEqual(run(true), []);
    assert.deepEqual(run(false), ['https://freewallet.io/json/donation-causes.json']);
});

test('Settings hides the donation section under the shell', () => {
    const html = read('html', 'settings.html');
    assert.match(html, /<fieldset id="donations">\s*<legend>Automatic Donation System<\/legend>/);
    const start = html.indexOf('if(builtInServersOnly()){');
    assert.notEqual(start, -1);
    assert.match(html.slice(start, html.indexOf('}', start)), /\$\('#donations'\)\.hide\(\)/);
});

// The lines of a page's inline script that run only under the shell.
function shellOnlyBlock(html) {
    const start = html.indexOf('if(builtInServersOnly()){');
    assert.notEqual(start, -1, 'no shell-only block');
    return html.slice(start, html.indexOf('}', start));
}

test('About hides its donation notice and Donate button under the shell', () => {
    const html = read('html', 'about.html');
    assert.match(html, /<div class="alert alert-info" id="about-donations">\s*FreeWallet includes an <i>optional<\/i> 'Automatic Donation System'/);
    assert.match(html, /<div id="btn-donate" /);
    const block = shellOnlyBlock(html);
    assert.match(block, /#about-donations/);
    assert.match(block, /#btn-donate/);
    assert.match(block, /\.hide\(\)/);
});

test('Betting hides its bounty panel and Donate Now button under the shell', () => {
    const html = read('html', 'betting', 'betting.html');
    const panel = html.indexOf('id="bounty-info"');
    assert.notEqual(panel, -1);
    assert.ok(panel < html.indexOf('id="donate-now"'), 'the Donate Now button is inside the panel');
    assert.match(shellOnlyBlock(html), /\$\('#bounty-info'\)\.hide\(\)/);
});
