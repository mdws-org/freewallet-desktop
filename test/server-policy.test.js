import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import vm from 'node:vm';

// js/server-policy.js is a classic browser script; load it the way
// art-viewer.test.js loads art-viewer.js.
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const read = (...p) => readFileSync(join(root, ...p), 'utf8');
const source = read('js', 'server-policy.js');

function load(window) {
    const context = { window, JSON };
    vm.runInNewContext(source, context);
    return context;
}
const shell = () => load({ __TAURI_INTERNALS__: {} });
const nwjs = () => load({});

function storage(initial) {
    const m = new Map(Object.entries(initial || {}));
    return {
        getItem: (k) => (m.has(k) ? m.get(k) : null),
        setItem: (k, v) => { m.set(k, String(v)); },
        removeItem: (k) => { m.delete(k); },
    };
}

const DEFAULTS = {
    mainnet: { host: 'cp20-api.tokenscan.io', port: 4001, user: 'rpc', pass: 'rpc', ssl: true, api_host: 'cp20.tokenscan.io', api_ssl: true },
    testnet: { host: 'cp20-api.tokenscan.io', port: 14001, user: 'rpc', pass: 'rpc', ssl: true, api_host: 'cp20-testnet.tokenscan.io', api_ssl: true },
};
const CUSTOM = {
    mainnet: { host: 'node.example.org', port: 4000, user: 'u', pass: 'p', ssl: false, api_host: 'explorer.example.org', api_ssl: false },
    testnet: { host: '127.0.0.1', port: 14000, user: 'u', pass: 'p', ssl: false, api_host: '127.0.0.1', api_ssl: false },
};

test('the shell is detected by its host object and NW.js is not', () => {
    assert.equal(shell().builtInServersOnly(), true);
    assert.equal(nwjs().builtInServersOnly(), false);
    assert.equal(load(undefined).builtInServersOnly(), false);
});

test('under the shell a stored custom server or "SSL: No" is ignored and left in storage', () => {
    const ls = storage({ serverInfo: JSON.stringify(CUSTOM) });
    const info = shell().loadServerInfo(ls, DEFAULTS);
    assert.deepEqual(JSON.parse(JSON.stringify(info)), DEFAULTS);
    assert.equal(ls.getItem('serverInfo'), JSON.stringify(CUSTOM));
});

test('under NW.js stored server settings are used, and the defaults when none are stored', () => {
    const info = nwjs().loadServerInfo(storage({ serverInfo: JSON.stringify(CUSTOM) }), DEFAULTS);
    assert.deepEqual(JSON.parse(JSON.stringify(info)), CUSTOM);
    assert.deepEqual(JSON.parse(JSON.stringify(nwjs().loadServerInfo(storage(), DEFAULTS))), DEFAULTS);
});

test('under the shell saving server settings writes nothing; under NW.js it stores them', () => {
    const a = storage();
    assert.equal(shell().saveServerInfo(a, CUSTOM), false);
    assert.equal(a.getItem('serverInfo'), null);
    const b = storage();
    assert.equal(nwjs().saveServerInfo(b, CUSTOM), true);
    assert.equal(b.getItem('serverInfo'), JSON.stringify(CUSTOM));
});

test('index.html loads server-policy.js before the app script', () => {
    const html = read('index.html');
    const policy = html.indexOf('src="js/server-policy.js"');
    const main = html.indexOf('src="js/freewallet-desktop.js"');
    assert.ok(policy > 0, 'server-policy.js is not loaded');
    assert.ok(policy < main, 'server-policy.js must load first');
});

test('the Settings page routes its server form through the policy', () => {
    const html = read('html', 'settings.html');
    assert.match(html, /builtInServersOnly\(\)/);
    assert.match(html, /saveServerInfo\(ls,/);
    assert.doesNotMatch(html, /ls\.setItem\('serverInfo'/);
});
