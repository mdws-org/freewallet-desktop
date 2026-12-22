import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
const app = readFileSync(join(here, '..', 'js', 'freewallet-desktop.js'), 'utf8');

// Pull one top-level function out of the app script by name.
function appFunction(name) {
    const start = app.indexOf('function ' + name + '(');
    assert.notEqual(start, -1, name + ' not found');
    const end = app.indexOf('\n}\n', start);
    return app.slice(start, end + 3);
}

test('the BTC balance lookup tries the three https sources in order and then reports 0', () => {
    const tried = [];
    const context = {
        getBTCBalance: (address, src, cb) => { tried.push(src); cb(undefined); },
    };
    vm.runInNewContext(appFunction('updateBTCBalance'), context);
    let result;
    context.updateBTCBalance('addr', (bal) => { result = bal; });
    assert.deepEqual(tried, ['blockcypher', 'blockstream', 'chain.so']);
    assert.equal(result, 0);
});

test('no balance source is reached over plain http', () => {
    const body = appFunction('getBTCBalance');
    assert.doesNotMatch(body, /indexd|http:\/\//);
    for (const src of ['blockcypher', 'blockstream', 'chain.so']) assert.ok(body.includes("'" + src + "'"), src);
});

test('a link with no scheme becomes https; explicit http and https links are kept', () => {
    const context = {};
    vm.runInNewContext(appFunction('getValidUrl'), context);
    assert.equal(context.getValidUrl('example.com/page'), 'https://example.com/page');
    assert.equal(context.getValidUrl('www.example.com'), 'https://www.example.com');
    assert.equal(context.getValidUrl('http://example.com/a'), 'http://example.com/a');
    assert.equal(context.getValidUrl('https://example.com/a'), 'https://example.com/a');
});

test('the app script builds no URL from a plain-http literal', () => {
    const code = app.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    assert.deepEqual(code.match(/['"`]http:\/\/[^'"`]*['"`]\s*\+/g) || [], []);
});
