#!/usr/bin/env node
// Writes src-tauri/tests/data/compose-vectors.json: unsigned transactions the
// public Counterparty API composes, one or more for each message type and data
// encoding the wallet can ask for, with what the API says each one means
// (`params`, `data`, `inputs_values`, `lock_scripts`). The Rust decoder is
// tested against these answers.
//
// The source addresses are public addresses that hold bitcoin; composing
// builds an unsigned transaction and changes nothing. `validate=false` lets a
// message be composed for an asset the source does not hold. Calls are spaced
// out to stay under the public API's rate limit.
//
// usage: node tools/make-compose-vectors.cjs [--api https://host:port]
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const arg = (name, fallback) => { const i = process.argv.indexOf(name); return i === -1 ? fallback : process.argv[i + 1]; };
const API = arg('--api', 'https://api.counterparty.io:4000');
const OUT = path.join(__dirname, '..', 'src-tauri', 'tests', 'data', 'compose-vectors.json');

// The first address of each kind that the API can compose from is used.
const SOURCES = {
    p2pkh: ['1HpLttkqSG28MexMJNKmFgeBcz95wGeUMb', '1CrmTo7Rtk6keeBHbN93B3tAMCm31sG5Tc', '18ctFe6fUSbyUBA1q6MJLDphZR3FQJdFX2', '1JaRGBnPTZ45BcEUpm8AsbS54h3kgsdyns'],
    p2wpkh: ['bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h', 'bc1qpsh6h93nj06hrafuk3m8fnhrp9fk8phyfhnsgf', 'bc1qn7n09udje9hf33py72tc28606ur44luxzhwmw0', 'bc1qm0nfjtvks4l8n65quphv7r9vtrrgpuxk9tcuvx', 'bc1qfg73msss6nduy4fayqwjg8unzu9g55egz8vcxh', 'bc1qkqqphrs38ryju5725erdqqsa74alx9keh8z78t', 'bc1qsvqsa9arwz30g2z0w09twzn8gz3380h36yxacs', 'bc1qsyu0l0quv76f0rtsru9nvev5tf7u4awwhtlnrv'],
    p2tr: ['bc1psy4gpmc6gduk4pxsp72un74hzldg0vaxs9xfj789xes35w25aa3q3plrwp', 'bc1phaeq2pv8fwy2sw7kuxw3kq897swcdgeq7xe8etvqftgfk9m5fwvqyl0tsv', 'bc1phxmakv52ap5lwru260u5a3xdgyyjndls6na6d3e53xltd8e3pxwsa0argk', 'bc1pppwm8jjycyhsmvqlgupy4pnju9wtumxy0q8x8ap3qw78cv9awdfs57degj', 'bc1pfvkpmllr7mtn5uazqxumwp39h2ny3c8l6fmrgvjv2cqn5wlpt7hssf3gqd'],
};

// Destinations of each address form (the examples of BIP173 and BIP350, and two well-known old addresses).
const TO = {
    p2pkh: '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2',
    p2sh: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
    p2wpkh: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    p2tr: 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0',
};
const LONG = 'A broadcast text long enough that the message cannot fit in one OP_RETURN output of eighty bytes, so the API must pick another encoding for it.';

// [id, source kind, endpoint, params]
const CASES = [];
const add = (id, kind, endpoint, params) => CASES.push({ id, kind, endpoint, params });
for (const kind of ['p2pkh', 'p2wpkh', 'p2tr'])
    for (const to of ['p2pkh', 'p2sh', 'p2wpkh', 'p2tr'])
        add(`send-xcp-${kind}-to-${to}`, kind, 'send', { destination: TO[to], asset: 'XCP', quantity: 123456789 });
add('send-named-asset', 'p2wpkh', 'send', { destination: TO.p2wpkh, asset: 'RAREPEPE', quantity: 3 });
add('send-numeric-asset', 'p2wpkh', 'send', { destination: TO.p2wpkh, asset: 'A95428956661682177', quantity: 1 });
add('send-text-memo', 'p2wpkh', 'send', { destination: TO.p2pkh, asset: 'XCP', quantity: 1000, memo: 'invoice 42' });
add('send-hex-memo', 'p2wpkh', 'send', { destination: TO.p2pkh, asset: 'XCP', quantity: 1000, memo: 'deadbeef00ff', memo_is_hex: true });
add('send-large-quantity', 'p2pkh', 'send', { destination: TO.p2tr, asset: 'XCP', quantity: '9223372036854775807' });
for (const kind of ['p2pkh', 'p2wpkh', 'p2tr'])
    add(`send-btc-${kind}`, kind, 'send', { destination: TO.p2wpkh, asset: 'BTC', quantity: 1500, no_dispense: true });
add('mpma-two', 'p2wpkh', 'mpma', { assets: 'XCP,RAREPEPE', destinations: `${TO.p2pkh},${TO.p2wpkh}`, quantities: '1000,2' });
add('order-sell-xcp-for-btc', 'p2wpkh', 'order', { give_asset: 'XCP', give_quantity: 100000000, get_asset: 'BTC', get_quantity: 200000, expiration: 100, fee_required: 0 });
add('order-buy-asset-with-xcp', 'p2pkh', 'order', { give_asset: 'XCP', give_quantity: 500000000, get_asset: 'RAREPEPE', get_quantity: 1, expiration: 1000, fee_required: 0 });
add('btcpay', 'p2wpkh', 'btcpay', { order_match_id: '176629bc0b49590ea5ca143fff4f6332406a97c2d37ed4026babc8cbf11bd963_afe346ad07acf4902f1c7b3ca15a271bce7b6be643b04a13e82ac46cdbb4a54f' });
add('cancel', 'p2wpkh', 'cancel', { offer_hash: 'c3'.repeat(32) });
add('issuance-named', 'p2wpkh', 'issuance', { asset: 'FROGVECTORA', quantity: 1000, divisible: false, description: 'a test asset' });
add('issuance-numeric', 'p2pkh', 'issuance', { asset: 'A95428956661682199', quantity: 100000000, divisible: true, description: '' });
add('issuance-taproot-envelope', 'p2wpkh', 'issuance', { asset: 'FROGVECTORB', quantity: 1, divisible: false, description: LONG, encoding: 'taproot' });
add('broadcast-short', 'p2wpkh', 'broadcast', { timestamp: 1800000000, value: 0, fee_fraction: 0, text: 'hello' });
add('broadcast-long-default-encoding', 'p2wpkh', 'broadcast', { timestamp: 1800000000, value: 0, fee_fraction: 0, text: LONG });
add('broadcast-long-multisig', 'p2pkh', 'broadcast', { timestamp: 1800000000, value: 0, fee_fraction: 0, text: LONG, encoding: 'multisig' });
add('broadcast-taproot-envelope-p2wpkh', 'p2wpkh', 'broadcast', { timestamp: 1800000000, value: 0, fee_fraction: 0, text: LONG, encoding: 'taproot' });
add('broadcast-taproot-envelope-p2tr', 'p2tr', 'broadcast', { timestamp: 1800000000, value: 0, fee_fraction: 0, text: LONG, encoding: 'taproot' });
add('dividend', 'p2wpkh', 'dividend', { quantity_per_unit: 1000, asset: 'PEPECASH', dividend_asset: 'XCP' });
add('destroy', 'p2wpkh', 'destroy', { asset: 'XCP', quantity: 1000, tag: 'gone' });
add('sweep', 'p2wpkh', 'sweep', { destination: TO.p2wpkh, flags: 3, memo: '' });
add('dispenser-open', 'p2wpkh', 'dispenser', { asset: 'XCP', give_quantity: 1000, escrow_quantity: 10000, mainchainrate: 5000, status: 0 });
add('dispense', 'p2wpkh', 'dispense', { dispenser: TO.p2pkh, quantity: 5000 });
add('fairminter', 'p2wpkh', 'fairminter', { asset: 'FROGVECTORC', price: 10, quantity_by_price: 1, hard_cap: 1000 });
add('fairmint', 'p2wpkh', 'fairmint', { asset: 'LETITSNOW', quantity: 1 });
add('attach', 'p2wpkh', 'attach', { asset: 'XCP', quantity: 1000 });
add('bet', 'p2pkh', 'bet', { feed_address: TO.p2pkh, bet_type: 2, deadline: 1800000000, wager_quantity: 1000, counterwager_quantity: 1000, expiration: 100 });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function getJson(url) {
    const res = await fetch(url, { signal: AbortSignal.timeout(40000) });
    const text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { error: `HTTP ${res.status}: ${text.slice(0, 120)}` }; }
}

async function compose(source, c) {
    const q = new URLSearchParams({ ...c.params, exact_fee: '1000', validate: 'false', disable_utxo_locks: 'true', verbose: 'true' });
    // The Taproot envelope prices its reveal from a fee rate and ignores an exact fee.
    if (c.params.encoding === 'taproot') { q.delete('exact_fee'); q.set('sat_per_vbyte', '3'); }
    const url = `${API}/v2/addresses/${source}/compose/${c.endpoint}?${q}`;
    await sleep(4000);
    let o = await getJson(url);
    if (o && /rate_limit/.test(String(o.error))) { await sleep(60000); o = await getJson(url); }
    return o;
}

(async () => {
    const info = (await getJson(`${API}/v2/`)).result || {};
    const cases = [], failed = [], chosen = {};
    for (const c of CASES) {
        let got = null, why = '';
        const order = chosen[c.kind] ? [chosen[c.kind], ...SOURCES[c.kind].filter((s) => s !== chosen[c.kind])] : SOURCES[c.kind];
        for (const source of order) {
            const o = await compose(source, c);
            if (o && o.result && o.result.rawtransaction) { got = { source, result: o.result }; chosen[c.kind] = chosen[c.kind] || source; break; }
            why = (o && o.error) ? String(o.error).slice(0, 200) : 'no transaction';
        }
        if (got) cases.push({ id: c.id, source_kind: c.kind, source: got.source, endpoint: c.endpoint, request: c.params, result: got.result });
        else failed.push({ id: c.id, endpoint: c.endpoint, request: c.params, error: why });
        process.stderr.write(`${got ? 'ok  ' : 'FAIL'} ${c.id}${got ? '' : ': ' + why}\n`);
    }
    const out = { api: API, version: info.version, network: info.network, height: info.counterparty_height, made: new Date().toISOString().slice(0, 10), cases, failed };
    fs.writeFileSync(OUT, JSON.stringify(out, null, 1) + '\n');
    process.stderr.write(`${cases.length} composed, ${failed.length} failed -> ${path.relative(process.cwd(), OUT)}\n`);
})();
