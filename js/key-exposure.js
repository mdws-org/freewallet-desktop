/*
 * Which of the wallet's addresses have a public key that others can see.
 *
 * A Bitcoin private key cannot be worked out from an address that only hides
 * the public key behind a hash (legacy "1..." and Segwit "bc1q..." addresses),
 * but it could be worked out from the public key itself by a large enough
 * quantum computer. The public key becomes visible in three ways:
 *
 *   taproot  a Taproot address ("bc1p...") is the public key, so it is visible
 *            to anyone who has the address.
 *   spent    a transaction sent from the address publishes its key on chain.
 *   signed   a message signature lets whoever holds it recover the key.
 *
 * Once visible a key stays visible, so a mark is never removed. This module
 * holds the rules and the stored form; it has no DOM or network dependency.
 */
(function (root, factory) {
  var mod = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = mod;
  } else {
    root.KeyExposure = mod;
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var REASONS = ['spent', 'signed'];
  var TEXT = {
    taproot: 'A Taproot address is its public key: anyone who has the address has the key.',
    spent: 'This address has sent a transaction, which published its public key on the blockchain.',
    signed: 'A message was signed with this address in this wallet. Whoever holds that signature can work out the public key.'
  };

  function isTaproot(address) {
    return typeof address === 'string' && /^(bc|tb|bcrt)1p[02-9ac-hj-np-z]{58}$/.test(address.toLowerCase());
  }

  function count(n) {
    return (typeof n === 'number' && isFinite(n) && n >= 0) ? n : null;
  }

  // Whether an Esplora address answer shows an output of the address spent, on
  // chain or in the mempool. null when the answer cannot be read.
  function spentInEsplora(o) {
    if (!o || !o.chain_stats || !o.mempool_stats) return null;
    var chain = count(o.chain_stats.spent_txo_count), pool = count(o.mempool_stats.spent_txo_count);
    if (chain === null || pool === null) return null;
    return chain + pool > 0;
  }

  // The same for a BlockCypher balance answer, which totals what was sent.
  function spentInBlockcypher(o) {
    if (!o) return null;
    var sent = count(o.total_sent);
    return sent === null ? null : sent > 0;
  }

  // The stored marks: an object of address to reason. Anything else that is
  // found in storage is dropped.
  function parse(text) {
    var out = {}, o = null;
    try { o = JSON.parse(text); } catch (e) { o = null; }
    if (!o || typeof o !== 'object' || Array.isArray(o)) return out;
    Object.keys(o).forEach(function (address) {
      if (REASONS.indexOf(o[address]) !== -1) out[address] = o[address];
    });
    return out;
  }

  // Why an address's public key is visible: 'taproot', 'spent' or 'signed', or
  // null when nothing known here says it is.
  function reason(marks, address) {
    if (isTaproot(address)) return 'taproot';
    return (marks && REASONS.indexOf(marks[address]) !== -1) ? marks[address] : null;
  }

  // Mark an address. Returns whether anything changed: an address already
  // marked keeps its first reason, and a Taproot address needs no mark.
  function record(marks, address, why) {
    if (typeof address !== 'string' || !address || REASONS.indexOf(why) === -1) return false;
    if (reason(marks, address) !== null) return false;
    marks[address] = why;
    return true;
  }

  function explain(why) {
    return Object.prototype.hasOwnProperty.call(TEXT, why) ? TEXT[why] : '';
  }

  return {
    isTaproot: isTaproot,
    spentInEsplora: spentInEsplora,
    spentInBlockcypher: spentInBlockcypher,
    parse: parse,
    reason: reason,
    record: record,
    explain: explain
  };
});
