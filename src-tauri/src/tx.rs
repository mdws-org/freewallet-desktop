//! A transaction the wallet is asked to sign, read and checked before any
//! signature is made.
//!
//! The page sends the unsigned transaction as the Counterparty API composed
//! it. `read` parses it (the `bitcoin` crate), makes sure every input spends
//! an address of the signing key, finds and decodes the Counterparty message
//! (counterparty.rs), and works out where the bitcoin goes and what the fee
//! is. A transaction with a part that cannot be explained is refused. `sign`
//! then computes the digests here and places the signatures (sign.rs).
//!
//! What an input is worth comes from one of two places. A parent transaction,
//! accepted only when its hash is the txid the input names, gives the amount
//! and script for any input. Without the parent, an amount the page states is
//! used for a Segwit or Taproot input of the source address: those signatures
//! cover the amount and the script, so a wrong statement makes a transaction
//! the network refuses.

use std::collections::HashMap;

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::script::PushBytesBuf;
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Address, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use sha2::{Digest, Sha256};

use crate::address::hash160;
use crate::counterparty::{self, Message, Packed};
use crate::sign;

/// Why a transaction is not signed. The text is what the page is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The bytes are not one whole unsigned transaction, or its amounts do not add up.
    NotATransaction,
    /// The source address is not an address of the signing key.
    NotYourAddress,
    /// An input does not spend an address of the signing key.
    InputNotYours,
    /// A parent transaction's hash is not the txid its input names, or a
    /// legacy input came without its parent.
    ParentMismatch,
    /// Data that is not a Counterparty message the wallet knows.
    UnknownData,
    /// An output that pays to no address the wallet can show.
    UnknownOutput,
    /// A fee above 0.01 BTC or above 1,000 satoshis per virtual byte.
    FeeTooHigh,
    /// A Taproot envelope whose commit and reveal do not belong together.
    EnvelopeMismatch,
    /// The signer failed.
    Signing,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::NotATransaction => "not-a-transaction",
            Refusal::NotYourAddress => "not-your-address",
            Refusal::InputNotYours => "input-not-yours",
            Refusal::ParentMismatch => "parent-mismatch",
            Refusal::UnknownData => "unknown-data",
            Refusal::UnknownOutput => "unknown-output",
            Refusal::FeeTooHigh => "fee-too-high",
            Refusal::EnvelopeMismatch => "envelope-mismatch",
            Refusal::Signing => "malformed",
        }
    }
}

/// The most the wallet pays in fees for one approval, in satoshis.
pub const MAX_FEE: u64 = 1_000_000;
/// The highest fee rate the wallet signs, in satoshis per virtual byte.
pub const MAX_FEE_RATE: u64 = 1_000;

/// How one input is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spend {
    Legacy,
    Segwit,
    Taproot,
}

/// The scripts of the addresses one key has, and what signs for each.
struct Own {
    public: Vec<u8>,
    p2pkh: ScriptBuf,
    p2wpkh: Option<ScriptBuf>,
    p2tr: Option<ScriptBuf>,
    /// The x-only public key as it is, and the Taproot output key.
    plain_x: Option<[u8; 32]>,
    output_x: Option<[u8; 32]>,
}

fn x_only(secret: &[u8; 32]) -> Option<[u8; 32]> {
    let key = sign::Key { secret: zeroize::Zeroizing::new(*secret), compressed: true };
    sign::public_key(&key)?[1..33].try_into().ok()
}

fn p2tr_script(x: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::from_bytes([&[0x51, 0x20][..], x].concat())
}

impl Own {
    fn of(key: &sign::Key) -> Option<Own> {
        let public = sign::public_key(key)?;
        let hash = hash160(&public);
        let p2pkh = ScriptBuf::from_bytes([&[0x76, 0xa9, 0x14][..], &hash, &[0x88, 0xac]].concat());
        // Segwit and Taproot addresses exist for a compressed key only.
        let (p2wpkh, plain_x, output_x) = if key.compressed {
            let output = sign::taproot_key(&key.secret, None)?;
            (Some(ScriptBuf::from_bytes([&[0x00, 0x14][..], &hash].concat())), x_only(&key.secret), x_only(&output))
        } else {
            (None, None, None)
        };
        let p2tr = output_x.as_ref().map(p2tr_script);
        Some(Own { public, p2pkh, p2wpkh, p2tr, plain_x, output_x })
    }

    /// The script of `source`, when it is one of this key's addresses.
    fn script_of(&self, source: &str, testnet: bool) -> Option<ScriptBuf> {
        [Some(&self.p2pkh), self.p2wpkh.as_ref(), self.p2tr.as_ref()].into_iter().flatten().find(|script| address_of(script, testnet).as_deref() == Some(source)).cloned()
    }

    fn spend_of(&self, script: &ScriptBuf) -> Option<Spend> {
        if *script == self.p2pkh {
            Some(Spend::Legacy)
        } else if self.p2wpkh.as_ref() == Some(script) {
            Some(Spend::Segwit)
        } else if self.p2tr.as_ref() == Some(script) {
            Some(Spend::Taproot)
        } else {
            None
        }
    }
}

fn network(testnet: bool) -> Network {
    if testnet {
        Network::Testnet
    } else {
        Network::Bitcoin
    }
}

/// The address a script pays to, as text.
fn address_of(script: &bitcoin::Script, testnet: bool) -> Option<String> {
    Address::from_script(script, network(testnet)).ok().map(|a| a.to_string())
}

/// The address a message names as its recipient, as text.
pub fn packed_address(packed: &Packed, testnet: bool) -> Option<String> {
    let script = match packed {
        Packed::P2pkh(hash) => [&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat(),
        Packed::P2sh(hash) => [&[0xa9, 0x14][..], hash, &[0x87]].concat(),
        Packed::Witness { version, program } => {
            let opcode = if *version == 0 { 0x00 } else { 0x50 + version };
            [&[opcode, program.len() as u8][..], program].concat()
        }
    };
    address_of(bitcoin::Script::from_bytes(&script), testnet)
}

/// A bitcoin payment to an address that is not the source address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    pub address: String,
    pub sats: u64,
}

/// What a transaction does, as read from its bytes.
pub struct Read {
    tx: Transaction,
    prevouts: Vec<TxOut>,
    spends: Vec<Spend>,
    /// The commit's envelope, when this is the commit of a Taproot envelope.
    reveal: Option<Reveal>,
    pub source: String,
    pub testnet: bool,
    /// The message bytes, after the CNTRPRTY marker.
    #[cfg(test)]
    pub data: Vec<u8>,
    pub message: Option<Message>,
    pub payments: Vec<Payment>,
    /// Bitcoin that comes back to the source address.
    pub change: u64,
    /// Bitcoin left in data outputs that only the source key can spend.
    pub data_outputs: u64,
    pub fee: u64,
}

struct Reveal {
    tx: Transaction,
    script: ScriptBuf,
    /// The key the envelope names: the plain key, or the Taproot output key.
    by_output_key: bool,
    commit_output: TxOut,
}

/// A Taproot envelope: the script that carries the message, and the unsigned
/// reveal transaction that spends the commit.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Envelope {
    pub script: String,
    pub reveal: String,
}

fn parse(hex_text: &str) -> Result<Transaction, Refusal> {
    let bytes = hex::decode(hex_text).map_err(|_| Refusal::NotATransaction)?;
    deserialize::<Transaction>(&bytes).map_err(|_| Refusal::NotATransaction)
}

fn unsigned(tx: &Transaction) -> bool {
    !tx.input.is_empty() && !tx.output.is_empty() && tx.input.iter().all(|i| i.script_sig.is_empty() && i.witness.is_empty())
}

/// The single push after OP_RETURN, when the script is exactly that.
fn op_return_push(script: &[u8]) -> Option<Option<&[u8]>> {
    let (&first, rest) = script.split_first()?;
    if first != 0x6a {
        return None;
    }
    let push = match rest.split_first() {
        Some((&n @ 1..=75, data)) if data.len() == n as usize => Some(data),
        Some((0x4c, data)) if data.len() > 1 && data.len() - 1 == data[0] as usize => Some(&data[1..]),
        _ => None,
    };
    Some(push)
}

/// The three keys of a 1-of-3 bare multisig output whose first two keys are
/// 33 bytes: the shape Counterparty puts data in.
fn data_multisig(script: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let rest = script.strip_prefix(&[0x51, 0x21])?;
    let (first, rest) = (rest.get(..33)?, rest.get(33..)?);
    let rest = rest.strip_prefix(&[0x21])?;
    let (second, rest) = (rest.get(..33)?, rest.get(33..)?);
    let (&length, rest) = rest.split_first()?;
    if length != 33 && length != 65 {
        return None;
    }
    let (third, rest) = (rest.get(..length as usize)?, rest.get(length as usize..)?);
    (rest == [0x53, 0xae]).then_some((first, second, third))
}

/// The message bytes one multisig data output carries, with its marker checked.
fn multisig_chunk(first: &[u8], second: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let hidden = [&first[1..32], &second[1..32]].concat();
    let plain = counterparty::arc4(key, &hidden);
    let length = plain[0] as usize;
    if !(counterparty::PREFIX.len()..=61).contains(&length) || &plain[1..9] != counterparty::PREFIX {
        return None;
    }
    Some(plain[9..1 + length].to_vec())
}

/// The data pushed between OP_FALSE OP_IF and OP_ENDIF, and the 32-byte key
/// checked after it, when the script is exactly a Counterparty envelope.
fn envelope_parts(script: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    let mut rest = script.strip_prefix(&[0x00, 0x63])?;
    let mut data = Vec::new();
    loop {
        let (&op, after) = rest.split_first()?;
        let (length, after) = match op {
            0x68 => {
                rest = after;
                break;
            }
            1..=75 => (op as usize, after),
            0x4c => (*after.first()? as usize, after.get(1..)?),
            0x4d => (u16::from_le_bytes(after.get(..2)?.try_into().ok()?) as usize, after.get(2..)?),
            _ => return None,
        };
        if length > 520 {
            return None;
        }
        data.extend_from_slice(after.get(..length)?);
        rest = after.get(length..)?;
    }
    let key: [u8; 32] = rest.strip_prefix(&[0x20])?.strip_suffix(&[0xac])?.try_into().ok()?;
    Some((data, key))
}

fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = Sha256::digest(tag.as_bytes());
    let mut hash = Sha256::new().chain_update(t).chain_update(t);
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

fn leaf_hash(script: &[u8]) -> [u8; 32] {
    let mut length = Vec::new();
    match script.len() {
        n @ 0..=0xfc => length.push(n as u8),
        n => {
            length.push(0xfd);
            length.extend_from_slice(&(n as u16).to_le_bytes());
        }
    }
    tagged("TapLeaf", &[&[0xc0], &length, script])
}

/// The secret that signs for the key an envelope names.
fn envelope_secret(key: &sign::Key, by_output_key: bool) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    if by_output_key {
        sign::taproot_key(&key.secret, None)
    } else {
        Some(key.secret.clone())
    }
}

/// The output key of a commit (its x coordinate and whether its Y is odd):
/// the key an envelope names, tweaked for a tree of that one script (BIP341).
fn commit_key(named: &[u8; 32], script: &[u8]) -> Option<([u8; 32], bool)> {
    use bitcoin::secp256k1::{Parity, Scalar, Secp256k1, XOnlyPublicKey};
    let internal = XOnlyPublicKey::from_slice(named).ok()?;
    let tweak = Scalar::from_be_bytes(tagged("TapTweak", &[named, &leaf_hash(script)])).ok()?;
    let (output, parity) = internal.add_tweak(&Secp256k1::verification_only(), &tweak).ok()?;
    Some((output.serialize(), parity == Parity::Odd))
}

fn weight_of_signatures(spends: &[Spend], public_len: usize) -> u64 {
    let witness = spends.iter().any(|s| *s != Spend::Legacy);
    let per_input: u64 = spends
        .iter()
        .map(|s| match s {
            // Signature push (73) and key push in the script, counted four times.
            Spend::Legacy => 4 * (74 + public_len as u64),
            // Item count, signature (1 + 72) and key (1 + 33).
            Spend::Segwit => 108,
            // Item count and a 64-byte signature with its length.
            Spend::Taproot => 66,
        })
        .sum();
    // Marker and flag, and an empty witness for each input that has none.
    per_input + if witness { 2 + spends.iter().filter(|s| **s == Spend::Legacy).count() as u64 } else { 0 }
}

/// Read an unsigned transaction for the address `source` of `key`. `parents`
/// are the transactions its inputs spend from: each is matched to an input by
/// its hash, so every amount and script read here is one the network agreed on.
pub fn read(key: &sign::Key, source: &str, testnet: bool, unsigned_hex: &str, parents: &[String], envelope: Option<&Envelope>) -> Result<Read, Refusal> {
    let own = Own::of(key).ok_or(Refusal::Signing)?;
    let tx = parse(unsigned_hex)?;
    let prevouts = prevouts_of(&tx, parents)?;
    read_with(&own, source, testnet, tx, prevouts, envelope)
}

/// The output each input spends, taken from the parent with that hash.
fn prevouts_of(tx: &Transaction, parents: &[String]) -> Result<Vec<TxOut>, Refusal> {
    let mut outputs_of: HashMap<Txid, Transaction> = HashMap::new();
    for parent in parents {
        let parent = parse(parent).map_err(|_| Refusal::ParentMismatch)?;
        outputs_of.insert(parent.compute_txid(), parent);
    }
    tx.input
        .iter()
        .map(|input| {
            let point = input.previous_output;
            outputs_of.get(&point.txid).and_then(|parent| parent.output.get(point.vout as usize)).cloned().ok_or(Refusal::ParentMismatch)
        })
        .collect()
}

fn read_with(own: &Own, source: &str, testnet: bool, tx: Transaction, prevouts: Vec<TxOut>, envelope: Option<&Envelope>) -> Result<Read, Refusal> {
    let source_script = own.script_of(source, testnet).ok_or(Refusal::NotYourAddress)?;
    if !unsigned(&tx) || prevouts.len() != tx.input.len() {
        return Err(Refusal::NotATransaction);
    }
    let spends = prevouts.iter().map(|prevout| own.spend_of(&prevout.script_pubkey).ok_or(Refusal::InputNotYours)).collect::<Result<Vec<_>, _>>()?;

    // The outputs: data, change to the source address, and payments.
    let arc4_key = {
        let mut txid = tx.input[0].previous_output.txid.to_byte_array();
        txid.reverse();
        txid
    };
    let mut data: Vec<u8> = Vec::new();
    let (mut op_returns, mut multisigs) = (0, 0);
    let (mut payments, mut change, mut data_outputs) = (Vec::new(), 0u64, 0u64);
    let mut envelope_output = None;
    for (index, output) in tx.output.iter().enumerate() {
        let script = output.script_pubkey.as_bytes();
        let sats = output.value.to_sat();
        if let Some(push) = op_return_push(script) {
            let plain = counterparty::arc4(&arc4_key, push.ok_or(Refusal::UnknownData)?);
            let chunk = plain.strip_prefix(counterparty::PREFIX).ok_or(Refusal::UnknownData)?;
            if sats != 0 {
                return Err(Refusal::UnknownData);
            }
            op_returns += 1;
            data.extend_from_slice(chunk);
        } else if let Some((first, second, third)) = data_multisig(script) {
            // Only the source key can take the bitcoin back out of a data output.
            if third != own.public.as_slice() {
                return Err(Refusal::UnknownOutput);
            }
            data.extend_from_slice(&multisig_chunk(first, second, &arc4_key).ok_or(Refusal::UnknownOutput)?);
            multisigs += 1;
            data_outputs = data_outputs.checked_add(sats).ok_or(Refusal::NotATransaction)?;
        } else if output.script_pubkey == source_script {
            change = change.checked_add(sats).ok_or(Refusal::NotATransaction)?;
        } else if index == 0 && envelope.is_some() {
            envelope_output = Some(output.clone());
        } else {
            let address = address_of(&output.script_pubkey, testnet).ok_or(Refusal::UnknownOutput)?;
            payments.push(Payment { address, sats });
        }
    }
    if op_returns > 1 || (op_returns == 1 && multisigs > 0) {
        return Err(Refusal::UnknownData);
    }

    let total_in = prevouts.iter().try_fold(0u64, |sum, p| sum.checked_add(p.value.to_sat())).ok_or(Refusal::NotATransaction)?;
    let total_out = tx.output.iter().try_fold(0u64, |sum, o| sum.checked_add(o.value.to_sat())).ok_or(Refusal::NotATransaction)?;
    let mut fee = total_in.checked_sub(total_out).ok_or(Refusal::NotATransaction)?;
    let mut weight = tx.weight().to_wu() + weight_of_signatures(&spends, own.public.len());

    // A Taproot envelope: the message is in the script the commit pays to, and
    // the reveal spends that one output.
    let mut reveal = None;
    if let Some(envelope) = envelope {
        let commit_output = envelope_output.ok_or(Refusal::EnvelopeMismatch)?;
        if !data.is_empty() || spends.iter().any(|s| *s == Spend::Legacy) {
            return Err(Refusal::EnvelopeMismatch);
        }
        let script = hex::decode(&envelope.script).map_err(|_| Refusal::EnvelopeMismatch)?;
        let (carried, named) = envelope_parts(&script).ok_or(Refusal::UnknownData)?;
        let by_output_key = if Some(named) == own.plain_x {
            false
        } else if Some(named) == own.output_x {
            true
        } else {
            return Err(Refusal::EnvelopeMismatch);
        };
        let (commit_x, _) = commit_key(&named, &script).ok_or(Refusal::EnvelopeMismatch)?;
        if commit_output.script_pubkey != p2tr_script(&commit_x) {
            return Err(Refusal::EnvelopeMismatch);
        }
        let reveal_tx = parse(&envelope.reveal).map_err(|_| Refusal::EnvelopeMismatch)?;
        let spends_commit = reveal_tx.input.len() == 1 && reveal_tx.input[0].previous_output == OutPoint { txid: tx.compute_txid(), vout: 0 };
        if !unsigned(&reveal_tx) || !spends_commit {
            return Err(Refusal::EnvelopeMismatch);
        }
        // The reveal: the plain marker, then nothing but change.
        let marker = reveal_tx.output[0].value.to_sat() == 0 && op_return_push(reveal_tx.output[0].script_pubkey.as_bytes()) == Some(Some(counterparty::PREFIX));
        if !marker {
            return Err(Refusal::EnvelopeMismatch);
        }
        let mut back = 0u64;
        for output in &reveal_tx.output[1..] {
            if output.script_pubkey != source_script {
                return Err(Refusal::EnvelopeMismatch);
            }
            back = back.checked_add(output.value.to_sat()).ok_or(Refusal::NotATransaction)?;
        }
        let reveal_fee = commit_output.value.to_sat().checked_sub(back).ok_or(Refusal::NotATransaction)?;
        fee = fee.checked_add(reveal_fee).ok_or(Refusal::NotATransaction)?;
        change = change.checked_add(back).ok_or(Refusal::NotATransaction)?;
        // The reveal's witness: a signature, the script and a 33-byte control block.
        weight += reveal_tx.weight().to_wu() + 2 + 1 + 65 + 3 + script.len() as u64 + 34;
        data = carried;
        reveal = Some(Reveal { tx: reveal_tx, script: ScriptBuf::from_bytes(script), by_output_key, commit_output });
    }

    let message = if data.is_empty() { None } else { Some(counterparty::decode(&data, testnet).map_err(|_| Refusal::UnknownData)?) };
    // A send whose recipient is the output before the data needs that output.
    if matches!(message, Some(Message::ClassicSend { .. })) && payments.is_empty() {
        return Err(Refusal::UnknownData);
    }
    // The recipient of a send must be an address the wallet can show.
    if let Some(Message::Send { to, .. }) = &message {
        packed_address(to, testnet).ok_or(Refusal::UnknownData)?;
    }
    if fee > MAX_FEE || fee > MAX_FEE_RATE.saturating_mul(weight.div_ceil(4)) {
        return Err(Refusal::FeeTooHigh);
    }
    Ok(Read { tx, prevouts, spends, reveal, source: source.to_string(), testnet,
        #[cfg(test)]
        data,
        message, payments, change, data_outputs, fee })
}

impl Read {
    /// Bitcoin that leaves the wallet: the payments and the fee.
    pub fn bitcoin_out(&self) -> u64 {
        self.payments.iter().map(|p| p.sats).sum::<u64>().saturating_add(self.fee)
    }

    pub fn is_envelope(&self) -> bool {
        self.reveal.is_some()
    }
}

/// A signed transaction, and the signed reveal when it was an envelope's commit.
pub struct Signed {
    pub transaction: String,
    pub reveal: Option<String>,
}

fn push(bytes: Vec<u8>) -> Result<PushBytesBuf, Refusal> {
    PushBytesBuf::try_from(bytes).map_err(|_| Refusal::Signing)
}

/// Sign what was read. `aux` gives 32 fresh random bytes for each BIP340
/// signature.
pub fn sign(read: &Read, key: &sign::Key, mut aux: impl FnMut() -> Option<[u8; 32]>) -> Result<Signed, Refusal> {
    let own = Own::of(key).ok_or(Refusal::Signing)?;
    let mut tx = read.tx.clone();
    let mut filled = Vec::with_capacity(tx.input.len());
    {
        let mut cache = SighashCache::new(&read.tx);
        for (index, spend) in read.spends.iter().enumerate() {
            let prevout = &read.prevouts[index];
            match spend {
                Spend::Legacy | Spend::Segwit => {
                    let digest: [u8; 32] = if *spend == Spend::Legacy {
                        cache.legacy_signature_hash(index, &prevout.script_pubkey, EcdsaSighashType::All.to_u32()).map_err(|_| Refusal::Signing)?.to_byte_array()
                    } else {
                        cache.p2wpkh_signature_hash(index, &prevout.script_pubkey, prevout.value, EcdsaSighashType::All).map_err(|_| Refusal::Signing)?.to_byte_array()
                    };
                    let compact = sign::ecdsa(&key.secret, &digest).ok_or(Refusal::Signing)?;
                    let mut der = bitcoin::secp256k1::ecdsa::Signature::from_compact(&compact).map_err(|_| Refusal::Signing)?.serialize_der().to_vec();
                    der.push(EcdsaSighashType::All.to_u32() as u8);
                    filled.push((Some(der), None));
                }
                Spend::Taproot => {
                    let digest = cache.taproot_key_spend_signature_hash(index, &Prevouts::All(&read.prevouts), TapSighashType::Default).map_err(|_| Refusal::Signing)?.to_byte_array();
                    let secret = sign::taproot_key(&key.secret, None).ok_or(Refusal::Signing)?;
                    let signature = sign::schnorr(&secret, &digest, &aux().ok_or(Refusal::Signing)?).ok_or(Refusal::Signing)?;
                    filled.push((None, Some(signature)));
                }
            }
        }
    }
    for (index, (ecdsa, schnorr)) in filled.into_iter().enumerate() {
        match (read.spends[index], ecdsa, schnorr) {
            (Spend::Legacy, Some(der), _) => {
                tx.input[index].script_sig = bitcoin::script::Builder::new().push_slice(push(der)?).push_slice(push(own.public.clone())?).into_script();
            }
            (Spend::Segwit, Some(der), _) => tx.input[index].witness = Witness::from_slice(&[der, own.public.clone()]),
            (Spend::Taproot, _, Some(signature)) => tx.input[index].witness = Witness::from_slice(&[signature.to_vec()]),
            _ => return Err(Refusal::Signing),
        }
    }

    let reveal = match &read.reveal {
        None => None,
        Some(reveal) => Some(hex::encode(serialize(&sign_reveal(reveal, key, aux().ok_or(Refusal::Signing)?)?))),
    };
    Ok(Signed { transaction: hex::encode(serialize(&tx)), reveal })
}

/// Sign an envelope's reveal: a script-path spend of the commit output, with
/// the signature, the envelope script and the control block as its witness.
fn sign_reveal(reveal: &Reveal, key: &sign::Key, aux: [u8; 32]) -> Result<Transaction, Refusal> {
    let leaf = TapLeafHash::from_script(&reveal.script, LeafVersion::TapScript);
    let digest = SighashCache::new(&reveal.tx)
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&[reveal.commit_output.clone()]), leaf, TapSighashType::Default)
        .map_err(|_| Refusal::Signing)?
        .to_byte_array();
    let secret = envelope_secret(key, reveal.by_output_key).ok_or(Refusal::Signing)?;
    let signature = sign::schnorr(&secret, &digest, &aux).ok_or(Refusal::Signing)?;
    let internal = x_only(&secret).ok_or(Refusal::Signing)?;
    let (_, odd) = commit_key(&internal, reveal.script.as_bytes()).ok_or(Refusal::Signing)?;
    let control = [&[0xc0 | odd as u8][..], &internal].concat();
    let mut signed = reveal.tx.clone();
    signed.input[0].witness = Witness::from_slice(&[signature.to_vec(), reveal.script.to_bytes(), control]);
    Ok(signed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bitcoin::secp256k1::{self, Secp256k1, XOnlyPublicKey};
    use bitcoin::{absolute::LockTime, transaction::Version, Amount, Sequence, TxIn};
    use serde_json::Value;
    use std::str::FromStr;

    pub(crate) fn compose_vectors() -> Value {
        serde_json::from_str(include_str!("../tests/data/compose-vectors.json")).unwrap()
    }

    fn sign_cases() -> Value {
        serde_json::from_str(include_str!("../../test/vectors/sign-transactions.json")).unwrap()
    }

    fn test_keys() -> Value {
        serde_json::from_str(include_str!("../tests/data/sign-vectors.json")).unwrap()
    }

    /// A number the vectors give as a number or as text.
    fn num(v: &Value) -> u64 {
        v.as_u64().or_else(|| v.as_str()?.parse().ok()).unwrap_or_else(|| panic!("no number in {v}"))
    }

    fn text<'a>(v: &'a Value, field: &str) -> &'a str {
        v[field].as_str().unwrap_or_else(|| panic!("no {field}"))
    }

    pub(crate) fn key_of(case: &Value) -> sign::Key {
        let k = &test_keys()["keys"][num(&case["key"]) as usize];
        sign::key_of_wif(text(k, if text(case, "network") == "testnet" { "wif_testnet" } else { "wif_mainnet" })).unwrap()
    }

    fn script(hex_text: &str) -> ScriptBuf {
        ScriptBuf::from_bytes(hex::decode(hex_text).unwrap())
    }

    /// What is public about the source of a composed transaction: its script,
    /// and the keys the API put in the data outputs and the envelope.
    fn own_of(case: &Value, tx: &Transaction) -> Own {
        let result = &case["result"];
        let lock = script(result["lock_scripts"][0].as_str().unwrap());
        let third = tx.output.iter().find_map(|o| data_multisig(o.script_pubkey.as_bytes()).map(|(_, _, third)| third.to_vec()));
        let named: Option<[u8; 32]> = result["reveal_pubkey"].as_str().map(|k| hex::decode(k).unwrap().try_into().unwrap());
        let mut own = Own { public: third.unwrap_or(vec![2; 33]), p2pkh: ScriptBuf::new(), p2wpkh: None, p2tr: None, plain_x: named, output_x: None };
        match text(case, "source_kind") {
            "p2pkh" => own.p2pkh = lock,
            "p2wpkh" => own.p2wpkh = Some(lock),
            _ => {
                own.output_x = lock.as_bytes()[2..].try_into().ok();
                own.p2tr = Some(lock);
            }
        }
        own
    }

    pub(crate) fn read_composed(case: &Value) -> Result<Read, Refusal> {
        read_composed_as(case, |_| ())
    }

    /// A composed transaction read for a key whose public data `change` has altered.
    fn read_composed_as(case: &Value, change: impl FnOnce(&mut Own)) -> Result<Read, Refusal> {
        let result = &case["result"];
        let tx = parse(text(result, "rawtransaction")).unwrap();
        let mut own = own_of(case, &tx);
        change(&mut own);
        let prevouts = (0..tx.input.len())
            .map(|i| TxOut { value: Amount::from_sat(result["inputs_values"][i].as_u64().unwrap()), script_pubkey: script(result["lock_scripts"][i].as_str().unwrap()) })
            .collect();
        let envelope = result["envelope_script"].as_str().map(|s| Envelope { script: s.to_string(), reveal: text(result, "reveal_rawtransaction").to_string() });
        read_with(&own, text(case, "source"), false, tx, prevouts, envelope.as_ref())
    }

    #[test]
    fn transactions_composed_by_the_counterparty_api_read_as_the_api_says() {
        let v = compose_vectors();
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 41);
        let mut named = std::collections::BTreeSet::new();
        for case in cases {
            let id = text(case, "id");
            let (result, request) = (&case["result"], &case["request"]);
            let read = read_composed(case).unwrap_or_else(|refusal| panic!("{id}: {refusal:?}"));
            // The message bytes are the ones the API says it wrote.
            let said = hex::decode(result["data"].as_str().unwrap_or("")).unwrap();
            assert_eq!(read.data, said.strip_prefix(counterparty::PREFIX).unwrap_or(&said), "{id}: data");
            if !read.is_envelope() {
                assert_eq!(read.fee, result["btc_fee"].as_u64().unwrap(), "{id}: fee");
                // Every satoshi is a payment, in a data output, or back at the
                // source. An attach makes a second output to the source, for
                // the asset to sit on; the API counts it as sent, and here it
                // is the source's own money like the change.
                let (change, out) = (result["btc_change"].as_u64().unwrap(), result["btc_out"].as_u64().unwrap());
                let paid: u64 = read.payments.iter().map(|p| p.sats).sum();
                assert_eq!(read.change + paid + read.data_outputs, change + out, "{id}: outputs");
                assert_eq!(read.change, if text(case, "endpoint") == "attach" { change + out } else { change }, "{id}: change");
            }
            match (text(case, "endpoint"), request["asset"].as_str()) {
                ("send", Some("BTC")) => {
                    assert_eq!(read.message, None, "{id}");
                    assert_eq!(read.payments, vec![Payment { address: text(request, "destination").to_string(), sats: num(&request["quantity"]) }], "{id}");
                }
                ("send", Some(asset)) => {
                    let Some(Message::Send { asset: read_asset, quantity, to, memo }) = &read.message else { panic!("{id}: {:?}", read.message) };
                    assert_eq!(read_asset, asset, "{id}");
                    assert_eq!(*quantity, num(&request["quantity"]), "{id}");
                    assert_eq!(packed_address(to, false).as_deref(), request["destination"].as_str(), "{id}");
                    let expected = match (request["memo"].as_str(), request["memo_is_hex"].as_bool() == Some(true) || request["memo_is_hex"].as_str() == Some("True")) {
                        (Some(m), true) => hex::decode(m).unwrap(),
                        (Some(m), _) => m.as_bytes().to_vec(),
                        _ => Vec::new(),
                    };
                    assert_eq!(*memo, expected, "{id}: memo");
                    assert!(read.payments.is_empty(), "{id}: the recipient of a send is in the message only");
                }
                ("btcpay", _) => {
                    let Some(Message::Btcpay { tx0, tx1 }) = &read.message else { panic!("{id}: {:?}", read.message) };
                    assert_eq!(format!("{}_{}", hex::encode(tx0), hex::encode(tx1)), text(request, "order_match_id"));
                    assert_eq!(read.payments.len(), 1);
                    assert_eq!(read.payments[0].sats, result["btc_out"].as_u64().unwrap());
                    assert_eq!(read.bitcoin_out(), read.payments[0].sats + read.fee);
                }
                (endpoint, _) => {
                    let Some(Message::Other { name }) = &read.message else { panic!("{id}: {:?}", read.message) };
                    let expected = match endpoint {
                        "mpma" => "Send to several addresses",
                        "order" => "Order (DEX)",
                        "cancel" => "Cancel",
                        "issuance" => "Issuance",
                        "broadcast" => "Broadcast",
                        "destroy" => "Destroy",
                        "sweep" => "Sweep",
                        "dispenser" => "Dispenser",
                        "dispense" => "Dispense",
                        "fairminter" => "Fairminter",
                        "fairmint" => "Fairmint",
                        "attach" => "Attach to a UTXO",
                        "bet" => "Bet",
                        other => panic!("no name expected for {other}"),
                    };
                    assert_eq!(*name, expected, "{id}");
                    named.insert(expected);
                }
            }
        }
        assert_eq!(named.len(), 13);
    }

    #[test]
    fn each_data_encoding_of_the_api_is_read() {
        let v = compose_vectors();
        let by_id = |id: &str| v["cases"].as_array().unwrap().iter().find(|c| text(c, "id") == id).unwrap_or_else(|| panic!("no case {id}")).clone();
        // Bare multisig outputs: the bitcoin in them is counted apart from payments.
        let multisig = read_composed(&by_id("broadcast-long-multisig")).unwrap();
        assert!(multisig.data_outputs >= 1000 && multisig.data_outputs % 1000 == 0);
        assert!(multisig.payments.is_empty());
        // A Taproot envelope from each kind of source that can make one.
        for id in ["broadcast-taproot-envelope-p2wpkh", "broadcast-taproot-envelope-p2tr", "issuance-taproot-envelope"] {
            let envelope = read_composed(&by_id(id)).unwrap();
            assert!(envelope.is_envelope(), "{id}");
            assert!(envelope.payments.is_empty(), "{id}: the commit output is not a payment");
        }
        // The same commit with one byte of the envelope script changed pays to no envelope.
        let mut changed = by_id("broadcast-taproot-envelope-p2wpkh");
        let script_hex = text(&changed["result"], "envelope_script").to_string();
        let flipped = format!("{}{}", &script_hex[..10], if &script_hex[10..11] == "0" { "1" } else { "0" }) + &script_hex[11..];
        changed["result"]["envelope_script"] = Value::String(flipped);
        assert_eq!(read_composed(&changed).err(), Some(Refusal::EnvelopeMismatch));
        // An envelope given for a transaction that is not a commit.
        let mut not_commit = by_id("broadcast-short");
        not_commit["result"]["envelope_script"] = Value::String(script_hex);
        not_commit["result"]["reveal_rawtransaction"] = by_id("broadcast-taproot-envelope-p2wpkh")["result"]["reveal_rawtransaction"].clone();
        assert_eq!(read_composed(&not_commit).err(), Some(Refusal::EnvelopeMismatch));
    }

    fn blank_schnorr(tx: &mut Transaction) {
        for input in &mut tx.input {
            let items: Vec<Vec<u8>> = input.witness.iter().map(|item| if item.len() == 64 { vec![0; 64] } else { item.to_vec() }).collect();
            input.witness = Witness::from_slice(&items);
        }
    }

    fn parents_of(case: &Value) -> Vec<String> {
        case["parents"].as_object().unwrap().values().map(|p| p.as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn signs_to_the_bytes_the_2_2_1_release_signs() {
        let v = sign_cases();
        let secp = Secp256k1::verification_only();
        let (mut ecdsa, mut taproot) = (0, 0);
        for case in v["cases"].as_array().unwrap().iter().filter(|c| text(c, "kind") != "p2sh") {
            let name = format!("{} ({} {})", text(case, "name"), text(case, "role"), text(case, "network"));
            let key = key_of(case);
            let testnet = text(case, "network") == "testnet";
            let expected = text(case, "signed");
            // 2.2.1 rebuilds some transactions before it signs them (version 1
            // for its oldest path, default sequence numbers for another), so
            // what it signed is its signed transaction with the signatures
            // taken out: the same inputs and outputs as the unsigned one.
            let mut stripped = parse_any(expected);
            for input in &mut stripped.input {
                input.script_sig = ScriptBuf::new();
                input.witness = Witness::new();
            }
            let given = parse_any(text(case, "unsigned"));
            assert_eq!(stripped.output, given.output, "{name}");
            assert_eq!(stripped.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(), given.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(), "{name}");
            // The vectors carry 42 filler bytes where a Counterparty message
            // would be, which the wallet refuses to sign. The signatures do
            // not depend on what the message says, so they are checked on the
            // transaction as it is, past the reading.
            let unsigned = hex::encode(serialize(&stripped));
            let filler = stripped.output.iter().any(|o| o.script_pubkey.is_op_return());
            let as_read = read(&key, text(case, "source"), testnet, &unsigned, &parents_of(case), None);
            assert_eq!(as_read.as_ref().err(), filler.then_some(&Refusal::UnknownData), "{name}");
            let own = Own::of(&key).unwrap();
            let prevouts = prevouts_of(&stripped, &parents_of(case)).unwrap();
            let spends = prevouts.iter().map(|p| own.spend_of(&p.script_pubkey).unwrap_or_else(|| panic!("{name}: an input of another key"))).collect();
            let read = as_read.unwrap_or(Read {
                tx: stripped,
                prevouts,
                spends,
                reveal: None,
                source: text(case, "source").to_string(),
                testnet,
                data: Vec::new(),
                message: None,
                payments: Vec::new(),
                change: 0,
                data_outputs: 0,
                fee: 0,
            });
            let signed = sign(&read, &key, || Some([7; 32])).unwrap_or_else(|r| panic!("{name}: {r:?}"));
            if text(case, "kind") == "ecdsa" {
                assert_eq!(signed.transaction, expected, "{name}");
                ecdsa += 1;
                continue;
            }
            // Taproot signatures use fresh randomness: everything else is the
            // same, and each signature verifies under the output key.
            let (mut ours, mut theirs) = (parse(&signed.transaction).unwrap(), parse(expected).unwrap());
            let made = ours.clone();
            blank_schnorr(&mut ours);
            blank_schnorr(&mut theirs);
            assert_eq!(serialize(&ours), serialize(&theirs), "{name}");
            let mut cache = SighashCache::new(&made);
            for (index, spend) in read.spends.iter().enumerate().filter(|(_, s)| **s == Spend::Taproot) {
                let digest = cache.taproot_key_spend_signature_hash(index, &Prevouts::All(&read.prevouts), TapSighashType::Default).unwrap().to_byte_array();
                let signature = secp256k1::schnorr::Signature::from_slice(&made.input[index].witness.to_vec()[0]).unwrap();
                let output_key = XOnlyPublicKey::from_slice(&read.prevouts[index].script_pubkey.as_bytes()[2..]).unwrap();
                assert!(secp.verify_schnorr(&signature, &secp256k1::Message::from_digest(digest), &output_key).is_ok(), "{name}: input {index} of {spend:?}");
            }
            taproot += 1;
        }
        assert_eq!((ecdsa, taproot), (13, 6));
    }

    #[test]
    fn the_reveal_of_an_envelope_is_signed_as_the_2_2_1_release_signs_it() {
        let v = sign_cases();
        let secp = Secp256k1::verification_only();
        let envelopes = v["envelopes"].as_array().unwrap();
        assert_eq!(envelopes.len(), 5);
        for case in envelopes {
            let name = format!("{} ({} {})", text(case, "name"), text(case, "role"), text(case, "network"));
            let (key, env) = (key_of(case), &case["env"]);
            let expected = parse(case["signed"]["hex"].as_str().or(case["signed"].as_str()).unwrap()).unwrap();
            let by_output_key = text(case, "kind") == "taproot";
            let commit_output = TxOut { value: Amount::from_sat(env["value"].as_u64().unwrap()), script_pubkey: script(text(env, "lockScript")) };
            let script = script(text(env, "envelopeScript"));
            // The commit output is the envelope under the key 2.2.1 was told to reveal with.
            let named: [u8; 32] = hex::decode(text(env, "revealPubkey")).unwrap().try_into().unwrap();
            assert_eq!(x_only(&envelope_secret(&key, by_output_key).unwrap()), Some(named), "{name}");
            assert_eq!(p2tr_script(&commit_key(&named, script.as_bytes()).unwrap().0), commit_output.script_pubkey, "{name}");
            let mut tx = parse(text(env, "revealHex")).unwrap();
            tx.input[0].previous_output = expected.input[0].previous_output;
            let reveal = Reveal { tx, script, by_output_key, commit_output: commit_output.clone() };
            let made = sign_reveal(&reveal, &key, [7; 32]).unwrap();
            let (mut ours, mut theirs) = (made.clone(), expected);
            blank_schnorr(&mut ours);
            blank_schnorr(&mut theirs);
            assert_eq!(serialize(&ours), serialize(&theirs), "{name}");
            assert_eq!(hex::encode(&made.input[0].witness.to_vec()[2]), text(env, "controlBlock"), "{name}");
            let leaf = TapLeafHash::from_script(&reveal.script, LeafVersion::TapScript);
            let digest = SighashCache::new(&made).taproot_script_spend_signature_hash(0, &Prevouts::All(&[commit_output]), leaf, TapSighashType::Default).unwrap().to_byte_array();
            let signature = secp256k1::schnorr::Signature::from_slice(&made.input[0].witness.to_vec()[0]).unwrap();
            assert!(secp.verify_schnorr(&signature, &secp256k1::Message::from_digest(digest), &XOnlyPublicKey::from_slice(&named).unwrap()).is_ok(), "{name}");
        }
    }

    /// A transaction that spends one output of 1,000,000 satoshis at the
    /// Segwit address of `key`, with the outputs given, and its parent.
    pub(crate) fn spending(key: &sign::Key, outputs: Vec<TxOut>) -> (String, Vec<String>) {
        let own = Own::of(key).unwrap();
        spending_from(own.p2wpkh.unwrap(), outputs)
    }

    fn spending_from(from: ScriptBuf, outputs: Vec<TxOut>) -> (String, Vec<String>) {
        spending_sats(from, 1_000_000, outputs)
    }

    /// A transaction with `outputs` that spends one output of `sats` paid to `from`, and that parent.
    fn spending_sats(from: ScriptBuf, sats: u64, outputs: Vec<TxOut>) -> (String, Vec<String>) {
        let input = |previous_output| TxIn { previous_output, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new() };
        let parent = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input(OutPoint::null())], output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: from }] };
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input(OutPoint { txid: parent.compute_txid(), vout: 0 })], output: outputs };
        (hex::encode(serialize(&tx)), vec![hex::encode(serialize(&parent))])
    }

    pub(crate) fn out(sats: u64, script_hex: &str) -> TxOut {
        TxOut { value: Amount::from_sat(sats), script_pubkey: script(script_hex) }
    }

    /// An OP_RETURN output with `message` hidden the way Counterparty hides it
    /// for a transaction made by `spending`.
    pub(crate) fn data_output(key: &sign::Key, message: &[u8]) -> TxOut {
        let (unsigned, _) = spending(key, vec![]);
        let mut txid = parse_any(&unsigned).input[0].previous_output.txid.to_byte_array();
        txid.reverse();
        let hidden = counterparty::arc4(&txid, &[counterparty::PREFIX, message].concat());
        let mut script = vec![0x6a];
        if hidden.len() > 75 {
            script.push(0x4c);
        }
        script.push(hidden.len() as u8);
        script.extend_from_slice(&hidden);
        TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(script) }
    }

    fn parse_any(hex_text: &str) -> Transaction {
        deserialize(&hex::decode(hex_text).unwrap()).unwrap()
    }

    /// The commit, its parents and the envelope of a Taproot envelope that
    /// carries `message` (75 bytes at most) for the Segwit address of `key`.
    pub(crate) fn enveloped(key: &sign::Key, message: &[u8]) -> (String, Vec<String>, Envelope) {
        let (_, own_script) = own_segwit(key);
        let plain = x_only(&key.secret).unwrap();
        let envelope_script = [&[0x00, 0x63, message.len() as u8][..], message, &[0x68, 0x20], &plain, &[0xac]].concat();
        let (commit_x, _) = commit_key(&plain, &envelope_script).unwrap();
        let (commit, parents) = spending(key, vec![TxOut { value: Amount::from_sat(2_000), script_pubkey: p2tr_script(&commit_x) }, out(997_000, &own_script)]);
        let input = TxIn { previous_output: OutPoint { txid: parse_any(&commit).compute_txid(), vout: 0 }, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new() };
        let reveal = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output: vec![out(0, "6a08434e545250525459"), out(546, &own_script)] };
        (commit, parents, Envelope { script: hex::encode(&envelope_script), reveal: hex::encode(serialize(&reveal)) })
    }

    pub(crate) const STRANGER: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";

    pub(crate) fn own_segwit(key: &sign::Key) -> (String, String) {
        let own = Own::of(key).unwrap();
        let script = own.p2wpkh.unwrap();
        (address_of(&script, false).unwrap(), hex::encode(script.as_bytes()))
    }

    fn refusal(key: &sign::Key, source: &str, outputs: Vec<TxOut>) -> Option<Refusal> {
        let (unsigned, parents) = spending(key, outputs);
        read(key, source, false, &unsigned, &parents, None).err()
    }

    #[test]
    fn a_transaction_with_a_part_that_cannot_be_explained_is_refused() {
        let key = key_of(&serde_json::json!({ "key": "0", "network": "mainnet" }));
        let (source, own_script) = own_segwit(&key);
        let change = || out(900_000, &own_script);
        let btcpay = [&[11u8][..], &[0xaa; 32], &[0xbb; 32]].concat();

        // A BTCpay reads; what leaves the wallet is the payment and the fee.
        let (unsigned, parents) = spending(&key, vec![out(50_000, STRANGER), data_output(&key, &btcpay), change()]);
        let paid = read(&key, &source, false, &unsigned, &parents, None).unwrap();
        assert_eq!(paid.message, Some(Message::Btcpay { tx0: [0xaa; 32], tx1: [0xbb; 32] }));
        assert_eq!((paid.fee, paid.change, paid.bitcoin_out()), (50_000, 900_000, 100_000));

        // Data of a type that is not in the table, and data that is not Counterparty's.
        assert_eq!(refusal(&key, &source, vec![data_output(&key, &[99, 1, 2, 3]), change()]), Some(Refusal::UnknownData));
        assert_eq!(refusal(&key, &source, vec![out(0, "6a0b68656c6c6f20776f726c64"), change()]), Some(Refusal::UnknownData));
        assert_eq!(refusal(&key, &source, vec![out(0, "6a"), change()]), Some(Refusal::UnknownData));
        // Two data outputs, and a data output that holds bitcoin.
        assert_eq!(refusal(&key, &source, vec![data_output(&key, &btcpay), data_output(&key, &btcpay), change()]), Some(Refusal::UnknownData));
        let mut funded = data_output(&key, &btcpay);
        funded.value = Amount::from_sat(1_000);
        assert_eq!(refusal(&key, &source, vec![funded, change()]), Some(Refusal::UnknownData));
        // A BTCpay cut short.
        assert_eq!(refusal(&key, &source, vec![data_output(&key, &btcpay[..60]), change()]), Some(Refusal::UnknownData));
        // An output that pays to no address: a bare key, and a script anyone can spend.
        assert_eq!(refusal(&key, &source, vec![out(50_000, "51"), change()]), Some(Refusal::UnknownOutput));
        assert_eq!(refusal(&key, &source, vec![out(50_000, &format!("21{}ac", "02".repeat(33))), change()]), Some(Refusal::UnknownOutput));
        // A data output in the multisig shape whose third key is someone else's.
        let multisig = format!("5121{}21{}21{}53ae", "02".repeat(33), "03".repeat(33), "02".repeat(33));
        assert_eq!(refusal(&key, &source, vec![out(1_000, &multisig), change()]), Some(Refusal::UnknownOutput));
        // A fee over 1,000 satoshis per virtual byte, and outputs that add up to more than the input.
        assert_eq!(refusal(&key, &source, vec![out(50_000, STRANGER)]), Some(Refusal::FeeTooHigh));
        // A large transaction at a lower rate: a fee of exactly 0.01 BTC is read, one satoshi more is refused.
        let large = |fee: u64| {
            let mut outputs = vec![out(546, STRANGER); 40];
            outputs.push(out(3_000_000 - 40 * 546 - fee, &own_script));
            let (unsigned, parents) = spending_sats(Own::of(&key).unwrap().p2wpkh.unwrap(), 3_000_000, outputs);
            read(&key, &source, false, &unsigned, &parents, None).map(|read| read.fee)
        };
        assert_eq!(large(1_000_000), Ok(1_000_000));
        assert_eq!(large(1_000_001).err(), Some(Refusal::FeeTooHigh));
        assert_eq!(refusal(&key, &source, vec![out(1_000_001, STRANGER)]), Some(Refusal::NotATransaction));
        // A source address that is not this key's.
        assert_eq!(refusal(&key, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", vec![change()]), Some(Refusal::NotYourAddress));
    }

    #[test]
    fn inputs_are_explained_or_the_transaction_is_refused() {
        let key = key_of(&serde_json::json!({ "key": "0", "network": "mainnet" }));
        let other = key_of(&serde_json::json!({ "key": "1", "network": "mainnet" }));
        let (source, own_script) = own_segwit(&key);
        let outputs = || vec![out(50_000, STRANGER), out(949_000, &own_script)];

        // An input that spends another key's output.
        let (unsigned, parents) = spending(&other, outputs());
        assert_eq!(read(&key, &source, false, &unsigned, &parents, None).err(), Some(Refusal::InputNotYours));
        // No parent, and a parent that is not the one the input names.
        let (unsigned, parents) = spending(&key, outputs());
        assert_eq!(read(&key, &source, false, &unsigned, &[], None).err(), Some(Refusal::ParentMismatch));
        let (_, wrong_parent) = spending_from(script(STRANGER), outputs());
        assert_eq!(read(&key, &source, false, &unsigned, &wrong_parent, None).err(), Some(Refusal::ParentMismatch));
        assert_eq!(read(&key, &source, false, &unsigned, &["zz".to_string()], None).err(), Some(Refusal::ParentMismatch));
        assert_eq!(read(&key, &source, false, &unsigned, &parents, None).unwrap().fee, 1_000);
        // A legacy input of the same key is read from its parent as well, and
        // only the source address counts as change.
        let own = Own::of(&key).unwrap();
        let legacy = address_of(&own.p2pkh, false).unwrap();
        let (legacy_unsigned, legacy_parents) = spending_from(own.p2pkh.clone(), vec![out(50_000, STRANGER), TxOut { value: Amount::from_sat(949_000), script_pubkey: own.p2pkh.clone() }]);
        let legacy_read = read(&key, &legacy, false, &legacy_unsigned, &legacy_parents, None).unwrap();
        assert_eq!((legacy_read.change, legacy_read.payments.len()), (949_000, 1));
        let (mixed_unsigned, mixed_parents) = spending_from(own.p2pkh.clone(), outputs());
        let mixed = read(&key, &legacy, false, &mixed_unsigned, &mixed_parents, None).unwrap();
        assert_eq!((mixed.change, mixed.payments.len()), (0, 2), "an output to another address of the same key is shown as a payment");
        // A transaction that is already signed, bytes after the end, and no transaction.
        let signed = sign(&read(&key, &source, false, &unsigned, &parents, None).unwrap(), &key, || Some([7; 32])).unwrap().transaction;
        assert_eq!(read(&key, &source, false, &signed, &parents, None).err(), Some(Refusal::NotATransaction));
        assert_eq!(read(&key, &source, false, &format!("{unsigned}00"), &parents, None).err(), Some(Refusal::NotATransaction));
        assert_eq!(read(&key, &source, false, "zz", &parents, None).err(), Some(Refusal::NotATransaction));
    }

    #[test]
    fn data_that_does_not_fit_one_message_of_this_key_is_refused() {
        let key = key_of(&serde_json::json!({ "key": "0", "network": "mainnet" }));
        let (source, own_script) = own_segwit(&key);
        let change = || out(990_000, &own_script);
        let refusal = |outputs: Vec<TxOut>| {
            let (unsigned, parents) = spending(&key, outputs);
            read(&key, &source, false, &unsigned, &parents, None).err()
        };
        // One OP_RETURN reads; the same bytes split over two do not.
        assert_eq!(refusal(vec![data_output(&key, &[30, 1, 2, 3, 4]), change()]), None);
        assert_eq!(refusal(vec![data_output(&key, &[30, 1, 2]), data_output(&key, &[3, 4]), change()]), Some(Refusal::UnknownData));
        // A classic send names its recipient by an output: with none it is refused.
        let classic = [&[0u8, 0, 0, 0][..], &1u64.to_be_bytes(), &5u64.to_be_bytes()].concat();
        assert_eq!(refusal(vec![out(600, STRANGER), data_output(&key, &classic), change()]), None);
        assert_eq!(refusal(vec![data_output(&key, &classic), change()]), Some(Refusal::UnknownData));
        // Multisig data outputs whose third key is not the signing key's: this key could not take the bitcoin back.
        let v = compose_vectors();
        let case = v["cases"].as_array().unwrap().iter().find(|c| text(c, "id") == "broadcast-long-multisig").unwrap();
        assert!(read_composed_as(case, |_| ()).is_ok());
        assert_eq!(read_composed_as(case, |own| own.public = vec![3; 33]).err(), Some(Refusal::UnknownOutput));
    }

    #[test]
    fn a_payment_to_a_witness_version_the_wallet_does_not_hold_is_read_and_shown() {
        // BIP 360 proposes witness version 2 outputs; any version from 2 to 16 is shown by its address.
        let key = key_of(&serde_json::json!({ "key": "0", "network": "mainnet" }));
        let (source, own_script) = own_segwit(&key);
        for (version, opcode, prefix) in [(2u8, "52", "bc1z"), (16, "60", "bc1s")] {
            let payee = format!("{opcode}20{}", "11".repeat(32));
            let (unsigned, parents) = spending(&key, vec![out(50_000, &payee), out(949_000, &own_script)]);
            let read = read(&key, &source, false, &unsigned, &parents, None).unwrap_or_else(|r| panic!("witness version {version}: {r:?}"));
            assert_eq!((read.payments.len(), read.payments[0].sats, read.change), (1, 50_000, 949_000));
            assert!(read.payments[0].address.starts_with(prefix), "{}", read.payments[0].address);
            assert_eq!(script(&payee), Address::from_str(&read.payments[0].address).unwrap().assume_checked().script_pubkey());
        }
        // An input of a kind this key has no address for is refused, whatever the page says about it.
        let (unsigned, parents) = spending_from(script(&format!("5220{}", "11".repeat(32))), vec![out(949_000, &own_script)]);
        assert_eq!(read(&key, &source, false, &unsigned, &parents, None).err(), Some(Refusal::InputNotYours));
    }

    #[test]
    fn an_envelope_is_one_approval_for_a_commit_and_the_reveal_that_spends_it() {
        let key = key_of(&serde_json::json!({ "key": "0", "network": "mainnet" }));
        let (source, own_script) = own_segwit(&key);
        let plain = x_only(&key.secret).unwrap();
        // A broadcast (type 30) in an envelope under the plain key.
        let envelope_script = [&[0x00, 0x63, 0x03, 30, 1, 2, 0x68, 0x20][..], &plain, &[0xac]].concat();
        let (commit_x, _) = commit_key(&plain, &envelope_script).unwrap();
        let commit_out = TxOut { value: Amount::from_sat(2_000), script_pubkey: p2tr_script(&commit_x) };
        let (commit, parents) = spending(&key, vec![commit_out.clone(), out(997_000, &own_script)]);
        let reveal_with = |outputs: Vec<TxOut>| {
            let input = TxIn { previous_output: OutPoint { txid: parse_any(&commit).compute_txid(), vout: 0 }, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new() };
            hex::encode(serialize(&Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output: outputs }))
        };
        let marker = || out(0, "6a08434e545250525459");
        let envelope = |reveal: String| Envelope { script: hex::encode(&envelope_script), reveal };

        // A commit that spends a legacy input: signing it changes its id, and the reveal would spend nothing.
        let own = Own::of(&key).unwrap();
        let legacy = address_of(&own.p2pkh, false).unwrap();
        let (legacy_commit, legacy_parents) = spending_from(own.p2pkh.clone(), vec![commit_out.clone(), TxOut { value: Amount::from_sat(997_000), script_pubkey: own.p2pkh.clone() }]);
        let spends_it = TxIn { previous_output: OutPoint { txid: parse_any(&legacy_commit).compute_txid(), vout: 0 }, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new() };
        let legacy_reveal = hex::encode(serialize(&Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![spends_it], output: vec![marker()] }));
        assert_eq!(read(&key, &legacy, false, &legacy_commit, &legacy_parents, Some(&envelope(legacy_reveal))).err(), Some(Refusal::EnvelopeMismatch));

        let good = envelope(reveal_with(vec![marker(), out(546, &own_script)]));
        let read_ok = read(&key, &source, false, &commit, &parents, Some(&good)).unwrap();
        assert_eq!(read_ok.message, Some(Message::Other { name: "Broadcast" }));
        // The fee is the commit's and the reveal's together; the reveal's change comes back.
        assert_eq!((read_ok.fee, read_ok.change), (1_000 + 2_000 - 546, 997_000 + 546));
        let signed = sign(&read_ok, &key, || Some([7; 32])).unwrap();
        let reveal = parse_any(&signed.reveal.unwrap());
        assert_eq!(reveal.input[0].previous_output.txid, parse_any(&signed.transaction).compute_txid());
        let leaf = TapLeafHash::from_script(bitcoin::Script::from_bytes(&envelope_script), LeafVersion::TapScript);
        let digest = SighashCache::new(&reveal).taproot_script_spend_signature_hash(0, &Prevouts::All(&[commit_out]), leaf, TapSighashType::Default).unwrap().to_byte_array();
        let signature = secp256k1::schnorr::Signature::from_slice(&reveal.input[0].witness.to_vec()[0]).unwrap();
        assert!(Secp256k1::verification_only().verify_schnorr(&signature, &secp256k1::Message::from_digest(digest), &XOnlyPublicKey::from_slice(&plain).unwrap()).is_ok());

        // A reveal that pays a stranger, has no marker, or spends something else.
        for reveal in [reveal_with(vec![marker(), out(546, STRANGER)]), reveal_with(vec![out(546, &own_script)]), reveal_with(vec![out(0, "6a0b68656c6c6f20776f726c64")])] {
            assert_eq!(read(&key, &source, false, &commit, &parents, Some(&envelope(reveal))).err(), Some(Refusal::EnvelopeMismatch));
        }
        let (other_commit, other_parents) = spending(&key, vec![TxOut { value: Amount::from_sat(2_001), script_pubkey: p2tr_script(&commit_x) }, out(996_999, &own_script)]);
        assert_eq!(read(&key, &source, false, &other_commit, &other_parents, Some(&good)).err(), Some(Refusal::EnvelopeMismatch));
        // An envelope under a key that is not this wallet's, and one of an unknown type.
        let foreign_script = [&[0x00, 0x63, 0x03, 30, 1, 2, 0x68, 0x20][..], &[0x79; 32], &[0xac]].concat();
        assert_eq!(read(&key, &source, false, &commit, &parents, Some(&Envelope { script: hex::encode(foreign_script), reveal: good.reveal.clone() })).err(), Some(Refusal::EnvelopeMismatch));
        let unknown_script = [&[0x00, 0x63, 0x03, 99, 1, 2, 0x68, 0x20][..], &plain, &[0xac]].concat();
        let (unknown_x, _) = commit_key(&plain, &unknown_script).unwrap();
        let (unknown_commit, unknown_parents) = spending(&key, vec![TxOut { value: Amount::from_sat(2_000), script_pubkey: p2tr_script(&unknown_x) }, out(997_000, &own_script)]);
        let unknown_reveal = {
            let input = TxIn { previous_output: OutPoint { txid: parse_any(&unknown_commit).compute_txid(), vout: 0 }, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new() };
            hex::encode(serialize(&Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output: vec![marker()] }))
        };
        assert_eq!(read(&key, &source, false, &unknown_commit, &unknown_parents, Some(&Envelope { script: hex::encode(unknown_script), reveal: unknown_reveal })).err(), Some(Refusal::UnknownData));
    }
}
