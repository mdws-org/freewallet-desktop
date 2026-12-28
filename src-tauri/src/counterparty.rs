//! Counterparty messages, read from the bytes of a transaction.
//!
//! The wallet signs a Counterparty transaction only after it has read what the
//! transaction says. This module holds the parts that need no Bitcoin library:
//! the ARC4 cipher that hides the data, the table of message types, and the
//! decoders for the messages shown in full (an asset send and a BTCpay). The
//! layouts are those of counterparty-core v11.6.0.

/// The marker that opens every Counterparty message.
pub const PREFIX: &[u8] = b"CNTRPRTY";

/// ARC4 over `data` with `key`. Encrypting and decrypting are the same
/// operation. Counterparty keys it with the txid of the first input, in the
/// byte order a block explorer shows.
pub fn arc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = core::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|byte| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            byte ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

/// An address as a message carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packed {
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
    Witness { version: u8, program: Vec<u8> },
}

/// What a transaction's Counterparty data says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// An asset send whose recipient is in the message (type 2).
    Send { asset: String, quantity: u64, to: Packed, memo: Vec<u8> },
    /// An asset send whose recipient is the output before the data (type 0).
    ClassicSend { asset: String, quantity: u64 },
    /// Payment of the BTC side of an order match (type 11): the two order
    /// transactions, as a block explorer shows them.
    Btcpay { tx0: [u8; 32], tx1: [u8; 32] },
    /// A message type the wallet names and does not decode.
    Other { name: &'static str },
}

/// Why data could not be read as a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unknown;

/// The name of a message type, for the types counterparty-core v11.6.0 parses.
pub fn type_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0 | 2 => "Send",
        3 => "Send to several addresses",
        4 => "Sweep",
        10 => "Order (DEX)",
        11 => "BTCpay",
        12 => "Dispenser",
        13 => "Dispense",
        20 | 22 => "Issuance",
        21 | 23 => "Subasset issuance",
        30 => "Broadcast",
        40 => "Bet",
        50 => "Dividend",
        70 => "Cancel",
        90 => "Fairminter",
        91 => "Fairmint",
        101 => "Attach to a UTXO",
        102 => "Detach from a UTXO",
        110 => "Destroy",
        120 => "Pool deposit",
        121 => "Pool withdrawal",
        _ => return None,
    })
}

/// The name of an asset id: BTC, XCP, a name of 4 to 12 letters in base 26,
/// or "A" and the number for a numeric asset. A subasset shows as its numeric
/// name, because its long name is in its issuance only.
pub fn asset_name(id: u64) -> Option<String> {
    const FIRST_NAMED: u64 = 26u64.pow(3);
    const FIRST_NUMERIC: u64 = 26u64.pow(12) + 1;
    match id {
        0 => Some("BTC".into()),
        1 => Some("XCP".into()),
        _ if id < FIRST_NAMED => None,
        _ if id >= FIRST_NUMERIC => Some(format!("A{id}")),
        // 26^12 is past the last 12-letter name and before the first numeric asset.
        _ if id == FIRST_NUMERIC - 1 => None,
        _ => {
            let mut letters = Vec::new();
            let mut n = id;
            while n > 0 {
                letters.push(b'A' + (n % 26) as u8);
                n /= 26;
            }
            letters.reverse();
            // A name that starts with A is a numeric asset's, never a base-26 one.
            if letters[0] == b'A' {
                return None;
            }
            String::from_utf8(letters).ok()
        }
    }
}

/// One CBOR data item head: the major type and its argument, and the bytes
/// after it. Indefinite lengths and the reserved forms are not read.
fn cbor_head(data: &[u8]) -> Option<(u8, u64, &[u8])> {
    let (&first, rest) = data.split_first()?;
    let (major, info) = (first >> 5, first & 0x1f);
    let width = match info {
        0..=23 => return Some((major, info as u64, rest)),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return None,
    };
    if rest.len() < width {
        return None;
    }
    let value = rest[..width].iter().fold(0u64, |n, b| (n << 8) | *b as u64);
    Some((major, value, &rest[width..]))
}

fn cbor_uint(data: &[u8]) -> Option<(u64, &[u8])> {
    match cbor_head(data)? {
        (0, value, rest) => Some((value, rest)),
        _ => None,
    }
}

fn cbor_bytes(data: &[u8]) -> Option<(&[u8], &[u8])> {
    match cbor_head(data)? {
        (2, length, rest) if length <= rest.len() as u64 => Some(rest.split_at(length as usize)),
        _ => None,
    }
}

/// An address in the form counterparty-core packs since block 902000: a kind
/// byte, then a hash, or a witness version and program.
fn unpack_address(packed: &[u8]) -> Option<Packed> {
    let (&kind, rest) = packed.split_first()?;
    match kind {
        0x01 => Some(Packed::P2pkh(rest.try_into().ok()?)),
        0x02 => Some(Packed::P2sh(rest.try_into().ok()?)),
        0x03 => {
            let (&version, program) = rest.split_first()?;
            let fits = match version {
                0 => program.len() == 20 || program.len() == 32,
                1..=16 => (2..=40).contains(&program.len()),
                _ => false,
            };
            fits.then(|| Packed::Witness { version, program: program.to_vec() })
        }
        _ => None,
    }
}

/// An address in the 21-byte form used before block 902000: a base58 version
/// byte and a hash, or 0x80 plus a witness version and a 20-byte program.
fn unpack_legacy_address(packed: &[u8; 21], testnet: bool) -> Option<Packed> {
    let hash: [u8; 20] = packed[1..].try_into().ok()?;
    let (p2pkh, p2sh) = if testnet { (0x6f, 0xc4) } else { (0x00, 0x05) };
    match packed[0] {
        v if v == p2pkh => Some(Packed::P2pkh(hash)),
        v if v == p2sh => Some(Packed::P2sh(hash)),
        0x80 => Some(Packed::Witness { version: 0, program: hash.to_vec() }),
        _ => None,
    }
}

/// The body of an asset send (type 2). Today's form is a CBOR array of the
/// asset id, the quantity, the packed recipient and the memo. The form before
/// block 902000 is two 64-bit numbers, a 21-byte address and the memo; it is
/// read only when the body cannot be a CBOR array, as the network reads it.
fn decode_send(body: &[u8], testnet: bool) -> Result<Message, Unknown> {
    let message = |asset_id: u64, quantity: u64, to: Packed, memo: &[u8]| {
        let asset = asset_name(asset_id).filter(|name| name != "BTC").ok_or(Unknown)?;
        Ok(Message::Send { asset, quantity, to, memo: memo.to_vec() })
    };
    if body.first().is_some_and(|first| first >> 5 == 4) {
        let Some((4, 4, rest)) = cbor_head(body) else { return Err(Unknown) };
        let (asset_id, rest) = cbor_uint(rest).ok_or(Unknown)?;
        let (quantity, rest) = cbor_uint(rest).ok_or(Unknown)?;
        let (packed, rest) = cbor_bytes(rest).ok_or(Unknown)?;
        let (memo, rest) = cbor_bytes(rest).ok_or(Unknown)?;
        if !rest.is_empty() {
            return Err(Unknown);
        }
        return message(asset_id, quantity, unpack_address(packed).ok_or(Unknown)?, memo);
    }
    if body.len() < 37 || body.len() > 37 + 34 {
        return Err(Unknown);
    }
    let asset_id = u64::from_be_bytes(body[..8].try_into().map_err(|_| Unknown)?);
    let quantity = u64::from_be_bytes(body[8..16].try_into().map_err(|_| Unknown)?);
    let packed: [u8; 21] = body[16..37].try_into().map_err(|_| Unknown)?;
    message(asset_id, quantity, unpack_legacy_address(&packed, testnet).ok_or(Unknown)?, &body[37..])
}

/// Read a message: `data` is what follows the CNTRPRTY marker. A type that is
/// not in the table, or a body that does not fit its type, is `Unknown`.
pub fn decode(data: &[u8], testnet: bool) -> Result<Message, Unknown> {
    let (&first, rest) = data.split_first().ok_or(Unknown)?;
    // Type 0 is written as four zero bytes; every other type as one byte.
    let (id, body) = if first == 0 {
        if data.len() < 4 || data[..4] != [0, 0, 0, 0] {
            return Err(Unknown);
        }
        (0u32, &data[4..])
    } else {
        (first as u32, rest)
    };
    let name = type_name(id).ok_or(Unknown)?;
    match id {
        0 => {
            if body.len() != 16 {
                return Err(Unknown);
            }
            let asset_id = u64::from_be_bytes(body[..8].try_into().map_err(|_| Unknown)?);
            let quantity = u64::from_be_bytes(body[8..].try_into().map_err(|_| Unknown)?);
            let asset = asset_name(asset_id).filter(|name| name != "BTC").ok_or(Unknown)?;
            Ok(Message::ClassicSend { asset, quantity })
        }
        2 => decode_send(body, testnet),
        11 => {
            if body.len() != 64 {
                return Err(Unknown);
            }
            Ok(Message::Btcpay {
                tx0: body[..32].try_into().map_err(|_| Unknown)?,
                tx1: body[32..].try_into().map_err(|_| Unknown)?,
            })
        }
        _ => Ok(Message::Other { name }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arc4_equals_the_published_test_vectors() {
        // RFC 6229, the 40-bit key 0x0102030405: the first 16 bytes of keystream.
        assert_eq!(hex::encode(arc4(&[1, 2, 3, 4, 5], &[0; 16])), "b2396305f03dc027ccc3524a0a1118a8");
        // The classic "Key" / "Plaintext" pair.
        assert_eq!(hex::encode(arc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3");
        assert_eq!(arc4(b"Key", &arc4(b"Key", b"Plaintext")), b"Plaintext");
    }

    #[test]
    fn asset_names_follow_the_counterparty_rules() {
        assert_eq!(asset_name(0).as_deref(), Some("BTC"));
        assert_eq!(asset_name(1).as_deref(), Some("XCP"));
        assert_eq!(asset_name(26u64.pow(3)).as_deref(), Some("BAAA"));
        assert_eq!(asset_name(26u64.pow(3) - 1), None);
        assert_eq!(asset_name(2), None);
        assert_eq!(asset_name(26u64.pow(12) - 1).as_deref(), Some("ZZZZZZZZZZZZ"));
        assert_eq!(asset_name(26u64.pow(12)), None);
        assert_eq!(asset_name(26u64.pow(4) + 5 * 26 + 2).as_deref(), Some("BAAFC"));
        assert_eq!(asset_name(26u64.pow(12) + 1).as_deref(), Some("A95428956661682177"));
        assert_eq!(asset_name(u64::MAX).as_deref(), Some("A18446744073709551615"));
    }

    #[test]
    fn a_type_outside_the_table_is_unknown() {
        for id in [1u8, 5, 9, 14, 24, 60, 80, 81, 100, 111, 200, 255] {
            assert_eq!(decode(&[id, 0, 0], false), Err(Unknown), "type {id}");
        }
        assert_eq!(decode(&[], false), Err(Unknown));
        // Type 0 must be four zero bytes and two 64-bit numbers.
        assert_eq!(decode(&[0, 0, 0, 1, 0, 0, 0, 0], false), Err(Unknown));
        assert_eq!(decode(&[0; 19], false), Err(Unknown));
    }

    #[test]
    fn a_send_body_that_is_an_array_is_never_read_in_the_old_form() {
        // An array of three items, padded to the length of the old form.
        let mut body = vec![0x83, 0x01, 0x02, 0x40];
        body.resize(40, 0);
        assert_eq!(decode_send(&body, false), Err(Unknown));
        // Four items, with bytes left over.
        assert_eq!(decode_send(&[0x84, 0x01, 0x02, 0x55, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x00], false), Err(Unknown));
    }

    #[test]
    fn the_old_send_form_is_read_for_each_address_kind() {
        let mut body = Vec::new();
        body.extend_from_slice(&1u64.to_be_bytes());
        body.extend_from_slice(&5u64.to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&[7; 20]);
        body.extend_from_slice(b"memo");
        assert_eq!(decode_send(&body, false), Ok(Message::Send { asset: "XCP".into(), quantity: 5, to: Packed::P2pkh([7; 20]), memo: b"memo".to_vec() }));
        // The same bytes name no address on testnet.
        assert_eq!(decode_send(&body, true), Err(Unknown));
        body[16] = 0x80;
        assert_eq!(decode_send(&body, true), Ok(Message::Send { asset: "XCP".into(), quantity: 5, to: Packed::Witness { version: 0, program: vec![7; 20] }, memo: b"memo".to_vec() }));
    }

    #[test]
    fn a_send_of_btc_or_of_no_asset_is_unknown() {
        for asset_id in [0u8, 2] {
            let mut body = vec![0x84, asset_id, 0x05, 0x55, 0x01];
            body.extend_from_slice(&[7; 20]);
            body.push(0x40);
            assert_eq!(decode_send(&body, false), Err(Unknown));
        }
    }
}
