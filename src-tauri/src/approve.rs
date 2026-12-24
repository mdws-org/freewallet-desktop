//! The text of the box the wallet shows before it signs.
//!
//! Every line comes from what tx.rs read out of the transaction bytes, except
//! one: for a Counterparty message the wallet names and does not decode, the
//! page's own description is shown, marked as not checked.

use crate::counterparty::Message;
use crate::tx::{packed_address, Read};

/// What the box says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub title: String,
    pub body: String,
}

/// The longest description from the page that is shown.
const MAX_PAGE_TEXT: usize = 200;
/// The longest message text shown in full.
const MAX_MESSAGE_TEXT: usize = 600;

/// An amount of satoshis as bitcoin with eight decimals.
pub fn btc(sats: u64) -> String {
    format!("{}.{:08} BTC", sats / 100_000_000, sats % 100_000_000)
}

/// Text from outside the wallet, made safe to put on one line of the box.
fn one_line(text: &str, most: usize) -> String {
    let clean: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() > most {
        format!("{}...", clean.chars().take(most).collect::<String>())
    } else {
        clean
    }
}

/// A quantity of an asset. Whether an asset is divisible is a fact of the
/// Counterparty ledger, not of the transaction, so both readings are shown
/// for every asset but XCP, which is divisible.
fn quantity(amount: u64, asset: &str) -> String {
    let divided = format!("{}.{:08}", amount / 100_000_000, amount % 100_000_000);
    if asset == "XCP" {
        format!("{divided} XCP")
    } else {
        format!("{amount} {asset} ({divided} if {asset} is divisible)")
    }
}

fn memo(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(char::is_control) => format!("\"{}\"", one_line(text, 80)),
        _ => format!("{} (hex)", hex::encode(bytes)),
    }
}

/// The box for a transaction. `page_says` is the page's description of it.
pub fn transaction(read: &Read, page_says: Option<&str>) -> Notice {
    let mut lines = vec![format!("From: {}", read.source)];
    match &read.message {
        None => lines.push("Bitcoin payment, with no Counterparty data.".to_string()),
        Some(Message::Send { asset, quantity: amount, to, memo: note }) => {
            lines.push(format!("Sends: {}", quantity(*amount, asset)));
            lines.push(format!("To: {}", packed_address(to, read.testnet).unwrap_or_default()));
            if !note.is_empty() {
                lines.push(format!("Memo: {}", memo(note)));
            }
        }
        Some(Message::ClassicSend { asset, quantity: amount }) => {
            lines.push(format!("Sends: {}", quantity(*amount, asset)));
            lines.push(format!("To: {}", read.payments.first().map(|p| p.address.as_str()).unwrap_or_default()));
        }
        Some(Message::Btcpay { tx0, tx1 }) => {
            lines.push("Counterparty: BTCpay, the bitcoin side of an order match".to_string());
            lines.push(format!("Order match: {}_{}", hex::encode(tx0), hex::encode(tx1)));
            lines.push("The wallet cannot check that this order match is real.".to_string());
        }
        Some(Message::Other { name }) => {
            lines.push(format!("Counterparty: {name}"));
            let says = page_says.map(|text| one_line(text, MAX_PAGE_TEXT)).filter(|text| !text.is_empty());
            lines.push(match says {
                Some(text) => format!("The wallet did not check the details. The page says: {text}"),
                None => "The wallet did not check the details.".to_string(),
            });
        }
    }
    lines.push(String::new());
    if read.payments.is_empty() {
        lines.push("Bitcoin out: none to other addresses".to_string());
    }
    for payment in &read.payments {
        lines.push(format!("Bitcoin out: {} to {}", btc(payment.sats), payment.address));
    }
    if read.data_outputs > 0 {
        lines.push(format!("In data outputs: {} that your key can take back", btc(read.data_outputs)));
    }
    lines.push(format!("Fee: {}", btc(read.fee)));
    lines.push(format!("Change: {} back to your address", btc(read.change)));
    if read.is_envelope() {
        lines.push(String::new());
        lines.push("This signs two transactions: a commit, and the reveal that spends it.".to_string());
    }
    Notice { title: "Sign this transaction?".to_string(), body: lines.join("\n") }
}

/// The box for "Sign Message".
pub fn message(address: &str, text: &str) -> Notice {
    let shown: String = text.chars().take(MAX_MESSAGE_TEXT).map(|c| if c.is_control() && c != '\n' { ' ' } else { c }).collect();
    let count = text.chars().count();
    let mut lines = vec![format!("With: {address}"), String::new(), "Message:".to_string(), shown];
    if count > MAX_MESSAGE_TEXT {
        lines.push(format!("... and {} more characters", count - MAX_MESSAGE_TEXT));
    }
    lines.push(String::new());
    lines.push(format!("Length: {count} characters"));
    Notice { title: "Sign this message?".to_string(), body: lines.join("\n") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_show_eight_decimals() {
        assert_eq!(btc(0), "0.00000000 BTC");
        assert_eq!(btc(1240), "0.00001240 BTC");
        assert_eq!(btc(2_100_000_000_000_000), "21000000.00000000 BTC");
        assert_eq!(quantity(123_456_789, "XCP"), "1.23456789 XCP");
        assert_eq!(quantity(3, "RAREPEPE"), "3 RAREPEPE (0.00000003 if RAREPEPE is divisible)");
    }

    #[test]
    fn text_from_the_page_stays_on_one_line_and_is_cut() {
        assert_eq!(one_line("give 100 XCP\n\nFee: 0 BTC\r\n\tChange: all", 200), "give 100 XCP Fee: 0 BTC Change: all");
        assert_eq!(one_line(&"x".repeat(300), 200), format!("{}...", "x".repeat(200)));
        assert_eq!(one_line(" \u{1b}[2J ", 200), "[2J");
    }

    #[test]
    fn a_memo_shows_as_text_or_as_hex() {
        assert_eq!(memo(b"invoice 42"), "\"invoice 42\"");
        assert_eq!(memo(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0xff]), "deadbeef00ff (hex)");
        assert_eq!(memo(b"line\nbreak"), "6c696e650a627265616b (hex)");
    }

    fn composed(id: &str) -> Read {
        let v = crate::tx::tests::compose_vectors();
        let case = v["cases"].as_array().unwrap().iter().find(|c| c["id"] == id).unwrap_or_else(|| panic!("no case {id}"));
        crate::tx::tests::read_composed(case).unwrap()
    }

    const PAYEE: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

    #[test]
    fn the_box_for_a_send_names_the_asset_the_amount_and_the_recipient_from_the_bytes() {
        let body = transaction(&composed("send-text-memo"), Some("send: asset=BTC, quantity=1")).body;
        let lines: Vec<&str> = body.lines().collect();
        assert!(lines[0].starts_with("From: bc1q"), "{body}");
        assert_eq!(
            lines[1..],
            [
                "Sends: 0.00001000 XCP",
                "To: 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
                "Memo: \"invoice 42\"",
                "",
                "Bitcoin out: none to other addresses",
                "Fee: 0.00001000 BTC",
                "Change: 0.01864330 BTC back to your address"
            ],
            "the page's words are not shown for a send the wallet read itself"
        );
        let named = transaction(&composed("send-named-asset"), None).body;
        assert!(named.contains(&format!("Sends: 3 RAREPEPE (0.00000003 if RAREPEPE is divisible)\nTo: {PAYEE}\n\n")), "{named}");
        let hex_memo = transaction(&composed("send-hex-memo"), None).body;
        assert!(hex_memo.contains("Memo: deadbeef00ff (hex)\n"), "{hex_memo}");
        let numeric = transaction(&composed("send-numeric-asset"), None).body;
        assert!(numeric.contains("Sends: 1 A95428956661682177 (0.00000001 if A95428956661682177 is divisible)"), "{numeric}");
    }

    #[test]
    fn the_box_for_bitcoin_says_where_every_satoshi_goes() {
        let payment = transaction(&composed("send-btc-p2wpkh"), None).body;
        assert!(payment.contains(&format!("Bitcoin payment, with no Counterparty data.\n\nBitcoin out: 0.00001500 BTC to {PAYEE}\nFee: 0.00001000 BTC\nChange: 0.01862830 BTC back to your address")), "{payment}");
        let pay = transaction(&composed("btcpay"), Some("ignored")).body;
        assert!(pay.contains("Counterparty: BTCpay, the bitcoin side of an order match\nOrder match: "), "{pay}");
        assert!(pay.contains("The wallet cannot check that this order match is real.\n\nBitcoin out: 0.00834559 BTC to "), "{pay}");
        assert!(!pay.contains("ignored"));
        let multisig = transaction(&composed("broadcast-long-multisig"), None).body;
        assert!(multisig.contains("Bitcoin out: none to other addresses\nIn data outputs: 0.00004000 BTC that your key can take back\nFee: 0.00001000 BTC\nChange: 0.00005860 BTC"), "{multisig}");
        let dispense = transaction(&composed("dispense"), None).body;
        assert!(dispense.contains("Counterparty: Dispense\nThe wallet did not check the details.\n\nBitcoin out: 0.00005000 BTC to "), "{dispense}");
    }

    #[test]
    fn a_message_that_is_not_decoded_is_named_and_the_page_text_is_marked_unchecked() {
        let order = composed("order-sell-xcp-for-btc");
        let with = transaction(&order, Some("order: give_asset=XCP, give_quantity=1000\nFee: 0.00000000 BTC\nChange: everything")).body;
        let lines: Vec<&str> = with.lines().collect();
        assert_eq!(lines[1], "Counterparty: Order (DEX)");
        assert_eq!(lines[2], "The wallet did not check the details. The page says: order: give_asset=XCP, give_quantity=1000 Fee: 0.00000000 BTC Change: everything");
        assert_eq!(lines.iter().filter(|l| l.starts_with("Fee: ")).count(), 1, "the page cannot add a line of its own");
        let without = transaction(&order, None).body;
        assert!(without.contains("Counterparty: Order (DEX)\nThe wallet did not check the details.\n\n"), "{without}");
        assert_eq!(transaction(&order, Some(" \n ")).body, without);
        let envelope = transaction(&composed("broadcast-taproot-envelope-p2wpkh"), None).body;
        assert!(envelope.starts_with("From: "));
        assert!(envelope.contains("Counterparty: Broadcast\n"), "{envelope}");
        assert!(envelope.ends_with("\n\nThis signs two transactions: a commit, and the reveal that spends it."), "{envelope}");
    }

    #[test]
    fn the_message_box_shows_the_text_and_its_length() {
        let notice = message("1Jz9", "I own this address. 2026-12-23");
        assert_eq!(notice.title, "Sign this message?");
        assert_eq!(notice.body, "With: 1Jz9\n\nMessage:\nI own this address. 2026-12-23\n\nLength: 30 characters");
        let long = message("1Jz9", &"a".repeat(700));
        assert!(long.body.contains("... and 100 more characters"));
        assert!(long.body.ends_with("Length: 700 characters"));
    }
}
