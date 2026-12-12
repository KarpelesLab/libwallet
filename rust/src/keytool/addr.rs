//! The addresses a held key controls.
//!
//! secp256k1: EVM, Tron, and on each Bitcoin-family network the codebase
//! knows, every single-key script type the network uses — P2PKH, P2WPKH,
//! P2SH-P2WPKH and Taproot P2TR (BIP-86: the key as internal key, no script
//! tree) on Bitcoin, its testnet and Litecoin; P2PKH, P2WPKH and P2SH-P2WPKH
//! on Monacoin; P2PKH on Dogecoin, Bitcoin Cash (cashaddr) and Zcash
//! (transparent). A key whose compression isn't known to be compressed (an
//! uncompressed WIF, or a format that doesn't say: hex, base64, keystore)
//! also lists the legacy P2PKH of its uncompressed public key.
//!
//! ed25519: the Solana address.
//!
//! Watch-only keys list the same, except that a BIP-340 x-only key lists its
//! taproot addresses only, and a watch-only address lists just itself.

use outscript::crypto::secp256k1::SecpPublicKey;

use super::{Curve, HeldKey};

/// A single-key output / address type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptKind {
    /// Legacy pay-to-pubkey-hash of the compressed key.
    P2pkh,
    /// Legacy pay-to-pubkey-hash of the UNcompressed key.
    P2pukh,
    /// Native SegWit v0.
    P2wpkh,
    /// SegWit v0 nested in P2SH.
    P2shP2wpkh,
    /// Taproot key path, BIP-86 (no script tree).
    P2tr,
    Evm,
    Tron,
    Solana,
}

impl ScriptKind {
    /// outscript's name (`p2pkh`, `p2sh:p2wpkh`, …) or `evm` / `tron` /
    /// `solana`.
    pub fn name(self) -> &'static str {
        match self {
            ScriptKind::P2pkh => "p2pkh",
            ScriptKind::P2pukh => "p2pukh",
            ScriptKind::P2wpkh => "p2wpkh",
            ScriptKind::P2shP2wpkh => "p2sh:p2wpkh",
            ScriptKind::P2tr => "p2tr",
            ScriptKind::Evm => "evm",
            ScriptKind::Tron => "tron",
            ScriptKind::Solana => "solana",
        }
    }

    pub fn parse(s: &str) -> Option<ScriptKind> {
        Some(match s {
            "p2pkh" => ScriptKind::P2pkh,
            "p2pukh" => ScriptKind::P2pukh,
            "p2wpkh" => ScriptKind::P2wpkh,
            "p2sh:p2wpkh" | "p2wpkh-p2sh" | "p2sh-p2wpkh" => ScriptKind::P2shP2wpkh,
            "p2tr" => ScriptKind::P2tr,
            "evm" => ScriptKind::Evm,
            "tron" => ScriptKind::Tron,
            "solana" => ScriptKind::Solana,
            _ => return None,
        })
    }

    /// A Bitcoin-family script type.
    pub fn is_bitcoin(self) -> bool {
        !matches!(self, ScriptKind::Evm | ScriptKind::Tron | ScriptKind::Solana)
    }

    /// Whether this address's text is case-insensitive (EVM hex, bech32 /
    /// bech32m, cashaddr) and so indexed lowercased.
    pub(crate) fn case_insensitive(self, address: &str) -> bool {
        match self {
            ScriptKind::Evm => true,
            ScriptKind::P2wpkh | ScriptKind::P2tr => true,
            // cashaddr (`bitcoincash:q…`); base58 is case-sensitive.
            ScriptKind::P2pkh | ScriptKind::P2pukh => address.contains(':') || address.starts_with('q') || address.starts_with('p'),
            _ => false,
        }
    }

    /// A short human description.
    pub fn label(self) -> &'static str {
        match self {
            ScriptKind::P2pkh => "Legacy (P2PKH)",
            ScriptKind::P2pukh => "Legacy, uncompressed key (P2PKH)",
            ScriptKind::P2wpkh => "Native SegWit (P2WPKH)",
            ScriptKind::P2shP2wpkh => "Nested SegWit (P2SH-P2WPKH)",
            ScriptKind::P2tr => "Taproot (P2TR, BIP-86)",
            ScriptKind::Evm => "EVM (Ethereum and compatible chains)",
            ScriptKind::Tron => "Tron",
            ScriptKind::Solana => "Solana",
        }
    }
}

/// A Bitcoin-family network a key's addresses are listed on.
pub struct BtcNetwork {
    /// libwallet's chain name.
    pub chain: &'static str,
    /// outscript's address network tag.
    pub tag: &'static str,
    /// WIF version byte.
    pub wif: u8,
    /// Script types this network uses (besides `p2pukh`).
    pub kinds: &'static [ScriptKind],
    /// The signed-message magic's chain (see `bitcoin::message_prefix`).
    pub message_chain: &'static str,
}

const ALL_BTC: &[ScriptKind] = &[ScriptKind::P2wpkh, ScriptKind::P2shP2wpkh, ScriptKind::P2pkh, ScriptKind::P2tr];
const SEGWIT_NO_TR: &[ScriptKind] = &[ScriptKind::P2wpkh, ScriptKind::P2shP2wpkh, ScriptKind::P2pkh];
const LEGACY: &[ScriptKind] = &[ScriptKind::P2pkh];

pub const BTC_NETWORKS: &[BtcNetwork] = &[
    BtcNetwork { chain: "bitcoin", tag: "bitcoin", wif: 0x80, kinds: ALL_BTC, message_chain: "bitcoin" },
    BtcNetwork { chain: "bitcoin-testnet", tag: "bitcoin-testnet", wif: 0xef, kinds: ALL_BTC, message_chain: "bitcoin" },
    BtcNetwork { chain: "litecoin", tag: "litecoin", wif: 0xb0, kinds: ALL_BTC, message_chain: "litecoin" },
    BtcNetwork { chain: "dogecoin", tag: "dogecoin", wif: 0x9e, kinds: LEGACY, message_chain: "dogecoin" },
    BtcNetwork { chain: "bitcoin-cash", tag: "bitcoincash", wif: 0x80, kinds: LEGACY, message_chain: "bitcoin-cash" },
    BtcNetwork { chain: "monacoin", tag: "monacoin", wif: 0xb0, kinds: SEGWIT_NO_TR, message_chain: "monacoin" },
    BtcNetwork { chain: "zcash", tag: "zcash", wif: 0x80, kinds: LEGACY, message_chain: "zcash" },
];

/// The Bitcoin-family network named `chain` (`testnet` is accepted for
/// `bitcoin-testnet`).
pub fn btc_network(chain: &str) -> Option<&'static BtcNetwork> {
    let chain = if chain == "testnet" { "bitcoin-testnet" } else { chain };
    BTC_NETWORKS.iter().find(|n| n.chain.eq_ignore_ascii_case(chain))
}

/// One address of a held key.
#[derive(Debug, Clone)]
pub struct AddressEntry {
    /// `bitcoin`, `bitcoin-testnet`, `litecoin`, `dogecoin`, `bitcoin-cash`,
    /// `monacoin`, `zcash`, `evm`, `tron` or `solana`.
    pub chain: &'static str,
    pub kind: ScriptKind,
    pub address: String,
    /// The scriptPubKey (Bitcoin-family only).
    pub script: Option<Vec<u8>>,
}

/// Whether the key's uncompressed P2PKH is listed (see the module docs).
fn lists_uncompressed(key: &HeldKey) -> bool {
    key.compressed() != Some(true)
}

/// The scriptPubKey of `kind` for a secp256k1 key.
pub fn script_for(key: &HeldKey, kind: ScriptKind) -> Option<Vec<u8>> {
    let pk = SecpPublicKey::from_sec1(&key.secp_public()?).ok()?;
    outscript::script::Script::new(pk).generate(kind.name()).ok()
}

fn btc_address(public: &[u8; 33], kind: ScriptKind, tag: &str) -> Option<String> {
    crate::bitcoin::address_for(public, kind.name(), tag).ok()
}

/// Every address `key` controls, in a stable order: EVM, Tron, then each
/// Bitcoin-family network; or Solana.
pub fn addresses(key: &HeldKey) -> Vec<AddressEntry> {
    let mut out = Vec::new();
    if let Some(a) = key.watch_address() {
        out.push(AddressEntry { chain: a.chain, kind: a.kind, address: a.address.clone(), script: a.script.clone() });
        return out;
    }
    if key.is_xonly() {
        let Some(public) = key.secp_public() else { return out };
        for net in BTC_NETWORKS.iter().filter(|n| n.kinds.contains(&ScriptKind::P2tr)) {
            let (Some(address), Some(script)) = (btc_address(&public, ScriptKind::P2tr, net.tag), script_for(key, ScriptKind::P2tr)) else { continue };
            out.push(AddressEntry { chain: net.chain, kind: ScriptKind::P2tr, address, script: Some(script) });
        }
        return out;
    }
    match key.curve() {
        Curve::Ed25519 => {
            if let Some(p) = key.ed25519_public() {
                out.push(AddressEntry { chain: "solana", kind: ScriptKind::Solana, address: bs58::encode(p).into_string(), script: None });
            }
        }
        Curve::Secp256k1 => {
            let Some(public) = key.secp_public() else { return out };
            if let Ok(a) = crate::hdderive::evm_address(&public) {
                out.push(AddressEntry { chain: "evm", kind: ScriptKind::Evm, address: a, script: None });
            }
            if let Ok(a) = crate::hdderive::tron_address(&public) {
                out.push(AddressEntry { chain: "tron", kind: ScriptKind::Tron, address: a, script: None });
            }
            let uncompressed = lists_uncompressed(key);
            for net in BTC_NETWORKS {
                let extra: &[ScriptKind] = if uncompressed && net.chain != "zcash" { &[ScriptKind::P2pukh] } else { &[] };
                for kind in net.kinds.iter().chain(extra) {
                    let (Some(address), Some(script)) = (btc_address(&public, *kind, net.tag), script_for(key, *kind)) else { continue };
                    out.push(AddressEntry { chain: net.chain, kind: *kind, address, script: Some(script) });
                }
            }
        }
    }
    out
}
