//! Zcash: transparent addresses (`t1…`) and v5 transactions (ZIP-225),
//! signed through the wallet's threshold ECDSA like any other Bitcoin-family
//! chain.
//!
//! Zcash rides on the Bitcoin-family account: the same xpub, the same HD
//! receive / change chains, the same modchain calls (`modchain_assets`,
//! `modchain_lookupTxoBIP32`, `sendrawtransaction`). Addresses are P2PKH with
//! Zcash's two-byte base58 version; outscript's `zcashtx` builds and digests
//! the transaction. What differs from Bitcoin:
//!
//! - the transaction names the network upgrade it is for (its consensus
//!   branch id) and the height after which it expires, both read from the
//!   node when the transfer is prepared ([`ZcashParams`]);
//! - the signature digests are ZIP-244's BLAKE2b trees, which commit to every
//!   input's amount and script;
//! - the fee is ZIP-317's, set by the number of inputs and outputs rather
//!   than by a rate ([`zip317_fee`]).
//!
//! Only the transparent pool: shielded spends are authorized with RedJubjub /
//! RedPallas keys, which the threshold signers do not hold.

use outscript::zcashtx::{ZcashTx, ZcashTxIn, ZcashTxOut};

use crate::{Error, Result};

/// The chain id of Zcash mainnet among the Bitcoin-family networks.
pub const CHAIN_ID: &str = "zcash";

/// Blocks a transaction stays valid for (zcashd's default expiry delta).
pub const EXPIRY_DELTA: u32 = 40;

/// ZIP-317's marginal fee per logical action, in zatoshi.
pub const MARGINAL_FEE: u64 = 5_000;
/// ZIP-317's grace actions: a transaction pays for at least this many.
pub const GRACE_ACTIONS: u64 = 2;
/// ZIP-317's standard size of a transparent output. (A P2PKH input with a
/// compressed key, at most 149 bytes, is within the standard input size of
/// 150: one action each.)
const P2PKH_STANDARD_OUTPUT_SIZE: u64 = 34;

/// Consensus branch ids of the upgrades before NU5, which cannot carry a v5
/// transaction.
const PRE_V5_BRANCHES: [u32; 5] = [
    0x5ba8_1b19, // Overwinter
    0x76b8_09bb, // Sapling
    0x2bb4_0e60, // Blossom
    0xf5b9_230b, // Heartwood
    0xe9ff_75a6, // Canopy
];

/// What a Zcash transaction is made for: the network upgrade in force when it
/// is mined and the height after which it can no longer be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZcashParams {
    /// The consensus branch id (ZIP-200) of the upgrade the next block is in.
    pub branch_id: u32,
    /// The last height the transaction may be mined at.
    pub expiry_height: u32,
}

impl ZcashParams {
    /// Check the parameters can make a v5 transaction.
    pub fn validate(&self) -> Result<()> {
        if self.branch_id == 0 || PRE_V5_BRANCHES.contains(&self.branch_id) {
            return Err(Error::Env(format!("consensus branch {:08x} cannot carry a v5 transaction", self.branch_id)));
        }
        // ZIP-203: an expiry height is below the lock-time threshold.
        if self.expiry_height == 0 || self.expiry_height >= 500_000_000 {
            return Err(Error::Env(format!("invalid expiry height {}", self.expiry_height)));
        }
        Ok(())
    }

    /// Read the parameters off a node's `getblockchaininfo` reply: the branch
    /// of the next block (`consensus.nextblock`, which both zcashd and Zebra
    /// report) and an expiry [`EXPIRY_DELTA`] blocks past it.
    pub fn from_chain_info(info: &serde_json::Value) -> Result<Self> {
        let blocks = info
            .get("blocks")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| Error::Env("getblockchaininfo: no block height".into()))?;
        let next = info
            .pointer("/consensus/nextblock")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::Env("getblockchaininfo: no consensus.nextblock (is this a Zcash node?)".into()))?;
        let branch_id = u32::from_str_radix(next, 16)
            .map_err(|_| Error::Env(format!("getblockchaininfo: bad consensus branch {next:?}")))?;
        let expiry_height = blocks
            .checked_add(1 + u64::from(EXPIRY_DELTA))
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| Error::Env(format!("getblockchaininfo: block height {blocks} out of range")))?;
        let params = ZcashParams { branch_id, expiry_height };
        params.validate()?;
        Ok(params)
    }

    /// Write the parameters into a planned transfer's JSON
    /// (`BranchId` as 8 hex digits, `ExpiryHeight`).
    pub fn write_json(&self, tx: &mut serde_json::Value) {
        tx["BranchId"] = serde_json::json!(format!("{:08x}", self.branch_id));
        tx["ExpiryHeight"] = serde_json::json!(self.expiry_height);
    }

    /// Read them back from a planned transfer (see [`write_json`](Self::write_json)).
    pub fn from_json(tx: &serde_json::Value) -> Result<Self> {
        let branch = tx
            .get("BranchId")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::Env("a Zcash transfer needs Transaction.BranchId (Account:prepareTransaction sets it)".into()))?;
        let branch_id = u32::from_str_radix(branch.trim_start_matches("0x"), 16)
            .map_err(|_| Error::Env(format!("bad Transaction.BranchId {branch:?}")))?;
        let expiry_height = tx
            .get("ExpiryHeight")
            .and_then(serde_json::Value::as_u64)
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| Error::Env("a Zcash transfer needs Transaction.ExpiryHeight".into()))?;
        let params = ZcashParams { branch_id, expiry_height };
        params.validate()?;
        Ok(params)
    }
}

/// Ask the node at `rpc` for the [`ZcashParams`] of a transaction made now.
pub async fn fetch_params(rpc: &str) -> Result<ZcashParams> {
    let info = crate::rpc::call_async(rpc, "getblockchaininfo", serde_json::json!([])).await?;
    ZcashParams::from_chain_info(&info)
}

/// The ZIP-317 conventional fee of a transparent transaction with `inputs`
/// P2PKH inputs and outputs totalling `output_bytes` serialized bytes:
/// [`MARGINAL_FEE`] for each logical action, and at least [`GRACE_ACTIONS`].
pub fn zip317_fee(inputs: u64, output_bytes: u64) -> u64 {
    let output_actions = output_bytes.div_ceil(P2PKH_STANDARD_OUTPUT_SIZE);
    MARGINAL_FEE.saturating_mul(inputs.max(output_actions).max(GRACE_ACTIONS))
}

/// The serialized size of a P2PKH output, what [`zip317_fee`] counts one as.
pub const P2PKH_OUTPUT_BYTES: u64 = P2PKH_STANDARD_OUTPUT_SIZE;

/// The output script a Zcash mainnet transparent address pays to (`t1…`
/// P2PKH or `t3…` P2SH). Anything else — a testnet, shielded or unified
/// address, another chain's — is refused.
pub fn output_script(address: &str) -> Result<Vec<u8>> {
    let decoded = outscript::decode_zcash_address(CHAIN_ID, address)
        .map_err(|e| Error::Env(format!("invalid zcash address {address:?}: {e}")))?;
    Ok(decoded.script.to_vec())
}

/// A transparent input to sign: the output it spends and the compressed key
/// that output is locked to.
pub(crate) struct SpendInput {
    pub txid: [u8; 32],
    pub vout: u32,
    pub amount: u64,
    pub pubkey: [u8; 33],
}

/// The P2PKH script of a compressed key.
fn p2pkh_script(pubkey: &[u8; 33]) -> Vec<u8> {
    let hash = outscript::hash::hash160(pubkey);
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(&hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

/// Build the v5 transaction spending `inputs` into `outputs` (`(script,
/// zatoshi)`), sign every input with `SIGHASH_ALL` through `sign` (input
/// index and ZIP-244 digest in, DER signature out) and return
/// `(raw transaction, txid in display order)`.
pub(crate) fn sign_v5(
    params: ZcashParams,
    inputs: &[SpendInput],
    outputs: &[(Vec<u8>, u64)],
    mut sign: impl FnMut(usize, &[u8; 32]) -> Result<Vec<u8>>,
) -> Result<(Vec<u8>, [u8; 32])> {
    params.validate()?;
    if inputs.is_empty() || outputs.is_empty() {
        return Err(Error::Env("a transfer needs at least one input and one output".into()));
    }
    let oserr = |e: outscript::Error| Error::Env(format!("zcash tx: {e}"));
    let prev_scripts: Vec<Vec<u8>> = inputs.iter().map(|i| p2pkh_script(&i.pubkey)).collect();
    let prevouts: Vec<ZcashTxOut> =
        inputs.iter().zip(&prev_scripts).map(|(i, script)| ZcashTxOut { amount: i.amount, script }).collect();
    let outs: Vec<ZcashTxOut> = outputs.iter().map(|(script, amount)| ZcashTxOut { amount: *amount, script }).collect();
    // No replace-by-fee on Zcash: final sequences, and the expiry height
    // bounds how long the transaction can linger.
    let unsigned: Vec<ZcashTxIn> =
        inputs.iter().map(|i| ZcashTxIn { txid: i.txid, vout: i.vout, script_sig: &[], sequence: 0xffff_ffff }).collect();
    // Version 5 stays valid under every upgrade since NU5 (ZIP 229, ZIP 259);
    // version 6 only adds the Ironwood pool, which a transparent spend
    // doesn't touch.
    let tx = |ins| ZcashTx {
        version: outscript::zcashtx::TxVersion::V5,
        consensus_branch_id: params.branch_id,
        lock_time: 0,
        expiry_height: params.expiry_height,
        inputs: ins,
        outputs: &outs,
        sapling: &[],
        orchard: &[],
        ironwood: &[],
    };

    // The digests do not cover the scriptSigs, so every input is signed
    // against the unsigned transaction.
    let template = tx(&unsigned);
    let mut script_sigs: Vec<Vec<u8>> = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.iter().enumerate() {
        let digest = template.sighash(Some(index), outscript::zcashtx::SIGHASH_ALL, &prevouts).map_err(oserr)?;
        let mut sig = sign(index, &digest)?;
        sig.push(outscript::zcashtx::SIGHASH_ALL);
        let mut script_sig = outscript::pushbytes::push_bytes(&sig);
        script_sig.extend_from_slice(&outscript::pushbytes::push_bytes(&input.pubkey));
        script_sigs.push(script_sig);
    }
    let signed: Vec<ZcashTxIn> =
        unsigned.iter().zip(&script_sigs).map(|(i, script_sig)| ZcashTxIn { script_sig, ..*i }).collect();
    let tx = tx(&signed);
    Ok((tx.serialize(), tx.txid().map_err(oserr)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use outscript::crypto::secp256k1::SecpPrivateKey;

    fn params() -> ZcashParams {
        ZcashParams { branch_id: outscript::zcashtx::branch::NU6_1, expiry_height: 3_100_040 }
    }

    // Signed through the callback, the transaction is byte for byte what
    // outscript's own signer makes with the private key.
    #[test]
    fn external_signing_matches_outscripts_signer() {
        let keys = [SecpPrivateKey::from_bytes(&[7u8; 32]).unwrap(), SecpPrivateKey::from_bytes(&[9u8; 32]).unwrap()];
        let pubs: Vec<[u8; 33]> = keys.iter().map(|k| k.public_key().serialize_compressed()).collect();
        let inputs = [
            SpendInput { txid: [0x11; 32], vout: 1, amount: 100_000, pubkey: pubs[0] },
            SpendInput { txid: [0x22; 32], vout: 0, amount: 50_000, pubkey: pubs[1] },
        ];
        let to = output_script(&crate::bitcoin::hd_address(&[2u8; 33], CHAIN_ID).unwrap()).unwrap();
        let outputs = vec![(to.clone(), 120_000), (p2pkh_script(&pubs[0]), 15_000)];
        let (raw, txid) = sign_v5(params(), &inputs, &outputs, |i, digest| Ok(keys[i].sign_der(digest).to_vec())).unwrap();

        let prev: Vec<Vec<u8>> = pubs.iter().map(p2pkh_script).collect();
        let prevouts = [ZcashTxOut { amount: 100_000, script: &prev[0] }, ZcashTxOut { amount: 50_000, script: &prev[1] }];
        let ins = [
            ZcashTxIn { txid: [0x11; 32], vout: 1, script_sig: &[], sequence: 0xffff_ffff },
            ZcashTxIn { txid: [0x22; 32], vout: 0, script_sig: &[], sequence: 0xffff_ffff },
        ];
        let outs = [ZcashTxOut { amount: 120_000, script: &to }, ZcashTxOut { amount: 15_000, script: &outputs[1].0 }];
        let reference = ZcashTx {
            consensus_branch_id: params().branch_id,
            expiry_height: params().expiry_height,
            inputs: &ins,
            outputs: &outs,
            ..Default::default()
        };
        assert_eq!(raw, reference.sign(&[&keys[0], &keys[1]], &prevouts).unwrap());

        // And it reads back, with the id it was given.
        let mut parsed_ins = [ZcashTxIn::default(); 2];
        let mut parsed_outs = [ZcashTxOut::default(); 2];
        let parsed = ZcashTx::parse_into(&raw, &mut parsed_ins, &mut parsed_outs).unwrap();
        assert_eq!(parsed.txid().unwrap(), txid);
        assert_eq!(parsed.expiry_height, 3_100_040);
    }

    #[test]
    fn zip317_fees() {
        // 1 in, 2 out: the grace actions.
        assert_eq!(zip317_fee(1, 2 * P2PKH_OUTPUT_BYTES), 10_000);
        // 3 in, 2 out: three actions.
        assert_eq!(zip317_fee(3, 2 * P2PKH_OUTPUT_BYTES), 15_000);
        // 1 in, 2 out and a memo: the memo's bytes round the outputs up.
        assert_eq!(zip317_fee(1, 2 * P2PKH_OUTPUT_BYTES + 20), 15_000);
    }

    #[test]
    fn params_come_from_the_node_and_round_trip() {
        let info = serde_json::json!({ "blocks": 3_100_000, "consensus": { "chaintip": "4dec4df0", "nextblock": "4dec4df0" } });
        let p = ZcashParams::from_chain_info(&info).unwrap();
        assert_eq!(p, ZcashParams { branch_id: 0x4dec_4df0, expiry_height: 3_100_041 });
        let mut tx = serde_json::json!({});
        p.write_json(&mut tx);
        assert_eq!(ZcashParams::from_json(&tx).unwrap(), p);

        // A node on Canopy, or a bitcoind, cannot make a v5 transaction.
        let canopy = serde_json::json!({ "blocks": 1, "consensus": { "nextblock": "e9ff75a6" } });
        assert!(ZcashParams::from_chain_info(&canopy).is_err());
        assert!(ZcashParams::from_chain_info(&serde_json::json!({ "blocks": 1, "chain": "main" })).is_err());
    }

    #[test]
    fn only_mainnet_transparent_addresses_are_outputs() {
        let key = SecpPrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key().serialize_compressed();
        let t1 = crate::bitcoin::hd_address(&key, CHAIN_ID).unwrap();
        assert!(t1.starts_with("t1"), "{t1}");
        assert_eq!(output_script(&t1).unwrap(), p2pkh_script(&key));
        // The same key's Bitcoin, Dogecoin and Zcash-testnet addresses.
        for (kind, network) in [("p2pkh", "bitcoin"), ("p2wpkh", "bitcoin"), ("p2pkh", "dogecoin"), ("p2pkh", "zcash-testnet")] {
            let other = crate::bitcoin::address_for(&key, kind, network).unwrap();
            assert!(output_script(&other).is_err(), "{other}");
        }
    }
}
