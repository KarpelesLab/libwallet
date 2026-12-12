//! Signing through [`KeySource`], and splicing in signatures made elsewhere.

use purecrypto::ec::ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};
use purecrypto::ec::edwards25519::hazmat::EdwardsPoint;

use super::message::Transaction;
use super::Pubkey;
use crate::txbuild::{Ed25519Secret, KeySource};

/// Sign `msg` with held key `handle`: a seed signs per RFC 8032; a bare
/// scalar signs with the scalar itself, its nonce derived deterministically
/// from the scalar and the message ([`crate::tss::ed25519_sign_scalar`]).
/// Returns the public key and the signature, checked to verify under it.
/// Nothing derived from the secret outlives the lending closure.
pub(crate) fn sign_with(keys: &dyn KeySource, handle: &str, msg: &[u8]) -> Result<(Pubkey, [u8; 64]), String> {
    let mut out: Option<(Pubkey, [u8; 64])> = None;
    keys.with_ed25519(handle, &mut |secret| {
        out = Some(match secret {
            Ed25519Secret::Seed(seed) => {
                let k = Ed25519PrivateKey::from_bytes(*seed);
                (k.public_key().to_bytes(), k.sign(msg).to_bytes())
            }
            Ed25519Secret::Scalar(be) => {
                let x = tsslib::frost::scalar_from_be_mod_l(be);
                let a = EdwardsPoint::mul_base(&x).compress();
                // The identity point (y = 1): a zero scalar (mod L).
                let mut identity = [0u8; 32];
                identity[0] = 1;
                if a == identity {
                    return Err(format!("key {handle:?} is the zero scalar"));
                }
                (a, crate::tss::ed25519_sign_scalar(&x, msg))
            }
        });
        Ok(())
    })?;
    let (pk, sig) = out.ok_or_else(|| format!("key {handle:?} lent no secret"))?;
    if !verify(&pk, msg, &sig) {
        return Err(format!("signature by key {handle:?} does not verify"));
    }
    Ok((pk, sig))
}

/// The public key of held key `handle`.
pub(crate) fn pubkey_of(keys: &dyn KeySource, handle: &str) -> Result<Pubkey, String> {
    let mut out = None;
    keys.with_ed25519(handle, &mut |secret| {
        out = Some(match secret {
            Ed25519Secret::Seed(seed) => Ed25519PrivateKey::from_bytes(*seed).public_key().to_bytes(),
            Ed25519Secret::Scalar(be) => EdwardsPoint::mul_base(&tsslib::frost::scalar_from_be_mod_l(be)).compress(),
        });
        Ok(())
    })?;
    out.ok_or_else(|| format!("key {handle:?} lent no secret"))
}

pub(crate) fn verify(pk: &Pubkey, msg: &[u8], sig: &[u8; 64]) -> bool {
    Ed25519PublicKey::from_bytes(*pk).verify(msg, &Ed25519Signature::from_bytes(*sig)).is_ok()
}

/// Which held keys signed which slot, and which held keys the message does
/// not need.
#[derive(Debug, Default)]
pub(crate) struct Signed {
    /// (signer pubkey, handle).
    pub by: Vec<(Pubkey, String)>,
    /// Handles whose key is not a required signer (nothing signed).
    pub unused: Vec<String>,
    /// (signer pubkey, handle) of watch-only keys the message needs: their
    /// slots are left empty for their owner's signature.
    pub watch: Vec<(Pubkey, String)>,
}

/// Sign every slot of `tx` whose signer is one of `handles`. Each key signs
/// the message bytes as they are; other slots are left as they were. A
/// watch-only key (no secret) signs nothing: its slot is reported in
/// [`Signed::watch`] and left as it was, for its owner.
pub(crate) fn sign_tx(tx: &mut Transaction, keys: &dyn KeySource, handles: &[String]) -> Result<Signed, String> {
    let mut done = Signed::default();
    for h in handles {
        if keys.is_watch_only(h) {
            let pk = keys.ed25519_public(h).ok_or_else(|| format!("key {h:?} is watch-only but not an ed25519 key"))?;
            if tx.message.signers().contains(&pk) {
                done.watch.push((pk, h.clone()));
            } else {
                done.unused.push(h.clone());
            }
            continue;
        }
        // Only lend the secret to sign when the key is actually a signer.
        let pk = pubkey_of(keys, h)?;
        let Some(slot) = tx.message.signers().iter().position(|s| *s == pk) else {
            done.unused.push(h.clone());
            continue;
        };
        let (pk2, sig) = sign_with(keys, h, &tx.message_bytes)?;
        if pk2 != pk {
            return Err(format!("key {h:?} changed while signing"));
        }
        tx.signatures[slot] = sig;
        done.by.push((pk, h.clone()));
    }
    Ok(done)
}

/// Splice a signature made elsewhere into `signer`'s slot, after checking it
/// verifies over this message.
pub(crate) fn add_signature(tx: &mut Transaction, signer: &Pubkey, sig: &[u8; 64]) -> Result<(), String> {
    let slot = tx
        .message
        .signers()
        .iter()
        .position(|s| s == signer)
        .ok_or_else(|| format!("{} is not a required signer of this transaction", bs58::encode(signer).into_string()))?;
    if !verify(signer, &tx.message_bytes, sig) {
        return Err(format!("the signature for {} does not verify over this message", bs58::encode(signer).into_string()));
    }
    tx.signatures[slot] = *sig;
    Ok(())
}

/// Per-slot state: `signed` (verifies), `missing` (all zero) or `invalid`.
pub(crate) fn slot_states(tx: &Transaction) -> Vec<(Pubkey, &'static str)> {
    tx.message
        .signers()
        .iter()
        .zip(&tx.signatures)
        .map(|(pk, sig)| {
            let state = if sig.iter().all(|b| *b == 0) {
                "missing"
            } else if verify(pk, &tx.message_bytes, sig) {
                "signed"
            } else {
                "invalid"
            };
            (*pk, state)
        })
        .collect()
}
