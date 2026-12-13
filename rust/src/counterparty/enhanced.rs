//! Inspect the single-OP_RETURN form of Monaparty enhanced sends (CIP 9).
//! Protocol references and fixture provenance are in docs/mpurse.md.

use crate::{Error, Result};

/// Fields carried by an enhanced-send message. The asset ID and the raw
/// quantity need independently verified asset metadata for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnhancedSend {
    pub asset_id: u64,
    pub quantity: u64,
    pub destination: String,
    pub memo: Vec<u8>,
}

/// Inspect an enhanced send in a serialized Monacoin mainnet transaction.
///
/// Accepts a single zero-value OP_RETURN followed by optional change.
/// This only decodes the message. It does not authenticate it, verify the
/// inputs, fee or change, or authorize signing.
pub fn decode_enhanced_send(raw: &[u8]) -> Result<EnhancedSend> {
    let message = data_output(raw)?;
    let body = message
        .strip_prefix(b"CNTRPRTY")
        .ok_or_else(|| Error::Env("unexpected Monaparty prefix".into()))?;
    let fields = match body {
        [2, fields @ ..] | [0, 0, 0, 2, fields @ ..] => fields,
        _ => return Err(Error::Env("expected enhanced send (type 2)".into())),
    };
    let (fixed, memo) = fields
        .split_at_checked(37)
        .ok_or_else(|| Error::Env("truncated enhanced send".into()))?;
    let asset_id = u64::from_be_bytes(fixed[..8].try_into().unwrap());
    let quantity = u64::from_be_bytes(fixed[8..16].try_into().unwrap());
    // ID 1 is XMP. Native MONA (0) uses a regular payment output.
    if asset_id != 1 && asset_id < 26u64.pow(3) {
        return Err(Error::Env("invalid enhanced-send asset ID".into()));
    }
    if quantity == 0 || quantity > i64::MAX as u64 {
        return Err(Error::Env("invalid enhanced-send quantity".into()));
    }
    let hash = &fixed[17..];
    let destination = match fixed[16] {
        version @ (0x32 | 0x37) => outscript::encode_base58_addr(version, hash),
        0x80 => outscript::bech32::segwit_addr_encode("mona", 0, hash)
            .map_err(|e| Error::Env(e.to_string()))?,
        _ => return Err(Error::Env("unsupported Monacoin recipient version".into())),
    };
    Ok(EnhancedSend {
        asset_id,
        quantity,
        destination,
        memo: memo.to_vec(),
    })
}

fn data_output(raw: &[u8]) -> Result<Vec<u8>> {
    let tx = outscript::btctx::BtcTx::from_bytes(raw)
        .map_err(|e| Error::Env(format!("invalid transaction: {e}")))?;
    let first = tx
        .inputs
        .first()
        .ok_or_else(|| Error::Env("missing first input".into()))?;
    let data = match tx.outputs.as_slice() {
        [data] => data,
        [data, change] if change.script.first() != Some(&0x6a) => data,
        _ => {
            return Err(Error::Env(
                "expected one data output and optional change".into(),
            ))
        }
    };
    if data.amount.0 != 0 {
        return Err(Error::Env("expected a zero-value data output".into()));
    }
    let bytes = match data.script.as_slice() {
        [0x6a, size @ 1..=75, bytes @ ..] | [0x6a, 0x4c, size @ 76..=80, bytes @ ..]
            if usize::from(*size) == bytes.len() =>
        {
            bytes
        }
        _ => {
            return Err(Error::Env(
                "expected one canonical OP_RETURN push of at most 80 bytes".into(),
            ))
        }
    };

    // Monaparty obfuscates public data with ARC4, keyed by the first
    // prevout's displayed txid. BtcTx already reverses the wire bytes.
    let mut state: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(state[i]).wrapping_add(first.txid[i % 32]);
        state.swap(i, j as usize);
    }
    let mut message = bytes.to_vec();
    j = 0;
    for (i, byte) in (1..).zip(&mut message) {
        j = j.wrapping_add(state[i]);
        state.swap(i, j as usize);
        *byte ^= state[state[i].wrapping_add(state[j as usize]) as usize];
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airgap::unhex;
    use outscript::btctx::BtcTx;

    // Monaparty counterparty-lib 1da3a9d1, test/fixtures/vectors.py,
    // "CIP 9 enhanced_send with memo". Its test prefix is deliberately
    // accepted only in the fixture assertion below.
    const FIXTURE: &str = concat!(
        "0100000001c1d8c075936c3495f6d653c50f73d987f75448d97a750249b1eb83bee71b24ae00000000",
        "1976a9144838d8b3588c4c7ba7c1d06f866e9b3739c6303788acffffffff020000000000000000",
        "386a362a504df746f83442653dd7afa4dc727a030865749e9fba5aec80c39a9e68edbc79e78ed45723c1072c38aededa458f95fa2bdfdee082",
        "2d46ea0b000000001976a9144838d8b3588c4c7ba7c1d06f866e9b3739c6303788ac00000000"
    );

    #[test]
    fn public_fixture_uses_the_displayed_txid_and_test_prefix() {
        let raw = unhex(FIXTURE).unwrap();
        let message = data_output(&raw).unwrap();
        assert_eq!(&message[..12], b"TESTXXXX\0\0\0\x02");
        assert_eq!(&message[12..20], &1u64.to_be_bytes());
        assert_eq!(&message[20..28], &50_000_000u64.to_be_bytes());
        assert_eq!(
            &message[28..49],
            unhex("6f8d6ae8a3b381663118b4e1eff4cfc7d0954dd6ec").unwrap()
        );
        assert_eq!(&message[49..], b"hello");
        assert!(decode_enhanced_send(&raw).is_err());
    }

    // Synthetic mainnet scripts created independently with PyCryptodome
    // from the Mpurse README example and the fixture's first input.
    const EXAMPLE: &str = "6a323d5b4af14ef23843673dd7ada4dc727a020865759c37967fae48bfb9a7ea277bc0497a9a553977c5176f5914416db6266537";

    fn example(script: &str) -> BtcTx {
        let mut tx = BtcTx::from_bytes(&unhex(FIXTURE).unwrap()).unwrap();
        tx.outputs[0].script = unhex(script).unwrap();
        tx
    }

    #[test]
    fn reads_monacoin_enhanced_send_addresses_and_memos() {
        let decoded = decode_enhanced_send(&example(EXAMPLE).to_bytes()).unwrap();
        assert_eq!(decoded.asset_id, 1);
        assert_eq!(decoded.quantity, 11_411_400_000);
        assert_eq!(decoded.destination, "MLinW5mA2Rnu7EjDQpnsrh6Z8APMBH6rAt");
        assert_eq!(decoded.memo, b"test");
        let long_type = example("6a353d5b4af14ef23843653dd7afa4dc727a030865749e9fba584656165ac3692402d5f420a87b4e5dd5c1ce42cda9e8cf08ab37dfc1f8");
        assert_eq!(
            decode_enhanced_send(&long_type.to_bytes()).unwrap(),
            decoded
        );

        let wrapped = example("6a2e3d5b4af14ef23843673dd7ada4dc727a020865759c37967fae4dbfb9a7ea277bc0497a9a553977c5176f5914416d");
        let decoded = decode_enhanced_send(&wrapped.to_bytes()).unwrap();
        assert_eq!(decoded.destination, "PMQoRdFbaL7HCQReXvTUHKTVGgg4ha5qSm");
        assert!(decoded.memo.is_empty());

        let segwit = example(concat!(
            "6a4c503d5b4af14ef23843673dd7ada4dc727a020865759c37967faefabfb9a7ea277bc0497a9a553977c5176f5914416d",
            "f27326738a82bcdd480ce970498bd714d8bef82d954458cdc1fb60d52504b0c6255e"
        ));
        let decoded = decode_enhanced_send(&segwit.to_bytes()).unwrap();
        let (version, hash) =
            outscript::bech32::segwit_addr_decode("mona", &decoded.destination).unwrap();
        assert_eq!(version, 0);
        assert_eq!(
            hash,
            unhex("8ca3560fa02f1a1d752833020223d4a3380d4bbd").unwrap()
        );
        assert_eq!(decoded.memo, [b'0'; 34]);
    }

    #[test]
    fn refuses_wrong_input_unsupported_messages_and_extra_outputs() {
        let mut tx = example(EXAMPLE);
        tx.inputs[0].txid.reverse();
        assert!(decode_enhanced_send(&tx.to_bytes()).is_err());
        tx.inputs[0].txid.reverse();
        for index in [0, 1, 2, 10, 18, 19, 27] {
            let mut changed = tx.clone();
            changed.outputs[0].script[index] ^= if index == 19 { 0x80 } else { 1 };
            assert!(
                decode_enhanced_send(&changed.to_bytes()).is_err(),
                "index {index}"
            );
        }
        tx.outputs[1] = tx.outputs[0].clone();
        assert!(decode_enhanced_send(&tx.to_bytes()).is_err());
    }
}
