use libwallet::models::transaction as tx;
use libwallet::{Env, SqlValue};

fn env() -> Env {
    let env = Env::init_memory().unwrap();
    tx::init(&env).unwrap();
    env
}

#[test]
fn fetch_with_amounts_and_raw_base64() {
    let env = env();
    env.exec(
        r#"INSERT INTO "Transaction" ("Id","Type","Asset","From","To","Gas","GasPrice","MaxFeePerGas","MaxPriorityFeePerGas","Fee","Nonce","Format","Raw","Hash","URL","Network","Amount","Value","Data","Created") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)"#,
        vec![
            SqlValue::Text("tx-1".into()),
            SqlValue::Text("transfer".into()),
            SqlValue::Text("evm.1.NATIVE".into()),
            SqlValue::Text("acct-1".into()),
            SqlValue::Text("0xdead".into()),
            SqlValue::Int(21000),
            SqlValue::Text("".into()),
            SqlValue::Text("".into()),
            SqlValue::Text("".into()),
            SqlValue::Text(r#"{"v":"210000000000000","e":18,"f":0.00021}"#.into()),
            SqlValue::Int(7),
            SqlValue::Text("eip1559".into()),
            SqlValue::Blob(vec![0x02, 0xf8, 0x6c]), // raw tx bytes
            SqlValue::Text("0xhash".into()),
            SqlValue::Text("".into()),
            SqlValue::Text("net-1".into()),
            SqlValue::Text(r#"{"v":"1000000000000000000","e":18,"f":1.0}"#.into()),
            SqlValue::Null,
            SqlValue::Text("".into()),
            SqlValue::Text("2026-01-01T00:00:00.000000000Z".into()),
        ],
    )
    .unwrap();

    let t = tx::fetch(&env, "tx-1").unwrap().expect("found");
    assert_eq!(t.kind, "transfer");
    assert_eq!(t.gas, 21000);
    assert_eq!(t.nonce, 7);
    assert_eq!(t.amount.as_ref().unwrap().to_display_string(), "1.000000000000000000");
    assert_eq!(t.fee.as_ref().unwrap().exp(), 18);
    assert!(t.value.is_none());
    assert_eq!(t.raw, "Avhs"); // base64 of [0x02,0xf8,0x6c]

    let j = serde_json::to_value(&t).unwrap();
    assert_eq!(j["type"], "transfer"); // lowercase keys
    assert_eq!(j["raw"], "Avhs");
    assert_eq!(j["amount"]["v"], "1000000000000000000");
    // omitempty: empty from-less fields dropped; value (None) dropped
    assert!(j.get("value").is_none());
    assert!(j.get("url").is_none());
    assert!(j.get("data").is_none());
}

#[test]
fn list_and_missing() {
    let env = env();
    assert!(tx::list(&env).unwrap().is_empty());
    assert!(tx::fetch(&env, "tx-none").unwrap().is_none());
}

#[test]
fn convert_to_fiat_uses_network_native_symbol() {
    use std::time::Duration;
    let env = env();
    // A tx on the ephemeral evm.1 network (native symbol resolves to ETH),
    // amount = 2 ETH.
    env.exec(
        r#"INSERT INTO "Transaction" ("Id","Type","Asset","From","To","Gas","GasPrice","MaxFeePerGas","MaxPriorityFeePerGas","Fee","Nonce","Format","Raw","Hash","URL","Network","Amount","Value","Data","Created") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)"#,
        vec![
            SqlValue::Text("tx-2".into()),
            SqlValue::Text("transfer".into()),
            SqlValue::Text("evm.1.NATIVE".into()),
            SqlValue::Text("acct-1".into()),
            SqlValue::Text("0xdead".into()),
            SqlValue::Int(21000),
            SqlValue::Text("".into()),
            SqlValue::Text("".into()),
            SqlValue::Text("".into()),
            SqlValue::Null,
            SqlValue::Int(0),
            SqlValue::Text("".into()),
            SqlValue::Blob(vec![]),
            SqlValue::Text("".into()),
            SqlValue::Text("".into()),
            SqlValue::Text("evm.1".into()),
            SqlValue::Text(r#"{"v":"2000000000000000000","e":18,"f":2.0}"#.into()),
            SqlValue::Null,
            SqlValue::Text("".into()),
            SqlValue::Text("2026-01-01T00:00:00.000000000Z".into()),
        ],
    )
    .unwrap();

    // ETH = $3000.
    env.cache_store(
        libwallet::quote::CACHE_KEY,
        br#"[{"id":1027,"name":"Ethereum","symbol":"ETH","quote":{"USD":{"price":3000.0}}}]"#,
        Duration::from_secs(300),
    )
    .unwrap();

    let mut t = tx::fetch(&env, "tx-2").unwrap().unwrap();
    assert!(t.convert_to(&env, "USD").unwrap(), "conversion applied");
    // 2 ETH * $3000 = $6000.
    assert_eq!(t.fiat_amount.as_ref().unwrap().to_display_string(), "6000.00000000");
    assert_eq!(t.fiat_currency, "USD");

    let j = serde_json::to_value(&t).unwrap();
    assert_eq!(j["fiat_currency"], "USD");
    assert_eq!(j["fiat_quote"]["price"], 3000.0);
}

#[test]
fn history_filters_before_limit_and_breaks_timestamp_ties() {
    use libwallet::models::{account, network};

    let env = env();
    account::init(&env).unwrap();
    network::init(&env).unwrap();
    env.exec(r#"INSERT INTO "Account" ("Id", "Address") VALUES ('acct-alice', '0xAaBb')"#, vec![]).unwrap();
    let stored = network::network_id_for("evm", "1");
    network::save(&env, &network::fetch(&env, "evm.1").unwrap().unwrap()).unwrap();

    let timestamp = "2026-01-01T00:00:00.000000001Z";
    for (id, from, network, asset, created) in [
        ("z", "0xother", "evm.1", "NATIVE", timestamp),
        ("y", "0xaabb", "evm.10", "NATIVE", timestamp),
        ("x", "0xaabb", "", "evm.10.NATIVE", timestamp),
        ("c", "0xaabb", "", "evm.1.NATIVE", timestamp),
        ("b", "0xaabb", stored.as_str(), "NATIVE", timestamp),
        ("a", "acct-alice", "evm.1", "NATIVE", timestamp),
        ("u", "0xaabb", "evm.1", "NATIVE", ""),
    ] {
        tx::persist(&env, &tx::Transaction {
            id: id.into(), from: from.into(), network: network.into(), asset: asset.into(),
            created: created.into(), ..Default::default()
        }).unwrap();
    }
    let mut before = None;
    for (i, id) in ["c", "b", "a", "u"].iter().enumerate() {
        let chain = if i % 2 == 0 { "evm.1" } else { &stored };
        let rows = tx::list_page(&env, Some("acct-alice"), Some(chain), before, 1).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(&rows[0].id, id);
        before = Some(tx::parse_cursor(&format!("{}|{id}", rows[0].created)).unwrap());
    }
    assert!(tx::list_page(&env, None, None, before, 1).unwrap().is_empty());
    let cutoff = tx::parse_cursor("2026-01-01T09:00:00+09:00").unwrap();
    assert_eq!(tx::list_page(&env, None, None, Some(cutoff), 50).unwrap().len(), 1);
    assert!(tx::parse_cursor("not-a-time").is_err());
    assert!(tx::parse_cursor("2026-01-01T00:00:00Z|").is_err());
    assert!(tx::list_page(&env, None, Some("unknown"), None, 1).unwrap().is_empty());
    assert!(tx::list_page(&env, Some("unknown"), None, None, 1).unwrap().is_empty());
    tx::clear(&env, Some("acct-alice"), Some("evm.1")).unwrap();
    assert_eq!(tx::list(&env).unwrap().len(), 3);
}

#[test]
fn history_caps_page_size() {
    let env = env();
    for n in 0..205 {
        tx::persist(&env, &tx::Transaction { id: format!("tx-{n}"), ..Default::default() }).unwrap();
    }
    assert_eq!(tx::list_page(&env, None, None, None, u64::MAX).unwrap().len(), 200);
}
