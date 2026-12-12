//! wasm-bindgen bindings for the browser wallet. Thin wrappers over
//! [`crate::walletcore`] — all crypto logic lives there and is unit-tested on
//! native; this module only marshals strings/objects across the JS boundary and
//! turns `Err(String)` into a thrown JS exception. Compiled only for wasm32.

use wasm_bindgen::prelude::*;

use crate::walletcore;

fn js_err(e: String) -> JsValue {
    JsValue::from_str(&e)
}

/// Generate a fresh BIP-39 mnemonic (`words` = 12, 15, 18, 21 or 24).
#[wasm_bindgen]
pub fn generate_mnemonic(words: u32) -> Result<String, JsValue> {
    walletcore::generate_mnemonic(words).map_err(js_err)
}

/// Whether `mnemonic` is a valid BIP-39 phrase.
#[wasm_bindgen]
pub fn validate_mnemonic(mnemonic: &str) -> bool {
    walletcore::validate_mnemonic(mnemonic)
}

/// Derive the EVM / Bitcoin / Solana addresses, returned as a JS object
/// `{ evm, bitcoin, solana }`. `passphrase` is the BIP-39 passphrase (the "25th
/// word"); pass `""` for none.
#[wasm_bindgen]
pub fn derive_addresses(mnemonic: &str, passphrase: &str) -> Result<JsValue, JsValue> {
    let a = walletcore::derive_addresses(mnemonic, passphrase).map_err(js_err)?;
    serde_wasm_bindgen::to_value(&a).map_err(|e| js_err(e.to_string()))
}

/// Password-encrypt `plaintext` (the mnemonic) into a base64 vault blob.
#[wasm_bindgen]
pub fn encrypt_blob(plaintext: &str, password: &str) -> Result<String, JsValue> {
    walletcore::encrypt(plaintext, password).map_err(js_err)
}

/// Decrypt a vault blob; throws on a wrong password or tampering.
#[wasm_bindgen]
pub fn decrypt_blob(blob: &str, password: &str) -> Result<String, JsValue> {
    walletcore::decrypt(blob, password).map_err(js_err)
}

/// A vault blob's format version (1 = PBKDF2, 2 = Argon2id); throws if the
/// blob isn't a vault. Needs no password.
#[wasm_bindgen]
pub fn blob_version(blob: &str) -> Result<u8, JsValue> {
    walletcore::vault_version(blob).map_err(js_err)
}

/// The format version `encrypt_blob` writes.
#[wasm_bindgen]
pub fn blob_current_version() -> u8 {
    walletcore::VAULT_VERSION - b'0'
}

/// Re-seal an older vault blob with the current KDF, same plaintext and
/// password: returns the new blob, or `undefined` if `blob` is already
/// current. Throws on a wrong password. The caller keeps the old blob until
/// the new one is stored and read back.
#[wasm_bindgen]
pub fn upgrade_blob(blob: &str, password: &str) -> Result<Option<String>, JsValue> {
    walletcore::upgrade(blob, password).map_err(js_err)
}

/// EIP-191 personal_sign; returns the 0x-hex 65-byte signature. `passphrase`
/// must be the same one the signing address was derived with.
#[wasm_bindgen]
pub fn sign_evm_personal(mnemonic: &str, passphrase: &str, message: &str) -> Result<String, JsValue> {
    walletcore::sign_evm_personal(mnemonic, passphrase, message).map_err(js_err)
}

/// Sign an EVM transaction (`tx_json` = the JSON object). Returns 0x-hex raw tx.
#[wasm_bindgen]
pub fn sign_evm_tx(mnemonic: &str, passphrase: &str, tx_json: &str) -> Result<String, JsValue> {
    walletcore::sign_evm_tx(mnemonic, passphrase, tx_json).map_err(js_err)
}

/// Sign a native SOL transfer. Returns the base58 signed transaction.
#[wasm_bindgen]
pub fn sign_solana_transfer(mnemonic: &str, passphrase: &str, tx_json: &str) -> Result<String, JsValue> {
    walletcore::sign_solana_transfer(mnemonic, passphrase, tx_json).map_err(js_err)
}

/// Sign a P2WPKH Bitcoin transaction. Returns the raw signed tx as hex.
#[wasm_bindgen]
pub fn sign_bitcoin_tx(mnemonic: &str, passphrase: &str, tx_json: &str) -> Result<String, JsValue> {
    walletcore::sign_bitcoin_tx(mnemonic, passphrase, tx_json).map_err(js_err)
}

// ─────────────────────────────────────────────────────────────────────────────
// Real request API — drives the same `dispatch::handle_request` the native C
// FFI uses, exposing every offline handler (wallet/account/keygen/sign/
// tx-build/…) to the browser. The networking handlers are gated out on wasm, so
// these calls never touch the network and can be synchronous.
//
// The browser is single-threaded, so sessions live in a thread-local registry
// keyed by a small integer handle (no Arc/Mutex sharing needed).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use crate::dispatch;
use crate::handle::Handle;
use crate::handlers;
use crate::Env;

thread_local! {
    static HANDLES: RefCell<HashMap<u32, Rc<Handle>>> = RefCell::new(HashMap::new());
    static NEXT_ID: Cell<u32> = const { Cell::new(1) };
}

/// Open a new in-memory libwallet session and return its handle id. Mirrors the
/// native `LibwalletInit` (minus the data-dir: the browser has no filesystem, so
/// storage is the in-memory DB and persistence is the host's concern).
#[wasm_bindgen]
pub fn libwallet_init() -> Result<u32, JsValue> {
    // Surface Rust panics as console errors (a panic otherwise aborts with an
    // opaque "unreachable" RuntimeError).
    console_error_panic_hook::set_once();
    let env = Env::init_memory().map_err(|e| js_err(e.to_string()))?;
    handlers::init_models(&env).map_err(|e| js_err(e.to_string()))?;
    let handle = Rc::new(Handle::new(env));
    let id = NEXT_ID.with(|n| {
        let id = n.get();
        n.set(id + 1);
        id
    });
    HANDLES.with(|h| h.borrow_mut().insert(id, handle));
    Ok(id)
}

/// Dispatch a JSON request against the session and resolve with the JSON
/// response — the async analogue of the native `LibwalletRequest`. Returns a
/// JS `Promise<string>`: browser handlers (RemoteKey upload, spot
/// ceremonies) drive async I/O, while offline handlers resolve immediately.
/// The request/response contract is identical to the native FFI.
#[wasm_bindgen]
pub fn libwallet_request(handle: u32, mut request_json: String) -> js_sys::Promise {
    let h = HANDLES.with(|m| m.borrow().get(&handle).cloned());
    wasm_bindgen_futures::future_to_promise(async move {
        let out = match h {
            Some(h) => dispatch::handle_request_async(&h, &request_json).await,
            None => r#"{"result":"error","error":"invalid handle","code":500}"#.to_string(),
        };
        purecrypto::zeroize::Zeroize::zeroize(&mut request_json);
        Ok(JsValue::from_str(&out))
    })
}

/// Register (or, with a null `cb`, this is a no-op) a host event callback: the
/// session's `env.broadcast(json)` invokes `cb(json)`. Mirrors the native
/// `LibwalletSetEventCallback`.
#[wasm_bindgen]
pub fn libwallet_set_event_callback(handle: u32, cb: js_sys::Function) {
    if let Some(h) = HANDLES.with(|m| m.borrow().get(&handle).cloned()) {
        h.env.set_event_sink(Some(Box::new(move |json: &str| {
            let _ = cb.call1(&JsValue::NULL, &JsValue::from_str(json));
        })));
    }
}

/// Tear down a session, dropping its Env (and in-memory DB).
#[wasm_bindgen]
pub fn libwallet_destroy(handle: u32) {
    HANDLES.with(|h| {
        h.borrow_mut().remove(&handle);
    });
}
