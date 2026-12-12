# TODO

* Improve wallet reshare operation (needs updates in the TSS library)
* Solana SPL sends: port the Token-2022 transfer-fee path and simulation-based
  compute-unit sizing (currently a fixed CU limit; fee-extension mints 501)
* mpurse_sendAsset (refused with 4200 for now): to compose server-side, decode
  the Counterparty OP_RETURN (Monaparty prefix, message type, asset id,
  quantity, recipient) so the prompt shows and checks what is signed, scale
  Mpurse's display-unit `amount` by asset divisibility, validate `create_send`
  against a live node and settle the default endpoint
* Author Rust cross-compile release steps for any remaining targets (Windows)
