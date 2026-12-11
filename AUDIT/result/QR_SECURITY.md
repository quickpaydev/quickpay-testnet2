# Phase 8 — `QPQR-R` Payment Security (`AUDIT/QR_SECURITY.md`)

**Status:** `PASS`

| Attack Scenario | Result | Evidence |
|---|---|---|
| Stripped recipient counter-signature (`a_sig` only, `script = "515201"`) | `PASS` (Blocked) | `[PENTEST #4]` rejected by `verify_signature_for_network` / `Mempool::add_tx` |
| Trailing-byte signature malleation (`sig + "00"`) | `PASS` (Blocked) | `[PENTEST #4]` rejected (exact `a_sig_len + b_pub_len + b_sig_len` check) |
| Amount / `to` / `nonce` tampering after payer or recipient sign | `PASS` (Blocked) | `[PENTEST #4]` signature verification fails |
| Payer & Recipient reusing identical WOTS+ leaf index (`0` and `0`) | `PASS` (Blocked) | `[PENTEST #4]` `"QPQR-R Payer and Recipient cannot reuse the same WOTS+ leaf index"` |
| Cross-network `QPQR-R` payer/recipient mismatch (`v7`) | `PASS` (Blocked) | `test_v7_network_replay_isolation` |
| `QPL-Upgrade` Epoch-1+ `QPQR-R` recipient pubkey spoofing | `PASS` (Blocked) | `test_qpl_upgrade_protocol`: `verify_signature_for_network` rejects mismatched `expected_recipient_pk` |
| Truncated / mutated `QPQR-R:B` Base45 barcode | `PASS` (Blocked) | `[FUZZ #2]` `257/257` rejected, `crashes=0` |
| Duplicate `QPQR-R` settlement replay | `PASS` (Blocked) | `[DOUBLE-SPEND #5a/#5b]` rejected (`Duplicate transaction` / `Invalid sender account nonce`) |
