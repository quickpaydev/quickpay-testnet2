# Phase 2 — Cryptographic Security Tests (`AUDIT/CRYPTOGRAPHY_TESTS.md`)

**Status:** `PASS` (verified via `QuickPayTests` & source inspection, zero core code modified)

## 1. SHA3-256 / `QP-Hash256` Verification
| Test Case | Target Function / File | Result | Evidence |
|---|---|---|---|
| NIST FIPS 202 SHA3-256 empty & known-answer vectors | `sha3_256` (`src/crypto/crypto.cpp`) | `PASS` | `test_sha3_256_and_hash256` in `QuickPayTests` |
| Double-SHA3-256 (`QP-Hash256`) determinism | `hash256` (`src/crypto/crypto.cpp`) | `PASS` | `test_sha3_256_and_hash256` & `Sha3Midstate` parity check (`test_miner_midstate_and_prefix_comparison`) |
| Block commitment (`Tag 04` Merkle + `Tag 31` TX list hash) | `compute_commitment_merkle_root`, `validate_block` (`src/chain/state.cpp`) | `PASS` | `[CHAIN-ATK #3]` rejects 1-char tamper in `merkle_root` and `p2p_tx_list_hash` |

## 2. `QP-PQ-SHA3` (Stateful WOTS+ & 7-Level Merkle Tree) Verification
| Test Case | Target Function / File | Result | Evidence |
|---|---|---|---|
| Valid signature & tampered message/sig/pubkey rejection | `QuantumHashSignatureScheme::verify` (`src/crypto/crypto.cpp`) | `PASS` | `test_quantum_resistant_pq_sha3` |
| Zero / trivial / identity pubkeys (`00..00`, `01 00..00`, `02 00..00`, `03 00..00`) | `QuantumHashSignatureScheme::verify`, `Ed25519SignatureScheme::verify` | `PASS` | `[CHAIN-ATK #4]` all rejected |
| Out-of-bounds leaf index (`leaf_idx >= 128`) | `QuantumHashSignatureScheme::sign` | `PASS` | `[CHAIN-ATK #4]` throws `std::out_of_range` |
| One-time leaf reuse across TXs / RBF / Payer-Recipient collision | `Mempool::add_tx` (`src/node/mempool.cpp`) | `PASS` | `[DOUBLE-SPEND #2]`, `[PENTEST #4]` rejected (`"WOTS+ one-time leaf #0 already used/exposed"`) |
| Concurrent leaf reservation & P2P/local/reorg races | `QuickPayNode`, `Mempool` | `PASS` | `QuickPayNodeTests` `[11/14]`–`[13/14]` (`8` concurrent threads, `0` double-reservations) |
| Node `exposed_pq_leaves.json` fail-closed recovery | `load_exposed_pq_leaves_unlocked` (`src/node/node.cpp`) | `PASS` | `QuickPayNodeTests` `[12/14]` (`test_wots_exposure_db_persistence_and_fail_closed`) |
| Protocol v8 `QPL-Upgrade` epoch rotation & old-key retirement | `apply_block_to_state` (`src/chain/state.cpp`) | `PASS` | `test_qpl_upgrade_protocol` & live Testnet `[ATTACK B]` (`"Transaction pubkey does not match active upgraded WOTS+ epoch key"`) |
| **CLI Wallet `.leaves.json` corruption handling** | `load_wallet_used_leaves` (`src/app/wallet_main.cpp:35-55`) | **`FAIL`** | **Finding `WLT-LEAF-01` (HIGH):** Swallows JSON parse error and returns empty set (fail-open to leaf `#0`). See `WALLET_SECURITY.md`. |
