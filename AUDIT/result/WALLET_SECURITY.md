# Phase 7 — Wallet Security Audit (`AUDIT/result/WALLET_SECURITY.md`)

**Status:** `PASS` (after remediation of `WLT-LEAF-01` and `QT-LEAF-01..04` in commit `3dca90c`)

## Controls Verified (`PASS`)
- **CSPRNG Key Generation:** `crypto_random_bytes(32)` uses `BCryptGenRandom` on Windows and `/dev/urandom` loop on POSIX (`src/crypto/crypto.cpp`), failing closed on error.
- **At-Rest Encryption (`QP-SHA3-512-100K`):** `save_wallet` / `load_wallet` in `src/app/wallet_main.cpp:211-315` uses `16`-byte random salt, `16`-byte random nonce, `100,000`-round SHA3-512 KDF, XOR stream cipher, constant-time `32`-byte MAC check, and atomic `.tmp` write.
- **Node-Level Exposure Persistence:** `QuickPayNode` (`exposed_pq_leaves.json`) fails closed on missing/corrupted JSON (`QuickPayNodeTests` `[12/15]`).

---

## Confirmed Vulnerability (Historical — Remediated in `3dca90c`)

### `WLT-LEAF-01` — Silent Fail-Open on Corrupted CLI Wallet `.leaves.json`
- **Severity:** `HIGH`
- **Affected File:** `src/app/wallet_main.cpp`
- **Affected Functions:** `load_wallet_used_leaves` (lines `35–55`), `record_wallet_used_leaf` (lines `57–90`)
- **Root Cause:**
  1. `load_wallet_used_leaves` catches all parse exceptions with `} catch (...) {}` (line `53`) and returns an empty `std::set<uint32_t>`.
  2. `record_wallet_used_leaf` also swallows parse errors on the existing `.leaves.json` (line `68`) and does not verify `ofs.flush()` / stream state before `fs::rename(tmp, path)`.
- **Attack / Failure Prerequisites:** Local disk corruption, truncated write during crash/power loss, or tampered `.leaves.json` on the CLI wallet host.
- **Expected Behavior:** Fail closed with an explicit error refusing to sign new WOTS+ transactions until the operator recovers/syncs leaf state from the chain (`used_pq_leaves_for_address`).
- **Actual Behavior:** `next_wallet_unused_leaf` treats leaf `#0` as unused and signs a new transaction with an already-exposed WOTS+ one-time leaf. If broadcast to a node with a stale/non-synced view (or offline), it risks exposing a second WOTS+ signature on leaf `#0` (forging risk on that leaf), and `record_wallet_used_leaf` overwrites all other keys' leaf records in `.leaves.json`.
- **Security Impact:** Potential WOTS+ one-time key reuse and loss of leaf-tracking history for multi-key CLI wallets after file corruption. *(Note: On-chain/mempool nodes with healthy `exposed_pq_leaves.json` still reject the reused-leaf TX, but the signature material for leaf `#0` is already exposed if generated offline.)*
- **Recommended Remediation (Historical — Now Applied):**
  1. Throw `std::runtime_error` in `load_wallet_used_leaves` and `record_wallet_used_leaf` if `.leaves.json` exists but fails JSON parsing or contains invalid types/indices.
  2. Check `ofs.flush(); if (!ofs) throw ...;` before `fs::rename(tmp, path)` in `record_wallet_used_leaf`.
  3. Add an automated regression test for corrupted CLI `.leaves.json` fail-closed behavior.

---

## Remediation Applied (Commit `3dca90c`)
- **Shared Fail-Closed Leaf Store (`include/quickpay/wallet/leaf_store.hpp`):** Strict JSON validation (rejects `0`-byte, malformed, duplicate, or out-of-range `>= 128` leaves), `CrossProcessFileLock` (`LockFileEx` on Windows / `flock` on POSIX), OS durable sync (`FlushFileBuffers` / `fsync`), atomic replacement (`MoveFileExA` / `rename`), and post-write read-back verification before returning a leaf.
- **CLI & Qt Parity (`src/app/wallet_main.cpp`, `src/app/qt_main.cpp`):** Both wallets use `include/quickpay/wallet/leaf_store.hpp` and reserve leaves **before** signing across all signing paths.
- **Verification:** `14/14` in `test_wlt_leaf_01` and `4`-process simultaneous OS locking in `test_multiprocess_wallet.py` (`PASS`). See [WLT_LEAF_01_REMEDIATION.md](WLT_LEAF_01_REMEDIATION.md), [MULTIPROCESS_WALLET_SECURITY.md](MULTIPROCESS_WALLET_SECURITY.md), and [QT_WALLET_SECURITY.md](QT_WALLET_SECURITY.md).
