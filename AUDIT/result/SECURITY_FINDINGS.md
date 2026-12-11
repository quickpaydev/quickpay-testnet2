# QuickPay Chain — Security Findings (`AUDIT/SECURITY_FINDINGS.md`)

## Remediated Finding (Historical Root Cause Preserved)

### `WLT-LEAF-01` — Silent Fail-Open on Corrupted CLI Wallet `.leaves.json`
- **Vulnerability ID:** `WLT-LEAF-01`
- **Severity:** `HIGH`
- **Status:** `FIXED & VERIFIED` (commit `3dca90c`; see [WLT_LEAF_01_REMEDIATION.md](WLT_LEAF_01_REMEDIATION.md))
- **Affected File:** `src/app/wallet_main.cpp` (and shared parity fix in `src/app/qt_main.cpp` via `include/quickpay/wallet/leaf_store.hpp`)
- **Affected Functions:** `load_wallet_used_leaves` (`L35–55`), `record_wallet_used_leaf` (`L57–90`)
- **Root Cause:** `load_wallet_used_leaves` wraps JSON parsing in `catch (...) {}` and returns an empty set `{}` on parse failure. `record_wallet_used_leaf` also swallows parse errors on the existing file and does not check `ofs.flush()` before `fs::rename(tmp, path)`.
- **Attack / Failure Prerequisites:** Truncated or corrupted `<wallet>.leaves.json` (e.g., power loss or disk corruption).
- **Reproduction Steps:** Truncate/corrupt `wallet.json.leaves.json`, then run a CLI spend with `quickpay_wallet`.
- **Expected Behavior:** Fail closed with an explicit error refusing to sign new WOTS+ transactions until the operator syncs/recovers leaf state from on-chain `used_pq_leaves_for_address`.
- **Actual Behavior:** `next_wallet_unused_leaf` treats leaf `#0` as unused, signs with an already-exposed WOTS+ leaf, and `record_wallet_used_leaf` overwrites all other keys' leaf history in `.leaves.json`.
- **Security Impact:** Exposure of two WOTS+ signatures on the same one-time leaf if generated offline (weakening WOTS+ security for that leaf) and loss of multi-key leaf tracking state.
- **Recommended Remediation (Applied in `3dca90c`):** Throw `std::runtime_error` on malformed `.leaves.json`, validate `ofs.flush()` and OS durable sync before atomic rename, lock across processes, and reserve before signing via `include/quickpay/wallet/leaf_store.hpp`.
- **Regression Test:** `PASS` (`14/14` in [../tests/test_wlt_leaf_01.cpp](../tests/test_wlt_leaf_01.cpp) + `4`-process OS test in [../tests/test_multiprocess_wallet.py](../tests/test_multiprocess_wallet.py); see [WLT_LEAF_01_REMEDIATION.md](WLT_LEAF_01_REMEDIATION.md)).

---

## Previously Remediated Issues Verified in This Session
1. **`MEMPOOL-EVICT-01` (`MEDIUM` — `PASS`):** `src/node/mempool.cpp:336-347` — Fixed unconditional eviction of higher-fee TXs by lower-fee TXs when mempool is full. Verified by `[PENTEST #5]`.
2. **`P2P-BAN-01` (`LOW` — `NEEDS REVIEW` / Verified by source):** `src/node/node.cpp:741-750, 982-988` — Added `600s` TTL to inbound IP bans instead of permanent in-memory lockouts.
3. **`QPQR-EPOCH-01` (`HIGH` — `PASS`):** `src/chain/transaction.cpp`, `mempool.cpp`, `state.cpp`, `block.cpp`, `qt_main.cpp` — Enabled `QPQR-R` (`515201`) support for `QPL-Upgrade` Epoch-1+ accounts. Verified by `test_qpl_upgrade_protocol`.
