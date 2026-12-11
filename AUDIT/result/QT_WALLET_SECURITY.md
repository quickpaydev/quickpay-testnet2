# Qt Desktop Wallet WOTS+ Leaf Security Audit (`AUDIT/QT_WALLET_SECURITY.md`)

**Status:** `PASS` (Qt Desktop Wallet `src/app/qt_main.cpp` updated to use `include/quickpay/wallet/leaf_store.hpp` and compiled cleanly; runtime GUI interaction `NOT TESTED` in headless environment)

---

## 1. Files & Functions Inspected
- `src/app/qt_main.cpp`: `leaves_file_path` (`L887`), `load_used_pq_leaves` (`L892–911`), `record_used_pq_leaf` (`L913–946`), `merge_used_pq_leaves` (`L948–985`), `next_unused_pq_leaf` (`L1084`), and all 5 signing call sites (`QPL-Upgrade` `L2412`, `Sweep` `L2741–2786`, `Send` `L2845–2893`, `QR Barcode` `L3089–3221`, `QR Accept` `L3359–3365`).

## 2. Vulnerabilities Identified in Qt Wallet (`QT-LEAF-01`..`04`)
1. **`QT-LEAF-01` (`HIGH`):** `load_used_pq_leaves`, `record_used_pq_leaf`, and `merge_used_pq_leaves` caught all exceptions (`catch (...) {}`), failing open to leaf `#0` and overwriting `.leaves.json` on JSON corruption.
2. **`QT-LEAF-02` (`MEDIUM`):** Used `% QuantumHashSignatureScheme::LEAF_COUNT` (`% 128`) on loaded/merged integers instead of rejecting out-of-range indices.
3. **`QT-LEAF-03` (`HIGH`):** Ignored write/flush/close errors, omitted `FlushFileBuffers` / `fsync`, and called `fs::remove(path)` before retrying `fs::rename(tmp, path)`.
4. **`QT-LEAF-04` (`HIGH`):** All 5 signing flows signed transactions **before** calling `record_used_pq_leaf` (and `QR Barcode` used a stale `local_used` snapshot across a background thread).

## 3. Remediation Applied in `src/app/qt_main.cpp`
- Unified Qt Wallet leaf persistence onto `quickpay::wallet::*` (`include/quickpay/wallet/leaf_store.hpp`), giving Qt identical fail-closed JSON validation, OS durable sync, atomic replacement, and `CrossProcessFileLock` protection.
- Updated all 5 Qt signing paths (`QPL-Upgrade`, `Sweep`, `Send`, `QR Barcode` background thread, `QR Accept`) to call `reserve_used_pq_leaf(...)` / `quickpay::wallet::reserve_next_wallet_leaf(...)` **before** calling `tx.sign` / `counter_sign_recipient`.

## 4. Test & Build Results
- **`cmake --build build_qt --target quickpay_qt -j 8`:** `PASS` (`Command exited with code 0`, `qt/quickpay_qt.exe` linked cleanly).
- **Persistence / Corruption / Concurrency Parity:** Covered by `test_wlt_leaf_01.exe` (`14/14` `PASS`) and `test_multiprocess_wallet.py` (`PASS`) against the shared `leaf_store.hpp` engine.
- **Interactive Qt GUI Click-Through:** `NOT TESTED` (headless CLI session; manual GUI smoke test recommended).
