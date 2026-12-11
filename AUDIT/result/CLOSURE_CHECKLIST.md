# QuickPay Chain — Residual-Close Checklist (`AUDIT/result/CLOSURE_CHECKLIST.md`)

**Baseline Commit:** `d9b0090b8c5c683d9e2670a054754df4b964120d`  
**Remediation Commit:** `3dca90c684444a87f6ac26de821c6d54428216be`  
**Verdict:** **`TESTING PASSED — EXTERNAL AUDIT REQUIRED`**

---

## 1. Root Cause (`WLT-LEAF-01` & `QT-LEAF-01..04`)
In `src/app/wallet_main.cpp` and `src/app/qt_main.cpp`, `.leaves.json` loading and recording swallowed JSON parse exceptions (`catch (...) {}`), failing open to leaf `#0`, ignoring out-of-range/duplicate indices (`% 128` in Qt), omitting `flush` / OS durable sync checks before atomic rename, and signing transactions before persisting the reserved leaf index without cross-process locking.

## 2. Fix Summary
- **Fail-Closed Loader:** `include/quickpay/wallet/leaf_store.hpp` distinguishes missing files from read/parse errors and rejects `0`-byte, truncated, malformed, non-object, duplicate, or out-of-range (`< 0` or `>= 128`) leaf records.
- **Durable Atomic Write:** Writes `<path>.tmp`, validates write/flush/close state, invokes `FlushFileBuffers` (Windows) / `fsync` (POSIX), atomically replaces (`MoveFileExA` / `rename`), and re-reads/verifies disk state before returning.
- **Reserve-Before-Sign & Cross-Process Locking:** `CrossProcessFileLock` (`LockFileEx` / `flock`) + in-process mutex serialize leaf allocation; all 5 CLI signing paths and all 5 Qt signing paths reserve leaves **before** `tx.sign` / `counter_sign_recipient`.

## 3. Files Touched (Whitelist)
- `include/quickpay/wallet/leaf_store.hpp`
- `src/app/wallet_main.cpp`
- `src/app/qt_main.cpp`
- `.github/workflows/ci.yml`
- `AUDIT/*` (`AUDIT/result/*`, `AUDIT/tests/*`, `AUDIT/README.md`, `AUDIT/SOURCE_INVENTORY.md`, `AUDIT/WLT_LEAF_01_ROOT_CAUSE.md`)

## 4. Tests Added & Passed
- `ctest --test-dir build --output-on-failure`: **`2/2` `PASS`** (`QuickPayTests` `10.48s`, `QuickPayNodeTests` `9.11s`).
- `build/test_wlt_leaf_01.exe`: **`14/14` `PASS`** (corrupt JSON, 0-byte/truncated JSON, OOB/duplicate leaves, `.tmp` interruption, write/rename failure simulation, 8-thread concurrency, crash/restart recovery).
- `python AUDIT/tests/test_multiprocess_wallet.py`: **`PASS`** (`4` simultaneous OS processes -> `[0,1,2,3]`, restart -> `4`, corrupt `.leaves.json` -> `rc=1` fail-closed).
- Sanitizer CI (`.github/workflows/ci.yml` `sanitizers-asan-ubsan`, `sanitizers-tsan` on `ubuntu-latest`): **`CONFIGURED, NOT EXECUTED`** in this Windows environment.
- Raw log: [`logs/residual_close_verification.log`](logs/residual_close_verification.log).

## 5. Protocol Freeze Confirmation
**Zero consensus, cryptography, `QKH-TLV-3S` wire format, `QP-Hash256`, ASERT Q16, `QP-PQ-SHA3` WOTS+ parameters, scripts (`515201` / `76a91403`), monetary rules, reorg depth, activation heights, or P2P protocol behavior changes were made.**

## 6. Residual Risks (By Design Only)
- **51% Majority Hashrate / Selfish Mining:** Inherent to Nakamoto PoW (bounded by `MAX_REORG_DEPTH = 100`).
- **Protocol v7 Activation:** Cross-network TX replay isolation is implemented and tested, currently `PROTOCOL_V7_UNACTIVATED` (`UINT64_MAX`).
- **Linux Sanitizers:** `sanitizers-asan-ubsan` and `sanitizers-tsan` are configured in `.github/workflows/ci.yml` and pending GitHub Actions runner execution.

**Internal residual-close complete; no further internal hardening proposed.**
