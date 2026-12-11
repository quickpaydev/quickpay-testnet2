# Multi-Process Wallet Security Audit (`AUDIT/MULTIPROCESS_WALLET_SECURITY.md`)

**Status:** `PASS` (Cross-process OS file locking implemented and verified with 4 simultaneous independent `quickpay_wallet.exe` processes)

---

## 1. Files & Functions Inspected
- `include/quickpay/wallet/leaf_store.hpp`: `detail::CrossProcessFileLock`, `load_wallet_used_leaves`, `record_wallet_used_leaf`, `merge_wallet_used_leaves`, `reserve_next_wallet_leaf`
- `src/app/wallet_main.cpp`: `reserve_wallet_leaf_before_sign`, `sign-tx`, `qr-create`, `qr-accept`, `sweep`, `send`

## 2. Vulnerability Identified & Remediated (`MP-LEAF-01`)
- **Finding:** Before Phase 2, `detail::leaf_store_mutex()` only synchronized threads within a single process. Launching two independent `quickpay_wallet.exe` processes simultaneously against the same wallet file could read the same `.leaves.json` state and allocate the same WOTS+ leaf.
- **Remediation:** Added `detail::CrossProcessFileLock` in `include/quickpay/wallet/leaf_store.hpp` acquiring an OS-level exclusive lock on `<wallet_path>.leaves.lock` (`LockFileEx(..., LOCKFILE_EXCLUSIVE_LOCK)` on Windows; `flock(..., LOCK_EX)` on POSIX) around all `.leaves.json` reads, merges, and reserve-before-sign writes.

## 3. Multi-Process OS Test Results (`AUDIT/tests/test_multiprocess_wallet.py`)
| Test Case | Result | Evidence |
|---|---|---|
| `4` simultaneous `quickpay_wallet.exe sign-tx` OS processes on one wallet | `PASS` | Allocated 4 distinct leaves `[0, 1, 2, 3]` with `0` collisions (`rc=0` for all 4) |
| Post-restart sequential `sign-tx` | `PASS` | Resumed cleanly at leaf `#4` |
| Corrupted `.leaves.json` in CLI process | `PASS` | Failed closed with `rc=1` (no fallback to leaf `#0`) |
| `14/14` `test_wlt_leaf_01.exe` persistence/crash/fault-injection tests | `PASS` | All `14/14` passed |

## 4. Remaining Risks
- OS-level advisory/mandatory locks require `.leaves.json` and `.leaves.lock` to reside on a local filesystem supporting `LockFileEx` / `flock` (network/SMB mounts with disabled locking are unsupported).
