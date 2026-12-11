# `WLT-LEAF-01` Remediation Report (`AUDIT/WLT_LEAF_01_REMEDIATION.md`)

**Baseline Git Commit:** `d9b0090b8c5c683d9e2670a054754df4b964120d`  
**Status:** **`FIXED & VERIFIED`** (all 14 `WLT-LEAF-01` regression tests + `QuickPayTests` + `QuickPayNodeTests` passed; changes left uncommitted per instruction)

---

## 1. Original Vulnerability & Root Cause
- **Vulnerability ID:** `WLT-LEAF-01` (`HIGH`)
- **Root Cause Summary:** See [WLT_LEAF_01_ROOT_CAUSE.md](WLT_LEAF_01_ROOT_CAUSE.md).
  1. `load_wallet_used_leaves` and `record_wallet_used_leaf` in `src/app/wallet_main.cpp` swallowed JSON parse errors (`catch (...) {}`), failing open to leaf `#0` and overwriting `.leaves.json` on corruption.
  2. Missing files were not distinguished from unreadable or `0`-byte truncated files, and duplicate / out-of-bounds leaf indices were silently ignored.
  3. `record_wallet_used_leaf` omitted write/flush/close error checks, OS durable sync (`FlushFileBuffers` / `fsync`), and atomic replacement error checking.
  4. All 5 signing call sites in `wallet_main.cpp` signed transactions **before** persisting the leaf index, and lacked exclusive synchronization. (`sweep` also had a vector-reallocation dangling pointer `e->pubkey_hex` after `entries.push_back`.)

---

## 2. Modified & Added Files
- **Added (Wallet-Only Persistence):** `include/quickpay/wallet/leaf_store.hpp`
- **Modified (Wallet CLI Only):** `src/app/wallet_main.cpp`
- **Added (Audit & Regression Suite):** `AUDIT/WLT_LEAF_01_ROOT_CAUSE.md`, `AUDIT/tests/test_wlt_leaf_01.cpp`, `AUDIT/WLT_LEAF_01_REMEDIATION.md`

---

## 3. Exact Code Changes & Security Reasoning
1. **Fail-Closed Strict Loader (`load_wallet_leaf_db_unlocked` in `include/quickpay/wallet/leaf_store.hpp`):**
   - Uses `std::filesystem::exists(path, ec)` to distinguish missing DB (returns empty map) from stat/open/read errors (throws).
   - Rejects `0`-byte existing files, malformed/truncated JSON, non-object roots, invalid pubkey hex keys, non-array values, non-integer or out-of-range (`< 0` or `>= 128`) indices, and duplicate leaf records.
2. **Durable Atomic Persistence (`save_wallet_leaf_db_unlocked`):**
   - Writes to `<path>.tmp`, checks `ofs` after write, flushes and closes with explicit error checks, invokes OS durable sync (`FlushFileBuffers` on Windows; `fsync` on POSIX), and atomically replaces `<path>` (`MoveFileExA(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows; `std::filesystem::rename` on POSIX).
3. **Exclusive Reserve-Before-Sign (`reserve_next_wallet_leaf`):**
   - Protected by `detail::leaf_store_mutex()`.
   - Allocates the next unused leaf, persists it atomically to disk, **re-reads and verifies** persistence on disk, and only then returns the leaf index to `wallet_main.cpp` for `tx.sign` / `counter_sign_recipient`.
4. **Updated All 5 CLI Signing Paths (`src/app/wallet_main.cpp`):**
   - `sign`, `qr-create`, `qr-accept`, `sweep`, and `send` now call `reserve_wallet_leaf_before_sign(...)` **prior** to signing (and `sweep` uses `from_pub` instead of invalidated `e->pubkey_hex`).

---

## 4. Before / After Behavior
| Scenario | Before | After |
|---|---|---|
| Corrupted / truncated `.leaves.json` | Silently returned `{}` -> reused leaf `#0` | Throws explicit error; signing aborted |
| Duplicate or invalid (`>= 128`) leaf index | Silently skipped | Throws explicit error; signing aborted |
| Disk write / flush / atomic replace failure | Ignored errors; signed anyway | Throws explicit error before signing; original DB intact |
| Crash during persistence | Signed first -> leaf lost on crash | Persisted & verified before signing; `.tmp` ignored on restart |
| Concurrent signing | Unsynchronized -> duplicate leaf possible | Exclusive mutex + atomic persist -> unique leaves only |

---

## 5. Regression Test Results
1. **`.\AUDIT\tests\test_wlt_leaf_01.exe` (`14/14` `PASS`):**
   - `[PASS 01/14]` Valid used-leaf database
   - `[PASS 02/14]` Empty JSON database (`{}`)
   - `[PASS 03/14]` Missing database initializes safely
   - `[PASS 04/14]` Corrupted JSON fails closed
   - `[PASS 05/14]` Truncated JSON (`0`-byte & mid-token) fails closed
   - `[PASS 06/14]` Invalid leaf index (`-1`, `128`, string) fails closed
   - `[PASS 07/14]` Duplicate leaf records fail closed
   - `[PASS 08/14]` Interrupted `.tmp` write preserves main DB
   - `[PASS 09/14]` Disk write failure aborts signing & preserves leaf `#0`
   - `[PASS 10/14]` Failed atomic replacement aborts signing & preserves DB
   - `[PASS 11/14]` Concurrent signing (`8` threads) allocated `8` unique leaves `[2..9]`
   - `[PASS 12/14]` Simulated crash during persistence preserves `[0..2]` & resumes at `3`
   - `[PASS 13/14]` Application restart preserves reserved leaves `[0,1]` -> `2`
   - `[PASS 14/14]` Recovery after corruption safely reserves leaf `#4`
2. **`ctest --test-dir build --output-on-failure` (`2/2` `PASS`, `18.76s`):**
   - `QuickPayTests`: `Passed` (`10.06s`)
   - `QuickPayNodeTests`: `Passed` (`8.70s`)

---

## 6. Protocol Integrity Verification & Git Diff Summary
- `git diff --name-only HEAD`:
  - `src/app/wallet_main.cpp`
- Untracked additions:
  - `include/quickpay/wallet/leaf_store.hpp`
  - `AUDIT/`
- **Zero** changes to consensus (`state.cpp`, `block.cpp`), cryptography (`crypto.cpp`), transactions (`transaction.cpp`), TLV wire (`tlv_wire.cpp`), networking (`node.cpp`, `rpc_server.cpp`), or monetary/difficulty parameters (`network.cpp`).

## 7. Remaining Risks
- **Multi-process CLI invocation:** `detail::leaf_store_mutex()` synchronizes concurrent threads in-process; if two separate `quickpay_wallet` OS processes are launched simultaneously against the exact same wallet file, an OS-level advisory file lock (`.lock`) would be needed for strict cross-process exclusion.
- **Qt Desktop Wallet (`src/app/qt_main.cpp`):** Out of scope for this CLI remediation; should be checked separately for parity if needed.
