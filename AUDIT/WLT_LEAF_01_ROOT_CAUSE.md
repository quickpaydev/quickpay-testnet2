# Phase 1 — Root Cause Analysis: `WLT-LEAF-01` (`AUDIT/WLT_LEAF_01_ROOT_CAUSE.md`)

**Baseline Git Commit:** `d9b0090b8c5c683d9e2670a054754df4b964120d`  
**Affected File:** `src/app/wallet_main.cpp`  
**Affected Functions:** `load_wallet_used_leaves` (`L35–55`), `record_wallet_used_leaf` (`L57–90`), `next_wallet_unused_leaf` (`L92–104`), and all 5 signing call sites (`L553–557`, `L603–607`, `L658–662`, `L683–717`, `L802–806`).

---

## 1. How Used-Leaf State Is Persisted & Restored
- CLI wallet stores used WOTS+ leaf indices (`0..127`) per public key in a sidecar JSON file `<wallet_path>.leaves.json` (format: `{ "<pubkey_hex>": [0, 1, ...] }`).
- `load_wallet_used_leaves` opens `<wallet_path>.leaves.json`, parses JSON, and extracts integer elements in `[0..127]` for `pubkey_hex`.
- `next_wallet_unused_leaf` calls `load_wallet_used_leaves`, merges optional RPC `extra_used`, and returns the lowest integer not in `used`.
- `record_wallet_used_leaf` re-reads `<wallet_path>.leaves.json`, inserts `leaf_idx`, writes `<wallet_path>.leaves.json.tmp`, and renames `.tmp` over `.leaves.json`.

## 2. Root Causes Identified
1. **Missing vs. Unreadable File Ambiguity (`L37–38`):** `if (!ifs) return out;` treats permission errors / I/O failures identically to a non-existent file.
2. **Swallowed JSON Parse Exceptions (`L53`, `L68`):** Both `load_wallet_used_leaves` and `record_wallet_used_leaf` wrap `JsonValue::parse` in `catch (...) {}`. Any corrupted or truncated `.leaves.json` silently returns `{}` (`next_wallet_unused_leaf` resets to **leaf `#0`**) and `record_wallet_used_leaf` overwrites the entire file, destroying leaf history for all keys in the wallet.
3. **Silent Filtering of Corrupted Records (`L45–52`):** Non-object roots, non-array key entries, negative/out-of-range indices (`>= 128`), or duplicate/malformed entries are silently ignored rather than failing closed.
4. **Unvalidated Write, Flush & Atomic Replace (`L80–89`):** `record_wallet_used_leaf` ignores `ofs` open/write/flush errors, does not perform OS-level file flush (`FlushFileBuffers` / `fsync`), and ignores `fs::rename` / `fs::remove` `error_code` failures.
5. **Sign-Before-Persist Ordering & No Concurrency Lock (`L553–557`, `L603–607`, `L658–662`, `L683–717`, `L802–806`):** All 5 signing paths call `tx.sign(..., leaf)` / `counter_sign_recipient(..., leaf)` **before** calling `record_wallet_used_leaf(..., leaf)`, with no mutex or atomic reserve-then-sign guard. A crash, disk-full error, or concurrent invocation between signing and persistence allows the same WOTS+ leaf to be allocated again on restart or in a parallel thread.
