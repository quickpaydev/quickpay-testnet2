# QuickPay Chain — Security Audit & Verification Package (`AUDIT/`)

**Verdict:** **`TESTING PASSED — EXTERNAL AUDIT REQUIRED`**  
**Protocol Status:** Frozen (zero consensus, cryptography, `QKH-TLV-3S`, `QP-PQ-SHA3`, script, or monetary changes during audit/remediation).

---

## Submission Entry Points
1. **[result/CLOSURE_CHECKLIST.md](result/CLOSURE_CHECKLIST.md)** — One-page residual-close summary, whitelist, verification results, and protocol-freeze confirmation.
2. **[result/FINAL_SECURITY_AUDIT.md](result/FINAL_SECURITY_AUDIT.md)** — Executive verdict, domain results, residual risks, and Mainnet readiness.
3. **[WLT_LEAF_01_ROOT_CAUSE.md](WLT_LEAF_01_ROOT_CAUSE.md)** & **[result/WLT_LEAF_01_REMEDIATION.md](result/WLT_LEAF_01_REMEDIATION.md)** — `WLT-LEAF-01` (`HIGH`) root cause, fail-closed fix, and `14/14` regression proof.
4. **[result/WALLET_SECURITY_PHASE_2.md](result/WALLET_SECURITY_PHASE_2.md)** — Multi-process OS locking (`4` simultaneous processes) & Qt Desktop Wallet parity (`QT-LEAF-01..04`).
5. **[SOURCE_INVENTORY.md](SOURCE_INVENTORY.md)** — Module-by-module source inventory.

## Raw Verification Logs (`AUDIT/result/logs/`)
- [result/logs/residual_close_verification.log](result/logs/residual_close_verification.log) — Latest re-run (`ctest` `2/2`, `test_wlt_leaf_01` `14/14`, `test_multiprocess_wallet.py` `PASS`).
- [result/logs/ctest_and_wallet_verification.log](result/logs/ctest_and_wallet_verification.log) — `ctest` (`2/2` passed: `QuickPayTests` `10.98s`, `QuickPayNodeTests` `8.94s`), `4`-process OS wallet test (`PASS`), and `14/14` `WLT-LEAF-01` tests (`PASS`).
- [result/logs/unit_pentest_fuzz.log](result/logs/unit_pentest_fuzz.log) — `[DOUBLE-SPEND #1..6]`, `[PENTEST #1..5]`, `[CHAIN-ATK #1..7]`, `[FUZZ #1..3]` (`514` fuzz cases, `0` crashes).
- [result/logs/p2p_rpc_dos.log](result/logs/p2p_rpc_dos.log) — `QuickPayNodeTests` `[1/15]..[15/15]` including `[NET-PEN #1..4]` (`PASS`).
- [result/logs/compiler_warnings.log](result/logs/compiler_warnings.log) — `g++ -Wall -Wextra -Wpedantic` (`0` warnings across 8 core files).

## Reproducible Audit Tests (`AUDIT/tests/`)
- [tests/test_wlt_leaf_01.cpp](tests/test_wlt_leaf_01.cpp) — 14-case fail-closed persistence, crash, fault-injection & concurrency test.
- [tests/test_multiprocess_wallet.py](tests/test_multiprocess_wallet.py) — Multi-process OS `quickpay_wallet.exe` concurrency & corruption test.
