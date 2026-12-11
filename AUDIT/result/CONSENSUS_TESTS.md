# Phase 4 — Block & Consensus Security Tests (`AUDIT/CONSENSUS_TESTS.md`)

**Status:** `PASS` across all tested consensus invariants (`QuickPayTests` & `QuickPayNodeTests`).

| Attack / Invariant | Result | Observed Output / Evidence |
|---|---|---|
| Coinbase inflation (+1 base unit above scheduled reward, `[CHAIN-ATK #1]`) | `PASS` (Blocked) | `valid=false reason="Coinbase amount exceeds scheduled block reward (Tag 12)"` |
| Future timestamp (`+1000s > +300s` limit) & `MTP-11` past-timestamp warp (`[CHAIN-ATK #2]`) | `PASS` (Blocked) | `future_valid=false past_valid=false reason="Block timestamp precedes parent timestamp"` |
| `Tag 04` Merkle root & `Tag 31` TX list hash tampering (`[CHAIN-ATK #3]`) | `PASS` (Blocked) | Both rejected (`Tag 04 Merkle root mismatch` / `Tag 31 P2P TX list hash mismatch`) |
| `Tag 63` block hash & PoW difficulty target mismatch | `PASS` (Blocked) | `test_assert_diff_and_tamper_verification` |
| `Work128` 128-bit cumulative chain work (no `uint64_t` overflow) | `PASS` | `test_adversarial_security_hardening` in `QuickPayTests` |
| Fork / reorg balance & nonce conservation (`[DOUBLE-SPEND #6]`) | `PASS` | Heavier 2-block Branch B cleanly rolled back Branch A TX: `atk_bal=39.99000000 atk_nonce=1` |
| Deep reorg exceeding `MAX_REORG_DEPTH = 100` (`[CHAIN-ATK #7]`) | `PASS` (Blocked) | `valid=false reason="Reorg rejected: exceeds MAX_REORG_DEPTH (100)"` |
| Protocol v8 `QPL-Upgrade` hijack / `<10%` leaves / wrong cost / `ref_txid` reuse | `PASS` (Blocked) | `test_qpl_upgrade_protocol` (`QuickPayTests`) & `test_qpl_upgrade_penetration_and_reorg` (`QuickPayNodeTests`) |
| Protocol v9 Testnet `6s` target block time boundary (`height >= 25350`) | `PASS` | `target_block_time_at(tn, 25349) == 10`, `target_block_time_at(tn, 25350) == 6` |
| 51% majority-hashrate / selfish-mining attack | `NEEDS REVIEW` | Inherent Nakamoto PoW property; mitigated only by `MAX_REORG_DEPTH = 100` and checkpoints. |
