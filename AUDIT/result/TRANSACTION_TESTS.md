# Phase 3 — Transaction Security Tests (`AUDIT/TRANSACTION_TESTS.md`)

**Model Verified:** QuickPay uses an **Account-Based Model** (`balances[addr]`, `nonces[addr]`), not UTXO. Every transaction satisfies `amount > 0`, `fee >= 0`, and `balances[from] >= amount + fee` (with `balances[from]` debited and `balances[to]` credited; `QPL-Upgrade` credits `256.00000000` QP to the block miner).

| Attack Scenario | Result | Observed Output / Evidence |
|---|---|---|
| Same-nonce equal-fee mempool double-spend (`[DOUBLE-SPEND #1]`) | `PASS` (Blocked) | `accepted=false reason="Conflicting pending transaction for same sender nonce (RBF requires >=10% fee bump)"` |
| WOTS+ leaf-reuse RBF with 5× higher fee (`[DOUBLE-SPEND #2]`) | `PASS` (Blocked) | `accepted=false reason="WOTS+ one-time leaf #0 already used/exposed; sign with a fresh unused leaf"` |
| Sequential-nonce balance overdraw (`60 + 60 > 100`, `[DOUBLE-SPEND #3]`) | `PASS` (Blocked) | `accepted=false reason="Insufficient balance for pending + new transaction"` |
| Intra-block same-nonce TXs (`[DOUBLE-SPEND #4a]`) | `PASS` (Blocked) | `valid=false reason="Invalid sender account nonce"` |
| Intra-block balance overdraw (`[DOUBLE-SPEND #4b]`) | `PASS` (Blocked) | `valid=false reason="Insufficient spendable balance (or coinbase immature)"` |
| Confirmed-TX replay in mempool & next block (`[DOUBLE-SPEND #5a/#5b]`) | `PASS` (Blocked) | Mempool: `"Duplicate transaction already in mempool"`; Block: `"Invalid sender account nonce"` |
| `INT64_MAX` monetary overflow (`[PENTEST #1]`) | `PASS` (Blocked) | `accepted=false reason="Monetary overflow in transaction amount/fee"` |
| Zero / negative / non-canonical fixed-8 amounts (`[PENTEST #2]`) | `PASS` (Blocked) | All rejected by `Decimal::is_strict_fixed8` / `from_json` |
| Below `min_fee_per_weight` relay floor (`[PENTEST #3]`) | `PASS` (Blocked) | `accepted=false reason="Transaction fee below minimum fee-per-weight relay policy"` |
| Low-fee eviction of high-fee TX in full mempool (`[PENTEST #5]`) | `PASS` (Blocked) | `accepted=false reason="Mempool full; transaction fee rate too low"` (`MEMPOOL-EVICT-01` patched prior to audit) |
| Cross-network TX replay (`Mainnet`/`Testnet`/`Regtest` v7) | `PASS` (Blocked) | `test_v7_network_replay_isolation` in `QuickPayTests` (`v7` remains unactivated by default; `v6` preserved) |
| Live Testnet confirmed-TX replay & retired Epoch-0 key spend | `PASS` (Blocked) | Live VPS 1 & VPS 2 (`height=33707`): `code=-26 "QPL-Upgrade epoch mismatch"` & `"Transaction pubkey does not match active upgraded WOTS+ epoch key"` |
