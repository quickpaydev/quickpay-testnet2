# Regression & Adversarial Test Suites (`AUDIT/REGRESSION_TESTS.md`)

All tests below were executed against `quickpay-chain` (`d9b0090`) on Windows (`MinGW g++ 13.2.0`):

| Suite / Command | Scope | Result | Timing |
|---|---|---|---|
| `.\build\quickpay_tests.exe` | Crypto vectors, ASERT Q16, `Work128`, `QP-PQ-SHA3`, `QPQR-R`, `QPL-Upgrade`, `v7` replay isolation, `[DOUBLE-SPEND #1..6]`, `[PENTEST #1..5]`, `[CHAIN-ATK #1..7]`, `[FUZZ #1..3]` (`514` fuzz cases) | `PASS` (`0` failures) | `~9.8s` |
| `.\build\quickpay_node_tests.exe` | Multi-node sync, reorg, P2P DoS, pool leases, WOTS+ persistence fail-closed, 8-thread WOTS+ concurrency races, `QPL-Upgrade` reorg, `[NET-PEN #1..4]` (`15/15` suites) | `PASS` (`0` failures) | `~8.6s` |
| `g++ -fsyntax-only -std=c++20 -Wall -Wextra -Wpedantic` | Static compiler warning check across `crypto.cpp`, `tlv_wire.cpp`, `transaction.cpp`, `state.cpp`, `mempool.cpp`, `node.cpp`, `rpc_server.cpp`, `wallet_main.cpp` | `PASS` (`0` warnings) | `11s` |
| Live Testnet RPC Attack (`testnet_attack.py` on VPS 1 & VPS 2 `height=33707`) | Confirmed-TX replay & retired Epoch-0 spend via `agent_testing_wallet` | `PASS` (Both rejected `-26`) | `13s` |
| Live Testnet Active-Epoch RBF Race | Conflicting same-nonce TXs with active Epoch-2 key on Testnet | `NOT TESTED` (`agent_testing_wallet` holds retired Epoch-0 key only) | — |
| ThreadSanitizer (`TSan`) & `clang-tidy` / `valgrind` | Linux TSan & external static/dynamic tools | `NOT TESTED` | — |
