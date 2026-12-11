# Phase 6 & 10 — P2P Network, RPC & Adversarial Testing (`AUDIT/P2P_SECURITY.md`)

**Status:** `PASS` (isolated multi-node `QuickPayNodeTests` `[1/15]..[15/15]`; zero DoS tests run against public/production nodes)

| Test Scenario | Target | Result | Evidence |
|---|---|---|---|
| RPC unauthenticated & wrong Bearer token (`-32001 Unauthorized`) | `RpcServer::handle_request` (`src/rpc/rpc_server.cpp`) | `PASS` | `[NET-PEN #1]` (`-32001 Unauthorized`) |
| RPC 4-socket Slowloris partial-header stall resilience | `RpcServer` (`src/rpc/rpc_server.cpp`) | `PASS` | `[NET-PEN #2]` legitimate RPC succeeded |
| Non-loopback RPC bind without `--rpc-token` refusal | `RpcServer::start` | `PASS` | `test_risk_tiers_auth_storage_ping_and_pool` |
| P2P pre-handshake `ADDR`/`TX` flood | `QuickPayNode::handle_peer_message` (`src/node/node.cpp`) | `PASS` | `[NET-PEN #3]` `rejected_msgs` incremented & peer dropped on first pre-handshake msg |
| P2P oversized `ADDR` (`120` peers > `64` cap) | `QuickPayNode::handle_peer_message` | `PASS` | `[NET-PEN #4]` rejected |
| Wrong network `VERSION` tag & negative height | `QuickPayNode::handle_peer_message` | `PASS` | `test_security_and_weaknesses` (`misbehavior_score >= 100` disconnect) |
| Pipelined IBD (`> 64` blocks), orphan pool cap (`256`), `MAX_SIDECHAIN_BLOCKS = 512` | `QuickPayNode`, `QuickPayChain` | `PASS` | `QuickPayNodeTests` `[5/15]`–`[8/15]` |
| Node crash/restart & `exposed_pq_leaves.json` fail-closed persistence | `QuickPayNode` | `PASS` | `QuickPayNodeTests` `[12/15]` |
| Concurrent WOTS+ leaf / RBF / P2P-local / reorg races (`8` threads) | `QuickPayNode`, `Mempool` | `PASS` | `QuickPayNodeTests` `[13/15]` |
| Mining pool `MAX_ACTIVE_LEASES = 2048` cap & stale share rejection | `MiningPool` | `PASS` | `QuickPayNodeTests` `[8/15]`, `[10/15]` |
| Inbound IP ban expiry (`600s`) | `QuickPayNode::accept_loop` / `penalize_peer` | `PASS` | Verified in source (`node.cpp:741-750, 982-988`) |
