# Phase 9 — Sanitizer & Static Analysis Report (`AUDIT/SANITIZER_REPORT.md`)

| Check | Environment | Status | Evidence / Notes |
|---|---|---|---|
| `g++ -fsyntax-only -std=c++20 -Wall -Wextra -Wpedantic` | Windows MinGW GCC 13.2.0 (`task-9370`) | `PASS` | `0` warnings across `crypto.cpp`, `tlv_wire.cpp`, `transaction.cpp`, `state.cpp`, `mempool.cpp`, `node.cpp`, `rpc_server.cpp`, `wallet_main.cpp`. |
| AddressSanitizer + UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`) | Windows MinGW / VPS 1 Linux | `BLOCKED` | Windows Strawberry MinGW lacks `libubsan` (`cannot find -lubsan`). On VPS 1 Linux, `cc1plus` was OOM-killed (`Killed signal terminated program cc1plus`) / timed out under shared RAM constraints with the live Testnet node. Needs a dedicated >=4 GB RAM Linux CI runner. |
| ThreadSanitizer (`-fsanitize=thread`) | — | `NOT TESTED` | Requires dedicated Linux CI runner. |
| `clang-tidy` / `valgrind` / `libFuzzer` | — | `NOT TESTED` | Not installed in local Windows environment. |
