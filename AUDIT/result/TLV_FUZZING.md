# Phase 5 — `QKH-TLV-3S` Parser & QR Fuzzing (`AUDIT/TLV_FUZZING.md`)

**Status:** `PASS` (514+ malformed/mutated inputs executed in `test_wire_tlv_qr_fuzzing`, `0` crashes, `0` hangs)

| Fuzz Target | Inputs Tested | Result | Evidence |
|---|---|---|---|
| `Block::deserialize_wire` (`QKH-TLV-3S` 8-digit framing & TLV tags) | Empty, truncated, non-digit `LEN1/LEN2`, `99999999` length bomb, trailing garbage, + `250` byte-level mutations (`[FUZZ #1]`) | `PASS` | `rejected/handled=257 crashes=0` |
| `P2PTxQKH::from_qr_payload` (`QPQR-R:` TLV & `QPQR-R:B` Base45) | Empty, invalid Base45 chars, truncated Base45, wrong version byte, + `250` mutations (`[FUZZ #2]`) | `PASS` | `rejected=257 crashes=0` |
| `JsonValue::parse` (`src/core/json_canonical.cpp`) | Depth-`64` nested array bomb (`> MAX_JSON_DEPTH = 32`), unpaired UTF-16 surrogate `\uD800` (`[CHAIN-ATK #6]`) | `PASS` | Both rejected cleanly |
| `BlockStore::block_path` / `hex_to_bytes` | Path traversal `../../etc/passwd` (`[FUZZ #3]`) | `PASS` | Rejected cleanly, `crashes=0` |
| External libFuzzer / AFL++ continuous fuzzing | — | `NOT TESTED` | Standalone deterministic C++ mutation harness executed; libFuzzer/AFL++ corpus run not configured on Windows/VPS. |
