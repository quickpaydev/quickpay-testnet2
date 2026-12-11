# QuickPay Chain Architecture Notes (`Protocol v8 / QKH-TLV-3S`)

Technical index of modules in `quickpay-chain` (`CMakeLists.txt` v1.1.0, C++20, zero external cryptography dependencies).

---

## Module Breakdown

- **Core (`include/quickpay/core/`):**
  - `address`: `QKH` Base58Check encoding (`0x3a` Mainnet `Q...`, `0x78` Testnet/Regtest `q...`) via `RIPEMD-160(BLAKE2s-256(BLAKE2s-256(pubkey)))` + 4-byte `BLAKE2s` checksum, plus legacy `Qh...` double-SHA3 validation.
  - `decimal`: Strict 8-decimal fixed-point arithmetic (`Decimal`, `ROUND_HALF_UP`).
  - `json_canonical`: Sorted-key deterministic JSON serializer/parser with `MAX_JSON_DEPTH = 32` recursion bound and strict UTF-16 surrogate-pair decoding (`\uD800..\uDBFF` + `\uDC00..\uDFFF` -> 4-byte UTF-8, unpaired surrogates rejected).
  - `network`: `Mainnet ("00")`, `Testnet ("01")`, and `Regtest ("02")` consensus parameters and Protocol `v1`–`v8` activation schedule (`v8` Testnet height `22450`; `v7` replay isolation unactivated by default).
  - `qr_code`: QR matrix encoder/decoder (`Versions 1..14` + `Version 40` Alphanumeric/Byte support for full PQ `QPQR-R` payloads and `QPQR-F` Fast Scan frames) and BMP I/O.
- **Cryptography (`include/quickpay/crypto/`):**
  - Pure FIPS 202 `Keccak-f[1600]` (`sha3_256`, `sha3_512`, `hash256`) plus `Sha3Midstate` (`sha3_256_init_prefix`, `hash256_from_midstate`) header prefix caching for PoW mining.
  - `crypto_random_bytes(count)`: Fail-closed OS CSPRNG (`BCryptGenRandom` on Windows; `/dev/urandom` loop on POSIX).
  - `QuantumHashSignatureScheme` (`quantum_signature_scheme()`, `"QP-PQ-SHA3"`): Active post-quantum signature scheme — Stateful WOTS+ (`w=16`, `67` chains, `15` steps) + 7-level SHA3-256 Merkle tree (`128` leaves per `0x03` 33-byte root key; `4744`-hex-char signatures; throws `std::out_of_range` on `leaf_idx >= 128`). Enforced across Mainnet and Testnet Protocol v5+ via `P2PTxQKH` and `is_full_pq_signed()`.
  - `Ed25519SignatureScheme` (`"QP-Ed25519-SHA3"`, `0x02`, also returned by `default_signature_scheme()` for backwards v1/v2 API compatibility): Legacy scheme retained solely for historical pre-v5 Testnet block verification (`height < 10000`), rejecting trivial identity/zero pubkeys (`01 00..00`, `00..00`).
- **Wire & Chain (`include/quickpay/wire/`, `include/quickpay/chain/`):**
  - `tlv_wire`: Strict 13-tag `QKH-TLV-3S` frame codec (two 8-digit decimal length-prefixed segments).
  - `transaction`: `P2PTxQKH` (`76a91403` PQ standard, `515201` `QPQR-R` mutual counter-sign with `QPL-Upgrade` Epoch-1+ `expected_recipient_pk` support), `QPL-UPGRADE:QPL1...` payload codec, `QPQR-R:` TLV and `QPQR-R:B` compact Base45 serialization, `is_full_pq_signed()`.
  - `merkle`: Commitment tree binding `coinbase_tx_id` (`Leaf 0`) + P2P `tx_id`s (`Leaves 1..n`).
  - `state`: `QuickPayChain` implementing `Work128` heaviest-work fork choice, Protocol v6 **ASERT Clamped Re-Anchoring** with branch-local `anchor1_ts`, Protocol v8 **QPL-Upgrade** epoch/pubkey rotation + `256` QP immediate miner credit + remaining-leaf burn, pre-PQ header/PoW fast rejection, `MTP-11` and `+300s` timestamp guards, `MAX_REORG_DEPTH = 100`, FIFO-evicted orphan pool (`256` global / `8` per parent), `MAX_SIDECHAIN_BLOCKS = 512`, and `load_trusted_wire_block(wire, expected_hash)` header/PoW/merkle validation.
- **Storage, Network, Miner, Node, RPC (`include/quickpay/storage/`, `miner/`, `net/`, `node/`, `rpc/`):**
  - `block_store`: Append-only `QKPK` packed block archive (`4B magic + 4B len + 4B sha3_256` tag) with validated hex-hash path safety.
  - `tcp_socket`: Public-IP DNS/sockaddr resolution guard (`require_public_ip`), `TcpStream::abort_shared_handle`, and clean `::shutdown` teardown on both Windows and POSIX.
  - `miner_engine` / `cuda_miner_kernel.cu`: Midstate-cached CPU multi-threaded mining and CUDA GPU PoW search with interruptible node mining (`solo` & pool).
  - `mempool`: Fee-rate priority eviction without dangling references (`max_size_ == 0` safe), atomic WOTS+ leaf reservation (`pending_pq_leaves_` / `used_pq_leaves_`), and sender nonce sequencing (`next_nonce_for_sender`).
  - `mining_pool`: Public and token-gated private nonce-lease coordinator capped at `MAX_ACTIVE_LEASES = 2048`.
  - `node` / `rpc_server`: Pipelined `MAX_PIPELINE = 128` IBD, `GETBLKS` ancestor locator walkback for offline-mined forks, `PING`/`PONG` tip-hash tie-break sync, automatic seed reconnect, fast 2s/5s stall recovery, `ADDR <= 64` DoS protection, routable peer filtering (`is_routable_peer_host`), fail-closed `exposed_pq_leaves.json` persistence, `used_pq_leaves_for_address`, `getaccountinfo` (`pq_epoch`, `active_pq_pubkey`), joinable RPC workers, Bearer auth / `QUICKPAY_RPC_TOKEN`, and `pending_nonce` reporting.

---

## Test Verification

```powershell
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

- `QuickPayTests` (`tests/unit/test_quickpay.cpp`): Cryptographic vectors, ASERT difficulty & v6 clamping, `Work128`, `QP-PQ-SHA3` & `QPQR-R`, `QKPK` pack storage, and audit regression checks (`QP-01`, `QP-02`, `QP-04`, `QP-05`, `QP-07`, `QP-09`, `QP-10`, `QP-14`).
- `QuickPayNodeTests` (`tests/integration/test_node_network.cpp`): Multi-node sync, reorg safety, pipelined IBD, seed continuity, P2P DoS guards, mining pool lease caps, and audit integration checks (`QP-03`, `QP-06`, `QP-08`, `QP-13`).
