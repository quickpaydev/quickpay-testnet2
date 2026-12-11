# QuickPay Chain

QuickPay Chain is a post-quantum peer-to-peer payment blockchain written in C++20 with zero external cryptography dependencies. It implements the **QKH-TLV-3S** hybrid TLV/JSON block format, Double-SHA3-256 (`QP-Hash256`) Proof-of-Work, **ASERT Q16 Clamped Re-Anchoring** difficulty control, **`QP-PQ-SHA3`** stateful WOTS+ Merkle signatures, and a two-party mutual QR payment protocol (**`QPQR-R:`** / Base45 Alphanumeric **`QPQR-R:B`**).

---

## Protocol & Cryptography Highlights

- **Consensus & Wire Framing (`QKH-TLV-3S`):**
  - Blocks consist of two 8-digit decimal length-prefixed segments: a strict 13-tag TLV header (`00`, `01`, `02`, `03`, `04`, `10`, `11`, `12`, `20`, `21`, `30`, `31`, `63`) and a canonical sorted-key JSON array of `P2PTxQKH` transactions.
  - `QP-Hash256(x) = SHA3-256(SHA3-256(x))` using pure C++20 FIPS 202 `Keccak-f[1600]`.
  - Block commitments bind `coinbase_tx_id` (`Leaf 0`) and P2P `tx_id`s (`Leaves 1..n`) into Tag `04` (`merkle_root`) and `QP-Hash256(segment2_json)` into Tag `31`.
- **Post-Quantum Signatures (`QP-PQ-SHA3`):**
  - Implemented in `src/crypto/crypto.cpp` as **`QuantumHashSignatureScheme`** (`quantum_signature_scheme()`, `"QP-PQ-SHA3"`): stateful **WOTS+ (`w = 16`, `67` chains, `15` steps)** combined with a **7-level SHA3-256 Merkle tree** (`128` one-time leaves per `0x03`-prefixed 33-byte root public key; `4744`-hex-char signatures; script `76a91403` for standard spends, `515201` for `QPQR-R:` mutual settlement).
  - Active across all `0x03` wallet addresses (`quickpay_qt`, `quickpay_wallet`, `quickpay-mobile`), dispatched by `P2PTxQKH`, and strictly enforced on **Mainnet** (from Genesis `0`) and **Testnet** (`Protocol v4/v5+`, `height >= 10000`) via `is_full_pq_signed()`.
  - Non-nonce `NextUnusedLeaf` allocation synced against mempool + confirmed `used_pq_leaves`, atomic `.tmp` -> rename `.leaves.json` updates, fail-closed `exposed_pq_leaves.json` exposure tracking across restarts/reorgs, and strict out-of-bounds rejection (`leaf_idx >= 128` throws `std::out_of_range`).
  - **Protocol v8 `QPL-Upgrade` (Native WOTS+ Leaf Refill & Epoch Rotation):** Activated on Testnet at `height >= 22450`. Once an address consumes `>= 10%` (`13/128`) of its leaves, it may submit a `QPL-UPGRADE:QPL1...` transaction paying `256.00000000` QP directly to the block miner as an immediate spendable credit, binding a valid incoming/coinbase `ref_txid` and rotating `pq_epoch` + `active_pq_pubkey` while preserving the original QKH address and burning any remaining old-epoch leaves (resetting to `128/128` fresh leaves).
  - **Legacy Compatibility Note:** `Ed25519SignatureScheme` (`"QP-Ed25519-SHA3"`, `0x02`, also returned by `default_signature_scheme()` for backwards v1/v2 API compatibility) and `PrototypeHashSignatureScheme` remain in `src/crypto/crypto.cpp` **strictly to verify historical pre-v5 Testnet blocks (`height < 10000`)** and reject trivial small-order encodings (`01 00..00`, `00..00`).
- **Addresses (`QKH`):**
  - Derived via `Base58Check(version_byte || RIPEMD-160(d2) || d2[0..3])` where `d2 = BLAKE2s-256(BLAKE2s-256(pubkey_bytes))`.
  - Version bytes: `0x3a` on **Mainnet** (`Q...`), `0x78` on **Testnet / Regtest** (`q...`). Legacy `Qh...` checksum format is validated for historical Testnet genesis compatibility.
- **Two-Party Mutual QR-Pay (`QPQR-R:` / `QPQR-R:B` / `QPQR-F:`):**
  - Payer signs TX (`script = "515201"`) to generate a `QPQR-R:` TLV payload (or compact Base45 binary `QPQR-R:B...` barcode encoded in QR Alphanumeric mode for post-quantum sizes, and optional `QPQR-F:<idx>/<total>/<crc4>:<chunk>` low-density Fast Scan animated frames for rapid mobile camera capture).
  - Recipient verifies Payer's signature (supporting both Epoch-0 QKH derivation and `QPL-Upgrade` Epoch-1+ `active_pq_pubkey`), appends recipient public key and counter-signature (`a_sig || rec_pubkey || rec_sig`), and broadcasts to the network.
- **Monetary Policy & Difficulty Adjustment:**
  - Strict 8-decimal fixed-point arithmetic (`Decimal`, `1` base unit = `0.00000001`, `ROUND_HALF_UP`).
  - `25.00000000` initial Mainnet block subsidy (`100.00000000` on Testnet/Regtest), halving every `5,000,000` blocks on Mainnet (`250,000,000` supply cap), with minimum fee floor `100` base units per weight unit.
  - **Protocol v6 ASERT Q16 Clamped Re-Anchoring** with branch-local `anchor1_ts`, clamping cumulative time debt to `[-((max_nib - min_nib) * 4 * half_life), 0]` and resolving forks via 128-bit cumulative work (`Work128`).
  - **Bounds, P2P & Mining Engine:** Block weight limit `DEFAULT_MAX_BLOCK_WEIGHT = 100000`, `timestamp > MTP-11` (`height >= 11`) and `<= now + 300s`, `MAX_REORG_DEPTH = 100`, FIFO-evicted orphan pool (`256` global / `8` per parent), `MAX_SIDECHAIN_BLOCKS = 512`, `GETBLKS` ancestor locator walkback + `PING`/`PONG` tip-hash tie-break sync for offline-mined forks, automatic seed reconnect, and `Sha3Midstate` (`Keccak-f[1600]` prefix caching) for CPU & CUDA PoW mining.

---

## Network Parameters & Protocol Upgrades

| Parameter | Mainnet (`"00"`) | Testnet (`"01"`) | Regtest (`"02"`) |
|---|---|---|---|
| Address Prefix Byte | `0x3a` (`Q...`) | `0x78` (`q...`, legacy `Qh...`) | `0x78` (`q...`) |
| Default Difficulty Floor | `"000"` (`min=3`, `max=11` nibbles) | `"00"` (`min=2`, `max=10` nibbles) | `"0"` (`min=1`, `max=3` nibbles) |
| Target Block Time / ASERT Half-Life | `13s` / `3600s` | `10s` (`6s` at `v9`, `height >= 25350`) / `300s` | `10s` / `60s` |
| Coinbase Maturity | `280` blocks | `20` blocks | `5` blocks |
| Default P2P / RPC Ports | `18400` / `18401` | `28400` / `28401` | `38400` / `38401` |

| Protocol Version | Testnet Height | Mainnet Height | Feature Name |
|---|---|---|---|
| `v1` | `0` | `0` | `QKH-TLV-3S Genesis` |
| `v2` | `1800` | `0` | `QPQR1-TLV & Ed25519-QP` |
| `v3` | `7500` | `0` | `P2P Mesh Peer Discovery & Sync Hardening` |
| `v4` | `9500` | `0` | `QP-PQ-SHA3 Quantum Resistance` |
| `v5` | `10000` | `0` | `QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement` |
| `v6` | `11260` | Native | `ASERT Clamped Re-Anchoring` |
| `v7` | Unactivated (`UINT64_MAX`) | Unactivated (`UINT64_MAX`) | `Cross-Network TX Replay Isolation` |
| `v8` | `22450` | Unactivated (`UINT64_MAX`) | `QPL-Upgrade Protocol (Native Leaf Refill)` |
| `v9` | `25350` | Native (`13s`) | `6s Target Block Time (Testnet)` |

---

## Repository Layout

```text
quickpay-chain/
├── CMakeLists.txt
├── build_cuda.ps1
├── deploy/
├── docs/
│   ├── README.md                       # Architecture & module specification
│   ├── WHITEPAPER.md                   # Protocol v8 whitepaper (Markdown)
│   ├── whitepaper.html                 # Printable HTML whitepaper
│   ├── QuickPay_Chain_Whitepaper.pdf   # Rendered PDF whitepaper
│   └── qips/QIP-TEMPLATE.md
├── include/quickpay/
│   ├── chain/        # block.hpp, merkle.hpp, state.hpp, transaction.hpp
│   ├── core/         # address.hpp, decimal.hpp, json_canonical.hpp, network.hpp, qr_code.hpp
│   ├── crypto/       # crypto.hpp (QP-PQ-SHA3 QuantumHashSignatureScheme, Keccak-f[1600], Sha3Midstate, legacy Ed25519-QP, OS CSPRNG)
│   ├── miner/        # miner_engine.hpp
│   ├── net/          # p2p_protocol.hpp, tcp_socket.hpp
│   ├── node/         # mempool.hpp, mining_pool.hpp, node.hpp
│   ├── rpc/          # rpc_server.hpp
│   ├── storage/      # block_store.hpp (QKPK packed storage)
│   └── wire/         # tlv_wire.hpp
├── src/
│   ├── app/          # node_main, wallet_main, cli_main, miner_main, demo_main, qt_main
│   ├── miner/        # CPU miner + cuda_miner_kernel.cu
│   └── ...
└── tests/
    ├── unit/test_quickpay.cpp
    └── integration/test_node_network.cpp
```

---

## Build & Test

Requires a **C++20** compiler and **CMake >= 3.20** (plus **Qt 6 Widgets** to build `quickpay_qt`):

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

To build the Qt 6 Desktop Wallet on Windows (MinGW):

```powershell
cmake -S . -B build_qt -G Ninja -DCMAKE_PREFIX_PATH="C:/Qt/6.11.1/mingw_64" -DCMAKE_CXX_COMPILER="C:/Qt/Tools/mingw1310_64/bin/g++.exe" -DCMAKE_BUILD_TYPE=Release
cmake --build build_qt --target quickpay_qt
```

---

## CLI & JSON-RPC Usage

- **`quickpay_node`**: Starts full node with P2P, mempool, optional mining pool (`--mining-port`), JSON-RPC (`--rpc-token` or `QUICKPAY_RPC_TOKEN`), and full startup block verification (`--verify-blocks`). Non-seed outbound peer connections validate resolved IPs against private/loopback ranges (`require_public_ip`) on non-Regtest networks.
- **`quickpay_wallet`**: Supports `--wallet`, `--passphrase` / `QUICKPAY_WALLET_PASSPHRASE` (Qt-compatible `QP-SHA3-512-100K` encryption with `0600` POSIX permissions), `--rpc-token` / `QUICKPAY_RPC_TOKEN`, `encrypt`, `new-address`, `import-key`, `list-addresses [--live]`, `export-key`, `balance`, `send`, `sign-tx`, `qr-create`, `qr-read`, and `qr-accept` (`QPQR1:` & `QPQR-R:`).
- **JSON-RPC Methods:** `getblockchaininfo`, `getblock`, `getblocktemplate`, `submitblock`, `sendrawtransaction`, `getbalance` (exposes both `nonce` and `pending_nonce`), `gettx`, `getaddresstxs` (exposes `pending_nonce` and `used_pq_leaves`), `searchaddressbypubkey`, `getnetworkinfo`, `estimatefee`, `getmempoolinfo`, `getpeerinfo`, `pool_get_work`, and `pool_submit_share`.

---

## Documentation

- **Whitepaper (Markdown):** [docs/WHITEPAPER.md](docs/WHITEPAPER.md)
- **Whitepaper (PDF):** [docs/QuickPay_Chain_Whitepaper.pdf](docs/QuickPay_Chain_Whitepaper.pdf) ([HTML source](docs/whitepaper.html))
- **Architecture Notes:** [docs/README.md](docs/README.md)
