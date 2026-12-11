# QuickPay Chain: A Post-Quantum Peer-to-Peer Payment Protocol via Hybrid TLV–JSON Framing, Stateful WOTS+ Signatures, and Double-SHA3 Proof-of-Work

**Protocol Revision:** Protocol v8 (`QKH-TLV-3S`, `QP-PQ-SHA3`, `QPQR-R`, `ASERT Clamped Re-Anchoring`, `QPL-Upgrade`)  
**Implementation:** QuickPay Chain (`C++20`, Qt 6 Desktop Wallet, Flutter Mobile Wallet)  
**Date:** December 2026

---

## Abstract

QuickPay Chain is an account-based Proof-of-Work payment network that adapts deterministic Type-Length-Value (TLV) point-of-sale QR payment framing into a decentralized, post-quantum settlement ledger without central clearing intermediaries. Blocks use **QKH-TLV-3S**, a strict two-segment wire encoding pairing a 13-tag TLV header (`00`–`63`) with a canonical sorted-key JSON transaction array. All cryptographic commitments and Proof-of-Work seals standardize on FIPS 202 Double-SHA3-256 (`QP-Hash256 = SHA3-256(SHA3-256(x))`). Account authorization under Protocol v5+ enforces **`QP-PQ-SHA3`**, a stateful Winternitz One-Time Signature Plus (`WOTS+`, `w = 16`, `67` chains) scheme authenticated by a 7-level `SHA3-256` Merkle tree (`128` one-time keys per `0x03` 33-byte root public key), decoupled from account nonces via chain-synchronized `NextUnusedLeaf` tracking. Mutual point-of-sale settlement operates over **`QPQR-R:`** and compact Base45 Alphanumeric **`QPQR-R:B`** QR payloads (`script = "515201"`), while difficulty regulation uses **ASERT Q16 with Clamped Re-Anchoring** (`Protocol v6`) and 128-bit cumulative-work (`Work128`) fork choice.

---

## 1. Introduction & Design Goals

Bank-issued QR payment standards such as QRIS achieve deterministic parsing via fixed-tag TLV payloads and trailing CRC/hash integrity checks, yet rely on centralized switches for counter-party authorization and settlement. Conversely, early blockchain protocols often inherit elliptic-curve signature exposure (`secp256k1` / Ed25519), non-canonical serialization ambiguities, and difficulty oscillations across mining pauses.

QuickPay Chain addresses these constraints with five architectural choices:

1. **Deterministic Framing (`QKH-TLV-3S`):** Two 8-digit decimal length-prefixed segments separate a strict 13-tag header from canonical sorted-key JSON transactions.
2. **Post-Quantum Native Authorization (`QP-PQ-SHA3`):** Protocol v5 enforces hash-based WOTS+ Merkle signatures exclusively (`0x03` root public keys) with non-nonce leaf indexing so pending, failed, or 2-party mutual payments never burn account sequences.
3. **Two-Party Mutual QR Settlement (`QPQR-R:` & `QPQR-R:B`):** Payer and Recipient cryptographically bind a shared payment intent offline via QR barcode before broadcast.
4. **Uniform Keccak & BLAKE2s/RIPEMD-160 Primitives:** Implemented directly in C++20 and pure Dart without external crypto dependencies, avoiding SHA-2 length-extension properties (`QP-Hash256`) and providing deterministic cross-platform verification.
5. **Bounded Consensus & Storage Hardening (`Protocol v6`):** Branch-local ASERT Clamped Re-Anchoring, `Work128` fork selection, pre-PQ PoW fast rejection, `QKPK` append-packed block storage with optional full startup verification (`--verify-blocks`), and OS CSPRNG key generation.

---

## 2. Cryptographic Primitives & Address Derivation

### 2.1 Hash Functions & Randomness

- **`QP-Hash256`:** $\text{QP-Hash256}(x) = \text{SHA3-256}(\text{SHA3-256}(x))$ via FIPS 202 `Keccak-f[1600]`.
- **CSPRNG (`crypto_random_bytes`):** Key generation, wallet salts, and cipher nonces draw strictly from OS entropy (`BCryptGenRandom` on Windows; blocking `/dev/urandom` loop on POSIX) and fail closed on OS RNG error.

### 2.2 QKH Address Derivation

Given public key bytes $P$ (`33` bytes `0x03 || root` for `QP-PQ-SHA3`, or `0x02 || Y` for legacy Ed25519-QP):

$$d_1 = \text{BLAKE2s-256}(P), \quad d_2 = \text{BLAKE2s-256}(d_1), \quad h_{160} = \text{RIPEMD-160}(d_2)$$

$$\text{Address}(P, v) = \text{Base58}\bigl(v \;\|\; h_{160} \;\|\; d_2[0..3]\bigr)$$

where version byte $v = \texttt{0x3a}$ on Mainnet (prefix `Q...`) and $v = \texttt{0x78}$ on Testnet/Regtest (prefix `q...`). Historical Testnet genesis/early blocks retain support for legacy `"Qh..."` addresses computed via `RIPEMD/QP-Hash256` 20-byte truncation + 4-byte `QP-Hash256` checksum.

### 2.3 Stateful WOTS+ Merkle Signatures (`QP-PQ-SHA3`)

Implemented in `src/crypto/crypto.cpp` (`QuantumHashSignatureScheme`, exposed via `quantum_signature_scheme()`) and actively dispatched by `P2PTxQKH` (`src/chain/transaction.cpp`) for all `0x03` accounts, each `QP-PQ-SHA3` keypair derives `128` one-time WOTS+ keys under a depth-7 binary Merkle tree (`TREE_DEPTH = 7`, `LEAF_COUNT = 128`, `WOTS_CHAINS = 67`, `WOTS_MAX_STEPS = 15`):

1. **OTS Secret Seed:** For leaf $i \in [0, 127]$ and chain $c \in [0, 66]$:
   $$s_{i,c} = \text{SHA3-256}(\texttt{"QP-PQ-OTS"} \;\|\; \text{sk} \;\|\; \text{LE32}(i) \;\|\; \text{u8}(c))$$
2. **Winternitz Chain Step:** Step $s \in [0, 14]$ maps $x^{(s+1)} = \text{SHA3-256}(\texttt{"QP-PQ-STEP"} \;\|\; \text{LE32}(i) \;\|\; \text{u8}(c) \;\|\; \text{u8}(s) \;\|\; x^{(s)})$.
3. **Message Nibbles & Checksum:** Message hash $m = \text{SHA3-256}(\text{msg})$ yields 64 4-bit nibbles $n_0..n_{63}$, plus checksum $C = \sum_{k=0}^{63} (15 - n_k)$ encoded as 3 nibbles ($n_{64}, n_{65}, n_{66}$).
4. **Leaf Commitment & Tree Root:** Concatenated chain endpoints `x^(15)` feed `SHA3-256("QP-PQ-LEAF" || LE32(i) || endpoints)`, aggregated upward via `SHA3-256("QP-PQ-NODE" || left || right)` to yield the 32-byte Merkle root (`0x03 || root`).
5. **Signature Encoding (`4744` hex chars / `2372` bytes):**
   $$\sigma = \text{LE32}(i) \;\|\; x_{0}^{(n_0)} \;\|\; \dots \;\|\; x_{66}^{(n_{66})} \;\|\; \text{auth\_path}[0..6]$$
   Explicit out-of-range leaf selection ($i \ge 128$) fails hard (`std::out_of_range` in C++, `RangeError` in Dart) and never wraps modulo 128.
6. **Non-Nonce Leaf Allocation:** Wallet clients track `.leaves.json` atomically via `.tmp` rename and merge on-chain + mempool `used_pq_leaves` via `getaddresstxs` before allocating the lowest unused leaf index.

### 2.4 Legacy Signature Scheme (`QP-Ed25519-SHA3`)

Pre-v5 Testnet blocks (`height < 10000`) accept `QP-Ed25519-SHA3` (`0x02`-prefixed 33-byte public keys, `128`-hex-char signatures) using SHA3-512 challenge/scalar derivation. `Ed25519SignatureScheme` (and `default_signature_scheme()` retained for backwards v1/v2 API compatibility alongside `PrototypeHashSignatureScheme`) remain in `src/crypto/crypto.cpp` strictly so full nodes (`--verify-blocks`) and sync tests can validate historical pre-v5 Testnet chains. Trivial identity (`01 00..00`) and all-zero (`00..00`) public keys are explicitly rejected. Under Protocol v5+ (`Mainnet` height `0`, `Testnet` height `10000`), all new transactions, wallets, and `QPQR-R` payloads must be full `QP-PQ-SHA3` signed (`is_full_pq_signed()`).

---

## 3. Transactions & Two-Party Mutual QR Protocol (`QPQR-R`)

Every transaction (`P2PTxQKH`) serializes canonically using sorted JSON keys (`amount`, `fee`, `from`, `nonce`, `pubkey`, `script`, `to`) with strict 8-decimal fixed-point formatting (`Decimal`, `ROUND_HALF_UP`). Signing hashes the 7 unsigned fields; `tx_id` is `QP-Hash256` of the 8-field JSON including `sig`.

- **Standard Spend:** `script = "76a91403"` (`QP-PQ-SHA3`), carrying a single 4744-hex-char signature.
- **Two-Party Mutual QR-Pay (`script = "515201"`):**
  1. **Payer** signs the 7-field intent with an unused PQ leaf (`sig_A`, `4744` hex chars) and emits a TLV barcode payload (`QPQR-R:<body_tlv>6300004<crc4>`, where `crc4` is the first 4 lowercase hex chars of `QP-Hash256(body || "6300004")`).
  2. **Visual QR Compression (`QPQR-R:B` & `QPQR-F` Fast Scan):** Because a `QP-PQ-SHA3` payload exceeds QR byte-mode Version 40 capacity (`23,648` bits), mobile/QR encoders serialize compact binary (`0x01 || len-prefixed fields || sig_bytes || 4B hash`), encode via **Base45**, and write prefix `QPQR-R:B` in **QR Alphanumeric mode** (`5.5` bits/char) inside Version 38–40 EC Level `L` (`<= 4,296` chars). For rapid mobile camera scanning, clients also support **`QPQR-F:<idx>/<total>/<crc4>:<chunk>`** low-density multi-frame QR transport (`61×61` Version 11 frames) and integer-scaled static QR rendering, reassembling and verifying the full `QPQR-R:B` payload offline. Recipient counter-signing (`script = "515201"`) supports both Epoch-0 QKH derivation and `QPL-Upgrade` Epoch-1+ `active_pq_pubkey` verification.
  3. **Recipient** scans and verifies `sig_A` and `from == Address(pubkey)`, selects an unused Recipient PQ leaf, computes `a_tx_id = QP-Hash256(tx_a.canonical_json())` (where `tx_a` carries `sig = sig_A`), signs the 64-byte ASCII hex `a_tx_id` (`sig_B`), sets `sig = sig_A || rec_pubkey_hex || sig_B` (`4744 + 66 + 4744 = 9554` hex chars), and broadcasts via `sendrawtransaction`.

---

## 4. `QKH-TLV-3S` Wire Framing & Commitment Tree

Every serialized block follows the two-segment wire layout:

```text
[ 8-digit Decimal Seg1 Length ] [ Segment 1: Strict 13-Tag TLV Header ]
[ 8-digit Decimal Seg2 Length ] [ Segment 2: Canonical JSON Array of P2PTxQKH ]
```

| Tag | Field | Encoding | Validation Rule |
|---|---|---|---|
| `00` | Version | `"00"` / `"01"` / `"02"` | Must match node network (`Mainnet` / `Testnet` / `Regtest`) |
| `01` | Method | `"0"` / `"1"` | `"0"` Coinbase-only (`p2p_tx_count == 0`), `"1"` Coinbase+P2P (`>= 1`) |
| `02` | Index | Decimal string | Strict non-negative integer height (`parent.index + 1`) |
| `03` | Prev Block Hash | 64-char hex | Matches parent header Tag `63` (all-zero on genesis) |
| `04` | Merkle Root | 64-char hex | Commitment tree root over `Leaf 0` (coinbase) and `Leaves 1..n` (`P2PTxQKH`) |
| `10` | Timestamp | Decimal string | Unix seconds: `> MTP-11` (`height >= 11`) and `<= now + 300s` |
| `11` | Miner QKH | Base58 string | Valid QKH address for network (`Q...` Mainnet, `q...`/`Qh...` Testnet) |
| `12` | Coinbase Amount | 8-decimal string | `<= expected_block_reward(height) + total_fees` |
| `20` | Difficulty Prefix | Lowercase hex | Matches `expected_difficulty_prefix(prev_block_hash)` |
| `21` | Nonce | Decimal string | Proof-of-Work search nonce |
| `30` | P2P TX Count | Decimal string | Must equal parsed `p2p_txs.size()` |
| `31` | P2P TX List Hash | 64-char hex | `QP-Hash256(segment2_json)` |
| `63` | Block Hash | 64-char hex | `QP-Hash256(canonical_header_json)` excluding Tag `63`, lexicographically `<= prefix` |

Block weight is capped at `DEFAULT_MAX_BLOCK_WEIGHT = 100000`, summing Segment 1 length, 16 framing bytes, and per-TX weight (`len(canonical_json) + (sig.empty() ? 0 : 16)`).

---

## 5. Monetary Policy, ASERT Difficulty & Consensus Hardening

### 5.1 Emission Schedule

- Initial block reward: `100.00000000` QP (8-decimal fixed-point, `1 uQP = 10^-8 QP`).
- Halving interval: every `1,111,111` blocks (right shift `raw >> halvings`, yielding a ~`222,222,200` total supply cap).
- Coinbase maturity: `100` blocks (Mainnet), `20` blocks (Testnet), `5` blocks (Regtest).
- Minimum mempool fee floor: `100` base units per weight unit (`min_fee_per_weight = 100`).

### 5.2 Protocol v6 ASERT Clamped Re-Anchoring & Fork Choice

For a parent block at height $h \ge 1$ with branch-local height-1 anchor timestamp `anchor1_ts` and parameters $(\text{min\_nib}, \text{max\_nib}, T_{\text{target}}, H_{\text{half}})$:

$$\text{base\_target} = \frac{\texttt{0x0fffffffffff}}{2^{4(\text{min\_nib}-1)}}, \qquad \text{min\_target} = \frac{\texttt{0x0fffffffffff}}{2^{4(\text{max\_nib}-1)}}$$

$$\text{min\_diff\_sec} = -4(\text{max\_nib} - \text{min\_nib}) \cdot H_{\text{half}}$$

Under Protocol v6 (`Testnet` height `11260`, `Mainnet`/`Regtest` native), accumulated schedule deviation updates per block step as:

$$\Delta_h = \text{clamp}\Big(\Delta_{h-1} + (t_h - t_{h-1} - T_{\text{target}}),\; \text{min\_diff\_sec},\; 0\Big)$$

Eliminating positive time debt prevents unbounded floor lockups after prolonged mining pauses while clamping negative debt prevents target underflow. Using integer shifts $\lfloor \Delta / H \rfloor$ and Q16 degree-4 Taylor approximation for fractional $2^{\text{rem}/H}$, the resulting target is formatted as a variable-length hexadecimal difficulty prefix (Tag `20`).

Fork selection compares 128-bit cumulative chain work (`Work128 { hi, lo }`) summed from per-block work `(1 << 48) / (target48 + 1)`, preventing `uint64_t` wraparound across millions of high-difficulty blocks.

### 5.3 Storage, Reorg, Parsing & Network Security

- **Pre-PQ Fast Validation:** Context-free validation checks segment sizes, digest formatting, PoW target (`difficulty_prefix`), network minimum difficulty floor, and `p2p_tx_list_hash` *before* verifying expensive WOTS+ Merkle signatures.
- **Bounded Reorg & Side-Chain State:** Reorganizations are capped at `MAX_REORG_DEPTH = 100` and consensus checkpoints; rejected blocks are not retained in `block_index_`. Non-active side-chain entries are FIFO-capped at `MAX_SIDECHAIN_BLOCKS = 512`, and unlinked orphans are capped at `8` per parent / `256` globally with FIFO bucket eviction.
- **`QKPK` Packed Storage & Startup Integrity:** Blocks append into `blk*.qkpk` archives (`4B magic "QKPK" + 4B length + 4B SHA3-256 prefix`) and reload through `load_trusted_wire_block(wire, expected_hash)`, which enforces `expected_hash`, network version, `compute_block_hash()`, PoW floor/target, and `p2p_tx_list_hash` (`--verify-blocks` validates full historical signatures on startup).
- **Parser, Sync & Endpoint Hardening:** `JsonValue::parse` enforces `MAX_JSON_DEPTH = 32` and strict UTF-16 surrogate-pair decoding (`\uD800..\uDBFF` + `\uDC00..\uDFFF`). Non-seed outbound P2P dials validate resolved `sockaddr` addresses (`require_public_ip`) against private/loopback ranges (`10/8`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `100.64/10`, ULA, IPv4-mapped IPv6). Divergent offline-mined forks resolve cleanly via `GETBLKS` ancestor locator walkback, `PING`/`PONG` tip-hash tie-break sync, and automatic seed reconnect. RPC shutdown aborts stalled sockets cleanly (`abort_shared_handle`) and joins worker threads before teardown.

---

## 6. Network Activation Schedule

| Version | Testnet Height | Mainnet Height | Upgrade Description |
|---|---|---|---|
| `v1` | `0` | `0` | `QKH-TLV-3S Genesis` |
| `v2` | `1800` | `0` | `QPQR1-TLV & Ed25519-QP` |
| `v3` | `7500` | `0` | `P2P Mesh Peer Discovery & Sync Hardening` |
| `v4` | `9500` | `0` | `QP-PQ-SHA3 Quantum Resistance` |
| `v5` | `10000` | `0` | `QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement` |
| `v6` | `11260` | Native | `ASERT Clamped Re-Anchoring` |
| `v7` | Unactivated (`UINT64_MAX`) | Unactivated (`UINT64_MAX`) | `Cross-Network TX Replay Isolation` |
| `v8` | `22450` | Unactivated (`UINT64_MAX`) | `QPL-Upgrade Protocol (Native WOTS+ Leaf Refill)` |
| `v9` | `25350` | Native (`13s`) | `6s Target Block Time (Testnet)` |

### 6.1 Protocol v8 `QPL-Upgrade` (Native Leaf Refill & Epoch Rotation)

To prevent permanent fund lockup when a `QP-PQ-SHA3` address approaches its 128-leaf WOTS+ limit without changing its QKH address:
- **Eligibility & Threshold:** Active on Testnet at `height >= 22450`. An account must have consumed at least `10%` (`13/128`) of its current-epoch leaves before invoking `QPL-Upgrade`.
- **Payload & Fee Structure:** The account submits a canonical `QPL-UPGRADE:QPL1.<domain_hash>.<addr_chk8>.<cost_hash>.<epoch>.<new_pk_hex>.<ref_txid>.<proof>` transaction paying `256.00000000` QP (separate from standard weight fees), referencing an unspent incoming/coinbase `ref_txid` belonging to that address.
- **Immediate Miner Credit & Leaf Reset:** The `256` QP payment is credited directly to the block miner's spendable balance (without minting new coins), `pq_epoch` increments, `active_pq_pubkey` rotates to `new_pk_hex` while preserving the QKH address, and any remaining old-epoch leaves are burned (`128/128` fresh leaves available in the new epoch).

### 6.2 WOTS+ Persistence & Replay Isolation

- **Fail-Closed Exposure Persistence:** Nodes track exposed/pending WOTS+ leaves across restarts, P2P admissions, RBF, and reorganizations in `exposed_pq_leaves.json` with atomic write-and-replace and fail-closed corruption detection.
- **Protocol v7 Replay Isolation:** Versioned cross-network signing/verification binding (`Mainnet` / `Testnet` / `Regtest`) is implemented behind an explicit unactivated `v7` boundary so historical v6 blocks and transactions remain 100% verifiable.

---

## 7. Wallet Custody & Client Ecosystem

- **Desktop & CLI Wallets (`quickpay_qt`, `quickpay_wallet`):** Generate exclusively `0x03` `QP-PQ-SHA3` accounts, encrypt keys at rest using Qt-compatible v2 encryption (`QP-SHA3-512-100K`, `100,000` KDF rounds + stream cipher + MAC) with `0600` POSIX file permissions, and consume `QUICKPAY_RPC_TOKEN` / `QUICKPAY_WALLET_PASSPHRASE` environment variables.
- **Mobile Wallet (`quickpay-mobile`):** Implements identical cryptography in pure-Dart 32-bit split-lane `Keccak-f[1600]`, runs key derivation and WOTS+ signing/counter-signing in background isolates (`Isolate.run`), synchronizes `used_pq_leaves` and `QPL-Upgrade` epochs, and generates both `QPQR-F` Fast Scan multi-frame QR sequences and Version 40 Alphanumeric `QPQR-R:B` barcodes.
- **Mining Engine & Pool (`miner_engine`, `cuda_miner_kernel.cu`, `MiningPool`):** CPU and CUDA miners cache the constant header `Keccak-f[1600]` prefix state (`Sha3Midstate` via `sha3_256_init_prefix` / `hash256_from_midstate`) to eliminate per-nonce buffer reallocation, support interruptible node mining on tip arrival, and pair with Public and token-gated Private pools assigning bounded non-overlapping nonce leases (`MAX_ACTIVE_LEASES = 2048` per height) at share difficulty.

---

## References

1. National Institute of Standards and Technology (NIST), *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (FIPS PUB 202)*, 2015.
2. A. Hülsing et al., *XMSS: eXtended Merkle Signature Scheme & WOTS+* (RFC 8391), 2018.
3. J. H. Harding / Bitcoin Cash ASERT Specification, *Absolutely Scheduled Exponentially Weighted Targeting (ASERT)*, 2020.
4. Bank Indonesia & ASPI, *Quick Response Code Indonesian Standard (QRIS) TLV Specification*, 2019.
5. QuickPay Chain Protocol v8 Reference Implementation (`quickpay-chain`, `quickpay-mobile`, `quickpay-explorer`), 2026.
