#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace quickpay {

using Digest32 = std::array<uint8_t, 32>;
using Digest64 = std::array<uint8_t, 64>;

Digest32 sha3_256(const uint8_t* data, size_t len);
Digest32 sha3_256(const std::vector<uint8_t>& data);
Digest32 sha3_256(const std::string& utf8);

Digest32 sha256(const uint8_t* data, size_t len);
Digest32 sha256(const std::vector<uint8_t>& data);
Digest32 sha256(const std::string& utf8);

Digest64 sha3_512(const uint8_t* data, size_t len);
Digest64 sha3_512(const std::vector<uint8_t>& data);

Digest32 hash256(const uint8_t* data, size_t len);
Digest32 hash256(const std::vector<uint8_t>& data);
Digest32 hash256(const std::string& utf8);

std::string hash256_hex(const uint8_t* data, size_t len);
std::string hash256_hex(const std::vector<uint8_t>& data);
std::string hash256_hex(const std::string& utf8);

struct Sha3Midstate {
    uint64_t state[25] = {0};
    uint8_t tail[136] = {0};
    size_t tail_len = 0;
};

Sha3Midstate sha3_256_init_prefix(const uint8_t* prefix, size_t len);
Digest32 hash256_from_midstate(const Sha3Midstate& mid, const uint8_t* suffix, size_t suffix_len);
bool digest32_meets_diff_prefix(const Digest32& digest, const std::string& diff_prefix);

std::string bytes_to_hex(const uint8_t* data, size_t len);
std::string bytes_to_hex(const std::vector<uint8_t>& data);
std::string bytes_to_hex(const Digest32& digest);

std::vector<uint8_t> hex_to_bytes(const std::string& hex);

std::vector<uint8_t> crypto_random_bytes(size_t count);

bool is_valid_hex64_lower(const std::string& s);

bool is_valid_hex(const std::string& s);

class ISignatureScheme {
public:
    virtual ~ISignatureScheme() = default;

    virtual std::string name() const = 0;

    virtual std::string sign(const std::vector<uint8_t>& private_key,
                             const std::vector<uint8_t>& message) const = 0;

    virtual bool verify(const std::string& pubkey_hex,
                        const std::vector<uint8_t>& message,
                        const std::string& sig_hex) const = 0;
};

class PrototypeHashSignatureScheme final : public ISignatureScheme {
public:
    std::string name() const override { return "QP-ProtoHash-v1.1"; }

    std::string sign(const std::vector<uint8_t>& private_key,
                     const std::vector<uint8_t>& message) const override;

    bool verify(const std::string& pubkey_hex,
                const std::vector<uint8_t>& message,
                const std::string& sig_hex) const override;
};

class Secp256k1SignatureHook final : public ISignatureScheme {
public:
    std::string name() const override { return "secp256k1-ECDSA-Hook"; }

    std::string sign(const std::vector<uint8_t>& private_key,
                     const std::vector<uint8_t>& message) const override;

    bool verify(const std::string& pubkey_hex,
                const std::vector<uint8_t>& message,
                const std::string& sig_hex) const override;
};

class Ed25519SignatureScheme final : public ISignatureScheme {
public:
    std::string name() const override { return "QP-Ed25519-SHA3"; }

    std::string sign(const std::vector<uint8_t>& private_key,
                     const std::vector<uint8_t>& message) const override;

    bool verify(const std::string& pubkey_hex,
                const std::vector<uint8_t>& message,
                const std::string& sig_hex) const override;
};

std::vector<uint8_t> derive_ed25519_public_key(const std::vector<uint8_t>& private_key);

class QuantumHashSignatureScheme final : public ISignatureScheme {
public:
    static constexpr size_t WOTS_CHAINS = 67;
    static constexpr size_t WOTS_MAX_STEPS = 15;
    static constexpr size_t TREE_DEPTH = 7;
    static constexpr size_t LEAF_COUNT = (1ULL << TREE_DEPTH); // 128 OTS keys per root
    static constexpr size_t SIG_HEX_LEN = 8 + (WOTS_CHAINS * 64) + (TREE_DEPTH * 64); // 4744 hex chars

    std::string name() const override { return "QP-PQ-SHA3"; }

    std::string sign(const std::vector<uint8_t>& private_key,
                     const std::vector<uint8_t>& message) const override;

    std::string sign_with_leaf(const std::vector<uint8_t>& private_key,
                               const std::vector<uint8_t>& message,
                               uint32_t leaf_idx) const;

    bool verify(const std::string& pubkey_hex,
                const std::vector<uint8_t>& message,
                const std::string& sig_hex) const override;
};

std::vector<uint8_t> derive_pq_public_key(const std::vector<uint8_t>& private_key);
bool is_pq_pubkey_hex(const std::string& pubkey_hex);
std::optional<uint32_t> extract_pq_leaf_index(const std::string& sig_hex);

const ISignatureScheme& default_signature_scheme();
const QuantumHashSignatureScheme& quantum_signature_scheme();

}
