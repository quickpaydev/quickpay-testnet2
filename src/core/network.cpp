#include "quickpay/core/network.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace quickpay {

NetworkParams get_network_params(NetworkType type) {
    switch (type) {
        case NetworkType::Mainnet:
            return {NetworkType::Mainnet, "mainnet", "00", 0x3a, "000", 18400, 18401, "25.00000000", 5000000, 13, 3600, 3, 11, 280, 100};
        case NetworkType::Testnet2:
            return {NetworkType::Testnet2, "testnet2", "03", 0x78, "00", 48400, 48401, "10.00000000", 11111111, 6, 300, 2, 10, 20, 100};
        case NetworkType::Regtest:
            return {NetworkType::Regtest, "regtest", "02", 0x78, "0", 38400, 38401, "100.00000000", 1111111, 10, 60, 1, 3, 5, 100};
    }
    throw std::invalid_argument("Unknown NetworkType");
}

NetworkParams parse_network_name(const std::string& name) {
    std::string lower = name;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "mainnet" || lower == "00") return get_network_params(NetworkType::Mainnet);
    if (lower == "testnet2" || lower == "03") return get_network_params(NetworkType::Testnet2);
    if (lower == "regtest" || lower == "02") return get_network_params(NetworkType::Regtest);
    throw std::invalid_argument("Invalid network name/tag: " + name + " (expected mainnet/testnet2/regtest)");
}

bool is_valid_network_version_tag(const std::string& tag) {
    return tag == "00" || tag == "02" || tag == "03";
}

uint8_t address_prefix_byte_for_version(const std::string& tag) {
    return tag == "00" ? 0x3a : 0x78;
}

Decimal compute_block_reward(uint64_t height,
                             const Decimal& initial_reward,
                             uint64_t halving_interval) {
    if (halving_interval == 0) return initial_reward;
    uint64_t halvings = height / halving_interval;
    if (halvings >= 64) {
        return Decimal::from_raw(0);
    }
    int64_t raw = initial_reward.raw() >> halvings;
    return Decimal::from_raw(raw);
}

Block build_testnet2_genesis_block() {
    Block g;
    g.header.version = "03";
    g.header.method = "0";
    g.header.index = 0;
    g.header.prev_block_hash = std::string(64, '0');
    g.header.merkle_root = "ced15b83efb7d7b0fa4bcf3173ded5e2b1ef0e3cfc3a86d0f15d219fcc1bd492";
    g.header.timestamp = TESTNET2_GENESIS_TIMESTAMP;
    g.header.miner = TESTNET2_GENESIS_BURN_ADDR;
    g.header.coinbase_amount = Decimal::parse("10.00000000");
    g.header.difficulty_prefix = "00";
    g.header.nonce = TESTNET2_GENESIS_NONCE;
    g.header.p2p_tx_count = 0;
    g.header.p2p_tx_list_hash = "0e31a2cc556b7e0ff1a850d01f968bcb03677c86c62b13e6e45c808fd19b2bfa";
    g.header.block_hash = TESTNET2_GENESIS_HASH;
    return g;
}

const std::vector<ProtocolUpgrade>& network_upgrades(const std::string& version_tag) {
    static const std::vector<ProtocolUpgrade> kTestnet2Upgrades = {
        {1, 0, "QuickPay Unified Genesis"},
        {2, 0, "QuickPay Unified Genesis"},
        {3, 0, "QuickPay Unified Genesis"},
        {4, 0, "QuickPay Unified Genesis"},
        {5, 0, "QuickPay Unified Genesis"},
        {6, 0, "QuickPay Unified Genesis"},
        {7, 0, "QuickPay Unified Genesis"},
        {8, 0, "QuickPay Unified Genesis"},
        {9, 0, "QuickPay Unified Protocol (QKH-TLV-3S / QP-PQ-SHA3 / ASERT / QPL / 6s)"}
    };
    static const std::vector<ProtocolUpgrade> kMainnetUpgrades = {
        {1, 0, "QKH-TLV-3S Genesis"},
        {2, 0, "QPQR1-TLV & Ed25519-QP"},
        {3, 0, "P2P Mesh Peer Discovery & Sync Hardening"},
        {4, 0, "QP-PQ-SHA3 Quantum Resistance"},
        {5, 0, "QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement"},
        {7, PROTOCOL_V7_UNACTIVATED, "Cross-Network TX Replay Isolation"},
        {8, PROTOCOL_V7_UNACTIVATED, "QPL-Upgrade Protocol"}
    };
    static const std::vector<ProtocolUpgrade> kDefaultUpgrades = {
        {1, 0, "QKH-TLV-3S Genesis"},
        {7, PROTOCOL_V7_UNACTIVATED, "Cross-Network TX Replay Isolation"},
        {8, PROTOCOL_V7_UNACTIVATED, "QPL-Upgrade Protocol"}
    };
    if (version_tag == "00") {
        return kMainnetUpgrades;
    }
    if (version_tag == "03") {
        return kTestnet2Upgrades;
    }
    return kDefaultUpgrades;
}

ProtocolUpgrade active_protocol_at(const std::string& version_tag, uint64_t height) {
    const auto& upgrades = network_upgrades(version_tag);
    ProtocolUpgrade active = upgrades.front();
    for (const auto& u : upgrades) {
        if (height >= u.activation_height && u.version >= active.version) {
            active = u;
        }
    }
    return active;
}

bool is_protocol_active(const std::string& version_tag, uint64_t height, uint32_t version) {
    const auto& upgrades = network_upgrades(version_tag);
    for (const auto& u : upgrades) {
        if (u.version == version) {
            return height >= u.activation_height;
        }
    }
    return false;
}

uint64_t target_block_time_at(const NetworkParams& params, uint64_t height) {
    (void)height;
    return params.target_block_time_sec;
}

}
