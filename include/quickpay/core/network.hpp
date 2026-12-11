#pragma once

#include "quickpay/chain/block.hpp"
#include "quickpay/core/decimal.hpp"

#include <cstdint>
#include <limits>
#include <string>

namespace quickpay {

inline constexpr const char* TESTNET2_GENESIS_MESSAGE = "QuickPay Testnet2";
inline constexpr const char* TESTNET2_GENESIS_BURN_ADDR = "QhGgkKF5wuyYwVqXge77MRv9r6xYE75Zizp";
inline constexpr const char* TESTNET2_GENESIS_HASH = "00dc549fce2f5c896f3305663c25758cc67e25610cdbd018dedf34a592d60e2b";
inline constexpr uint64_t TESTNET2_GENESIS_TIMESTAMP = 1765450000ULL;
inline constexpr uint64_t TESTNET2_GENESIS_NONCE = 905ULL;

enum class NetworkType {
    Mainnet,
    Testnet2,
    Regtest
};

struct NetworkParams {
    NetworkType type = NetworkType::Mainnet;
    std::string name;
    std::string version_tag;
    uint8_t address_prefix_byte = 0x3a;
    std::string default_diff;
    uint16_t default_p2p_port = 18400;
    uint16_t default_rpc_port = 18401;
    std::string default_reward;
    uint64_t halving_interval = 1111111;
    uint64_t target_block_time_sec = 60;
    uint64_t asert_half_life_sec = 3600;
    size_t min_diff_nibbles = 1;
    size_t max_diff_nibbles = 8;
    uint64_t coinbase_maturity = 100;
    int64_t min_fee_per_weight = 100;
};

NetworkParams get_network_params(NetworkType type);
NetworkParams parse_network_name(const std::string& name);
bool is_valid_network_version_tag(const std::string& tag);
uint8_t address_prefix_byte_for_version(const std::string& tag);

inline constexpr uint64_t PROTOCOL_V7_UNACTIVATED = std::numeric_limits<uint64_t>::max();

struct ProtocolUpgrade {
    uint32_t version = 1;
    uint64_t activation_height = 0;
    const char* name = "";
};

const std::vector<ProtocolUpgrade>& network_upgrades(const std::string& version_tag);
ProtocolUpgrade active_protocol_at(const std::string& version_tag, uint64_t height);
bool is_protocol_active(const std::string& version_tag, uint64_t height, uint32_t version);
uint64_t target_block_time_at(const NetworkParams& params, uint64_t height);

Block build_testnet2_genesis_block();

Decimal compute_block_reward(uint64_t height,
                             const Decimal& initial_reward = Decimal::parse("100.00000000"),
                             uint64_t halving_interval = 1111111);

}
