#pragma once

#include "quickpay/crypto/crypto.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/wire/tlv_wire.hpp"
#include "quickpay/chain/transaction.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace quickpay {

inline constexpr size_t DEFAULT_MAX_BLOCK_WEIGHT = 100000;

struct BlockHeader {
    std::string version = "00";
    std::string method = "0";
    uint64_t index = 0;
    std::string prev_block_hash;
    std::string merkle_root;
    uint64_t timestamp = 0;
    std::string miner;
    Decimal coinbase_amount;
    std::string difficulty_prefix = "00";
    uint64_t nonce = 0;
    uint64_t p2p_tx_count = 0;
    std::string p2p_tx_list_hash;
    std::string block_hash;

    std::string canonical_header_json() const;

    std::string compute_block_hash() const;

    TlvMap to_tlv_map() const;

    static BlockHeader from_tlv_map(const TlvMap& tlv);
};

struct Block {
    BlockHeader header;
    std::vector<P2PTxQKH> p2p_txs;

    std::string serialize_wire() const;

    static Block deserialize_wire(const std::string& wire_bytes);

    size_t compute_weight() const;

    std::string coinbase_tx_id() const;

    static Block mine(const std::string& version,
                      const std::string& method,
                      uint64_t index,
                      const std::string& prev_block_hash,
                      uint64_t timestamp,
                      const std::string& miner,
                      const Decimal& coinbase_amount,
                      const std::string& difficulty_prefix,
                      const std::vector<P2PTxQKH>& p2p_txs,
                      const ISignatureScheme& scheme = default_signature_scheme(),
                      size_t max_block_weight = DEFAULT_MAX_BLOCK_WEIGHT);
};

}
