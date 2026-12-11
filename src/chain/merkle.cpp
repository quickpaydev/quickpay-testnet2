#include "quickpay/chain/merkle.hpp"

#include <stdexcept>

namespace quickpay {

Digest32 compute_merkle_root_from_leaves(std::vector<Digest32> leaves) {
    if (leaves.empty()) {
        throw std::invalid_argument("Commitment tree requires at least 1 leaf (coinbase)");
    }

    std::vector<Digest32> level = std::move(leaves);
    while (level.size() > 1) {
        if (level.size() % 2 != 0) {
            level.push_back(level.back());
        }
        std::vector<Digest32> next_level;
        next_level.reserve(level.size() / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            uint8_t combined[64];
            std::copy(level[i].begin(), level[i].end(), combined);
            std::copy(level[i + 1].begin(), level[i + 1].end(), combined + 32);
            next_level.push_back(hash256(combined, 64));
        }
        level = std::move(next_level);
    }
    return level[0];
}

std::string compute_commitment_merkle_root(uint64_t height,
                                           const std::string& miner,
                                           const Decimal& coinbase_amount,
                                           const Decimal& total_fees,
                                           const std::vector<P2PTxQKH>& p2p_txs) {
    std::vector<Digest32> leaves;
    leaves.reserve(1 + p2p_txs.size());

    std::string cb_json = coinbase_canonical_json(height, miner, coinbase_amount, total_fees);
    leaves.push_back(hash256(cb_json));

    for (const auto& tx : p2p_txs) {
        std::string id = tx.tx_id();
        std::vector<uint8_t> raw = hex_to_bytes(id);
        if (raw.size() != 32) {
            throw std::runtime_error("tx_id must decode to 32 bytes");
        }
        Digest32 d{};
        std::copy(raw.begin(), raw.end(), d.begin());
        leaves.push_back(d);
    }

    return bytes_to_hex(compute_merkle_root_from_leaves(std::move(leaves)));
}

}
