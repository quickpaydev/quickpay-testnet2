#pragma once

#include "quickpay/crypto/crypto.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/chain/transaction.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace quickpay {

std::string compute_commitment_merkle_root(uint64_t height,
                                           const std::string& miner,
                                           const Decimal& coinbase_amount,
                                           const Decimal& total_fees,
                                           const std::vector<P2PTxQKH>& p2p_txs);

Digest32 compute_merkle_root_from_leaves(std::vector<Digest32> leaves);

}
