#pragma once

#include "quickpay/chain/block.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/node/node.hpp"

#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace quickpay {

enum class PoolMode {
    Public,
    Private
};

struct PoolConfig {
    PoolMode mode = PoolMode::Public;
    std::string pool_qkh;
    std::string share_diff_prefix = "0";
    std::string private_token;
    uint64_t nonce_lease_size = 100000;
};

struct PoolWorkLease {
    uint64_t work_id = 0;
    std::string worker_qkh;
    Block block_template;
    std::string share_diff_prefix;
    uint64_t nonce_start = 0;
    uint64_t nonce_end = 0;
};

struct ShareResult {
    bool accepted = false;
    bool block_found = false;
    std::string block_hash;
    std::string reason;
};

struct PoolStats {
    PoolMode mode = PoolMode::Public;
    uint64_t total_shares = 0;
    uint64_t blocks_found = 0;
    std::map<std::string, uint64_t> shares_by_worker;
};

class MiningPool {
public:
    MiningPool(QuickPayNode& node, PoolConfig config);

    void allow_worker(const std::string& worker_qkh);
    PoolWorkLease assign_work(const std::string& worker_qkh, const std::string& token = "");
    ShareResult submit_share(const std::string& worker_qkh,
                             uint64_t work_id,
                             uint64_t nonce,
                             const std::string& token = "");

    std::map<std::string, Decimal> calculate_payouts(const Decimal& distributable_reward) const;
    PoolStats get_stats() const;

private:
    QuickPayNode& node_;
    PoolConfig config_;

    mutable std::mutex mu_;
    std::set<std::string> allowed_workers_;
    uint64_t next_work_id_ = 1;
    uint64_t next_nonce_cursor_ = 0;
    std::string current_prev_hash_;
    std::unordered_map<uint64_t, PoolWorkLease> active_leases_;
    std::deque<uint64_t> lease_fifo_;

    struct ShareKey {
        uint64_t work_id = 0;
        uint64_t nonce = 0;
        bool operator==(const ShareKey& o) const {
            return work_id == o.work_id && nonce == o.nonce;
        }
    };
    struct ShareKeyHash {
        size_t operator()(const ShareKey& k) const noexcept {
            uint64_t h = k.work_id * 11400714819323198485ULL;
            h ^= (k.nonce + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2));
            return static_cast<size_t>(h);
        }
    };
    std::unordered_set<ShareKey, ShareKeyHash> seen_shares_;

    bool cached_template_valid_ = false;
    Block cached_block_;
    std::map<std::string, uint64_t> shares_by_worker_;
    uint64_t total_shares_ = 0;
    uint64_t blocks_found_ = 0;

    bool is_authorized_unlocked(const std::string& worker_qkh, const std::string& token) const;
};

}
