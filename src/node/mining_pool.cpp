#include "quickpay/node/mining_pool.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/chain/transaction.hpp"

#include <stdexcept>

namespace quickpay {

namespace {

bool tx_lists_match(const std::vector<P2PTxQKH>& a, const std::vector<P2PTxQKH>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].nonce != b[i].nonce || a[i].from != b[i].from || a[i].sig != b[i].sig) {
            return false;
        }
    }
    return true;
}

} // namespace

MiningPool::MiningPool(QuickPayNode& node, PoolConfig config)
    : node_(node), config_(std::move(config)) {
    if (!is_valid_qkh_address_for_network(config_.pool_qkh, node_.network_params().version_tag)) {
        throw std::invalid_argument("Invalid pool_qkh address for active network");
    }
}

void MiningPool::allow_worker(const std::string& worker_qkh) {
    if (!is_valid_qkh_address_for_network(worker_qkh, node_.network_params().version_tag)) {
        throw std::invalid_argument("Invalid worker QKH address for active network");
    }
    std::lock_guard<std::mutex> lk(mu_);
    allowed_workers_.insert(worker_qkh);
}

bool MiningPool::is_authorized_unlocked(const std::string& worker_qkh, const std::string& token) const {
    if (!is_valid_qkh_address_for_network(worker_qkh, node_.network_params().version_tag)) return false;
    if (config_.mode == PoolMode::Public) return true;
    if (!config_.private_token.empty() && token != config_.private_token) return false;
    if (!allowed_workers_.empty() && allowed_workers_.count(worker_qkh) == 0) return false;
    return true;
}

PoolWorkLease MiningPool::assign_work(const std::string& worker_qkh, const std::string& token) {
    BlockTemplate tmpl = node_.get_block_template();

    std::lock_guard<std::mutex> lk(mu_);
    if (!is_authorized_unlocked(worker_qkh, token)) {
        throw std::runtime_error("Worker not authorized for this pool");
    }

    if (current_prev_hash_ != tmpl.prev_block_hash) {
        current_prev_hash_ = tmpl.prev_block_hash;
        next_nonce_cursor_ = 0;
        active_leases_.clear();
        lease_fifo_.clear();
        seen_shares_.clear();
        cached_template_valid_ = false;
    }

    if (!cached_template_valid_ ||
        cached_block_.header.index != tmpl.index ||
        cached_block_.header.prev_block_hash != tmpl.prev_block_hash ||
        cached_block_.header.difficulty_prefix != tmpl.difficulty_prefix ||
        cached_block_.header.coinbase_amount != tmpl.coinbase_amount ||
        !tx_lists_match(tmpl.p2p_txs, cached_block_.p2p_txs)) {
        Decimal total_fees;
        for (const auto& tx : tmpl.p2p_txs) {
            total_fees += tx.fee;
        }
        Block fresh;
        fresh.p2p_txs = tmpl.p2p_txs;
        fresh.header.version = tmpl.version;
        fresh.header.method = tmpl.p2p_txs.empty() ? "0" : "1";
        fresh.header.index = tmpl.index;
        fresh.header.prev_block_hash = tmpl.prev_block_hash;
        fresh.header.merkle_root = compute_commitment_merkle_root(
            tmpl.index, config_.pool_qkh, tmpl.coinbase_amount, total_fees, tmpl.p2p_txs);
        fresh.header.timestamp = tmpl.timestamp;
        fresh.header.miner = config_.pool_qkh;
        fresh.header.coinbase_amount = tmpl.coinbase_amount;
        fresh.header.difficulty_prefix = tmpl.difficulty_prefix;
        fresh.header.p2p_tx_count = tmpl.p2p_txs.size();
        fresh.header.p2p_tx_list_hash = hash256_hex(serialize_p2p_txs_canonical(tmpl.p2p_txs));
        cached_block_ = std::move(fresh);
        cached_template_valid_ = true;
    }

    Block b = cached_block_;
    b.header.timestamp = tmpl.timestamp;

    constexpr size_t MAX_ACTIVE_LEASES = 2048;
    while (active_leases_.size() >= MAX_ACTIVE_LEASES && !lease_fifo_.empty()) {
        uint64_t oldest_id = lease_fifo_.front();
        lease_fifo_.pop_front();
        active_leases_.erase(oldest_id);
    }

    uint64_t wid = next_work_id_++;
    uint64_t start_n = next_nonce_cursor_;
    uint64_t end_n = start_n + config_.nonce_lease_size - 1;
    next_nonce_cursor_ += config_.nonce_lease_size;

    PoolWorkLease lease;
    lease.work_id = wid;
    lease.worker_qkh = worker_qkh;
    lease.block_template = std::move(b);
    lease.share_diff_prefix = config_.share_diff_prefix;
    lease.nonce_start = start_n;
    lease.nonce_end = end_n;

    active_leases_[wid] = lease;
    lease_fifo_.push_back(wid);
    return lease;
}

ShareResult MiningPool::submit_share(const std::string& worker_qkh,
                                     uint64_t work_id,
                                     uint64_t nonce,
                                     const std::string& token) {
    Block candidate;
    std::string share_diff;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!is_authorized_unlocked(worker_qkh, token)) {
            return {false, false, "", "Worker unauthorized"};
        }
        auto it = active_leases_.find(work_id);
        if (it == active_leases_.end()) {
            return {false, false, "", "Stale or unknown work_id"};
        }
        const PoolWorkLease& lease = it->second;
        if (lease.worker_qkh != worker_qkh) {
            return {false, false, "", "Work lease belongs to another worker"};
        }
        if (nonce < lease.nonce_start || nonce > lease.nonce_end) {
            return {false, false, "", "Nonce outside assigned lease range"};
        }
        if (!seen_shares_.insert(ShareKey{work_id, nonce}).second) {
            return {false, false, "", "Duplicate share"};
        }
        candidate = lease.block_template;
        share_diff = lease.share_diff_prefix;
    }

    candidate.header.nonce = nonce;
    const std::string hdr_json = candidate.header.canonical_header_json();
    const Digest32 d = hash256(hdr_json);
    const std::string h = bytes_to_hex(d);
    if (!digest32_meets_diff_prefix(d, share_diff)) {
        return {false, false, h, "Share does not meet share difficulty"};
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        shares_by_worker_[worker_qkh] += 1;
        total_shares_ += 1;
    }

    const std::string& net_diff = candidate.header.difficulty_prefix;
    if (digest32_meets_diff_prefix(d, net_diff)) {
        if (node_.get_status().tip_hash != candidate.header.prev_block_hash) {
            return {true, false, h, "Valid share; stale block height (tip already advanced)"};
        }
        candidate.header.block_hash = h;
        ValidationResult vr = node_.submit_wire_block(candidate.serialize_wire());
        if (vr.valid) {
            std::lock_guard<std::mutex> lk(mu_);
            blocks_found_ += 1;
            return {true, true, h, "Block found and accepted by network"};
        }
        return {true, false, h, "Valid share; block rejected: " + vr.reason};
    }

    return {true, false, h, "Share accepted"};
}

std::map<std::string, Decimal> MiningPool::calculate_payouts(const Decimal& distributable_reward) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::map<std::string, Decimal> payouts;
    if (total_shares_ == 0) return payouts;
    int64_t total_units = distributable_reward.raw();
    for (const auto& kv : shares_by_worker_) {
#ifdef __SIZEOF_INT128__
        __extension__ using qp_u128 = unsigned __int128;
        qp_u128 prod = static_cast<qp_u128>(total_units) * static_cast<qp_u128>(kv.second);
        int64_t share_units = static_cast<int64_t>(prod / static_cast<qp_u128>(total_shares_));
#else
        uint64_t a = static_cast<uint64_t>(total_units);
        uint64_t b = kv.second;
        uint64_t d = total_shares_;
        uint64_t q = b / d;
        uint64_t r = b % d;
        int64_t share_units = static_cast<int64_t>(a * q + (a * r) / d);
#endif
        payouts[kv.first] = Decimal::from_raw(share_units);
    }
    return payouts;
}

PoolStats MiningPool::get_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return {config_.mode, total_shares_, blocks_found_, shares_by_worker_};
}

}
