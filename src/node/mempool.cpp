#include "quickpay/node/mempool.hpp"
#include "quickpay/core/address.hpp"

#include <algorithm>

namespace quickpay {

namespace {

// Fast field extractor for already-verified mempool QPL-Upgrade payloads (avoids re-hashing).
bool extract_qpl_fields_fast(const std::string& to_field,
                             std::string& out_new_pk,
                             std::string& out_ref_txid) {
    const std::string pfx = std::string(P2PTxQKH::QPL_UPGRADE_TO_PREFIX) + "QPL1.";
    if (to_field.rfind(pfx, 0) != 0) return false;
    // Dot-separated fields after prefix: [0]=TAG_UPGRADE, [1]=chk8, [2]=TAG_256, [3]=epoch, [4]=new_pk, [5]=ref_txid, [6]=bind
    size_t pos = pfx.size();
    for (int idx = 0; idx < 7; ++idx) {
        size_t dot = to_field.find('.', pos);
        if (idx < 6 && dot == std::string::npos) return false;
        size_t end = (dot == std::string::npos) ? to_field.size() : dot;
        if (idx == 4) out_new_pk.assign(to_field, pos, end - pos);
        else if (idx == 5) out_ref_txid.assign(to_field, pos, end - pos);
        pos = end + 1;
    }
    return !out_new_pk.empty() && !out_ref_txid.empty();
}

} // namespace

Mempool::Mempool(size_t max_size, const ISignatureScheme& scheme)
    : max_size_(max_size), scheme_(scheme) {}

bool Mempool::contains(const std::string& tx_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    return txs_by_id_.find(tx_id) != txs_by_id_.end();
}

std::optional<P2PTxQKH> Mempool::get(const std::string& tx_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = txs_by_id_.find(tx_id);
    if (it == txs_by_id_.end()) return std::nullopt;
    return it->second.tx;
}

std::vector<std::string> Mempool::tx_ids() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> out;
    out.reserve(txs_by_id_.size());
    for (const auto& kv : txs_by_id_) {
        out.push_back(kv.first);
    }
    return out;
}

uint64_t Mempool::next_nonce_for_sender(const std::string& sender, uint64_t confirmed_nonce) const {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t next_n = confirmed_nonce;
    auto it = by_sender_nonce_.find(sender);
    if (it == by_sender_nonce_.end()) return next_n;
    for (const auto& kv : it->second) {
        if (kv.first < next_n) continue;
        if (kv.first == next_n) {
            ++next_n;
        } else {
            break;
        }
    }
    return next_n;
}

void Mempool::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    txs_by_id_.clear();
    by_sender_nonce_.clear();
    pending_pq_leaves_.clear();
}

namespace {

std::vector<std::pair<std::string, uint32_t>> extract_tx_pq_leaves(const P2PTxQKH& tx) {
    std::vector<std::pair<std::string, uint32_t>> out;
    if (is_pq_pubkey_hex(tx.pubkey)) {
        if (auto leaf = extract_pq_leaf_index(tx.sig)) {
            out.emplace_back(tx.from, *leaf);
        }
    }
    if (tx.is_qr_mutual()) {
        const size_t a_sig_len = is_pq_pubkey_hex(tx.pubkey)
            ? QuantumHashSignatureScheme::SIG_HEX_LEN
            : 128;
        if (tx.sig.size() >= a_sig_len + 66 + QuantumHashSignatureScheme::SIG_HEX_LEN) {
            std::string b_pub = tx.sig.substr(a_sig_len, 66);
            if (is_pq_pubkey_hex(b_pub)) {
                if (auto b_leaf = extract_pq_leaf_index(tx.sig.substr(a_sig_len + 66))) {
                    out.emplace_back(tx.to, *b_leaf);
                }
            }
        }
    }
    return out;
}

} // namespace

bool Mempool::is_pending_leaf_used(const std::string& qkh_addr, uint32_t leaf_idx) const {
    if (leaf_idx >= QuantumHashSignatureScheme::LEAF_COUNT) return false;
    auto it = pending_pq_leaves_.find(qkh_addr);
    if (it == pending_pq_leaves_.end()) return false;
    return (it->second[leaf_idx >> 6] & (1ULL << (leaf_idx & 63U))) != 0ULL;
}

void Mempool::mark_tx_leaves(const P2PTxQKH& tx, bool add) {
    if (!add) {
        rebuild_pending_pq_leaves();
        return;
    }
    for (const auto& kv : extract_tx_pq_leaves(tx)) {
        auto& bits = pending_pq_leaves_[kv.first];
        bits[kv.second >> 6] |= (1ULL << (kv.second & 63U));
    }
}

void Mempool::rebuild_pending_pq_leaves() {
    pending_pq_leaves_.clear();
    for (const auto& kv : txs_by_id_) {
        for (const auto& lkv : extract_tx_pq_leaves(kv.second.tx)) {
            auto& bits = pending_pq_leaves_[lkv.first];
            bits[lkv.second >> 6] |= (1ULL << (lkv.second & 63U));
        }
    }
}

std::vector<uint32_t> Mempool::pending_pq_leaves_for_address(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<uint32_t> out;
    auto it = pending_pq_leaves_.find(qkh_addr);
    if (it == pending_pq_leaves_.end()) return out;
    for (uint32_t i = 0; i < static_cast<uint32_t>(QuantumHashSignatureScheme::LEAF_COUNT); ++i) {
        if ((it->second[i >> 6] & (1ULL << (i & 63U))) != 0ULL) {
            out.push_back(i);
        }
    }
    return out;
}

Decimal Mempool::pending_spend_for_sender(const std::string& sender) const {
    std::lock_guard<std::mutex> lk(mu_);
    return pending_spend_for_sender_unlocked(sender);
}

Decimal Mempool::pending_spend_for_sender_unlocked(const std::string& sender) const {
    Decimal total;
    auto it = by_sender_nonce_.find(sender);
    if (it == by_sender_nonce_.end()) return total;
    for (const auto& kv : it->second) {
        const auto& tx = txs_by_id_.at(kv.second).tx;
        total += tx.amount + tx.fee;
    }
    return total;
}

MempoolResult Mempool::add_tx(const P2PTxQKH& tx,
                               const QuickPayChain& chain,
                               const LeafConflictFn& external_leaf_used) {
    std::lock_guard<std::mutex> lk(mu_);
    const std::string& ver = chain.network_params().version_tag;
    if (!is_valid_qkh_address_for_network(tx.from, ver)) {
        return {false, "", "Invalid sender QKH address"};
    }
    if (tx.is_qpl_upgrade()) {
        if (!chain.is_qpl_active_at(chain.height())) {
            return {false, "", "QPL-Upgrade protocol activates at height " + std::to_string(chain.qpl_activation_height())};
        }
        if (tx.amount.raw() != P2PTxQKH::QPL_UPGRADE_COST_RAW) {
            return {false, "", "QPL-Upgrade requires exact 256.00000000 QP fee"};
        }
        QplUpgradePayload qpl;
        std::string qerr;
        if (!P2PTxQKH::parse_and_verify_qpl_upgrade(tx.to, ver, tx.from, tx.pubkey, qpl, qerr)) {
            return {false, "", "Invalid QPL-Upgrade payload: " + qerr};
        }
        if (qpl.epoch != chain.pq_epoch(tx.from)) {
            return {false, "", "QPL-Upgrade epoch mismatch"};
        }
        if (chain.pq_leaves_used_on_chain(tx.from).size() < P2PTxQKH::QPL_MIN_USED_LEAVES) {
            return {false, "", "QPL-Upgrade requires at least 10% (13/128) leaves consumed before upgrading"};
        }
        if (!chain.is_valid_qpl_ref_txid_for_addr(qpl.ref_txid, tx.from)) {
            return {false, "", "QPL-Upgrade reference txid is not an available confirmed transaction for this address"};
        }
        if (chain.is_pq_pubkey_retired_or_active(qpl.new_pubkey_hex)) {
            return {false, "", "QPL-Upgrade new_pubkey already used or retired"};
        }
        // Reject placing a QPL-Upgrade ahead of higher-nonce pending TXs signed by the old epoch key.
        {
            auto sit = by_sender_nonce_.find(tx.from);
            if (sit != by_sender_nonce_.end()) {
                for (const auto& nkv : sit->second) {
                    if (nkv.first > tx.nonce) {
                        return {false, "", "Cannot queue QPL-Upgrade ahead of higher-nonce pending transactions"};
                    }
                }
            }
        }
        std::string enew_pk;
        std::string eref_txid;
        for (const auto& kv : txs_by_id_) {
            const P2PTxQKH& existing = kv.second.tx;
            if (!existing.is_qpl_upgrade()) continue;
            if (existing.from == tx.from && existing.nonce != tx.nonce) {
                return {false, "", "Pending QPL-Upgrade already in mempool for this address"};
            }
            if (extract_qpl_fields_fast(existing.to, enew_pk, eref_txid)) {
                if (existing.nonce != tx.nonce || existing.from != tx.from) {
                    if (eref_txid == qpl.ref_txid) {
                        return {false, "", "QPL-Upgrade reference txid already pending in mempool"};
                    }
                    if (enew_pk == qpl.new_pubkey_hex) {
                        return {false, "", "QPL-Upgrade new_pubkey already pending in mempool"};
                    }
                }
            }
        }
    } else {
        if (!is_valid_qkh_address_for_network(tx.to, ver)) {
            return {false, "", "Invalid QKH address"};
        }
        auto sit = by_sender_nonce_.find(tx.from);
        if (sit != by_sender_nonce_.end()) {
            for (const auto& nkv : sit->second) {
                if (nkv.first < tx.nonce) {
                    const Entry& prev = txs_by_id_.at(nkv.second);
                    if (prev.tx.is_qpl_upgrade() && prev.tx.pubkey == tx.pubkey) {
                        return {false, "", "Cannot queue transaction after pending QPL-Upgrade under retiring epoch key"};
                    }
                }
            }
        }
    }
    if (!tx.amount.is_positive()) {
        return {false, "", "Transaction amount must be > 0"};
    }
    if (tx.fee.is_negative()) {
        return {false, "", "Transaction fee cannot be negative"};
    }
    size_t w = tx.weight();
    int64_t min_fee_raw = chain.network_params().min_fee_per_weight * static_cast<int64_t>(w);
    if (tx.fee.raw() < min_fee_raw) {
        return {false, "", "Transaction fee below minimum fee-per-weight relay policy"};
    }
    const bool v7_active = chain.is_v7_active_at(chain.height());
    const std::string expected_rec_pk = tx.is_qr_mutual() ? chain.active_pq_pubkey(tx.to) : "";
    if (!tx.verify_signature_for_network(ver, v7_active, scheme_, expected_rec_pk)) {
        return {false, "", "Invalid transaction signature"};
    }
    try {
        const std::string active_pk = chain.active_pq_pubkey(tx.from);
        if (!active_pk.empty()) {
            if (tx.pubkey != active_pk) {
                return {false, "", "Transaction pubkey does not match active upgraded WOTS+ epoch key"};
            }
        } else if (!pubkey_matches_qkh_address(hex_to_bytes(tx.pubkey), tx.from, ver)) {
            return {false, "", "Transaction pubkey does not match 'from' QKH address"};
        }
    } catch (...) {
        return {false, "", "Invalid transaction pubkey hex"};
    }

    std::string id = tx.tx_id();
    if (txs_by_id_.find(id) != txs_by_id_.end()) {
        return {false, id, "Duplicate transaction already in mempool"};
    }

    uint64_t confirmed_nonce = chain.nonce_of(tx.from);
    if (tx.nonce < confirmed_nonce) {
        return {false, id, "Stale transaction nonce (below confirmed nonce)"};
    }

    const auto tx_leaves = extract_tx_pq_leaves(tx);
    if (tx_leaves.size() == 2 && tx_leaves[0].first == tx_leaves[1].first &&
        tx_leaves[0].second == tx_leaves[1].second) {
        return {false, id, "QPQR-R Payer and Recipient cannot reuse the same WOTS+ leaf index"};
    }
    for (const auto& lk : tx_leaves) {
        if (chain.is_pq_leaf_used(lk.first, lk.second) ||
            is_pending_leaf_used(lk.first, lk.second) ||
            (external_leaf_used && external_leaf_used(lk.first, lk.second, id))) {
            return {false, id,
                    "WOTS+ one-time leaf #" + std::to_string(lk.second) +
                        " already used/exposed; sign with a fresh unused leaf"};
        }
    }

    if (max_size_ == 0) {
        return {false, id, "Mempool is disabled (max_size == 0)"};
    }

    double rate = (w > 0) ? static_cast<double>(tx.fee.raw()) / static_cast<double>(w) : 0.0;

    std::string replaced_id;
    Decimal replaced_spend;
    {
        auto sit = by_sender_nonce_.find(tx.from);
        if (sit != by_sender_nonce_.end()) {
            auto conflict_it = sit->second.find(tx.nonce);
            if (conflict_it != sit->second.end()) {
                const Entry& old_entry = txs_by_id_.at(conflict_it->second);
                if (tx.fee.raw() <= old_entry.tx.fee.raw() || rate < old_entry.fee_rate * 1.10) {
                    return {false, id, "Conflicting pending transaction for same sender nonce (RBF requires >=10% fee bump)"};
                }
                replaced_id = conflict_it->second;
                replaced_spend = old_entry.tx.amount + old_entry.tx.fee;
            }
        }
    }

    Decimal confirmed_bal = chain.balance_of(tx.from);
    try {
        Decimal pending_spend = pending_spend_for_sender_unlocked(tx.from) - replaced_spend;
        Decimal needed = pending_spend + tx.amount + tx.fee;
        if (confirmed_bal < needed) {
            return {false, id, "Insufficient balance for pending + new transaction"};
        }
    } catch (const std::exception&) {
        return {false, id, "Monetary overflow in transaction amount/fee"};
    }

    if (!replaced_id.empty()) {
        txs_by_id_.erase(replaced_id);
        auto sit = by_sender_nonce_.find(tx.from);
        if (sit != by_sender_nonce_.end()) {
            sit->second.erase(tx.nonce);
            if (sit->second.empty()) by_sender_nonce_.erase(sit);
        }
    } else if (txs_by_id_.size() >= max_size_) {
        double min_rate = std::numeric_limits<double>::max();
        for (const auto& kv : txs_by_id_) {
            if (kv.second.fee_rate < min_rate) {
                min_rate = kv.second.fee_rate;
            }
        }
        if (rate <= min_rate) {
            return {false, id, "Mempool full; transaction fee rate too low"};
        }
        evict_lowest_fee_rate();
    }

    txs_by_id_[id] = Entry{tx, id, w, rate};
    by_sender_nonce_[tx.from][tx.nonce] = id;
    if (!replaced_id.empty()) {
        rebuild_pending_pq_leaves();
    } else {
        mark_tx_leaves(tx, true);
    }
    return {true, id, "OK"};
}

bool Mempool::remove_tx(const std::string& tx_id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = txs_by_id_.find(tx_id);
    if (it == txs_by_id_.end()) return false;
    std::string sender = it->second.tx.from;
    uint64_t nonce = it->second.tx.nonce;
    txs_by_id_.erase(it);
    auto sit = by_sender_nonce_.find(sender);
    if (sit != by_sender_nonce_.end()) {
        auto nit = sit->second.find(nonce);
        if (nit != sit->second.end() && nit->second == tx_id) {
            sit->second.erase(nit);
        }
        if (sit->second.empty()) {
            by_sender_nonce_.erase(sit);
        }
    }
    rebuild_pending_pq_leaves();
    return true;
}

void Mempool::evict_lowest_fee_rate() {
    if (txs_by_id_.empty()) return;
    auto worst = txs_by_id_.begin();
    for (auto it = txs_by_id_.begin(); it != txs_by_id_.end(); ++it) {
        if (it->second.fee_rate < worst->second.fee_rate) {
            worst = it;
        }
    }
    std::string sender = worst->second.tx.from;
    uint64_t nonce = worst->second.tx.nonce;
    txs_by_id_.erase(worst);

    auto sit = by_sender_nonce_.find(sender);
    if (sit != by_sender_nonce_.end()) {
        sit->second.erase(nonce);
        if (sit->second.empty()) {
            by_sender_nonce_.erase(sit);
        }
    }
    rebuild_pending_pq_leaves();
}

void Mempool::on_block_connected(const std::vector<P2PTxQKH>& mined_txs, const QuickPayChain& chain) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& tx : mined_txs) {
        std::string id = tx.tx_id();
        auto it = txs_by_id_.find(id);
        if (it != txs_by_id_.end()) {
            txs_by_id_.erase(it);
        }
        auto sit = by_sender_nonce_.find(tx.from);
        if (sit != by_sender_nonce_.end()) {
            sit->second.erase(tx.nonce);
            if (sit->second.empty()) {
                by_sender_nonce_.erase(sit);
            }
        }
    }

    for (auto sit = by_sender_nonce_.begin(); sit != by_sender_nonce_.end();) {
        uint64_t confirmed = chain.nonce_of(sit->first);
        std::string active_pk = chain.active_pq_pubkey(sit->first);
        for (auto nit = sit->second.begin(); nit != sit->second.end();) {
            bool stale_epoch = false;
            if (!active_pk.empty()) {
                auto tid_it = txs_by_id_.find(nit->second);
                if (tid_it != txs_by_id_.end() && tid_it->second.tx.pubkey != active_pk) {
                    stale_epoch = true;
                }
            }
            if (nit->first < confirmed || stale_epoch) {
                txs_by_id_.erase(nit->second);
                nit = sit->second.erase(nit);
            } else {
                ++nit;
            }
        }
        if (sit->second.empty()) {
            sit = by_sender_nonce_.erase(sit);
        } else {
            ++sit;
        }
    }
    rebuild_pending_pq_leaves();
}

void Mempool::requeue_txs(const std::vector<P2PTxQKH>& txs,
                          const QuickPayChain& chain,
                          const LeafConflictFn& external_leaf_used) {
    for (const auto& tx : txs) {
        add_tx(tx, chain, external_leaf_used);
    }
}

std::vector<P2PTxQKH> Mempool::select_for_block(size_t max_tx_weight_budget,
                                                 const QuickPayChain& chain) const {
    std::lock_guard<std::mutex> lk(mu_);

    struct Candidate {
        const Entry* entry;
    };
    std::vector<Candidate> ordered;

    struct SenderCursor {
        std::string sender;
        uint64_t next_nonce;
    };
    std::vector<SenderCursor> cursors;
    for (const auto& kv : by_sender_nonce_) {
        cursors.push_back({kv.first, chain.nonce_of(kv.first)});
    }

    size_t used_weight = 0;
    while (true) {
        const Entry* best = nullptr;
        size_t best_cursor_idx = 0;

        for (size_t i = 0; i < cursors.size(); ++i) {
            const auto& sit = by_sender_nonce_.at(cursors[i].sender);
            auto nit = sit.find(cursors[i].next_nonce);
            if (nit == sit.end()) continue;
            const Entry& e = txs_by_id_.at(nit->second);
            if (used_weight + e.weight > max_tx_weight_budget) continue;
            if (!best || e.fee_rate > best->fee_rate) {
                best = &e;
                best_cursor_idx = i;
            }
        }

        if (!best) break;
        ordered.push_back({best});
        used_weight += best->weight;
        cursors[best_cursor_idx].next_nonce += 1;
    }

    std::vector<P2PTxQKH> result;
    result.reserve(ordered.size());
    for (const auto& c : ordered) {
        result.push_back(c.entry->tx);
    }
    return result;
}

int64_t Mempool::estimate_fee_per_weight(int target_blocks, const QuickPayChain& chain) const {
    std::lock_guard<std::mutex> lk(mu_);
    int clamped_blocks = std::clamp(target_blocks, 1, 10);
    int64_t base_rate = chain.network_params().min_fee_per_weight;

    double max_pool_rate = static_cast<double>(base_rate);
    for (const auto& kv : txs_by_id_) {
        if (kv.second.fee_rate > max_pool_rate) {
            max_pool_rate = kv.second.fee_rate;
        }
    }

    int64_t rate = base_rate;
    if (clamped_blocks == 1) {
        rate = std::max<int64_t>(base_rate * 2, static_cast<int64_t>(max_pool_rate * 1.25));
    } else if (clamped_blocks <= 3) {
        rate = std::max<int64_t>(base_rate * 3 / 2, static_cast<int64_t>(max_pool_rate * 1.1));
    } else if (clamped_blocks <= 6) {
        rate = base_rate * 5 / 4;
    } else {
        rate = base_rate;
    }

    if (max_size_ > 0 && txs_by_id_.size() * 2 > max_size_) {
        rate = (rate * 3) / 2;
    }
    return rate;
}

}
