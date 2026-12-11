#include "quickpay/chain/state.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/wire/tlv_wire.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <unordered_set>

namespace quickpay {

QuickPayChain::QuickPayChain(std::string network_version,
                               size_t max_block_weight,
                               const ISignatureScheme& scheme)
    : network_version_(std::move(network_version)),
      net_params_(parse_network_name(network_version_)),
      max_block_weight_(max_block_weight),
      scheme_(scheme) {
    if (network_version_ == "03") {
        checkpoints_[0] = TESTNET2_GENESIS_HASH;
    }
}

const Block& QuickPayChain::tip() const {
    if (blocks_.empty()) {
        throw std::runtime_error("Chain has no blocks yet");
    }
    return blocks_.back();
}

Decimal QuickPayChain::balance_of(const std::string& qkh_addr) const {
    auto it = exec_state_.balances.find(qkh_addr);
    return (it == exec_state_.balances.end()) ? Decimal() : it->second;
}

Decimal QuickPayChain::immature_balance_of(const std::string& qkh_addr) const {
    Decimal total;
    for (const auto& ir : exec_state_.immature_rewards) {
        if (ir.miner == qkh_addr) {
            total += ir.amount;
        }
    }
    return total;
}

uint64_t QuickPayChain::nonce_of(const std::string& qkh_addr) const {
    auto it = exec_state_.nonces.find(qkh_addr);
    return (it == exec_state_.nonces.end()) ? 0ULL : it->second;
}

std::vector<std::string> QuickPayChain::active_hashes() const {
    std::vector<std::string> out;
    out.reserve(blocks_.size());
    for (const auto& b : blocks_) {
        out.push_back(b.header.block_hash);
    }
    return out;
}

std::optional<Block> QuickPayChain::get_block_by_hash(const std::string& block_hash) const {
    auto it = block_index_.find(block_hash);
    if (it == block_index_.end()) return std::nullopt;
    return it->second.block;
}

std::optional<Block> QuickPayChain::get_block_by_height(uint64_t index) const {
    if (index >= blocks_.size()) return std::nullopt;
    return blocks_[index];
}

bool QuickPayChain::has_block(const std::string& block_hash) const {
    return block_index_.find(block_hash) != block_index_.end();
}

int64_t QuickPayChain::block_confirmations(const std::string& block_hash) const {
    auto it = block_index_.find(block_hash);
    if (it == block_index_.end()) return -1;
    uint64_t h = it->second.block.header.index;
    if (h >= blocks_.size() || blocks_[h].header.block_hash != block_hash) {
        return -1;
    }
    return static_cast<int64_t>(blocks_.size() - h);
}

int64_t QuickPayChain::tx_confirmations(const std::string& tx_id) const {
    auto it = tx_height_index_.find(tx_id);
    if (it == tx_height_index_.end()) return 0;
    if (it->second >= blocks_.size()) return 0;
    return static_cast<int64_t>(blocks_.size() - it->second);
}

std::optional<P2PTxQKH> QuickPayChain::get_confirmed_tx(const std::string& tx_id) const {
    auto it = tx_height_index_.find(tx_id);
    if (it == tx_height_index_.end() || it->second >= blocks_.size()) return std::nullopt;
    for (const auto& tx : blocks_[it->second].p2p_txs) {
        if (tx.tx_id() == tx_id) return tx;
    }
    return std::nullopt;
}

size_t QuickPayChain::orphan_count() const {
    size_t count = 0;
    for (const auto& kv : orphans_by_parent_) {
        count += kv.second.size();
    }
    return count;
}

QuickPayChain::Work128 QuickPayChain::block_work(const Block& b) {
    const std::string& p = b.header.difficulty_prefix;
    auto parse_nibble = [](char c) -> uint64_t {
        return (c >= '0' && c <= '9') ? static_cast<uint64_t>(c - '0')
                                      : static_cast<uint64_t>(c - 'a' + 10);
    };
    if (p.size() <= 12) {
        std::string padded = p;
        if (padded.size() < 12) padded.append(12 - padded.size(), 'f');
        uint64_t target48 = 0;
        for (char c : padded) {
            target48 = (target48 << 4) | parse_nibble(c);
        }
        return Work128::from_u64(std::max<uint64_t>(1ULL, (1ULL << 48) / (target48 + 1ULL)));
    }

    // Exact 256-bit numeric target scaling for difficulty prefixes > 12 hex nibbles.
    std::string full = p;
    if (full.size() < 64) full.append(64 - full.size(), 'f');
    else if (full.size() > 64) full.resize(64);
    size_t nz = 0;
    while (nz < 64 && full[nz] == '0') ++nz;
    if (nz >= 64) {
        return {UINT64_MAX, UINT64_MAX};
    }
    const size_t start = (nz > 0) ? (nz - 1) : 0;
    if (start > 52) {
        return {UINT64_MAX, UINT64_MAX};
    }
    uint64_t win48 = 0;
    for (size_t i = start; i < start + 12; ++i) {
        win48 = (win48 << 4) | parse_nibble(full[i]);
    }
    uint64_t base_q = std::max<uint64_t>(1ULL, (1ULL << 48) / (win48 + 1ULL));
    unsigned shift_bits = static_cast<unsigned>(start * 4ULL);
    return Work128::from_u64(base_q).shl(shift_bits);
}

Decimal QuickPayChain::expected_block_reward(uint64_t height) const {
    return compute_block_reward(
        height,
        Decimal::parse(net_params_.default_reward),
        net_params_.halving_interval);
}

void QuickPayChain::add_checkpoint(uint64_t height, const std::string& block_hash) {
    if (!is_valid_hex64_lower(block_hash)) {
        throw std::invalid_argument("Checkpoint block_hash must be 64-char lowercase hex");
    }
    if (height < blocks_.size() && blocks_[height].header.block_hash != block_hash) {
        throw std::runtime_error("Checkpoint conflicts with active chain at height " + std::to_string(height));
    }
    checkpoints_[height] = block_hash;
}

bool QuickPayChain::is_v7_active_at(uint64_t height) const {
    return height >= v7_activation_height_ || is_protocol_active(network_version_, height, 7);
}

bool QuickPayChain::is_qpl_active_at(uint64_t height) const {
    return height >= qpl_activation_height_ || is_protocol_active(network_version_, height, 8);
}

uint64_t QuickPayChain::pq_epoch(const std::string& qkh_addr) const {
    auto it = exec_state_.pq_epochs.find(qkh_addr);
    return (it == exec_state_.pq_epochs.end()) ? 0ULL : it->second;
}

std::string QuickPayChain::active_pq_pubkey(const std::string& qkh_addr) const {
    auto it = exec_state_.active_pq_pubkeys.find(qkh_addr);
    return (it == exec_state_.active_pq_pubkeys.end()) ? std::string() : it->second;
}

std::string QuickPayChain::address_for_active_pq_pubkey(const std::string& pubkey_hex) const {
    for (const auto& kv : exec_state_.active_pq_pubkeys) {
        if (kv.second == pubkey_hex) return kv.first;
    }
    return std::string();
}

bool QuickPayChain::is_qpl_ref_txid_used(const std::string& ref_txid) const {
    return exec_state_.used_qpl_ref_txids.find(ref_txid) != exec_state_.used_qpl_ref_txids.end();
}

bool QuickPayChain::is_valid_qpl_ref_txid_for_addr(const std::string& ref_txid, const std::string& qkh_addr) const {
    if (is_qpl_ref_txid_used(ref_txid)) return false;
    auto it = exec_state_.tx_parties.find(ref_txid);
    if (it == exec_state_.tx_parties.end()) return false;
    return it->second.second == qkh_addr;
}

std::string QuickPayChain::find_available_qpl_ref_txid(const std::string& qkh_addr) const {
    for (size_t i = blocks_.size(); i > 0; --i) {
        const Block& b = blocks_[i - 1];
        for (size_t j = b.p2p_txs.size(); j > 0; --j) {
            const P2PTxQKH& tx = b.p2p_txs[j - 1];
            if (tx.to == qkh_addr && !tx.is_qpl_upgrade()) {
                std::string tid = tx.tx_id();
                if (!is_qpl_ref_txid_used(tid)) return tid;
            }
        }
        if (b.header.miner == qkh_addr && b.header.coinbase_amount.is_positive()) {
            std::string cid = b.coinbase_tx_id();
            if (!is_qpl_ref_txid_used(cid) && is_valid_qpl_ref_txid_for_addr(cid, qkh_addr)) {
                return cid;
            }
        }
    }
    return std::string();
}

bool QuickPayChain::is_pq_pubkey_retired_or_active(const std::string& pubkey_hex) const {
    if (exec_state_.retired_pq_pubkeys.find(pubkey_hex) != exec_state_.retired_pq_pubkeys.end()) return true;
    for (const auto& kv : exec_state_.active_pq_pubkeys) {
        if (kv.second == pubkey_hex) return true;
    }
    try {
        std::string derived = derive_qkh_address_for_network(hex_to_bytes(pubkey_hex), network_version_);
        if (exec_state_.nonces.count(derived) || exec_state_.used_pq_leaves.count(derived) ||
            exec_state_.balances.count(derived) || exec_state_.active_pq_pubkeys.count(derived) ||
            exec_state_.pq_epochs.count(derived)) {
            return true;
        }
    } catch (...) {
        return true;
    }
    return false;
}

QuickPayChain::ChainExecState QuickPayChain::snapshot_exec_state() const {
    return exec_state_;
}

void QuickPayChain::apply_exec_state(ChainExecState&& st) {
    exec_state_ = std::move(st);
}

ProtocolUpgrade QuickPayChain::active_protocol_upgrade() const {
    uint64_t h = blocks_.empty() ? 0 : blocks_.back().header.index;
    return active_protocol_at(network_version_, h);
}

uint32_t QuickPayChain::active_protocol_version() const {
    return active_protocol_upgrade().version;
}

uint64_t QuickPayChain::compute_anchor1_ts(const Block& block) const {
    if (block.header.index == 0) return 0;
    if (block.header.index == 1) return block.header.timestamp;
    auto pit = block_index_.find(block.header.prev_block_hash);
    if (pit == block_index_.end()) return 0;
    return pit->second.anchor1_ts;
}

void QuickPayChain::record_sidechain_block(const std::string& block_hash) {
    constexpr size_t MAX_SIDECHAIN_BLOCKS = 512;
    if (std::find(sidechain_fifo_.begin(), sidechain_fifo_.end(), block_hash) != sidechain_fifo_.end()) {
        return;
    }
    sidechain_fifo_.push_back(block_hash);
    while (sidechain_fifo_.size() > MAX_SIDECHAIN_BLOCKS) {
        std::string old_hash = std::move(sidechain_fifo_.front());
        sidechain_fifo_.pop_front();
        auto it = block_index_.find(old_hash);
        if (it == block_index_.end()) continue;
        uint64_t h = it->second.block.header.index;
        if (h < blocks_.size() && blocks_[h].header.block_hash == old_hash) {
            continue;
        }
        block_index_.erase(it);
    }
}

void QuickPayChain::record_block_pq_leaves(const Block& block) {
    auto set_leaf = [&](const std::string& addr, uint32_t leaf) {
        if (leaf >= QuantumHashSignatureScheme::LEAF_COUNT) return;
        auto& bits = exec_state_.used_pq_leaves[addr];
        bits[leaf >> 6] |= (1ULL << (leaf & 63U));
    };
    for (const auto& tx : block.p2p_txs) {
        if (is_pq_pubkey_hex(tx.pubkey)) {
            if (auto leaf = extract_pq_leaf_index(tx.sig)) {
                set_leaf(tx.from, *leaf);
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
                        set_leaf(tx.to, *b_leaf);
                    }
                }
            }
        }
    }
}

bool QuickPayChain::is_pq_leaf_used(const std::string& qkh_addr, uint32_t leaf_idx) const {
    if (leaf_idx >= QuantumHashSignatureScheme::LEAF_COUNT) return false;
    auto it = exec_state_.used_pq_leaves.find(qkh_addr);
    if (it == exec_state_.used_pq_leaves.end()) return false;
    return (it->second[leaf_idx >> 6] & (1ULL << (leaf_idx & 63U))) != 0ULL;
}

std::vector<uint32_t> QuickPayChain::pq_leaves_used_on_chain(const std::string& qkh_addr) const {
    std::vector<uint32_t> out;
    auto it = exec_state_.used_pq_leaves.find(qkh_addr);
    if (it == exec_state_.used_pq_leaves.end()) return out;
    for (uint32_t i = 0; i < static_cast<uint32_t>(QuantumHashSignatureScheme::LEAF_COUNT); ++i) {
        if ((it->second[i >> 6] & (1ULL << (i & 63U))) != 0ULL) {
            out.push_back(i);
        }
    }
    return out;
}

int64_t QuickPayChain::compute_asert_diff_sec(const Block& block) const {
    if (block.header.index <= 1) {
        return 0;
    }
    size_t min_nib = std::clamp<size_t>(net_params_.min_diff_nibbles, 1, 11);
    size_t max_nib = std::clamp<size_t>(net_params_.max_diff_nibbles, min_nib, 11);
    int64_t half_life = static_cast<int64_t>(std::max<uint64_t>(1, net_params_.asert_half_life_sec));
    int64_t min_diff_sec = -static_cast<int64_t>((max_nib - min_nib) * 4ULL) * half_life;

    auto pit = block_index_.find(block.header.prev_block_hash);
    if (pit == block_index_.end()) {
        return 0;
    }

    int64_t step = (static_cast<int64_t>(block.header.timestamp) - static_cast<int64_t>(pit->second.block.header.timestamp)) -
                   static_cast<int64_t>(target_block_time_at(net_params_, block.header.index));
    return std::clamp(pit->second.asert_diff_sec + step, min_diff_sec, int64_t{0});
}

std::string QuickPayChain::expected_difficulty_prefix(const std::string& parent_hash) const {
    if (blocks_.empty()) {
        return net_params_.default_diff;
    }
    std::string p_hash = parent_hash.empty() ? blocks_.back().header.block_hash : parent_hash;
    if (p_hash == std::string(64, '0')) {
        return net_params_.default_diff;
    }
    auto it = block_index_.find(p_hash);
    if (it == block_index_.end()) {
        return net_params_.default_diff;
    }

    const Block& parent = it->second.block;
    if (parent.header.index == 0 || it->second.anchor1_ts == 0) {
        return net_params_.default_diff;
    }
    size_t min_nib = std::clamp<size_t>(net_params_.min_diff_nibbles, 1, 11);
    size_t max_nib = std::clamp<size_t>(net_params_.max_diff_nibbles, min_nib, 11);
    uint64_t base_target = 0x0fffffffffffULL >> ((min_nib - 1) * 4);
    uint64_t min_target = 0x0fffffffffffULL >> ((max_nib - 1) * 4);

    int64_t diff_sec = it->second.asert_diff_sec;
    int64_t half_life = static_cast<int64_t>(std::max<uint64_t>(1, net_params_.asert_half_life_sec));

    int64_t shifts = diff_sec / half_life;
    int64_t rem = diff_sec % half_life;
    if (rem < 0) {
        rem += half_life;
        --shifts;
    }

    uint64_t frac = (static_cast<uint64_t>(rem) * 65536ULL) / static_cast<uint64_t>(half_life);
    uint64_t x = (frac * 45426ULL) >> 16;
    uint64_t x2 = (x * x) >> 16;
    uint64_t x3 = (x2 * x) >> 16;
    uint64_t x4 = (x3 * x) >> 16;
    uint64_t factor_q16 = 65536ULL + x + (x2 >> 1) + (x3 / 6ULL) + (x4 / 24ULL);

    uint64_t target = (base_target * factor_q16) >> 16;
    if (shifts < 0) {
        uint64_t rshift = static_cast<uint64_t>(-shifts);
        target = (rshift >= 48) ? min_target : (target >> rshift);
    } else if (shifts > 0) {
        uint64_t lshift = static_cast<uint64_t>(shifts);
        target = (lshift >= 48 || target > (base_target >> lshift)) ? base_target : (target << lshift);
    }
    target = std::clamp(target, min_target, base_target);

    static constexpr char HEX[] = "0123456789abcdef";
    std::string out(12, '0');
    for (int i = 11; i >= 0; --i) {
        out[i] = HEX[target & 0x0FULL];
        target >>= 4;
    }
    while (out.size() > min_nib && out.back() == 'f') {
        out.pop_back();
    }
    return out;
}

ValidationResult QuickPayChain::validate_wire_block(const std::string& wire_bytes) const {
    std::string seg1;
    std::string seg2;
    try {
        auto frames = decode_wire_frame(wire_bytes);
        seg1 = std::move(frames.first);
        seg2 = std::move(frames.second);
    } catch (const std::exception& e) {
        return ValidationResult::fail(1, std::string("Wire framing error: ") + e.what());
    }

    Block block;
    try {
        TlvMap tlv = decode_tlv_header(seg1, true);
        block.header = BlockHeader::from_tlv_map(tlv);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, std::string("TLV parsing error: ") + e.what());
    }

    if (!is_valid_network_version_tag(block.header.version)) {
        return ValidationResult::fail(2, "Invalid version Tag 00 (expected '00', '01', or '02')");
    }
    if (block.header.version != network_version_) {
        return ValidationResult::fail(2, "Block network version does not match node network");
    }
    if (block.header.method != "0" && block.header.method != "1") {
        return ValidationResult::fail(2, "Invalid block method Tag 01 (expected '0' or '1')");
    }

    if (seg1.size() + 16 > max_block_weight_ || seg1.size() + seg2.size() > max_block_weight_ * 2) {
        return ValidationResult::fail(1, "Wire block payload exceeds max_block_weight");
    }
    try {
        block.p2p_txs = parse_p2p_txs_json(seg2);
    } catch (const std::exception& e) {
        return ValidationResult::fail(3, std::string("Segment 2 JSON parse error: ") + e.what());
    }

    ValidationResult cf = validate_context_free(block, seg1, seg2);
    if (!cf.valid) return cf;

    auto cp_it = checkpoints_.find(block.header.index);
    if (cp_it != checkpoints_.end() && cp_it->second != block.header.block_hash) {
        return ValidationResult::fail(6, "Block hash does not match consensus checkpoint at height " + std::to_string(block.header.index));
    }

    if (blocks_.empty()) {
        if (block.header.index != 0) {
            return ValidationResult::fail(6, "Genesis block must have index 0");
        }
        if (block.header.prev_block_hash != std::string(64, '0')) {
            return ValidationResult::fail(6, "Genesis block prev_block_hash must be 64 zeros");
        }
    } else if (block.header.prev_block_hash == blocks_.back().header.block_hash) {
        if (block.header.index != blocks_.back().header.index + 1) {
            return ValidationResult::fail(6, "Block index is not sequential");
        }
        ChainExecState trial = snapshot_exec_state();
        std::string err;
        if (!apply_block_to_state(block, network_version_, net_params_.coinbase_maturity, qpl_activation_height_, trial, err)) {
            return ValidationResult::fail(6, err);
        }
    }

    return ValidationResult::ok();
}

ValidationResult QuickPayChain::validate_context_free(
    const Block& block,
    const std::string& seg1_tlv,
    const std::string& seg2_json) const {

    if (!is_valid_network_version_tag(block.header.version) ||
        block.header.version != network_version_) {
        return ValidationResult::fail(2, "Invalid or mismatched network version Tag 00");
    }
    if (block.header.method != "0" && block.header.method != "1") {
        return ValidationResult::fail(2, "Invalid block method Tag 01");
    }

    size_t weight = seg1_tlv.size() + 16;
    for (const auto& tx : block.p2p_txs) {
        weight += tx.weight();
    }
    if (weight > max_block_weight_) {
        return ValidationResult::fail(1, "Block weight exceeds max_block_weight");
    }

    if (!is_valid_qkh_address_for_network(block.header.miner, network_version_)) {
        return ValidationResult::fail(3, "Invalid miner QKH address (Tag 11)");
    }
    if (block.header.coinbase_amount.is_negative()) {
        return ValidationResult::fail(3, "Coinbase amount cannot be negative (Tag 12)");
    }
    Decimal max_reward = expected_block_reward(block.header.index);
    if (block.header.coinbase_amount > max_reward) {
        return ValidationResult::fail(3, "Coinbase amount exceeds scheduled block reward (Tag 12)");
    }
    for (const auto& tx : block.p2p_txs) {
        if (!is_valid_qkh_address_for_network(tx.from, network_version_)) {
            return ValidationResult::fail(3, "Invalid sender QKH address in P2P tx");
        }
        if (tx.is_qpl_upgrade()) {
            if (!is_qpl_active_at(block.header.index)) {
                return ValidationResult::fail(5, "QPL-Upgrade protocol is not active at this height");
            }
            QplUpgradePayload qpl;
            std::string qerr;
            if (!P2PTxQKH::parse_and_verify_qpl_upgrade(tx.to, network_version_, tx.from, tx.pubkey, qpl, qerr)) {
                return ValidationResult::fail(3, "Invalid QPL-Upgrade payload: " + qerr);
            }
            if (tx.amount.raw() != P2PTxQKH::QPL_UPGRADE_COST_RAW) {
                return ValidationResult::fail(3, "QPL-Upgrade amount must equal 256.00000000 QP");
            }
        } else if (!is_valid_qkh_address_for_network(tx.to, network_version_)) {
            return ValidationResult::fail(3, "Invalid QKH address in P2P tx");
        }
        if (!tx.amount.is_positive()) {
            return ValidationResult::fail(3, "P2P tx amount must be > 0");
        }
        if (tx.fee.is_negative()) {
            return ValidationResult::fail(3, "P2P tx fee cannot be negative");
        }
    }

    if (block.header.method == "0") {
        if (!block.p2p_txs.empty() || seg2_json != "[]" || block.header.p2p_tx_count != 0) {
            return ValidationResult::fail(4, "Method '0' requires empty p2p_txs, '[]', and Tag 30 == '0'");
        }
    } else {
        if (block.p2p_txs.empty() || block.header.p2p_tx_count != block.p2p_txs.size()) {
            return ValidationResult::fail(4, "Method '1' requires >= 1 tx and Tag 30 == tx count");
        }
    }

    std::string canonical_seg2 = serialize_p2p_txs_canonical(block.p2p_txs);
    if (seg2_json != canonical_seg2) {
        return ValidationResult::fail(4, "Segment 2 JSON is not in canonical form");
    }
    if (hash256_hex(seg2_json) != block.header.p2p_tx_list_hash) {
        return ValidationResult::fail(4, "Tag 31 P2P TX list hash mismatch");
    }

    if (!is_valid_hex64_lower(block.header.prev_block_hash) ||
        !is_valid_hex64_lower(block.header.merkle_root) ||
        !is_valid_hex64_lower(block.header.p2p_tx_list_hash) ||
        !is_valid_hex64_lower(block.header.block_hash)) {
        return ValidationResult::fail(5, "One or more digest fields are not 64-char lowercase hex");
    }

    const std::string& prefix = block.header.difficulty_prefix;
    if (prefix.empty() || prefix.size() > 64 ||
        !std::all_of(prefix.begin(), prefix.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) {
        return ValidationResult::fail(6, "Invalid difficulty_prefix (Tag 20)");
    }
    std::string computed_block_hash = block.header.compute_block_hash();
    if (computed_block_hash != block.header.block_hash) {
        return ValidationResult::fail(6, "Tag 63 block hash mismatch");
    }
    if (computed_block_hash.size() < prefix.size() ||
        computed_block_hash.compare(0, prefix.size(), prefix) > 0) {
        return ValidationResult::fail(6, "Block hash does not satisfy difficulty_prefix (Tag 20)");
    }
    if (network_version_ != "02") {
        const std::string& floor_diff = net_params_.default_diff;
        if (prefix.size() < floor_diff.size() ||
            computed_block_hash.size() < floor_diff.size() ||
            computed_block_hash.compare(0, floor_diff.size(), floor_diff) > 0) {
            return ValidationResult::fail(6, "Block PoW below minimum network difficulty floor");
        }
    }

    Decimal total_fees;
    std::unordered_set<std::string> seen_txids;
    for (const auto& tx : block.p2p_txs) {
        if ((network_version_ == "00" || network_version_ == "03") && !tx.is_full_pq_signed() &&
            is_protocol_active(network_version_, block.header.index, 5)) {
            return ValidationResult::fail(5, "Legacy non-quantum transactions and QPQR1 payloads rejected on this network");
        }
        const bool v7_active = is_v7_active_at(block.header.index);
        const std::string expected_rec_pk = tx.is_qr_mutual() ? active_pq_pubkey(tx.to) : "";
        if (!tx.verify_signature_for_network(network_version_, v7_active, scheme_, expected_rec_pk)) {
            return ValidationResult::fail(5, "P2P transaction signature verification failed");
        }
        if (!tx.script.empty() && !is_valid_hex(tx.script)) {
            return ValidationResult::fail(5, "P2P transaction script must be valid hex");
        }
        try {
            std::vector<uint8_t> pk_bytes = hex_to_bytes(tx.pubkey);
            if (pk_bytes.size() != 32 && pk_bytes.size() != 33 && pk_bytes.size() != 65) {
                return ValidationResult::fail(5, "Invalid pubkey byte length in P2P transaction");
            }
        } catch (...) {
            return ValidationResult::fail(5, "Invalid hex pubkey in P2P transaction");
        }
        if (!seen_txids.insert(tx.tx_id()).second) {
            return ValidationResult::fail(5, "Duplicate P2P transaction ID in block");
        }
        try {
            total_fees += tx.fee;
        } catch (const std::exception&) {
            return ValidationResult::fail(3, "Total transaction fees overflow");
        }
    }

    std::string computed_merkle = compute_commitment_merkle_root(
        block.header.index,
        block.header.miner,
        block.header.coinbase_amount,
        total_fees,
        block.p2p_txs);
    if (computed_merkle != block.header.merkle_root) {
        return ValidationResult::fail(5, "Tag 04 Merkle root mismatch");
    }

    return ValidationResult::ok();
}

bool QuickPayChain::apply_block_to_state(const Block& block,
                                         const std::string& network_version,
                                         uint64_t coinbase_maturity,
                                         uint64_t qpl_activation_height,
                                         ChainExecState& st,
                                         std::string& err) {
    try {
        for (auto it = st.immature_rewards.begin(); it != st.immature_rewards.end();) {
            if (block.header.index >= it->unlock_height) {
                st.balances[it->miner] += it->amount;
                it = st.immature_rewards.erase(it);
            } else {
                ++it;
            }
        }

        auto count_used_leaves = [&](const std::string& addr) -> size_t {
            auto it = st.used_pq_leaves.find(addr);
            if (it == st.used_pq_leaves.end()) return 0;
            size_t cnt = 0;
            for (uint32_t i = 0; i < static_cast<uint32_t>(QuantumHashSignatureScheme::LEAF_COUNT); ++i) {
                if ((it->second[i >> 6] & (1ULL << (i & 63U))) != 0ULL) ++cnt;
            }
            return cnt;
        };
        auto mark_leaf = [&](const std::string& addr, uint32_t leaf) {
            if (leaf >= QuantumHashSignatureScheme::LEAF_COUNT) return;
            auto& bits = st.used_pq_leaves[addr];
            bits[leaf >> 6] |= (1ULL << (leaf & 63U));
        };

        Decimal total_fees;
        Decimal immediate_qpl_miner_credit;
        for (const auto& tx : block.p2p_txs) {
            auto ap_it = st.active_pq_pubkeys.find(tx.from);
            if (ap_it != st.active_pq_pubkeys.end()) {
                if (tx.pubkey != ap_it->second) {
                    err = "Transaction pubkey does not match active upgraded WOTS+ epoch key for " + tx.from;
                    return false;
                }
            } else {
                if (!pubkey_matches_qkh_address(hex_to_bytes(tx.pubkey), tx.from, network_version)) {
                    err = "P2P transaction pubkey does not match 'from' QKH address";
                    return false;
                }
            }

            uint64_t expected_nonce = st.nonces[tx.from];
            if (tx.nonce != expected_nonce) {
                err = "Invalid sender account nonce";
                return false;
            }
            Decimal total_debit = tx.amount + tx.fee;
            if (st.balances[tx.from] < total_debit) {
                err = "Insufficient spendable balance (or coinbase immature)";
                return false;
            }

            if (tx.is_qpl_upgrade()) {
                if (block.header.index < qpl_activation_height && !is_protocol_active(network_version, block.header.index, 8)) {
                    err = "QPL-Upgrade protocol is not active at this height";
                    return false;
                }
                if (tx.amount.raw() != P2PTxQKH::QPL_UPGRADE_COST_RAW) {
                    err = "QPL-Upgrade amount must equal 256.00000000 QP";
                    return false;
                }
                QplUpgradePayload qpl;
                if (!P2PTxQKH::parse_and_verify_qpl_upgrade(tx.to, network_version, tx.from, tx.pubkey, qpl, err)) {
                    return false;
                }
                if (qpl.epoch != st.pq_epochs[tx.from]) {
                    err = "QPL-Upgrade epoch mismatch";
                    return false;
                }
                if (count_used_leaves(tx.from) < P2PTxQKH::QPL_MIN_USED_LEAVES) {
                    err = "QPL-Upgrade requires at least 10% (13/128) leaves consumed before upgrading";
                    return false;
                }
                if (st.used_qpl_ref_txids.find(qpl.ref_txid) != st.used_qpl_ref_txids.end()) {
                    err = "QPL-Upgrade reference txid already used";
                    return false;
                }
                auto rit = st.tx_parties.find(qpl.ref_txid);
                if (rit == st.tx_parties.end() || rit->second.second != tx.from) {
                    err = "QPL-Upgrade reference txid is not an incoming/coinbase transaction for this address";
                    return false;
                }
                bool pk_in_use = (st.retired_pq_pubkeys.find(qpl.new_pubkey_hex) != st.retired_pq_pubkeys.end());
                if (!pk_in_use) {
                    for (const auto& kv : st.active_pq_pubkeys) {
                        if (kv.second == qpl.new_pubkey_hex) {
                            pk_in_use = true;
                            break;
                        }
                    }
                }
                if (!pk_in_use) {
                    std::string derived = derive_qkh_address_for_network(hex_to_bytes(qpl.new_pubkey_hex), network_version);
                    if (derived == tx.from || st.nonces.count(derived) || st.used_pq_leaves.count(derived) ||
                        st.balances.count(derived) || st.active_pq_pubkeys.count(derived) ||
                        st.pq_epochs.count(derived)) {
                        pk_in_use = true;
                    }
                }
                if (pk_in_use) {
                    err = "QPL-Upgrade new_pubkey already used, retired, or belongs to an existing account";
                    return false;
                }

                st.balances[tx.from] -= total_debit;
                immediate_qpl_miner_credit += tx.amount;
                st.nonces[tx.from] = expected_nonce + 1;
                total_fees += tx.fee;

                st.retired_pq_pubkeys.insert(tx.pubkey);
                st.active_pq_pubkeys[tx.from] = qpl.new_pubkey_hex;
                st.pq_epochs[tx.from] = qpl.epoch + 1;
                st.used_qpl_ref_txids.insert(qpl.ref_txid);
                // Burn all remaining unused leaves of the old Merkle root; fresh epoch starts at 128/128
                st.used_pq_leaves.erase(tx.from);
                continue;
            }

            st.balances[tx.from] -= total_debit;
            st.balances[tx.to] += tx.amount;
            st.nonces[tx.from] = expected_nonce + 1;
            total_fees += tx.fee;

            if (is_pq_pubkey_hex(tx.pubkey)) {
                if (auto leaf = extract_pq_leaf_index(tx.sig)) {
                    mark_leaf(tx.from, *leaf);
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
                            mark_leaf(tx.to, *b_leaf);
                        }
                    }
                }
            }
            st.tx_parties[tx.tx_id()] = {tx.from, tx.to};
        }

        // 256 QP QPL-Upgrade credit to miner is immediate spendable credit
        if (immediate_qpl_miner_credit.is_positive()) {
            st.balances[block.header.miner] += immediate_qpl_miner_credit;
        }
        if (block.header.coinbase_amount.is_positive()) {
            st.tx_parties[block.header.block_hash] = {block.header.miner, block.header.miner};
            st.tx_parties[block.coinbase_tx_id()] = {block.header.miner, block.header.miner};
        }

        Decimal total_reward = block.header.coinbase_amount + total_fees;
        if (coinbase_maturity == 0) {
            st.balances[block.header.miner] += total_reward;
        } else {
            st.immature_rewards.push_back({
                block.header.index + coinbase_maturity,
                block.header.miner,
                total_reward
            });
        }
        return true;
    } catch (const std::exception& e) {
        err = std::string("State arithmetic overflow: ") + e.what();
        return false;
    }
}

void QuickPayChain::rebuild_tx_height_index() {
    tx_height_index_.clear();
    for (size_t i = 0; i < blocks_.size(); ++i) {
        for (const auto& tx : blocks_[i].p2p_txs) {
            tx_height_index_[tx.tx_id()] = blocks_[i].header.index;
        }
    }
}

ValidationResult QuickPayChain::submit_wire_block(const std::string& wire_bytes) {
    std::string seg1;
    std::string seg2;
    try {
        auto frames = decode_wire_frame(wire_bytes);
        seg1 = std::move(frames.first);
        seg2 = std::move(frames.second);
    } catch (const std::exception& e) {
        return ValidationResult::fail(1, std::string("Wire framing error: ") + e.what());
    }

    Block block;
    try {
        TlvMap tlv = decode_tlv_header(seg1, true);
        block.header = BlockHeader::from_tlv_map(tlv);
        if (seg1.size() + 16 > max_block_weight_ || seg1.size() + seg2.size() > max_block_weight_ * 2) {
            return ValidationResult::fail(1, "Wire block payload exceeds max_block_weight");
        }
        block.p2p_txs = parse_p2p_txs_json(seg2);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, std::string("Block decode error: ") + e.what());
    }

    ValidationResult cf = validate_context_free(block, seg1, seg2);
    if (!cf.valid) return cf;

    auto cp_it = checkpoints_.find(block.header.index);
    if (cp_it != checkpoints_.end() && cp_it->second != block.header.block_hash) {
        return ValidationResult::fail(6, "Block hash does not match consensus checkpoint at height " + std::to_string(block.header.index));
    }

    return try_connect_or_reorg(block);
}

ValidationResult QuickPayChain::load_trusted_wire_block(const std::string& wire_bytes,
                                                        const std::string& expected_hash) {
    std::string seg1;
    std::string seg2;
    try {
        auto frames = decode_wire_frame(wire_bytes);
        seg1 = std::move(frames.first);
        seg2 = std::move(frames.second);
    } catch (const std::exception& e) {
        return ValidationResult::fail(1, std::string("Wire framing error: ") + e.what());
    }

    Block block;
    try {
        TlvMap tlv = decode_tlv_header(seg1, true);
        block.header = BlockHeader::from_tlv_map(tlv);
        if (!expected_hash.empty() && block.header.block_hash != expected_hash) {
            return ValidationResult::fail(6, "Stored block hash mismatch against chain index");
        }
        if (block.header.version != network_version_) {
            return ValidationResult::fail(2, "Stored block network version mismatch");
        }
        if (block.header.compute_block_hash() != block.header.block_hash) {
            return ValidationResult::fail(6, "Stored block Tag 63 block_hash integrity mismatch");
        }
        const std::string& dp = block.header.difficulty_prefix;
        if (dp.empty() || dp.size() > 64 || block.header.block_hash.size() < dp.size() ||
            block.header.block_hash.compare(0, dp.size(), dp) > 0) {
            return ValidationResult::fail(6, "Stored block does not satisfy claimed difficulty_prefix");
        }
        if (network_version_ != "02" &&
            (dp.size() < net_params_.default_diff.size() ||
             block.header.block_hash.compare(0, net_params_.default_diff.size(), net_params_.default_diff) > 0)) {
            return ValidationResult::fail(6, "Stored block PoW below minimum network difficulty floor");
        }
        if (hash256_hex(seg2) != block.header.p2p_tx_list_hash) {
            return ValidationResult::fail(4, "Stored block Tag 31 p2p_tx_list_hash mismatch");
        }
        if (seg1.size() + 16 > max_block_weight_ || seg1.size() + seg2.size() > max_block_weight_ * 2) {
            return ValidationResult::fail(1, "Wire block payload exceeds max_block_weight");
        }
        block.p2p_txs = parse_p2p_txs_json(seg2);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, std::string("Block decode error: ") + e.what());
    }

    const std::string expected_prev = blocks_.empty() ? std::string(64, '0') : blocks_.back().header.block_hash;
    if (block.header.index != blocks_.size() || block.header.prev_block_hash != expected_prev) {
        ValidationResult cf = validate_context_free(block, seg1, seg2);
        if (!cf.valid) return cf;
        return try_connect_or_reorg(block);
    }
    auto cp_it = checkpoints_.find(block.header.index);
    if (cp_it != checkpoints_.end() && cp_it->second != block.header.block_hash) {
        return ValidationResult::fail(6, "Block hash does not match consensus checkpoint at height " + std::to_string(block.header.index));
    }

    std::string err;
    if (!apply_block_to_state(block, network_version_, net_params_.coinbase_maturity, qpl_activation_height_, exec_state_, err)) {
        return ValidationResult::fail(6, err);
    }
    Work128 prev_work = blocks_.empty() ? Work128::from_u64(0ULL) : block_index_.at(blocks_.back().header.block_hash).cumulative_work;
    Work128 new_work = prev_work + block_work(block);
    block_index_[block.header.block_hash] = {
        block, new_work, compute_asert_diff_sec(block), compute_anchor1_ts(block)};
    blocks_.push_back(block);
    for (const auto& tx : block.p2p_txs) {
        tx_height_index_[tx.tx_id()] = block.header.index;
    }
    return ValidationResult::ok(false, {}, block.p2p_txs);
}

ValidationResult QuickPayChain::submit_block(const Block& block) {
    std::string seg1;
    std::string seg2;
    try {
        seg1 = encode_tlv_header(block.header.to_tlv_map(), true);
        seg2 = serialize_p2p_txs_canonical(block.p2p_txs);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, e.what());
    }

    ValidationResult cf = validate_context_free(block, seg1, seg2);
    if (!cf.valid) return cf;

    auto cp_it = checkpoints_.find(block.header.index);
    if (cp_it != checkpoints_.end() && cp_it->second != block.header.block_hash) {
        return ValidationResult::fail(6, "Block hash does not match consensus checkpoint at height " + std::to_string(block.header.index));
    }

    return try_connect_or_reorg(block);
}

ValidationResult QuickPayChain::try_connect_or_reorg(const Block& block) {
    if (block_index_.find(block.header.block_hash) != block_index_.end()) {
        return ValidationResult::ok();
    }

    auto cp_it = checkpoints_.find(block.header.index);
    if (cp_it != checkpoints_.end() && cp_it->second != block.header.block_hash) {
        return ValidationResult::fail(6, "Block hash does not match consensus checkpoint at height " + std::to_string(block.header.index));
    }

    if (block.header.index == 0) {
        if (!blocks_.empty()) {
            return ValidationResult::fail(6, "Genesis block already exists");
        }
        if (block.header.prev_block_hash != std::string(64, '0')) {
            return ValidationResult::fail(6, "Genesis block prev_block_hash must be 64 zeros");
        }
        if (block.header.difficulty_prefix != net_params_.default_diff) {
            return ValidationResult::fail(6, "Genesis block difficulty_prefix does not match network target");
        }
        ChainExecState gen_trial = snapshot_exec_state();
        std::string err;
        if (!apply_block_to_state(block, network_version_, net_params_.coinbase_maturity, qpl_activation_height_, gen_trial, err)) {
            return ValidationResult::fail(6, err);
        }
        Work128 work = block_work(block);
        block_index_[block.header.block_hash] = {block, work, 0, 0};
        blocks_.push_back(block);
        apply_exec_state(std::move(gen_trial));
        for (const auto& tx : block.p2p_txs) tx_height_index_[tx.tx_id()] = 0;

        ValidationResult res = ValidationResult::ok(false, {}, block.p2p_txs);
        process_orphans(block.header.block_hash, res);
        return res;
    }

    auto parent_it = block_index_.find(block.header.prev_block_hash);
    if (parent_it == block_index_.end()) {
        auto& bucket = orphans_by_parent_[block.header.prev_block_hash];
        bool already_orphan = std::any_of(bucket.begin(), bucket.end(), [&](const Block& ob) {
            return ob.header.block_hash == block.header.block_hash;
        });
        if (!already_orphan && bucket.size() < 8) {
            while (orphan_count() >= 256 && !orphan_fifo_.empty()) {
                orphans_by_parent_.erase(orphan_fifo_.front());
                orphan_fifo_.pop_front();
            }
            if (bucket.empty()) {
                orphan_fifo_.push_back(block.header.prev_block_hash);
            }
            bucket.push_back(block);
        }
        return ValidationResult::orphan();
    }

    const BlockEntry& parent = parent_it->second;
    if (block.header.index != parent.block.header.index + 1) {
        return ValidationResult::fail(6, "Block index does not equal parent.index + 1");
    }
    if (block.header.timestamp < parent.block.header.timestamp) {
        return ValidationResult::fail(6, "Block timestamp precedes parent timestamp");
    }
    if (parent.block.header.index >= 10) {
        std::vector<uint64_t> recent_ts;
        recent_ts.reserve(11);
        const Block* cur_p = &parent.block;
        for (int k = 0; k < 11 && cur_p != nullptr; ++k) {
            recent_ts.push_back(cur_p->header.timestamp);
            if (cur_p->header.index == 0) break;
            auto pit = block_index_.find(cur_p->header.prev_block_hash);
            cur_p = (pit != block_index_.end()) ? &pit->second.block : nullptr;
        }
        if (recent_ts.size() == 11) {
            std::sort(recent_ts.begin(), recent_ts.end());
            uint64_t mtp = recent_ts[5];
            if (block.header.timestamp <= mtp) {
                return ValidationResult::fail(6, "Block timestamp must exceed Median-Time-Past (MTP-11)");
            }
        }
    }
    uint64_t now_sec = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    if (block.header.timestamp > now_sec + 300ULL) {
        return ValidationResult::fail(6, "Block timestamp too far in the future (>5m)");
    }
    std::string req_diff = expected_difficulty_prefix(block.header.prev_block_hash);
    if (block.header.difficulty_prefix != req_diff) {
        return ValidationResult::fail(6, "Block difficulty_prefix (Tag 20) does not match consensus target '" + req_diff + "'");
    }

    Work128 new_work = parent.cumulative_work + block_work(block);

    if (!blocks_.empty() && block.header.prev_block_hash == blocks_.back().header.block_hash) {
        ChainExecState tip_trial = snapshot_exec_state();
        std::string err;
        if (!apply_block_to_state(block, network_version_, net_params_.coinbase_maturity, qpl_activation_height_, tip_trial, err)) {
            return ValidationResult::fail(6, err);
        }
        block_index_[block.header.block_hash] = {
            block, new_work, compute_asert_diff_sec(block), compute_anchor1_ts(block)};
        blocks_.push_back(block);
        apply_exec_state(std::move(tip_trial));
        for (const auto& tx : block.p2p_txs) tx_height_index_[tx.tx_id()] = block.header.index;

        ValidationResult res = ValidationResult::ok(false, {}, block.p2p_txs);
        process_orphans(block.header.block_hash, res);
        return res;
    }

    Work128 tip_work = blocks_.empty() ? Work128::from_u64(0ULL) : block_index_.at(blocks_.back().header.block_hash).cumulative_work;

    if (new_work <= tip_work) {
        block_index_[block.header.block_hash] = {
            block, new_work, compute_asert_diff_sec(block), compute_anchor1_ts(block)};
        record_sidechain_block(block.header.block_hash);
        ValidationResult res = ValidationResult::ok();
        process_orphans(block.header.block_hash, res);
        return res;
    }

    std::vector<Block> candidate_chain;
    candidate_chain.push_back(block);
    std::string cursor = block.header.prev_block_hash;
    while (true) {
        auto it = block_index_.find(cursor);
        if (it == block_index_.end()) {
            return ValidationResult::fail(6, "Broken ancestry during reorg");
        }
        candidate_chain.push_back(it->second.block);
        if (it->second.block.header.index == 0) break;
        cursor = it->second.block.header.prev_block_hash;
    }
    std::reverse(candidate_chain.begin(), candidate_chain.end());

    size_t common = 0;
    while (common < blocks_.size() && common < candidate_chain.size() &&
           blocks_[common].header.block_hash == candidate_chain[common].header.block_hash) {
        ++common;
    }

    constexpr size_t MAX_REORG_DEPTH = 100;
    if (blocks_.size() > common && (blocks_.size() - common) > MAX_REORG_DEPTH) {
        return ValidationResult::fail(6, "Reorg rejected: exceeds MAX_REORG_DEPTH (100)");
    }

    for (const auto& cp : checkpoints_) {
        if (cp.first < blocks_.size() && cp.first >= common) {
            return ValidationResult::fail(6, "Reorg rejected: cannot reorganize past checkpoint at height " + std::to_string(cp.first));
        }
    }

    ChainExecState reorg_trial;
    for (const auto& b : candidate_chain) {
        std::string err;
        if (!apply_block_to_state(b, network_version_, net_params_.coinbase_maturity, qpl_activation_height_, reorg_trial, err)) {
            return ValidationResult::fail(6, "Reorg branch state invalid: " + err);
        }
    }

    block_index_[block.header.block_hash] = {
        block, new_work, compute_asert_diff_sec(block), compute_anchor1_ts(block)};

    std::vector<P2PTxQKH> disc_txs;
    for (size_t i = common; i < blocks_.size(); ++i) {
        disc_txs.insert(disc_txs.end(), blocks_[i].p2p_txs.begin(), blocks_[i].p2p_txs.end());
        record_sidechain_block(blocks_[i].header.block_hash);
    }
    std::vector<P2PTxQKH> conn_txs;
    for (size_t i = common; i < candidate_chain.size(); ++i) {
        conn_txs.insert(conn_txs.end(), candidate_chain[i].p2p_txs.begin(), candidate_chain[i].p2p_txs.end());
    }

    blocks_ = std::move(candidate_chain);
    apply_exec_state(std::move(reorg_trial));
    rebuild_tx_height_index();

    ValidationResult res = ValidationResult::ok(true, std::move(disc_txs), std::move(conn_txs));
    process_orphans(block.header.block_hash, res);
    return res;
}

void QuickPayChain::process_orphans(const std::string& parent_hash, ValidationResult& agg_res) {
    auto it = orphans_by_parent_.find(parent_hash);
    if (it == orphans_by_parent_.end()) return;
    std::vector<Block> waiting = std::move(it->second);
    orphans_by_parent_.erase(it);

    for (const auto& ob : waiting) {
        ValidationResult sub = try_connect_or_reorg(ob);
        if (sub.valid && !sub.is_orphan) {
            if (sub.reorg_occurred) agg_res.reorg_occurred = true;
            agg_res.disconnected_txs.insert(
                agg_res.disconnected_txs.end(), sub.disconnected_txs.begin(), sub.disconnected_txs.end());
            agg_res.connected_txs.insert(
                agg_res.connected_txs.end(), sub.connected_txs.begin(), sub.connected_txs.end());
        }
    }
}

Block QuickPayChain::create_genesis(const std::string& miner,
                                    const Decimal& coinbase_amount,
                                    const std::string& difficulty_prefix,
                                    uint64_t timestamp) {
    if (!blocks_.empty()) {
        throw std::runtime_error("Genesis block already exists");
    }
    Block genesis = Block::mine(
        network_version_,
        "0",
        0,
        std::string(64, '0'),
        timestamp,
        miner,
        coinbase_amount,
        difficulty_prefix,
        {},
        scheme_,
        max_block_weight_);
    ValidationResult res = submit_block(genesis);
    if (!res.valid) {
        throw std::runtime_error("Genesis validation failed: " + res.reason);
    }
    return genesis;
}

}
