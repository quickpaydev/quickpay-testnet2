#pragma once

#include "quickpay/chain/block.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace quickpay {

struct ImmatureReward {
    uint64_t unlock_height = 0;
    std::string miner;
    Decimal amount;
};

struct ValidationResult {
    bool valid = false;
    bool is_orphan = false;
    bool reorg_occurred = false;
    int failed_stage = 0;
    std::string reason;
    std::vector<P2PTxQKH> disconnected_txs;
    std::vector<P2PTxQKH> connected_txs;

    static ValidationResult ok(bool reorg = false,
                               std::vector<P2PTxQKH> disc = {},
                               std::vector<P2PTxQKH> conn = {}) {
        return {true, false, reorg, 0, "OK", std::move(disc), std::move(conn)};
    }
    static ValidationResult orphan(std::string msg = "Stored as orphan") {
        return {true, true, false, 0, std::move(msg), {}, {}};
    }
    static ValidationResult fail(int stage, std::string msg) {
        return {false, false, false, stage, std::move(msg), {}, {}};
    }
};

class QuickPayChain {
public:
    explicit QuickPayChain(std::string network_version = "00",
                           size_t max_block_weight = DEFAULT_MAX_BLOCK_WEIGHT,
                           const ISignatureScheme& scheme = default_signature_scheme());

    ValidationResult validate_wire_block(const std::string& wire_bytes) const;
    ValidationResult submit_wire_block(const std::string& wire_bytes);
    ValidationResult load_trusted_wire_block(const std::string& wire_bytes,
                                             const std::string& expected_hash = "");
    ValidationResult submit_block(const Block& block);

    Block create_genesis(const std::string& miner,
                         const Decimal& coinbase_amount,
                         const std::string& difficulty_prefix = "00",
                         uint64_t timestamp = 1764835200ULL);

    Decimal balance_of(const std::string& qkh_addr) const;
    Decimal immature_balance_of(const std::string& qkh_addr) const;
    uint64_t nonce_of(const std::string& qkh_addr) const;

    size_t height() const { return blocks_.size(); }
    bool empty() const { return blocks_.empty(); }
    const Block& tip() const;
    const std::vector<Block>& blocks() const { return blocks_; }
    std::vector<std::string> active_hashes() const;
    std::optional<Block> get_block_by_hash(const std::string& block_hash) const;
    std::optional<Block> get_block_by_height(uint64_t index) const;
    bool has_block(const std::string& block_hash) const;
    int64_t block_confirmations(const std::string& block_hash) const;
    int64_t tx_confirmations(const std::string& tx_id) const;
    std::optional<P2PTxQKH> get_confirmed_tx(const std::string& tx_id) const;
    bool is_pq_leaf_used(const std::string& qkh_addr, uint32_t leaf_idx) const;
    std::vector<uint32_t> pq_leaves_used_on_chain(const std::string& qkh_addr) const;
    size_t orphan_count() const;

    const std::string& network_version() const { return network_version_; }
    const NetworkParams& network_params() const { return net_params_; }
    size_t max_block_weight() const { return max_block_weight_; }

    std::string expected_difficulty_prefix(const std::string& parent_hash = "") const;
    Decimal expected_block_reward(uint64_t height) const;

    void add_checkpoint(uint64_t height, const std::string& block_hash);
    const std::map<uint64_t, std::string>& checkpoints() const { return checkpoints_; }
    void set_v7_activation_height(uint64_t height) { v7_activation_height_ = height; }
    uint64_t v7_activation_height() const { return v7_activation_height_; }
    bool is_v7_active_at(uint64_t height) const;
    void set_qpl_activation_height(uint64_t height) { qpl_activation_height_ = height; }
    uint64_t qpl_activation_height() const { return qpl_activation_height_; }
    bool is_qpl_active_at(uint64_t height) const;
    uint64_t pq_epoch(const std::string& qkh_addr) const;
    std::string active_pq_pubkey(const std::string& qkh_addr) const;
    std::string address_for_active_pq_pubkey(const std::string& pubkey_hex) const;
    bool is_qpl_ref_txid_used(const std::string& ref_txid) const;
    bool is_valid_qpl_ref_txid_for_addr(const std::string& ref_txid, const std::string& qkh_addr) const;
    std::string find_available_qpl_ref_txid(const std::string& qkh_addr) const;
    bool is_pq_pubkey_retired_or_active(const std::string& pubkey_hex) const;
    ProtocolUpgrade active_protocol_upgrade() const;
    uint32_t active_protocol_version() const;

private:
    struct Work128 {
        uint64_t hi = 0;
        uint64_t lo = 0;

        static Work128 from_u64(uint64_t v) { return {0ULL, v}; }

        Work128 operator+(uint64_t add) const {
            uint64_t nlo = lo + add;
            uint64_t carry = (nlo < lo) ? 1ULL : 0ULL;
            return {hi + carry, nlo};
        }

        Work128 operator+(const Work128& add) const {
            uint64_t nlo = lo + add.lo;
            uint64_t carry = (nlo < lo) ? 1ULL : 0ULL;
            return {hi + add.hi + carry, nlo};
        }

        Work128 shl(unsigned bits) const {
            if (bits >= 128) return {UINT64_MAX, UINT64_MAX};
            if (bits == 0) return *this;
            if (bits >= 64) {
                return {lo << (bits - 64), 0ULL};
            }
            return {(hi << bits) | (lo >> (64 - bits)), lo << bits};
        }

        bool operator<=(const Work128& o) const {
            return (hi < o.hi) || (hi == o.hi && lo <= o.lo);
        }
    };

    struct BlockEntry {
        Block block;
        Work128 cumulative_work{};
        int64_t asert_diff_sec = 0;
        uint64_t anchor1_ts = 0;
    };

    std::string network_version_;
    NetworkParams net_params_;
    size_t max_block_weight_;
    const ISignatureScheme& scheme_;
    uint64_t v7_activation_height_ = PROTOCOL_V7_UNACTIVATED;
    uint64_t qpl_activation_height_ = PROTOCOL_V7_UNACTIVATED;

    struct ChainExecState {
        std::map<std::string, Decimal> balances;
        std::map<std::string, uint64_t> nonces;
        std::vector<ImmatureReward> immature_rewards;
        std::unordered_map<std::string, std::array<uint64_t, 2>> used_pq_leaves;
        std::map<std::string, uint64_t> pq_epochs;
        std::map<std::string, std::string> active_pq_pubkeys;
        std::unordered_set<std::string> retired_pq_pubkeys;
        std::unordered_set<std::string> used_qpl_ref_txids;
        std::unordered_map<std::string, std::pair<std::string, std::string>> tx_parties;
    };

    std::vector<Block> blocks_;
    std::unordered_map<std::string, BlockEntry> block_index_;
    std::unordered_map<std::string, std::vector<Block>> orphans_by_parent_;
    std::deque<std::string> orphan_fifo_;
    std::deque<std::string> sidechain_fifo_;
    std::unordered_map<std::string, uint64_t> tx_height_index_;
    ChainExecState exec_state_;
    std::map<uint64_t, std::string> checkpoints_;

    static Work128 block_work(const Block& b);
    int64_t compute_asert_diff_sec(const Block& block) const;
    uint64_t compute_anchor1_ts(const Block& block) const;
    void record_sidechain_block(const std::string& block_hash);
    void record_block_pq_leaves(const Block& block);

    ValidationResult validate_context_free(const Block& block,
                                           const std::string& seg1_tlv,
                                           const std::string& seg2_json) const;

    ChainExecState snapshot_exec_state() const;
    void apply_exec_state(ChainExecState&& st);

    static bool apply_block_to_state(const Block& block,
                                     const std::string& network_version,
                                     uint64_t coinbase_maturity,
                                     uint64_t qpl_activation_height,
                                     ChainExecState& st,
                                     std::string& err);

    void rebuild_tx_height_index();
    ValidationResult try_connect_or_reorg(const Block& block);
    void process_orphans(const std::string& parent_hash, ValidationResult& agg_res);
};

}
