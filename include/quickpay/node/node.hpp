#pragma once

#include "quickpay/chain/block.hpp"
#include "quickpay/chain/state.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/net/p2p_protocol.hpp"
#include "quickpay/net/tcp_socket.hpp"
#include "quickpay/node/mempool.hpp"
#include "quickpay/storage/block_store.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace quickpay {

struct NodeConfig {
    NetworkType network = NetworkType::Mainnet;
    std::string listen_addr = "127.0.0.1";
    uint16_t p2p_port = 0;
    uint16_t rpc_port = 0;
    std::vector<std::pair<std::string, uint16_t>> seed_peers;
    std::string data_dir;
    size_t max_block_weight = DEFAULT_MAX_BLOCK_WEIGHT;
    std::string difficulty_prefix;
    std::string miner;
    bool enable_mining = false;
    bool enable_relay = true;
    size_t max_peers = 32;
    size_t max_mempool_size = 5000;
    size_t db_cache_mb = 128;
    size_t prune_keep_blocks = 0;
    bool enable_rpc = true;
    bool verify_all_blocks_on_load = false;
    std::map<uint64_t, std::string> checkpoints;
    std::function<void(const std::string&)> on_log;
};

struct PeerInfo {
    uint64_t id = 0;
    std::string endpoint;
    std::string remote_ip;
    uint16_t listen_port = 0;
    bool inbound = false;
    uint64_t height = 0;
    std::string tip_hash;
    int misbehavior_score = 0;
    int64_t ping_ms = -1;
    bool handshake_ok = false;
};

struct NodeStatus {
    std::string network_name;
    std::string version_tag;
    size_t height = 0;
    std::string tip_hash;
    std::string difficulty_prefix;
    size_t peer_count = 0;
    size_t mempool_size = 0;
    size_t orphan_count = 0;
    uint64_t rejected_blocks = 0;
    uint64_t rejected_txs = 0;
    uint64_t rejected_msgs = 0;
    uint16_t p2p_port = 0;
    uint16_t rpc_port = 0;
    uint64_t last_block_time = 0;
    uint64_t startup_time = 0;
    uint64_t bytes_sent = 0;
    uint64_t bytes_recv = 0;
    size_t mempool_bytes = 0;
};

struct BlockTemplate {
    std::string version;
    uint64_t index = 0;
    std::string prev_block_hash;
    std::string difficulty_prefix;
    uint64_t timestamp = 0;
    Decimal coinbase_amount;
    size_t max_block_weight = DEFAULT_MAX_BLOCK_WEIGHT;
    std::vector<P2PTxQKH> p2p_txs;
};

struct AddressTxRecord {
    std::string direction;
    std::string tx_id;
    std::string from;
    std::string to;
    Decimal amount;
    Decimal fee;
    uint64_t nonce = 0;
    int64_t confirmations = 0;
    int64_t block_height = -1;
    std::string block_hash;
    uint64_t timestamp = 0;
    bool in_mempool = false;
};

struct TxLookupInfo {
    std::string tx_id;
    P2PTxQKH tx;
    int64_t confirmations = -1;
    bool in_mempool = false;
    int64_t block_height = -1;
    std::string block_hash;
    uint64_t timestamp = 0;
};

class QuickPayNode {
public:
    explicit QuickPayNode(NodeConfig config);
    ~QuickPayNode();

    QuickPayNode(const QuickPayNode&) = delete;
    QuickPayNode& operator=(const QuickPayNode&) = delete;

    void start();
    void stop();
    bool is_running() const { return running_.load(); }

    uint16_t p2p_port() const { return bound_p2p_port_.load(); }
    const NodeConfig& config() const { return config_; }
    const NetworkParams& network_params() const { return net_params_; }

    bool connect_peer(const std::string& host, uint16_t port);
    void ping_peers();

    Block create_genesis(const std::string& miner,
                         const Decimal& coinbase_amount,
                         uint64_t timestamp = 1764835200ULL);

    MempoolResult submit_tx(const P2PTxQKH& tx);

    ValidationResult submit_wire_block(const std::string& wire_bytes);

    BlockTemplate get_block_template() const;

    Block mine_one_block(const std::string& miner);

    NodeStatus get_status() const;
    void reset_traffic_stats();
    bool is_syncing(uint64_t* out_local_h = nullptr, uint64_t* out_peer_h = nullptr) const;
    std::vector<PeerInfo> get_peers() const;
    Decimal balance_of(const std::string& qkh_addr) const;
    Decimal pending_outgoing_of(const std::string& qkh_addr) const;
    Decimal available_balance_of(const std::string& qkh_addr) const;
    Decimal immature_balance_of(const std::string& qkh_addr) const;
    uint64_t nonce_of(const std::string& qkh_addr) const;
    std::vector<std::string> mempool_tx_ids() const;
    std::optional<Block> get_block_by_hash(const std::string& hash) const;
    std::optional<Block> get_block_by_height(uint64_t index) const;
    int64_t block_confirmations(const std::string& hash) const;
    int64_t tx_confirmations(const std::string& tx_id) const;
    std::optional<P2PTxQKH> get_tx(const std::string& tx_id, int64_t& out_confirmations, bool& out_in_mempool) const;
    std::optional<TxLookupInfo> get_tx_details(const std::string& tx_id) const;
    std::vector<AddressTxRecord> get_address_txs(const std::string& qkh_addr, size_t limit = 100) const;
    std::vector<uint32_t> used_pq_leaves_for_address(const std::string& qkh_addr) const;
    uint64_t pq_epoch_of(const std::string& qkh_addr) const;
    std::string active_pq_pubkey_of(const std::string& qkh_addr) const;
    std::string address_for_active_pq_pubkey(const std::string& pubkey_hex) const;
    std::string find_available_qpl_ref_txid(const std::string& qkh_addr) const;
    bool is_pq_leaf_db_healthy() const;
    std::string pq_leaf_db_error() const;
    void set_v7_activation_height(uint64_t height);
    void set_qpl_activation_height(uint64_t height);
    std::pair<Decimal, Decimal> estimate_fee(int target_blocks, size_t tx_weight = 320) const;

private:
    struct PeerConn {
        PeerInfo info;
        TcpStream stream;
        std::mutex send_mu;
        std::atomic<bool> alive{true};
        std::atomic<bool> finished{false};
        uint64_t last_ping_nonce = 0;
        int64_t last_ping_sent_us = 0;
        std::mutex sync_mu;
        std::deque<std::string> sync_queue;
        std::set<std::string> inflight_blocks;
        std::chrono::steady_clock::time_point last_sync_activity = std::chrono::steady_clock::now();
        uint32_t sync_stalls = 0;
    };

    NodeConfig config_;
    NetworkParams net_params_;
    std::string diff_prefix_;

    mutable std::mutex state_mu_;
    QuickPayChain chain_;
    Mempool mempool_;
    BlockStore store_;
    std::unordered_map<std::string, std::unordered_map<uint32_t, std::string>> exposed_pq_leaves_;
    mutable bool pq_leaf_db_healthy_ = true;
    mutable std::string pq_leaf_db_error_;

    void connect_peer_async(const std::string& host, uint16_t port, bool is_seed = false);

    mutable std::mutex peers_mu_;
    std::unordered_map<uint64_t, std::shared_ptr<PeerConn>> peers_;
    std::set<std::string> banned_endpoints_;
    std::unordered_map<std::string, uint64_t> banned_ips_;
    std::set<std::string> known_peers_;
    std::set<std::string> connecting_endpoints_;
    std::vector<std::pair<std::shared_ptr<PeerConn>, std::thread>> peer_threads_;
    std::atomic<uint64_t> next_peer_id_{1};
    std::atomic<int> active_dials_{0};

    TcpListener p2p_listener_;
    std::atomic<uint16_t> bound_p2p_port_{0};
    std::atomic<bool> running_{false};
    std::chrono::steady_clock::time_point started_at_;
    uint64_t self_nonce_ = 0;
    std::thread accept_thread_;
    std::thread mining_thread_;

    std::atomic<uint64_t> rejected_blocks_{0};
    std::atomic<uint64_t> rejected_txs_{0};
    std::atomic<uint64_t> rejected_msgs_{0};
    std::atomic<uint64_t> bytes_sent_{0};
    std::atomic<uint64_t> bytes_recv_{0};
    int64_t startup_time_sec_ = 0;

    void accept_loop();
    void mining_loop();
    void attach_peer(TcpStream stream, const std::string& endpoint, bool inbound);
    void peer_read_loop(std::shared_ptr<PeerConn> peer);
    bool handle_peer_message(const std::shared_ptr<PeerConn>& peer, const P2PMessage& msg);
    void penalize_peer(const std::shared_ptr<PeerConn>& peer, int points, const std::string& reason);
    void send_to_peer(const std::shared_ptr<PeerConn>& peer, const P2PMessage& msg);
    void broadcast_inv(const std::string& kind, const std::string& id, uint64_t exclude_peer_id = 0);
    void broadcast_block(const std::string& wire_bytes, uint64_t exclude_peer_id = 0);
    void request_blocks_from_peer(const std::shared_ptr<PeerConn>& peer, uint64_t from_height);
    void pump_peer_sync(const std::shared_ptr<PeerConn>& peer);
    MempoolResult submit_tx_internal(const P2PTxQKH& tx, uint64_t source_peer_id);
    ValidationResult submit_wire_block_internal(const std::string& wire_bytes,
                                                uint64_t source_peer_id,
                                                std::string* out_block_hash = nullptr);
    void reap_finished_peers_unlocked();
    void emit_log(const std::string& category, const std::string& msg) const;
    void load_from_store();
    void persist_block_unlocked(const Block& b, bool full_rewrite = false);
    void load_exposed_pq_leaves_unlocked();
    bool save_exposed_pq_leaves_unlocked() const;
    bool record_exposed_tx_leaves_unlocked(const P2PTxQKH& tx, bool persist = true);
    bool is_exposed_pq_leaf_unlocked(const std::string& qkh_addr, uint32_t leaf_idx, const std::string& tx_id) const;
    void load_known_peers();
    void save_known_peers_unlocked() const;
    void record_known_peer(const std::string& ep);
};

}
