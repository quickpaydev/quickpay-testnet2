#include "quickpay/node/node.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/miner/miner_engine.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>
#include <stdexcept>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace quickpay {

namespace {

bool parse_ipv4_octets(const std::string& s, unsigned int out[4]) {
    size_t pos = 0;
    for (int part = 0; part < 4; ++part) {
        if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') return false;
        unsigned int val = 0;
        size_t digits = 0;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
            val = val * 10 + static_cast<unsigned int>(s[pos] - '0');
            if (val > 255) return false;
            ++pos;
            ++digits;
            if (digits > 3) return false;
        }
        out[part] = val;
        if (part < 3) {
            if (pos >= s.size() || s[pos] != '.') return false;
            ++pos;
        }
    }
    return pos == s.size();
}

std::string to_lower_ascii(std::string s) {
    for (char& ch : s) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return s;
}

bool is_routable_peer_host(const std::string& raw_host, NetworkType network) {
    if (network == NetworkType::Regtest) return true;
    std::string host = raw_host;
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    host = to_lower_ascii(std::move(host));
    if (host.empty() || host == "localhost" || host == "0.0.0.0" || host == "::" || host == "::1") {
        return false;
    }
    unsigned int oct[4]{};
    if (parse_ipv4_octets(host, oct)) {
        if (oct[0] == 0) return false;                                 // 0.0.0.0/8
        if (oct[0] == 10) return false;                                // 10.0.0.0/8 (RFC1918 / private net)
        if (oct[0] == 127) return false;                               // 127.0.0.0/8 (loopback)
        if (oct[0] == 169 && oct[1] == 254) return false;              // 169.254.0.0/16 (link-local)
        if (oct[0] == 172 && oct[1] >= 16 && oct[1] <= 31) return false; // 172.16.0.0/12 (RFC1918)
        if (oct[0] == 192 && oct[1] == 168) return false;              // 192.168.0.0/16 (RFC1918)
        if (oct[0] == 100 && oct[1] >= 64 && oct[1] <= 127) return false; // 100.64.0.0/10 (CGNAT)
        return true;
    }
    if (host.rfind("fe80:", 0) == 0 || host.rfind("fc", 0) == 0 || host.rfind("fd", 0) == 0) {
        return false;
    }
    if (host.rfind("::ffff:", 0) == 0) {
        return is_routable_peer_host(host.substr(7), network);
    }
    return true;
}

std::string extract_host_from_endpoint(const std::string& ep) {
    auto colon = ep.rfind(':');
    if (colon == std::string::npos || colon == 0) return "";
    return ep.substr(0, colon);
}

} // namespace

void QuickPayNode::emit_log(const std::string& category, const std::string& msg) const {
    if (!config_.on_log) return;
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm utc_tm{};
#ifdef _WIN32
    gmtime_s(&utc_tm, &tt);
#else
    gmtime_r(&tt, &utc_tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
    std::ostringstream oss;
    oss << "[" << buf << "] [" << category << "] " << msg;
    config_.on_log(oss.str());
}

void QuickPayNode::reap_finished_peers_unlocked() {
    for (auto it = peer_threads_.begin(); it != peer_threads_.end();) {
        if (it->first->finished.load()) {
            if (it->second.joinable()) it->second.join();
            it = peer_threads_.erase(it);
        } else {
            ++it;
        }
    }
}

QuickPayNode::QuickPayNode(NodeConfig config)
    : config_(std::move(config)),
      net_params_(get_network_params(config_.network)),
      diff_prefix_(config_.difficulty_prefix.empty() ? net_params_.default_diff : config_.difficulty_prefix),
      chain_(net_params_.version_tag, config_.max_block_weight),
      mempool_(config_.max_mempool_size),
      store_(config_.data_dir) {
    for (const auto& cp : config_.checkpoints) {
        chain_.add_checkpoint(cp.first, cp.second);
    }
}

QuickPayNode::~QuickPayNode() {
    stop();
}

void QuickPayNode::load_from_store() {
    if (config_.data_dir.empty()) return;
    store_.init();
    std::vector<std::string> hashes = store_.load_active_chain();
    store_.migrate_legacy_blocks(hashes);
    const size_t full_verify_tail = 20;
    const size_t fast_cutoff = (hashes.size() > full_verify_tail) ? (hashes.size() - full_verify_tail) : 0;
    for (size_t i = 0; i < hashes.size(); ++i) {
        const std::string& h = hashes[i];
        if (!store_.has_block(h)) {
            throw std::runtime_error("Corrupt block store: missing block " + h);
        }
        std::string wire = store_.load_block_wire(h);
        ValidationResult res = (i < fast_cutoff && !config_.verify_all_blocks_on_load)
            ? chain_.load_trusted_wire_block(wire, h)
            : chain_.submit_wire_block(wire);
        if (!res.valid) {
            throw std::runtime_error("Corrupt block store at " + h + ": " + res.reason);
        }
    }
    load_exposed_pq_leaves_unlocked();
}

void QuickPayNode::load_exposed_pq_leaves_unlocked() {
    pq_leaf_db_healthy_ = true;
    pq_leaf_db_error_.clear();
    if (config_.data_dir.empty()) return;

    auto fail_db = [&](const std::string& msg) {
        pq_leaf_db_healthy_ = false;
        pq_leaf_db_error_ = msg;
        emit_log("ERROR", "WOTS+ exposure DB integrity check failed (fail-closed): " + msg);
    };

    std::error_code ec;
    const std::filesystem::path dir(config_.data_dir);
    const std::filesystem::path p = dir / "exposed_pq_leaves.json";
    const std::filesystem::path bak = dir / "exposed_pq_leaves.json.bak";
    const bool exists_main = std::filesystem::exists(p, ec);
    if (ec) {
        fail_db("Cannot stat exposed_pq_leaves.json: " + ec.message());
        return;
    }
    if (!exists_main) {
        const bool exists_bak = std::filesystem::exists(bak, ec);
        if (ec) {
            fail_db("Cannot stat exposed_pq_leaves.json.bak: " + ec.message());
            return;
        }
        if (exists_bak) {
            fail_db("Primary exposed_pq_leaves.json missing while backup exists");
        }
        return;
    }

    try {
        std::ifstream ifs(p, std::ios::binary);
        if (!ifs) {
            fail_db("Cannot open exposed_pq_leaves.json for reading");
            return;
        }
        std::ostringstream oss;
        oss << ifs.rdbuf();
        if (ifs.bad()) {
            fail_db("I/O error reading exposed_pq_leaves.json");
            return;
        }
        JsonValue v = JsonValue::parse(oss.str());
        if (!v.is_object()) {
            fail_db("exposed_pq_leaves.json root must be a JSON object");
            return;
        }
        std::unordered_map<std::string, std::unordered_map<uint32_t, std::string>> parsed;
        for (const auto& akv : v.as_object()) {
            if (!is_valid_qkh_address_for_network(akv.first, net_params_.version_tag)) {
                fail_db("Invalid QKH address in exposed_pq_leaves.json: " + akv.first);
                return;
            }
            if (!akv.second.is_object()) {
                fail_db("Address entry is not a JSON object in exposed_pq_leaves.json");
                return;
            }
            for (const auto& lkv : akv.second.as_object()) {
                const std::string& lstr = lkv.first;
                if (lstr.empty() || (lstr.size() > 1 && lstr[0] == '0') ||
                    !std::all_of(lstr.begin(), lstr.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
                    fail_db("Invalid WOTS+ leaf key in exposed_pq_leaves.json: " + lstr);
                    return;
                }
                unsigned long leaf = 0;
                try {
                    leaf = std::stoul(lstr);
                } catch (...) {
                    fail_db("Out-of-range WOTS+ leaf key in exposed_pq_leaves.json: " + lstr);
                    return;
                }
                if (leaf >= QuantumHashSignatureScheme::LEAF_COUNT) {
                    fail_db("WOTS+ leaf index >= 128 in exposed_pq_leaves.json: " + lstr);
                    return;
                }
                if (!lkv.second.is_string() || !is_valid_hex64_lower(lkv.second.as_string())) {
                    fail_db("Invalid tx_id in exposed_pq_leaves.json for leaf " + lstr);
                    return;
                }
                parsed[akv.first][static_cast<uint32_t>(leaf)] = lkv.second.as_string();
            }
        }
        exposed_pq_leaves_ = std::move(parsed);
    } catch (const std::exception& ex) {
        fail_db(std::string("Malformed exposed_pq_leaves.json: ") + ex.what());
    } catch (...) {
        fail_db("Unknown error parsing exposed_pq_leaves.json");
    }
}

bool QuickPayNode::save_exposed_pq_leaves_unlocked() const {
    if (!pq_leaf_db_healthy_) return false;
    if (config_.data_dir.empty()) return true;

    auto fail_write = [&](const std::string& msg) -> bool {
        pq_leaf_db_healthy_ = false;
        pq_leaf_db_error_ = msg;
        emit_log("ERROR", "WOTS+ exposure DB persistence failed (fail-closed): " + msg);
        return false;
    };

    try {
        std::filesystem::path dir(config_.data_dir);
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec) {
            return fail_write("Cannot create data_dir: " + ec.message());
        }
        std::filesystem::path out_path = dir / "exposed_pq_leaves.json";
        std::filesystem::path tmp_path = dir / "exposed_pq_leaves.json.tmp";
        std::filesystem::path bak_path = dir / "exposed_pq_leaves.json.bak";
        JsonObject root;
        for (const auto& akv : exposed_pq_leaves_) {
            JsonObject lobj;
            for (const auto& lkv : akv.second) {
                lobj[std::to_string(lkv.first)] = JsonValue(lkv.second);
            }
            if (!lobj.empty()) {
                root[akv.first] = JsonValue(std::move(lobj));
            }
        }
        std::string serialized = JsonValue(std::move(root)).dump_canonical() + "\n";
        {
            std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
            if (!ofs) {
                return fail_write("Cannot open temporary file exposed_pq_leaves.json.tmp");
            }
            ofs.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
            ofs.flush();
            if (!ofs.good()) {
                return fail_write("Failed writing or flushing exposed_pq_leaves.json.tmp");
            }
            ofs.close();
            if (ofs.fail()) {
                return fail_write("Failed closing exposed_pq_leaves.json.tmp");
            }
        }
        if (std::filesystem::exists(out_path, ec) && !ec) {
#ifdef _WIN32
            if (!CopyFileW(out_path.c_str(), bak_path.c_str(), FALSE)) {
                DWORD err_code = GetLastError();
                return fail_write("Failed updating backup exposed_pq_leaves.json.bak (winerr=" +
                                  std::to_string(err_code) + ")");
            }
#else
            std::filesystem::copy_file(out_path, bak_path,
                                       std::filesystem::copy_options::overwrite_existing, ec);
            if (ec) {
                return fail_write("Failed updating backup exposed_pq_leaves.json.bak: " + ec.message());
            }
#endif
        }
#ifdef _WIN32
        if (!MoveFileExW(tmp_path.c_str(), out_path.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DWORD err_code = GetLastError();
            return fail_write("Atomic MoveFileExW of exposed_pq_leaves.json failed (winerr=" +
                              std::to_string(err_code) + ")");
        }
#else
        std::filesystem::rename(tmp_path, out_path, ec);
        if (ec) {
            return fail_write("Atomic rename of exposed_pq_leaves.json failed: " + ec.message());
        }
#endif
        return true;
    } catch (const std::exception& ex) {
        return fail_write(std::string("Exception saving exposed_pq_leaves.json: ") + ex.what());
    } catch (...) {
        return fail_write("Unknown error saving exposed_pq_leaves.json");
    }
}

bool QuickPayNode::record_exposed_tx_leaves_unlocked(const P2PTxQKH& tx, bool persist) {
    bool changed = false;
    std::string id = tx.tx_id();
    auto record_one = [&](const std::string& addr, uint32_t leaf) {
        auto& lmap = exposed_pq_leaves_[addr];
        if (lmap.find(leaf) == lmap.end()) {
            lmap[leaf] = id;
            changed = true;
        }
    };
    if (is_pq_pubkey_hex(tx.pubkey)) {
        if (auto leaf = extract_pq_leaf_index(tx.sig)) {
            record_one(tx.from, *leaf);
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
                    record_one(tx.to, *b_leaf);
                }
            }
        }
    }
    if (changed && persist) {
        return save_exposed_pq_leaves_unlocked();
    }
    return true;
}

bool QuickPayNode::is_exposed_pq_leaf_unlocked(const std::string& qkh_addr,
                                               uint32_t leaf_idx,
                                               const std::string& tx_id) const {
    auto ait = exposed_pq_leaves_.find(qkh_addr);
    if (ait == exposed_pq_leaves_.end()) return false;
    auto lit = ait->second.find(leaf_idx);
    if (lit == ait->second.end()) return false;
    return lit->second != tx_id;
}

void QuickPayNode::persist_block_unlocked(const Block& b, bool full_rewrite) {
    if (config_.data_dir.empty()) return;
    const auto& blks = chain_.blocks();
    for (size_t i = blks.size(); i > 0; --i) {
        const Block& cur = blks[i - 1];
        if (store_.has_block(cur.header.block_hash)) break;
        store_.save_block_wire(cur.header.block_hash, cur.serialize_wire());
    }
    if (!store_.has_block(b.header.block_hash)) {
        store_.save_block_wire(b.header.block_hash, b.serialize_wire());
    }
    if (full_rewrite || blks.size() <= 1) {
        store_.save_active_chain(chain_.active_hashes());
    } else {
        store_.append_active_block(b.header.block_hash);
    }
}

void QuickPayNode::load_known_peers() {
    if (config_.data_dir.empty()) return;
    std::filesystem::path kp_path = std::filesystem::path(config_.data_dir) / "known_peers.json";
    if (!std::filesystem::exists(kp_path)) return;
    try {
        std::ifstream ifs(kp_path, std::ios::binary);
        if (!ifs) return;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        JsonValue v = JsonValue::parse(oss.str());
        const auto& arr = v.as_object().at("peers").as_array();
        bool pruned = false;
        std::lock_guard<std::mutex> lk(peers_mu_);
        for (const auto& item : arr) {
            const std::string& ep = item.as_string();
            auto colon = ep.rfind(':');
            if (colon == std::string::npos || colon == 0 || colon + 1 >= ep.size()) {
                pruned = true;
                continue;
            }
            if (!is_routable_peer_host(ep.substr(0, colon), config_.network)) {
                pruned = true;
                continue;
            }
            known_peers_.insert(ep);
        }
        if (pruned) {
            save_known_peers_unlocked();
        }
    } catch (...) {
    }
}

void QuickPayNode::save_known_peers_unlocked() const {
    if (config_.data_dir.empty()) return;
    try {
        std::filesystem::path dir(config_.data_dir);
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        std::filesystem::path kp_path = dir / "known_peers.json";
        std::filesystem::path tmp_path = dir / "known_peers.json.tmp";
        JsonArray arr;
        for (const auto& ep : known_peers_) {
            arr.emplace_back(ep);
            if (arr.size() >= 128) break;
        }
        JsonObject root;
        root["peers"] = JsonValue(std::move(arr));
        {
            std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
            if (!ofs) return;
            ofs << JsonValue(std::move(root)).dump_canonical() << "\n";
        }
        std::filesystem::rename(tmp_path, kp_path, ec);
    } catch (...) {
    }
}

void QuickPayNode::record_known_peer(const std::string& ep) {
    if (ep.empty() || ep == "inbound") return;
    auto colon = ep.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= ep.size()) return;
    std::string host = ep.substr(0, colon);
    if (!is_routable_peer_host(host, config_.network)) return;
    int port_num = 0;
    try {
        port_num = std::stoi(ep.substr(colon + 1));
    } catch (...) {
        return;
    }
    if (port_num <= 0 || port_num > 65535) return;
    uint16_t port = static_cast<uint16_t>(port_num);
    if (port == bound_p2p_port_.load() && (host == "127.0.0.1" || host == "localhost" || host == config_.listen_addr)) {
        return;
    }
    std::lock_guard<std::mutex> lk(peers_mu_);
    if (banned_endpoints_.count(ep)) return;
    if (known_peers_.size() >= 256) return;
    if (known_peers_.insert(ep).second) {
        save_known_peers_unlocked();
    }
}

void QuickPayNode::start() {
    if (running_.exchange(true)) return;
    started_at_ = std::chrono::steady_clock::now();
    startup_time_sec_ = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::random_device rd;
    self_nonce_ = ((static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd())) & 0x7FFFFFFFFFFFFFFFULL;

    {
        std::lock_guard<std::mutex> lk(state_mu_);
        load_from_store();
        if (config_.network == NetworkType::Testnet2 && chain_.empty()) {
            Block tg = build_testnet2_genesis_block();
            ValidationResult res = chain_.submit_block(tg);
            if (!res.valid) {
                throw std::runtime_error("Hardcoded Testnet2 genesis invalid: " + res.reason);
            }
            persist_block_unlocked(tg);
            emit_log("INIT", "Loaded hardcoded " + net_params_.name + " genesis hash=" + tg.header.block_hash +
                             " burn=" + tg.header.miner);
        }
    }

    p2p_listener_.bind_and_listen(config_.listen_addr, config_.p2p_port);
    bound_p2p_port_.store(p2p_listener_.bound_port());

    load_known_peers();

    accept_thread_ = std::thread(&QuickPayNode::accept_loop, this);

    for (const auto& seed : config_.seed_peers) {
        try {
            connect_peer_async(seed.first, seed.second, true);
        } catch (...) {

        }
    }

    std::vector<std::string> initial_known;
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        for (const auto& ep : known_peers_) {
            if (initial_known.size() >= 8) break;
            initial_known.push_back(ep);
        }
    }
    for (const auto& ep : initial_known) {
        auto colon = ep.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= ep.size()) continue;
        std::string host = ep.substr(0, colon);
        if (!is_routable_peer_host(host, config_.network)) continue;
        try {
            int p = std::stoi(ep.substr(colon + 1));
            if (p > 0 && p <= 65535) {
                connect_peer_async(host, static_cast<uint16_t>(p));
            }
        } catch (...) {}
    }

    if (config_.enable_mining && !config_.miner.empty()) {
        mining_thread_ = std::thread(&QuickPayNode::mining_loop, this);
    }
}

void QuickPayNode::stop() {
    if (!running_.exchange(false)) return;

    p2p_listener_.close();

    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        for (auto& kv : peers_) {
            kv.second->alive.store(false);
            kv.second->stream.close();
        }
    }

    if (accept_thread_.joinable()) accept_thread_.join();
    if (mining_thread_.joinable()) mining_thread_.join();

    while (active_dials_.load() > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    std::vector<std::pair<std::shared_ptr<PeerConn>, std::thread>> threads_to_join;
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        threads_to_join = std::move(peer_threads_);
        peer_threads_.clear();
        peers_.clear();
    }
    for (auto& pt : threads_to_join) {
        if (pt.second.joinable()) pt.second.join();
    }
}

void QuickPayNode::accept_loop() {
    auto last_ping = std::chrono::steady_clock::now();
    auto last_seed_check = last_ping;
    auto last_sync_check = last_ping;
    auto last_addr_refresh = last_ping;
    while (running_.load()) {
        auto now = std::chrono::steady_clock::now();
        if (std::chrono::duration_cast<std::chrono::seconds>(now - last_ping).count() >= 15) {
            ping_peers();
            last_ping = now;
        }
        if (std::chrono::duration_cast<std::chrono::seconds>(now - last_addr_refresh).count() >= 30) {
            last_addr_refresh = now;
            std::vector<std::shared_ptr<PeerConn>> addr_targets;
            {
                std::lock_guard<std::mutex> lk(peers_mu_);
                if (peers_.size() < config_.max_peers) {
                    for (const auto& kv : peers_) {
                        if (kv.second->alive.load() && kv.second->info.handshake_ok) {
                            addr_targets.push_back(kv.second);
                        }
                    }
                }
            }
            for (const auto& p : addr_targets) {
                send_to_peer(p, P2PMessage{"GETADDR", "{}"});
            }
        }
        if (std::chrono::duration_cast<std::chrono::seconds>(now - last_seed_check).count() >= 10) {
            last_seed_check = now;
            if (!config_.seed_peers.empty()) {
                for (const auto& sp : config_.seed_peers) {
                    std::string ep = sp.first + ":" + std::to_string(sp.second);
                    bool connected_or_dialing = false;
                    {
                        std::lock_guard<std::mutex> lk(peers_mu_);
                        if (connecting_endpoints_.count(ep) > 0) {
                            connected_or_dialing = true;
                        } else {
                            for (const auto& kv : peers_) {
                                if (kv.second->info.endpoint == ep && kv.second->alive.load()) {
                                    connected_or_dialing = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!connected_or_dialing) {
                        connect_peer_async(sp.first, sp.second, true);
                    }
                }
            }
            std::vector<std::string> known_to_try;
            {
                std::lock_guard<std::mutex> lk(peers_mu_);
                size_t alive_cnt = 0;
                for (const auto& kv : peers_) {
                    if (kv.second->alive.load()) ++alive_cnt;
                }
                if (alive_cnt < 4) {
                    for (const auto& ep : known_peers_) {
                        if (known_to_try.size() >= 4) break;
                        bool already = banned_endpoints_.count(ep) > 0 || connecting_endpoints_.count(ep) > 0;
                        if (!already) {
                            for (const auto& kv : peers_) {
                                if (!kv.second->alive.load()) continue;
                                std::string peer_ep = !kv.second->info.inbound
                                    ? kv.second->info.endpoint
                                    : (!kv.second->info.remote_ip.empty() && kv.second->info.listen_port > 0
                                           ? kv.second->info.remote_ip + ":" + std::to_string(kv.second->info.listen_port)
                                           : std::string());
                                if (peer_ep == ep) {
                                    already = true;
                                    break;
                                }
                            }
                        }
                        if (!already) known_to_try.push_back(ep);
                    }
                }
            }
            for (const auto& ep : known_to_try) {
                auto colon = ep.rfind(':');
                if (colon == std::string::npos || colon == 0 || colon + 1 >= ep.size()) continue;
                std::string host = ep.substr(0, colon);
                if (!is_routable_peer_host(host, config_.network)) continue;
                try {
                    int p = std::stoi(ep.substr(colon + 1));
                    if (p > 0 && p <= 65535) {
                        connect_peer_async(host, static_cast<uint16_t>(p));
                    }
                } catch (...) {}
            }
        }
        if (std::chrono::duration_cast<std::chrono::seconds>(now - last_sync_check).count() >= 2) {
            last_sync_check = now;
            uint64_t local_h = 0;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                local_h = chain_.height();
            }
            std::vector<std::shared_ptr<PeerConn>> behind_peers;
            std::vector<std::shared_ptr<PeerConn>> stalled_peers;
            {
                std::lock_guard<std::mutex> lk(peers_mu_);
                for (const auto& kv : peers_) {
                    auto p = kv.second;
                    if (!p->alive.load() || !p->info.handshake_ok) continue;
                    if (local_h < p->info.height) {
                        std::lock_guard<std::mutex> slk(p->sync_mu);
                        if ((!p->sync_queue.empty() || !p->inflight_blocks.empty()) &&
                            (now - p->last_sync_activity >= std::chrono::seconds(5))) {
                            p->sync_queue.clear();
                            p->inflight_blocks.clear();
                            p->last_sync_activity = now;
                            p->sync_stalls += 1;
                            if (p->sync_stalls >= 3) {
                                p->info.height = local_h;
                                stalled_peers.push_back(p);
                                continue;
                            }
                        } else if (p->sync_queue.empty() && p->inflight_blocks.empty() &&
                                   (now - p->last_sync_activity >= std::chrono::seconds(6))) {
                            p->last_sync_activity = now;
                            p->sync_stalls += 1;
                            if (p->sync_stalls >= 3) {
                                p->info.height = local_h;
                                stalled_peers.push_back(p);
                                continue;
                            }
                        }
                        if (p->sync_queue.empty() && p->inflight_blocks.empty()) {
                            behind_peers.push_back(p);
                        }
                    }
                }
            }
            for (const auto& sp : stalled_peers) {
                penalize_peer(sp, 50, "Peer failed to deliver advertised blocks");
            }
            for (const auto& p : behind_peers) {
                uint32_t stalls = 0;
                {
                    std::lock_guard<std::mutex> slk(p->sync_mu);
                    stalls = p->sync_stalls;
                }
                // Walk backwards exponentially (1, 2, 4, 8, ... up to 64) when
                // syncing across multi-block forks so we locate the common ancestor.
                uint64_t step_back = 1ULL << std::min<uint32_t>(stalls, 6);
                uint64_t req_from = (local_h > step_back) ? (local_h - step_back) : 0;
                request_blocks_from_peer(p, req_from);
            }
        }
        TcpStream client = p2p_listener_.accept_one(150);
        if (!client.is_open()) continue;

        std::string rip = client.remote_ip();
        bool reject_inbound = false;
        {
            std::lock_guard<std::mutex> lk(peers_mu_);
            if (peers_.size() >= config_.max_peers) {
                reject_inbound = true;
            } else if (!rip.empty()) {
                auto bit = banned_ips_.find(rip);
                if (bit != banned_ips_.end()) {
                    uint64_t now_s = static_cast<uint64_t>(std::time(nullptr));
                    if (now_s < bit->second) {
                        reject_inbound = true;
                    } else {
                        banned_ips_.erase(bit);
                    }
                }
            }
            if (!reject_inbound && !rip.empty() && rip != "127.0.0.1" && rip != "::1") {
                size_t same_ip = 0;
                for (const auto& kv : peers_) {
                    if (kv.second->alive.load() && kv.second->info.inbound && kv.second->info.remote_ip == rip) {
                        ++same_ip;
                    }
                }
                if (same_ip >= 4) reject_inbound = true;
            }
        }
        if (reject_inbound) {
            client.close();
            continue;
        }
        client.set_timeout_ms(60000);
        attach_peer(std::move(client), "inbound", true);
    }
}

void QuickPayNode::mining_loop() {
    while (running_.load()) {
        if (is_syncing()) {
            for (int i = 0; i < 10 && running_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            continue;
        }
        try {
            bool has_genesis = false;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                has_genesis = !chain_.empty();
            }
            if (!has_genesis) {
                create_genesis(config_.miner, Decimal::parse(net_params_.default_reward));
            } else {
                BlockTemplate tmpl = get_block_template();
                Decimal total_fees;
                for (const auto& tx : tmpl.p2p_txs) {
                    total_fees += tx.fee;
                }
                Block tmpl_blk;
                tmpl_blk.p2p_txs = tmpl.p2p_txs;
                tmpl_blk.header.version = tmpl.version;
                tmpl_blk.header.method = tmpl.p2p_txs.empty() ? "0" : "1";
                tmpl_blk.header.index = tmpl.index;
                tmpl_blk.header.prev_block_hash = tmpl.prev_block_hash;
                tmpl_blk.header.merkle_root = compute_commitment_merkle_root(
                    tmpl.index, config_.miner, tmpl.coinbase_amount, total_fees, tmpl.p2p_txs);
                tmpl_blk.header.timestamp = tmpl.timestamp;
                tmpl_blk.header.miner = config_.miner;
                tmpl_blk.header.coinbase_amount = tmpl.coinbase_amount;
                tmpl_blk.header.difficulty_prefix = tmpl.difficulty_prefix;
                tmpl_blk.header.p2p_tx_count = tmpl.p2p_txs.size();
                tmpl_blk.header.p2p_tx_list_hash =
                    hash256_hex(serialize_p2p_txs_canonical(tmpl.p2p_txs));

                CpuMinerBackend backend(1);
                auto mined = mine_block_with_backend_interruptible(
                    backend,
                    tmpl_blk,
                    10000,
                    [&]() -> bool {
                        if (!running_.load()) return true;
                        if (is_syncing()) return true;
                        std::lock_guard<std::mutex> lk(state_mu_);
                        return chain_.empty() ||
                               chain_.tip().header.block_hash != tmpl.prev_block_hash;
                    });
                if (mined.has_value() && running_.load()) {
                    submit_wire_block(mined->serialize_wire());
                }
            }
        } catch (...) {

        }
        for (int i = 0; i < 10 && running_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
}

void QuickPayNode::connect_peer_async(const std::string& host, uint16_t port, bool is_seed) {
    if (!running_.load()) return;
    std::string endpoint = host + ":" + std::to_string(port);
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        if (!running_.load()) return;
        if (!is_seed && banned_endpoints_.count(endpoint)) return;
        if (peers_.size() >= config_.max_peers) return;
        for (const auto& kv : peers_) {
            if (kv.second->info.endpoint == endpoint && kv.second->alive.load()) {
                return;
            }
        }
        if (!connecting_endpoints_.insert(endpoint).second) {
            return;
        }
        active_dials_.fetch_add(1);
    }

    const bool require_public_ip = !is_seed && (config_.network != NetworkType::Regtest);
    std::thread([this, host, port, endpoint, require_public_ip]() {
        struct DialGuard {
            QuickPayNode* self;
            std::string ep;
            ~DialGuard() {
                {
                    std::lock_guard<std::mutex> lk(self->peers_mu_);
                    self->connecting_endpoints_.erase(ep);
                }
                self->active_dials_.fetch_sub(1);
            }
        } guard{this, endpoint};

        if (!running_.load()) return;
        TcpStream s;
        try {
            s = TcpStream::connect(host, port, 1500, require_public_ip);
        } catch (...) {
            return;
        }
        if (!running_.load() || !s.is_open()) {
            s.close();
            return;
        }
        {
            std::lock_guard<std::mutex> lk(peers_mu_);
            if (!running_.load() || banned_endpoints_.count(endpoint) || peers_.size() >= config_.max_peers) {
                s.close();
                return;
            }
            for (const auto& kv : peers_) {
                if (kv.second->info.endpoint == endpoint && kv.second->alive.load()) {
                    s.close();
                    return;
                }
            }
        }
        s.set_timeout_ms(60000);
        attach_peer(std::move(s), endpoint, false);
    }).detach();
}

bool QuickPayNode::connect_peer(const std::string& host, uint16_t port) {
    std::string endpoint = host + ":" + std::to_string(port);
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        if (banned_endpoints_.count(endpoint)) return false;
        if (peers_.size() >= config_.max_peers) return false;
        for (const auto& kv : peers_) {
            if (kv.second->info.endpoint == endpoint && kv.second->alive.load()) {
                return true;
            }
        }
    }

    TcpStream s;
    try {
        s = TcpStream::connect(host, port, 3000);
    } catch (...) {
        return false;
    }
    if (!s.is_open()) {
        return false;
    }
    s.set_timeout_ms(60000);
    attach_peer(std::move(s), endpoint, false);
    return true;
}

void QuickPayNode::attach_peer(TcpStream stream, const std::string& endpoint, bool inbound) {
    auto conn = std::make_shared<PeerConn>();
    conn->info.id = next_peer_id_.fetch_add(1);
    conn->info.endpoint = endpoint;
    conn->info.remote_ip = stream.remote_ip();
    conn->info.inbound = inbound;
    conn->stream = std::move(stream);

    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        reap_finished_peers_unlocked();
        peers_[conn->info.id] = conn;
        peer_threads_.emplace_back(conn, std::thread(&QuickPayNode::peer_read_loop, this, conn));
    }

    uint64_t h = 0;
    std::string tip_h(64, '0');
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        h = chain_.height();
        if (!chain_.empty()) tip_h = chain_.tip().header.block_hash;
    }
    JsonObject ver;
    ver["height"] = JsonValue(h);
    ver["listen_port"] = JsonValue(static_cast<uint64_t>(bound_p2p_port_.load()));
    ver["node_nonce"] = JsonValue(self_nonce_);
    ver["tip_hash"] = JsonValue(tip_h);
    ver["version"] = JsonValue(net_params_.version_tag);
    send_to_peer(conn, P2PMessage{"VERSION", JsonValue(std::move(ver)).dump_canonical()});
}

void QuickPayNode::send_to_peer(const std::shared_ptr<PeerConn>& peer, const P2PMessage& msg) {
    if (!peer || !peer->alive.load()) return;
    std::lock_guard<std::mutex> lk(peer->send_mu);
    if (!P2PMessage::send_message(peer->stream, msg)) {
        peer->alive.store(false);
    } else {
        bytes_sent_.fetch_add(P2PMessage::HEADER_SIZE + msg.payload.size());
    }
}

void QuickPayNode::penalize_peer(const std::shared_ptr<PeerConn>& peer, int points, const std::string&) {
    peer->info.misbehavior_score += points;
    if (peer->info.misbehavior_score >= 100) {
        peer->alive.store(false);
        peer->stream.close();
        bool is_configured_seed = false;
        for (const auto& sp : config_.seed_peers) {
            if (peer->info.endpoint == (sp.first + ":" + std::to_string(sp.second))) {
                is_configured_seed = true;
                break;
            }
        }
        if (is_configured_seed) {
            return;
        }
        std::lock_guard<std::mutex> lk(peers_mu_);
        if (!peer->info.inbound) {
            if (banned_endpoints_.size() < 1024) banned_endpoints_.insert(peer->info.endpoint);
        } else if (!peer->info.remote_ip.empty() &&
                   peer->info.remote_ip != "127.0.0.1" &&
                   peer->info.remote_ip != "::1" &&
                   banned_ips_.size() < 1024) {
            uint64_t ban_until = static_cast<uint64_t>(std::time(nullptr)) + 600ULL;
            banned_ips_[peer->info.remote_ip] = ban_until;
            emit_log("P2P", "Temporarily banned inbound IP=" + peer->info.remote_ip + " for 600s");
        }
    }
}

void QuickPayNode::peer_read_loop(std::shared_ptr<PeerConn> peer) {
    while (running_.load() && peer->alive.load()) {
        P2PMessage msg;
        if (!P2PMessage::recv_message(peer->stream, msg)) {
            break;
        }
        bytes_recv_.fetch_add(P2PMessage::HEADER_SIZE + msg.payload.size());
        if (!handle_peer_message(peer, msg)) {
            break;
        }
    }
    peer->alive.store(false);
    peer->stream.close();
    peer->finished.store(true);
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        peers_.erase(peer->info.id);
    }
    emit_log("P2P", "Disconnected peer id=" + std::to_string(peer->info.id) + " (" + peer->info.endpoint + ")");
}

bool QuickPayNode::handle_peer_message(const std::shared_ptr<PeerConn>& peer, const P2PMessage& msg) {
    try {
        if (msg.command != "VERSION" && msg.command != "VERACK" && !peer->info.handshake_ok) {
            rejected_msgs_.fetch_add(1);
            penalize_peer(peer, 50, "Pre-handshake P2P message");
            return false;
        }
        if (msg.command == "VERSION") {
            JsonValue v = JsonValue::parse(msg.payload);
            const auto& obj = v.as_object();
            std::string peer_ver = obj.at("version").as_string();
            if (peer_ver != net_params_.version_tag) {
                rejected_msgs_.fetch_add(1);
                penalize_peer(peer, 100, "Wrong network version");
                return false;
            }
            if (obj.count("node_nonce")) {
                uint64_t p_nonce = static_cast<uint64_t>(obj.at("node_nonce").as_int());
                if (p_nonce == self_nonce_) {
                    std::lock_guard<std::mutex> lk(peers_mu_);
                    if (!peer->info.inbound && !peer->info.endpoint.empty()) {
                        banned_endpoints_.insert(peer->info.endpoint);
                    }
                    return false;
                }
            }
            int64_t raw_h = obj.at("height").as_int();
            if (raw_h < 0) {
                rejected_msgs_.fetch_add(1);
                penalize_peer(peer, 100, "Negative peer height");
                return false;
            }
            uint64_t peer_h = static_cast<uint64_t>(raw_h);
            std::string peer_tip = obj.at("tip_hash").as_string();
            peer->info.height = peer_h;
            peer->info.tip_hash = peer_tip;
            if (obj.count("listen_port")) {
                int64_t lp = obj.at("listen_port").as_int();
                if (lp > 0 && lp <= 65535) {
                    peer->info.listen_port = static_cast<uint16_t>(lp);
                }
            }
            std::string adv_ep;
            if (!peer->info.inbound && !peer->info.endpoint.empty()) {
                std::string ep_host = extract_host_from_endpoint(peer->info.endpoint);
                if (is_routable_peer_host(ep_host, config_.network)) {
                    adv_ep = peer->info.endpoint;
                    record_known_peer(adv_ep);
                }
            } else if (peer->info.inbound && peer->info.listen_port > 0 && !peer->info.remote_ip.empty()) {
                std::string full_ep = peer->info.remote_ip + ":" + std::to_string(peer->info.listen_port);
                peer->info.endpoint = full_ep;
                if (is_routable_peer_host(peer->info.remote_ip, config_.network)) {
                    adv_ep = full_ep;
                    record_known_peer(adv_ep);
                }
            }
            peer->info.handshake_ok = true;
            emit_log("P2P", "Handshake OK peer=" + std::to_string(peer->info.id) +
                            " (" + peer->info.endpoint + ") height=" + std::to_string(peer_h));

            send_to_peer(peer, P2PMessage{"VERACK", "{}"});
            send_to_peer(peer, P2PMessage{"GETADDR", "{}"});

            if (!adv_ep.empty()) {
                JsonArray adv_arr;
                adv_arr.emplace_back(adv_ep);
                JsonObject adv_obj;
                adv_obj["peers"] = JsonValue(std::move(adv_arr));
                P2PMessage adv_msg{"ADDR", JsonValue(std::move(adv_obj)).dump_canonical()};
                std::vector<std::shared_ptr<PeerConn>> others;
                {
                    std::lock_guard<std::mutex> lk(peers_mu_);
                    for (const auto& kv : peers_) {
                        if (kv.first != peer->info.id && kv.second->alive.load() && kv.second->info.handshake_ok) {
                            others.push_back(kv.second);
                        }
                    }
                }
                for (const auto& op : others) {
                    send_to_peer(op, adv_msg);
                }
            }

            uint64_t local_h = 0;
            std::string local_tip;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                local_h = chain_.height();
                if (!chain_.empty()) local_tip = chain_.tip().header.block_hash;
            }

            auto now_us = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            peer->last_ping_nonce = peer->info.id * 1000003ULL + static_cast<uint64_t>(now_us & 0xFFFF);
            peer->last_ping_sent_us = now_us;
            JsonObject ping_obj;
            ping_obj["nonce"] = JsonValue(peer->last_ping_nonce);
            ping_obj["height"] = JsonValue(local_h);
            ping_obj["tip_hash"] = JsonValue(local_tip);
            send_to_peer(peer, P2PMessage{"PING", JsonValue(std::move(ping_obj)).dump_canonical()});

            if (peer_h > local_h) {
                request_blocks_from_peer(peer, local_h);
            } else {
                if (peer_h == local_h && peer_h > 0 && peer_tip != local_tip && !peer_tip.empty()) {
                    bool need_tip = false;
                    {
                        std::lock_guard<std::mutex> lk(state_mu_);
                        need_tip = !chain_.has_block(peer_tip);
                    }
                    if (need_tip) {
                        JsonObject req;
                        req["id"] = JsonValue(peer_tip);
                        req["type"] = JsonValue(std::string("block"));
                        send_to_peer(peer, P2PMessage{"GETDATA", JsonValue(std::move(req)).dump_canonical()});
                    }
                }
                if (config_.enable_relay) {
                    send_to_peer(peer, P2PMessage{"MEMPOOL", "{}"});
                }
            }
            return true;
        }

        if (msg.command == "MEMPOOL") {
            if (!config_.enable_relay) return true;
            std::vector<std::string> mempool_ids;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                mempool_ids = mempool_.tx_ids();
            }
            if (!mempool_ids.empty()) {
                constexpr size_t TX_BATCH_SIZE = 64;
                for (size_t offset = 0; offset < mempool_ids.size(); offset += TX_BATCH_SIZE) {
                    JsonArray ids_arr;
                    size_t end = std::min(offset + TX_BATCH_SIZE, mempool_ids.size());
                    for (size_t i = offset; i < end; ++i) {
                        ids_arr.emplace_back(mempool_ids[i]);
                    }
                    JsonObject inv_obj;
                    inv_obj["type"] = JsonValue(std::string("tx"));
                    inv_obj["ids"] = JsonValue(std::move(ids_arr));
                    send_to_peer(peer, P2PMessage{"BATCHINV", JsonValue(std::move(inv_obj)).dump_canonical()});
                }
            }
            return true;
        }

        if (msg.command == "VERACK") {
            peer->info.handshake_ok = true;
            return true;
        }

        if (msg.command == "PING") {
            JsonValue v = JsonValue::parse(msg.payload);
            const auto& obj = v.as_object();
            auto it_h = obj.find("height");
            if (it_h != obj.end()) {
                if (!it_h->second.is_int() || it_h->second.as_int() < 0) {
                    penalize_peer(peer, 50, "Invalid height in PING");
                    return peer->alive.load();
                }
                uint64_t ph = static_cast<uint64_t>(it_h->second.as_int());
                peer->info.height = std::max(peer->info.height, ph);
            }
            auto it_tip = obj.find("tip_hash");
            if (it_tip != obj.end() && !it_tip->second.as_string().empty()) {
                peer->info.tip_hash = it_tip->second.as_string();
            }

            uint64_t local_h = 0;
            std::string local_tip;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                local_h = chain_.height();
                if (!chain_.empty()) local_tip = chain_.tip().header.block_hash;
            }
            JsonObject pong_obj;
            auto it_n = obj.find("nonce");
            if (it_n != obj.end()) pong_obj["nonce"] = it_n->second;
            pong_obj["height"] = JsonValue(local_h);
            pong_obj["tip_hash"] = JsonValue(local_tip);
            send_to_peer(peer, P2PMessage{"PONG", JsonValue(std::move(pong_obj)).dump_canonical()});

            if (peer->info.height > local_h) {
                bool idle = false;
                {
                    std::lock_guard<std::mutex> lk(peer->sync_mu);
                    idle = peer->sync_queue.empty() && peer->inflight_blocks.empty();
                }
                if (idle) {
                    request_blocks_from_peer(peer, local_h > 0 ? local_h - 1 : 0);
                }
            } else if (peer->info.height == local_h && local_h > 0 &&
                       !peer->info.tip_hash.empty() && peer->info.tip_hash != local_tip) {
                bool need_tip = false;
                {
                    std::lock_guard<std::mutex> lk(state_mu_);
                    need_tip = !chain_.has_block(peer->info.tip_hash);
                }
                if (need_tip) {
                    JsonObject req;
                    req["id"] = JsonValue(peer->info.tip_hash);
                    req["type"] = JsonValue(std::string("block"));
                    send_to_peer(peer, P2PMessage{"GETDATA", JsonValue(std::move(req)).dump_canonical()});
                }
            }
            return true;
        }

        if (msg.command == "PONG") {
            JsonValue v = JsonValue::parse(msg.payload);
            const auto& obj = v.as_object();
            uint64_t nonce = static_cast<uint64_t>(obj.at("nonce").as_int());
            if (nonce == peer->last_ping_nonce && peer->last_ping_sent_us > 0) {
                auto now_us = std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count();
                peer->info.ping_ms = std::max<int64_t>(0, (now_us - peer->last_ping_sent_us) / 1000);
            }
            auto it_h = obj.find("height");
            if (it_h != obj.end()) {
                if (!it_h->second.is_int() || it_h->second.as_int() < 0) {
                    penalize_peer(peer, 50, "Invalid height in PONG");
                    return peer->alive.load();
                }
                uint64_t ph = static_cast<uint64_t>(it_h->second.as_int());
                peer->info.height = std::max(peer->info.height, ph);
            }
            auto it_tip = obj.find("tip_hash");
            if (it_tip != obj.end() && !it_tip->second.as_string().empty()) {
                peer->info.tip_hash = it_tip->second.as_string();
            }

            uint64_t local_h = 0;
            std::string local_tip;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                local_h = chain_.height();
                if (!chain_.empty()) local_tip = chain_.tip().header.block_hash;
            }
            if (peer->info.height > local_h) {
                bool idle = false;
                {
                    std::lock_guard<std::mutex> lk(peer->sync_mu);
                    idle = peer->sync_queue.empty() && peer->inflight_blocks.empty();
                }
                if (idle) {
                    request_blocks_from_peer(peer, local_h > 0 ? local_h - 1 : 0);
                }
            } else if (peer->info.height == local_h && local_h > 0 &&
                       !peer->info.tip_hash.empty() && peer->info.tip_hash != local_tip) {
                bool need_tip = false;
                {
                    std::lock_guard<std::mutex> lk(state_mu_);
                    need_tip = !chain_.has_block(peer->info.tip_hash);
                }
                if (need_tip) {
                    JsonObject req;
                    req["id"] = JsonValue(peer->info.tip_hash);
                    req["type"] = JsonValue(std::string("block"));
                    send_to_peer(peer, P2PMessage{"GETDATA", JsonValue(std::move(req)).dump_canonical()});
                }
            }
            return true;
        }

        if (msg.command == "GETBLKS") {
            JsonValue v = JsonValue::parse(msg.payload);
            int64_t raw_from = v.as_object().at("from_height").as_int();
            if (raw_from < 0) {
                rejected_msgs_.fetch_add(1);
                penalize_peer(peer, 50, "Negative from_height in GETBLKS");
                return peer->alive.load();
            }
            uint64_t from_h = static_cast<uint64_t>(raw_from);
            std::vector<std::string> hashes;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                const auto& blks = chain_.blocks();
                constexpr size_t MAX_INV_BATCH = 500;
                for (size_t i = static_cast<size_t>(from_h); i < blks.size() && hashes.size() < MAX_INV_BATCH; ++i) {
                    hashes.push_back(blks[i].header.block_hash);
                }
            }
            if (!hashes.empty()) {
                JsonArray arr;
                for (const auto& h : hashes) arr.emplace_back(h);
                JsonObject batch;
                batch["ids"] = JsonValue(std::move(arr));
                batch["type"] = JsonValue("block");
                send_to_peer(peer, P2PMessage{"BATCHINV", JsonValue(std::move(batch)).dump_canonical()});
            }
            return true;
        }

        if (msg.command == "BATCHINV") {
            JsonValue v = JsonValue::parse(msg.payload);
            const auto& obj = v.as_object();
            std::string kind = obj.at("type").as_string();
            const auto& ids = obj.at("ids").as_array();
            constexpr size_t MAX_BATCHINV_IDS = 512;
            if (ids.size() > MAX_BATCHINV_IDS) {
                rejected_msgs_.fetch_add(1);
                penalize_peer(peer, 50, "Oversized BATCHINV");
                return peer->alive.load();
            }
            std::vector<std::string> needed;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                for (const auto& item : ids) {
                    const std::string& id = item.as_string();
                    if (kind == "block" && !chain_.has_block(id)) needed.push_back(id);
                    else if (kind == "tx" && !mempool_.contains(id)) needed.push_back(id);
                }
            }
            if (kind == "block") {
                {
                    std::lock_guard<std::mutex> lk(peer->sync_mu);
                    for (const auto& id : needed) {
                        if (peer->inflight_blocks.count(id)) continue;
                        if (std::find(peer->sync_queue.begin(), peer->sync_queue.end(), id) == peer->sync_queue.end()) {
                            peer->sync_queue.push_back(id);
                        }
                    }
                    if (!needed.empty()) {
                        peer->last_sync_activity = std::chrono::steady_clock::now();
                    }
                }
                pump_peer_sync(peer);
            } else {
                constexpr size_t MAX_PIPELINE = 64;
                for (size_t i = 0; i < needed.size() && i < MAX_PIPELINE; ++i) {
                    JsonObject req;
                    req["id"] = JsonValue(needed[i]);
                    req["type"] = JsonValue(kind);
                    send_to_peer(peer, P2PMessage{"GETDATA", JsonValue(std::move(req)).dump_canonical()});
                }
            }
            return true;
        }

        if (msg.command == "INV") {
            JsonValue v = JsonValue::parse(msg.payload);
            const auto& obj = v.as_object();
            std::string kind = obj.at("type").as_string();
            std::string id = obj.at("id").as_string();
            bool need = false;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                if (kind == "block") need = !chain_.has_block(id);
                else if (kind == "tx") need = !mempool_.contains(id);
            }
            if (need) {
                if (kind == "block") {
                    bool syncing_from_peer = false;
                    {
                        std::lock_guard<std::mutex> lk(peer->sync_mu);
                        syncing_from_peer = !peer->sync_queue.empty() || !peer->inflight_blocks.empty();
                    }
                    if (!syncing_from_peer) {
                        uint64_t lh = 0;
                        {
                            std::lock_guard<std::mutex> lk(state_mu_);
                            lh = chain_.height();
                        }
                        if (lh + 4 < peer->info.height) {
                            syncing_from_peer = true;
                        }
                    }
                    if (syncing_from_peer) {
                        return true;
                    }
                }
                JsonObject req;
                req["id"] = JsonValue(id);
                req["type"] = JsonValue(kind);
                send_to_peer(peer, P2PMessage{"GETDATA", JsonValue(std::move(req)).dump_canonical()});
            }
            return true;
        }

        if (msg.command == "GETDATA") {
            JsonValue v = JsonValue::parse(msg.payload);
            const auto& obj = v.as_object();
            std::string kind = obj.at("type").as_string();
            std::string id = obj.at("id").as_string();
            if (kind == "block") {
                std::optional<Block> b;
                {
                    std::lock_guard<std::mutex> lk(state_mu_);
                    b = chain_.get_block_by_hash(id);
                }
                if (b.has_value()) {
                    send_to_peer(peer, P2PMessage{"BLOCK", b->serialize_wire()});
                }
            } else if (kind == "tx") {
                std::optional<P2PTxQKH> tx;
                {
                    std::lock_guard<std::mutex> lk(state_mu_);
                    tx = mempool_.get(id);
                }
                if (tx.has_value()) {
                    send_to_peer(peer, P2PMessage{"TX", tx->canonical_json()});
                }
            }
            return true;
        }

        if (msg.command == "TX") {
            JsonValue v = JsonValue::parse(msg.payload);
            P2PTxQKH tx = P2PTxQKH::from_json(v);
            MempoolResult res = submit_tx_internal(tx, peer->info.id);
            if (!res.accepted) {
                const bool benign_race =
                    res.reason.find("Duplicate") != std::string::npos ||
                    res.reason.find("Stale transaction nonce") != std::string::npos ||
                    res.reason.find("Insufficient balance") != std::string::npos ||
                    res.reason.find("Conflicting pending") != std::string::npos;
                if (!benign_race) {
                    rejected_txs_.fetch_add(1);
                    penalize_peer(peer, 20, res.reason);
                }
            }
            return peer->alive.load();
        }

        if (msg.command == "BLOCK") {
            std::string arrived_hash;
            ValidationResult res = submit_wire_block_internal(msg.payload, peer->info.id, &arrived_hash);
            if (!res.valid) {
                if (res.reason.find("Orphan block pool") == std::string::npos) {
                    penalize_peer(peer, 50, res.reason);
                }
                return peer->alive.load();
            }
            std::string missing_parent;
            if (arrived_hash.empty() || res.is_orphan) {
                try {
                    Block b = Block::deserialize_wire(msg.payload);
                    if (arrived_hash.empty()) arrived_hash = b.header.block_hash;
                    if (res.is_orphan) missing_parent = b.header.prev_block_hash;
                } catch (...) {}
            }
            if (!missing_parent.empty()) {
                bool parent_missing = false;
                {
                    std::lock_guard<std::mutex> lk(state_mu_);
                    parent_missing = !chain_.has_block(missing_parent);
                }
                if (!parent_missing) missing_parent.clear();
            }
            bool need_more_batches = false;
            bool was_inflight = false;
            {
                std::lock_guard<std::mutex> lk(peer->sync_mu);
                if (!arrived_hash.empty()) {
                    was_inflight = peer->inflight_blocks.erase(arrived_hash) > 0;
                }
                peer->sync_stalls = 0;
                peer->last_sync_activity = std::chrono::steady_clock::now();
                if (!missing_parent.empty() &&
                    peer->sync_queue.size() + peer->inflight_blocks.size() < 256 &&
                    !peer->inflight_blocks.count(missing_parent) &&
                    std::find(peer->sync_queue.begin(), peer->sync_queue.end(), missing_parent) == peer->sync_queue.end()) {
                    peer->sync_queue.push_front(missing_parent);
                }
                need_more_batches = peer->sync_queue.empty() && peer->inflight_blocks.empty();
            }
            pump_peer_sync(peer);
            if (need_more_batches) {
                uint64_t local_h = 0;
                {
                    std::lock_guard<std::mutex> lk(state_mu_);
                    local_h = chain_.height();
                }
                if (local_h < peer->info.height) {
                    request_blocks_from_peer(peer, local_h);
                } else if (was_inflight && config_.enable_relay) {
                    send_to_peer(peer, P2PMessage{"MEMPOOL", "{}"});
                }
            }
            return peer->alive.load();
        }

        if (msg.command == "GETADDR") {
            JsonArray arr;
            std::set<std::string> seen_eps;
            std::string req_ep = !peer->info.inbound
                ? peer->info.endpoint
                : (!peer->info.remote_ip.empty() && peer->info.listen_port > 0
                       ? peer->info.remote_ip + ":" + std::to_string(peer->info.listen_port)
                       : std::string());
            {
                std::lock_guard<std::mutex> lk(peers_mu_);
                for (const auto& kv : peers_) {
                    if (kv.first == peer->info.id || !kv.second->alive.load() || !kv.second->info.handshake_ok) continue;
                    std::string ep = !kv.second->info.inbound
                        ? kv.second->info.endpoint
                        : (!kv.second->info.remote_ip.empty() && kv.second->info.listen_port > 0
                               ? kv.second->info.remote_ip + ":" + std::to_string(kv.second->info.listen_port)
                               : std::string());
                    std::string ep_host = extract_host_from_endpoint(ep);
                    if (!ep.empty() && ep != req_ep &&
                        is_routable_peer_host(ep_host, config_.network) &&
                        seen_eps.insert(ep).second) {
                        arr.emplace_back(ep);
                        if (arr.size() >= 32) break;
                    }
                }
                for (const auto& ep : known_peers_) {
                    if (arr.size() >= 32) break;
                    std::string ep_host = extract_host_from_endpoint(ep);
                    if (!ep.empty() && ep != req_ep &&
                        is_routable_peer_host(ep_host, config_.network) &&
                        seen_eps.insert(ep).second) {
                        arr.emplace_back(ep);
                    }
                }
            }
            JsonObject resp;
            resp["peers"] = JsonValue(std::move(arr));
            send_to_peer(peer, P2PMessage{"ADDR", JsonValue(std::move(resp)).dump_canonical()});
            return true;
        }

        if (msg.command == "ADDR") {
            JsonValue v = JsonValue::parse(msg.payload);
            const auto& arr = v.as_object().at("peers").as_array();
            if (arr.size() > 64) {
                rejected_msgs_.fetch_add(1);
                penalize_peer(peer, 50, "Oversized ADDR payload");
                return peer->alive.load();
            }
            size_t attempted = 0;
            for (const auto& item : arr) {
                const std::string& ep = item.as_string();
                auto colon = ep.rfind(':');
                if (colon == std::string::npos || colon == 0 || colon + 1 >= ep.size()) continue;
                std::string host = ep.substr(0, colon);
                int port_num = 0;
                try {
                    port_num = std::stoi(ep.substr(colon + 1));
                } catch (...) {
                    continue;
                }
                if (port_num <= 0 || port_num > 65535) continue;
                uint16_t port = static_cast<uint16_t>(port_num);
                if (!is_routable_peer_host(host, config_.network)) {
                    continue;
                }
                if (port == bound_p2p_port_.load() && (host == "127.0.0.1" || host == "localhost" || host == config_.listen_addr)) {
                    continue;
                }
                record_known_peer(ep);
                if (attempted < 8) {
                    connect_peer_async(host, port);
                    ++attempted;
                }
            }
            return true;
        }

        rejected_msgs_.fetch_add(1);
        penalize_peer(peer, 25, "Unknown P2P command");
        return peer->alive.load();
    } catch (...) {
        rejected_msgs_.fetch_add(1);
        penalize_peer(peer, 50, "Malformed P2P message");
        return peer->alive.load();
    }
}

void QuickPayNode::ping_peers() {
    uint64_t local_h = 0;
    std::string local_tip;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        local_h = chain_.height();
        if (!chain_.empty()) local_tip = chain_.tip().header.block_hash;
    }
    std::vector<std::shared_ptr<PeerConn>> snapshot;
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        for (const auto& kv : peers_) {
            if (kv.second->alive.load()) snapshot.push_back(kv.second);
        }
    }
    auto now_us = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    for (const auto& p : snapshot) {
        p->last_ping_nonce = p->info.id * 1000003ULL + static_cast<uint64_t>(now_us & 0xFFFF);
        p->last_ping_sent_us = now_us;
        JsonObject ping_obj;
        ping_obj["nonce"] = JsonValue(p->last_ping_nonce);
        ping_obj["height"] = JsonValue(local_h);
        ping_obj["tip_hash"] = JsonValue(local_tip);
        send_to_peer(p, P2PMessage{"PING", JsonValue(std::move(ping_obj)).dump_canonical()});
    }
}

void QuickPayNode::broadcast_inv(const std::string& kind, const std::string& id, uint64_t exclude_peer_id) {
    if (!config_.enable_relay) return;
    JsonObject inv;
    inv["id"] = JsonValue(id);
    inv["type"] = JsonValue(kind);
    P2PMessage msg{"INV", JsonValue(std::move(inv)).dump_canonical()};

    std::vector<std::shared_ptr<PeerConn>> snapshot;
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        for (const auto& kv : peers_) {
            if (kv.first != exclude_peer_id && kv.second->alive.load()) {
                snapshot.push_back(kv.second);
            }
        }
    }
    for (const auto& p : snapshot) {
        send_to_peer(p, msg);
    }
}

Block QuickPayNode::create_genesis(const std::string& miner,
                                   const Decimal& coinbase_amount,
                                   uint64_t timestamp) {
    Block g;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        g = chain_.create_genesis(miner, coinbase_amount, diff_prefix_, timestamp);
        persist_block_unlocked(g);
    }
    broadcast_inv("block", g.header.block_hash);
    return g;
}

void QuickPayNode::broadcast_block(const std::string& wire_bytes, uint64_t exclude_peer_id) {
    if (!config_.enable_relay) return;
    P2PMessage msg{"BLOCK", wire_bytes};

    std::vector<std::shared_ptr<PeerConn>> snapshot;
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        for (const auto& kv : peers_) {
            if (kv.first != exclude_peer_id && kv.second->alive.load() && kv.second->info.handshake_ok) {
                snapshot.push_back(kv.second);
            }
        }
    }
    for (const auto& p : snapshot) {
        send_to_peer(p, msg);
    }
}

void QuickPayNode::request_blocks_from_peer(const std::shared_ptr<PeerConn>& peer, uint64_t from_height) {
    {
        std::lock_guard<std::mutex> lk(peer->sync_mu);
        peer->last_sync_activity = std::chrono::steady_clock::now();
    }
    JsonObject req;
    req["from_height"] = JsonValue(from_height);
    send_to_peer(peer, P2PMessage{"GETBLKS", JsonValue(std::move(req)).dump_canonical()});
}

void QuickPayNode::pump_peer_sync(const std::shared_ptr<PeerConn>& peer) {
    constexpr size_t MAX_PIPELINE = 128;
    std::vector<std::string> to_request;
    {
        std::lock_guard<std::mutex> lk(peer->sync_mu);
        while (!peer->sync_queue.empty() && peer->inflight_blocks.size() < MAX_PIPELINE) {
            std::string h = std::move(peer->sync_queue.front());
            peer->sync_queue.pop_front();
            if (peer->inflight_blocks.insert(h).second) {
                to_request.push_back(std::move(h));
            }
        }
        if (!to_request.empty()) {
            peer->last_sync_activity = std::chrono::steady_clock::now();
        }
    }
    for (const auto& h : to_request) {
        JsonObject req;
        req["id"] = JsonValue(h);
        req["type"] = JsonValue(std::string("block"));
        send_to_peer(peer, P2PMessage{"GETDATA", JsonValue(std::move(req)).dump_canonical()});
    }
}

MempoolResult QuickPayNode::submit_tx(const P2PTxQKH& tx) {
    return submit_tx_internal(tx, 0);
}

MempoolResult QuickPayNode::submit_tx_internal(const P2PTxQKH& tx, uint64_t source_peer_id) {
    MempoolResult res;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        if (!pq_leaf_db_healthy_) {
            res.accepted = false;
            res.reason = "WOTS+ exposure database unhealthy (fail-closed): " + pq_leaf_db_error_;
        } else if ((net_params_.version_tag == "00" || net_params_.version_tag == "03") && !tx.is_full_pq_signed() &&
            is_protocol_active(net_params_.version_tag, chain_.height(), 5)) {
            res.accepted = false;
            res.reason = "Legacy non-quantum transactions and QPQR1 payloads rejected on this network";
        } else {
            auto exposed_fn = [this](const std::string& addr, uint32_t leaf, const std::string& tid) {
                return is_exposed_pq_leaf_unlocked(addr, leaf, tid);
            };
            res = mempool_.add_tx(tx, chain_, exposed_fn);
            if (res.accepted && !record_exposed_tx_leaves_unlocked(tx, true)) {
                mempool_.remove_tx(res.tx_id);
                res.accepted = false;
                res.reason = "WOTS+ exposure persistence failed (fail-closed): " + pq_leaf_db_error_;
            }
        }
    }
    if (!res.accepted) {
        if (res.reason.find("Duplicate") == std::string::npos) {
            rejected_txs_.fetch_add(1);
            emit_log("MEMPOOL", "Rejected tx: " + res.reason);
        }
        return res;
    }
    emit_log("MEMPOOL", "Accepted txid=" + res.tx_id + " amount=" + tx.amount.to_string() +
                        " fee=" + tx.fee.to_string() + " nonce=" + std::to_string(tx.nonce));
    broadcast_inv("tx", res.tx_id, source_peer_id);
    return res;
}

ValidationResult QuickPayNode::submit_wire_block(const std::string& wire_bytes) {
    return submit_wire_block_internal(wire_bytes, 0, nullptr);
}

ValidationResult QuickPayNode::submit_wire_block_internal(const std::string& wire_bytes,
                                                            uint64_t source_peer_id,
                                                            std::string* out_block_hash) {
    ValidationResult res;
    std::string new_hash;
    size_t new_height = 0;
    size_t tx_cnt = 0;
    size_t mp_size = 0;
    std::string method_str;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        size_t prev_height = chain_.height();
        res = chain_.submit_wire_block(wire_bytes);
        if (!res.valid) {
            rejected_blocks_.fetch_add(1);
            emit_log("REJECT", "Block rejected (stage " + std::to_string(res.failed_stage) + "): " + res.reason);
            return res;
        }
        if (!res.is_orphan && !chain_.empty()) {
            const Block& tip_b = chain_.tip();
            new_hash = tip_b.header.block_hash;
            new_height = chain_.height();
            tx_cnt = tip_b.p2p_txs.size();
            method_str = tip_b.header.method;
            if (!res.disconnected_txs.empty()) {
                for (const auto& dtx : res.disconnected_txs) {
                    (void)record_exposed_tx_leaves_unlocked(dtx, false);
                }
                if (pq_leaf_db_healthy_) {
                    (void)save_exposed_pq_leaves_unlocked();
                }
                if (pq_leaf_db_healthy_) {
                    auto exposed_fn = [this](const std::string& addr, uint32_t leaf, const std::string& tid) {
                        return is_exposed_pq_leaf_unlocked(addr, leaf, tid);
                    };
                    mempool_.requeue_txs(res.disconnected_txs, chain_, exposed_fn);
                }
            }
            mempool_.on_block_connected(res.connected_txs, chain_);
            bool qpl_rotated = false;
            for (const auto& ctx : res.connected_txs) {
                if (ctx.is_qpl_upgrade()) {
                    if (exposed_pq_leaves_.erase(ctx.from) > 0) {
                        qpl_rotated = true;
                    }
                }
            }
            if (qpl_rotated && pq_leaf_db_healthy_) {
                (void)save_exposed_pq_leaves_unlocked();
            }
            mp_size = mempool_.size();
            persist_block_unlocked(tip_b, res.reorg_occurred || new_height > prev_height + 1);
        }
    }
    if (!new_hash.empty()) {
        if (out_block_hash) *out_block_hash = new_hash;
        if (res.reorg_occurred) {
            emit_log("REORG", "Chain reorganization complete; requeued=" +
                              std::to_string(res.disconnected_txs.size()) + " txs");
        }
        uint64_t sync_local = 0;
        uint64_t sync_peer = 0;
        bool syncing_now = is_syncing(&sync_local, &sync_peer);
        if (!syncing_now || (new_height % 100 == 0) || (new_height + 5 >= sync_peer)) {
            emit_log("CHAIN", "UpdateTip: new best=" + new_hash +
                              " height=" + std::to_string(new_height) +
                              " method=" + method_str +
                              " tx=" + std::to_string(tx_cnt) +
                              " mempool=" + std::to_string(mp_size));
        }
        if (source_peer_id == 0 && !res.reorg_occurred) {
            broadcast_block(wire_bytes, 0);
        } else {
            broadcast_inv("block", new_hash, source_peer_id);
        }
    }
    return res;
}

BlockTemplate QuickPayNode::get_block_template() const {
    std::lock_guard<std::mutex> lk(state_mu_);
    BlockTemplate tmpl;
    tmpl.version = net_params_.version_tag;
    tmpl.index = chain_.height();
    tmpl.prev_block_hash = chain_.empty() ? std::string(64, '0') : chain_.tip().header.block_hash;
    tmpl.difficulty_prefix = config_.difficulty_prefix.empty()
                                 ? chain_.expected_difficulty_prefix()
                                 : config_.difficulty_prefix;
    uint64_t now_sec = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    if (!chain_.empty()) {
        uint64_t min_ts = chain_.tip().header.timestamp;
        if (chain_.height() >= 11) {
            std::vector<uint64_t> recent_ts;
            recent_ts.reserve(11);
            for (uint64_t i = chain_.height() - 11; i < chain_.height(); ++i) {
                recent_ts.push_back(chain_.blocks()[i].header.timestamp);
            }
            std::sort(recent_ts.begin(), recent_ts.end());
            uint64_t mtp = recent_ts[recent_ts.size() / 2];
            if (min_ts <= mtp) {
                min_ts = mtp + 1;
            }
        }
        if (now_sec < min_ts) {
            now_sec = min_ts;
        }
    }
    tmpl.timestamp = now_sec;
    tmpl.coinbase_amount = chain_.expected_block_reward(tmpl.index);
    tmpl.max_block_weight = config_.max_block_weight;

    size_t tx_budget = (config_.max_block_weight > 512) ? (config_.max_block_weight - 512) : 0;
    tmpl.p2p_txs = mempool_.select_for_block(tx_budget, chain_);
    return tmpl;
}

Block QuickPayNode::mine_one_block(const std::string& miner) {
    BlockTemplate tmpl = get_block_template();
    std::string method = tmpl.p2p_txs.empty() ? "0" : "1";
    Block mined = Block::mine(
        tmpl.version,
        method,
        tmpl.index,
        tmpl.prev_block_hash,
        tmpl.timestamp,
        miner,
        tmpl.coinbase_amount,
        tmpl.difficulty_prefix,
        tmpl.p2p_txs,
        default_signature_scheme(),
        tmpl.max_block_weight);

    ValidationResult res = submit_wire_block(mined.serialize_wire());
    if (!res.valid) {
        throw std::runtime_error("Mined block rejected by local node: " + res.reason);
    }
    return mined;
}

bool QuickPayNode::is_syncing(uint64_t* out_local_h, uint64_t* out_peer_h) const {
    uint64_t local_h = 0;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        local_h = chain_.height();
    }
    uint64_t max_peer_h = 0;
    size_t ready_peers = 0;
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        for (const auto& kv : peers_) {
            if (kv.second->alive.load() && kv.second->info.handshake_ok) {
                ++ready_peers;
                if (kv.second->info.height > max_peer_h) {
                    max_peer_h = kv.second->info.height;
                }
            }
        }
    }
    if (out_local_h) *out_local_h = local_h;
    if (out_peer_h) *out_peer_h = max_peer_h;
    if (max_peer_h > local_h + 1) {
        return true;
    }
    if (!config_.seed_peers.empty() && ready_peers == 0 && running_.load()) {
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - started_at_).count();
        if (elapsed < 10) {
            return true;
        }
    }
    return false;
}

void QuickPayNode::reset_traffic_stats() {
    bytes_sent_.store(0);
    bytes_recv_.store(0);
}

NodeStatus QuickPayNode::get_status() const {
    NodeStatus st;
    st.network_name = net_params_.name;
    st.version_tag = net_params_.version_tag;
    st.difficulty_prefix = diff_prefix_;
    st.p2p_port = bound_p2p_port_.load();
    st.rpc_port = config_.rpc_port;
    st.rejected_blocks = rejected_blocks_.load();
    st.rejected_txs = rejected_txs_.load();
    st.rejected_msgs = rejected_msgs_.load();
    st.startup_time = static_cast<uint64_t>(startup_time_sec_);
    st.bytes_sent = bytes_sent_.load();
    st.bytes_recv = bytes_recv_.load();

    {
        std::lock_guard<std::mutex> lk(state_mu_);
        st.height = chain_.height();
        st.tip_hash = chain_.empty() ? std::string(64, '0') : chain_.tip().header.block_hash;
        st.last_block_time = chain_.empty() ? 0 : chain_.tip().header.timestamp;
        st.difficulty_prefix = config_.difficulty_prefix.empty()
                                   ? chain_.expected_difficulty_prefix()
                                   : config_.difficulty_prefix;
        st.mempool_size = mempool_.size();
        size_t mp_bytes = 0;
        for (const auto& id : mempool_.tx_ids()) {
            auto t = mempool_.get(id);
            if (t.has_value()) mp_bytes += t->weight();
        }
        st.mempool_bytes = mp_bytes;
        st.orphan_count = chain_.orphan_count();
    }
    {
        std::lock_guard<std::mutex> lk(peers_mu_);
        st.peer_count = peers_.size();
    }
    return st;
}

std::vector<PeerInfo> QuickPayNode::get_peers() const {
    std::lock_guard<std::mutex> lk(peers_mu_);
    std::vector<PeerInfo> out;
    out.reserve(peers_.size());
    for (const auto& kv : peers_) {
        out.push_back(kv.second->info);
    }
    return out;
}

Decimal QuickPayNode::balance_of(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.balance_of(qkh_addr);
}

Decimal QuickPayNode::pending_outgoing_of(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return mempool_.pending_spend_for_sender(qkh_addr);
}

Decimal QuickPayNode::available_balance_of(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    Decimal confirmed = chain_.balance_of(qkh_addr);
    Decimal pending_out = mempool_.pending_spend_for_sender(qkh_addr);
    return (confirmed > pending_out) ? (confirmed - pending_out) : Decimal();
}

Decimal QuickPayNode::immature_balance_of(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.immature_balance_of(qkh_addr);
}

uint64_t QuickPayNode::nonce_of(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return mempool_.next_nonce_for_sender(qkh_addr, chain_.nonce_of(qkh_addr));
}

std::vector<std::string> QuickPayNode::mempool_tx_ids() const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return mempool_.tx_ids();
}

std::optional<Block> QuickPayNode::get_block_by_hash(const std::string& hash) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.get_block_by_hash(hash);
}

std::optional<Block> QuickPayNode::get_block_by_height(uint64_t index) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.get_block_by_height(index);
}

int64_t QuickPayNode::block_confirmations(const std::string& hash) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.block_confirmations(hash);
}

int64_t QuickPayNode::tx_confirmations(const std::string& tx_id) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.tx_confirmations(tx_id);
}

std::optional<P2PTxQKH> QuickPayNode::get_tx(const std::string& tx_id,
                                              int64_t& out_confirmations,
                                              bool& out_in_mempool) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    auto mp = mempool_.get(tx_id);
    if (mp.has_value()) {
        out_confirmations = 0;
        out_in_mempool = true;
        return mp;
    }
    auto conf = chain_.get_confirmed_tx(tx_id);
    if (conf.has_value()) {
        out_confirmations = chain_.tx_confirmations(tx_id);
        out_in_mempool = false;
        return conf;
    }
    out_confirmations = -1;
    out_in_mempool = false;
    return std::nullopt;
}

std::optional<TxLookupInfo> QuickPayNode::get_tx_details(const std::string& tx_id) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    auto mp = mempool_.get(tx_id);
    if (mp.has_value()) {
        TxLookupInfo info;
        info.tx_id = mp->tx_id();
        info.tx = *mp;
        info.confirmations = 0;
        info.in_mempool = true;
        return info;
    }
    const auto& blks = chain_.blocks();
    for (size_t i = blks.size(); i > 0; --i) {
        const Block& b = blks[i - 1];
        for (const auto& tx : b.p2p_txs) {
            if (tx.tx_id() == tx_id) {
                TxLookupInfo info;
                info.tx_id = tx_id;
                info.tx = tx;
                info.confirmations = static_cast<int64_t>(blks.size() - b.header.index);
                info.in_mempool = false;
                info.block_height = static_cast<int64_t>(b.header.index);
                info.block_hash = b.header.block_hash;
                info.timestamp = b.header.timestamp;
                return info;
            }
        }
        if (b.coinbase_tx_id() == tx_id) {
            TxLookupInfo info;
            info.tx_id = tx_id;
            info.tx.from = "coinbase";
            info.tx.to = b.header.miner;
            info.tx.amount = b.header.coinbase_amount;
            info.tx.nonce = 0;
            info.tx.script = "coinbase";
            info.confirmations = static_cast<int64_t>(blks.size() - b.header.index);
            info.in_mempool = false;
            info.block_height = static_cast<int64_t>(b.header.index);
            info.block_hash = b.header.block_hash;
            info.timestamp = b.header.timestamp;
            return info;
        }
    }
    return std::nullopt;
}

std::vector<AddressTxRecord> QuickPayNode::get_address_txs(const std::string& qkh_addr, size_t limit) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    std::vector<AddressTxRecord> out;
    if (limit == 0) return out;

    for (const auto& id : mempool_.tx_ids()) {
        if (out.size() >= limit) return out;
        auto mp = mempool_.get(id);
        if (!mp.has_value()) continue;
        if (mp->from == qkh_addr || mp->to == qkh_addr) {
            std::string dir = (mp->from == qkh_addr && mp->to == qkh_addr)
                                  ? "self"
                                  : ((mp->from == qkh_addr) ? "send" : "receive");
            out.push_back({dir, id, mp->from, mp->to, mp->amount, mp->fee, mp->nonce, 0, -1, "", 0, true});
        }
    }

    const auto& blks = chain_.blocks();
    for (size_t i = blks.size(); i > 0 && out.size() < limit; --i) {
        const Block& b = blks[i - 1];
        int64_t confs = static_cast<int64_t>(blks.size() - b.header.index);
        for (const auto& tx : b.p2p_txs) {
            if (out.size() >= limit) break;
            if (tx.from == qkh_addr || tx.to == qkh_addr) {
                std::string dir = (tx.from == qkh_addr && tx.to == qkh_addr)
                                      ? "self"
                                      : ((tx.from == qkh_addr) ? "send" : "receive");
                out.push_back({dir, tx.tx_id(), tx.from, tx.to, tx.amount, tx.fee, tx.nonce,
                               confs, static_cast<int64_t>(b.header.index), b.header.block_hash,
                               b.header.timestamp, false});
            }
        }
        if (out.size() < limit && b.header.miner == qkh_addr) {
            out.push_back({"coinbase", b.coinbase_tx_id(), "coinbase", qkh_addr,
                           b.header.coinbase_amount, Decimal(), 0,
                           confs, static_cast<int64_t>(b.header.index), b.header.block_hash,
                           b.header.timestamp, false});
        }
    }
    return out;
}

std::vector<uint32_t> QuickPayNode::used_pq_leaves_for_address(const std::string& qkh_addr) const {
    std::set<uint32_t> leaves;
    std::lock_guard<std::mutex> lk(state_mu_);
    for (uint32_t l : chain_.pq_leaves_used_on_chain(qkh_addr)) {
        leaves.insert(l);
    }
    for (uint32_t l : mempool_.pending_pq_leaves_for_address(qkh_addr)) {
        leaves.insert(l);
    }
    auto eit = exposed_pq_leaves_.find(qkh_addr);
    if (eit != exposed_pq_leaves_.end()) {
        for (const auto& lkv : eit->second) {
            leaves.insert(lkv.first);
        }
    }
    return std::vector<uint32_t>(leaves.begin(), leaves.end());
}

uint64_t QuickPayNode::pq_epoch_of(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.pq_epoch(qkh_addr);
}

std::string QuickPayNode::active_pq_pubkey_of(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.active_pq_pubkey(qkh_addr);
}

std::string QuickPayNode::address_for_active_pq_pubkey(const std::string& pubkey_hex) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.address_for_active_pq_pubkey(pubkey_hex);
}

std::string QuickPayNode::find_available_qpl_ref_txid(const std::string& qkh_addr) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return chain_.find_available_qpl_ref_txid(qkh_addr);
}

bool QuickPayNode::is_pq_leaf_db_healthy() const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return pq_leaf_db_healthy_;
}

std::string QuickPayNode::pq_leaf_db_error() const {
    std::lock_guard<std::mutex> lk(state_mu_);
    return pq_leaf_db_error_;
}

void QuickPayNode::set_v7_activation_height(uint64_t height) {
    std::lock_guard<std::mutex> lk(state_mu_);
    chain_.set_v7_activation_height(height);
}

void QuickPayNode::set_qpl_activation_height(uint64_t height) {
    std::lock_guard<std::mutex> lk(state_mu_);
    chain_.set_qpl_activation_height(height);
}

std::pair<Decimal, Decimal> QuickPayNode::estimate_fee(int target_blocks, size_t tx_weight) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    int64_t rate = mempool_.estimate_fee_per_weight(target_blocks, chain_);
    Decimal fee_per_w = Decimal::from_raw(rate);
    Decimal total_fee = Decimal::from_raw(rate * static_cast<int64_t>(tx_weight));
    return {fee_per_w, total_fee};
}

}
