#include "quickpay/rpc/rpc_server.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <stdexcept>

namespace quickpay {

namespace {

JsonValue make_rpc_ok(const JsonValue& id, const JsonValue& result) {
    JsonObject obj;
    obj["error"] = JsonValue(nullptr);
    obj["id"] = id;
    obj["jsonrpc"] = JsonValue("2.0");
    obj["result"] = result;
    return JsonValue(std::move(obj));
}

JsonValue make_rpc_err(const JsonValue& id, int code, const std::string& message) {
    JsonObject err;
    err["code"] = JsonValue(code);
    err["message"] = JsonValue(message);

    JsonObject obj;
    obj["error"] = JsonValue(std::move(err));
    obj["id"] = id;
    obj["jsonrpc"] = JsonValue("2.0");
    obj["result"] = JsonValue(nullptr);
    return JsonValue(std::move(obj));
}

bool constant_time_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool read_http_message(TcpStream& stream, std::string& out_headers_lower, std::string& out_headers_raw, std::string& out_body) {
    std::string buf;
    buf.reserve(4096);
    size_t header_end = std::string::npos;

    while (true) {
        std::string chunk;
        if (!stream.recv_some(4096, chunk)) return false;
        buf += chunk;
        header_end = buf.find("\r\n\r\n");
        if (header_end != std::string::npos) break;
        if (buf.size() > 65536) return false;
    }

    out_headers_raw = buf.substr(0, header_end);
    out_headers_lower = out_headers_raw;
    std::transform(out_headers_lower.begin(), out_headers_lower.end(), out_headers_lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    size_t content_len = 0;
    size_t cl_pos = out_headers_lower.find("\r\ncontent-length:");
    if (cl_pos != std::string::npos) {
        size_t val_start = cl_pos + 17;
        size_t line_end = out_headers_lower.find("\r\n", val_start);
        std::string val_str = out_headers_lower.substr(val_start, line_end - val_start);
        size_t first = val_str.find_first_not_of(" \t");
        if (first == std::string::npos) return false;
        size_t last = val_str.find_last_not_of(" \t");
        val_str = val_str.substr(first, last - first + 1);
        if (val_str.empty()) return false;
        for (char c : val_str) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        }
        try {
            content_len = std::stoull(val_str);
        } catch (...) {
            return false;
        }
    }

    if (content_len > 1024 * 1024) return false;

    std::string body = buf.substr(header_end + 4);
    while (body.size() < content_len) {
        std::string chunk;
        if (!stream.recv_some(4096, chunk)) return false;
        body += chunk;
    }
    if (body.size() > content_len) {
        body.resize(content_len);
    }
    out_body = std::move(body);
    return true;
}

bool check_bearer_auth(const std::string& headers_raw, const std::string& headers_lower, const std::string& expected_token) {
    if (expected_token.empty()) return true;
    size_t pos = headers_lower.find("\r\nauthorization:");
    if (pos == std::string::npos) return false;
    size_t val_start = pos + 16;
    size_t line_end = headers_raw.find("\r\n", val_start);
    std::string val = headers_raw.substr(val_start, line_end - val_start);
    size_t first = val.find_first_not_of(" \t");
    if (first == std::string::npos) return false;
    size_t last = val.find_last_not_of(" \t");
    val = val.substr(first, last - first + 1);
    const std::string prefix = "Bearer ";
    if (val.size() <= prefix.size() || val.compare(0, prefix.size(), prefix) != 0) return false;
    return constant_time_eq(val.substr(prefix.size()), expected_token);
}

std::string build_http_response(int status_code, const std::string& json_body) {
    const char* reason = "OK";
    if (status_code == 400) reason = "Bad Request";
    else if (status_code == 401) reason = "Unauthorized";
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status_code << " " << reason << "\r\n"
        << "Content-Type: application/json\r\n"
        << "X-Content-Type-Options: nosniff\r\n"
        << "Cache-Control: no-store\r\n"
        << "Content-Length: " << json_body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << json_body;
    return oss.str();
}

}

RpcServer::RpcServer(QuickPayNode& node, std::string bind_addr, uint16_t port, std::string auth_token, bool mining_only)
    : node_(node), bind_addr_(std::move(bind_addr)), requested_port_(port), auth_token_(std::move(auth_token)), mining_only_(mining_only) {}

RpcServer::~RpcServer() {
    stop();
}

void RpcServer::start() {
    if (!mining_only_ && auth_token_.empty() &&
        bind_addr_ != "127.0.0.1" && bind_addr_ != "::1" && bind_addr_ != "localhost") {
        throw std::runtime_error("Refusing to bind non-loopback RPC without --rpc-token");
    }
    if (running_.exchange(true)) return;
    listener_.bind_and_listen(bind_addr_, requested_port_);
    bound_port_.store(listener_.bound_port());
    accept_thread_ = std::thread(&RpcServer::accept_loop, this);
}

void RpcServer::reap_finished_workers_unlocked() {
    auto it = workers_.begin();
    while (it != workers_.end()) {
        if ((*it)->done.load()) {
            if ((*it)->thread.joinable()) {
                (*it)->thread.join();
            }
            it = workers_.erase(it);
        } else {
            ++it;
        }
    }
}

void RpcServer::stop() {
    if (!running_.exchange(false)) return;
    listener_.close();
    if (accept_thread_.joinable()) accept_thread_.join();

    std::vector<std::shared_ptr<Worker>> to_join;
    {
        std::lock_guard<std::mutex> lk(workers_mu_);
        to_join.swap(workers_);
    }
    for (auto& w : to_join) {
        TcpStream::abort_shared_handle(w->abort_handle);
    }
    for (auto& w : to_join) {
        if (w->thread.joinable()) {
            w->thread.join();
        }
    }
}

void RpcServer::accept_loop() {
    while (running_.load()) {
        TcpStream client = listener_.accept_one(150);
        if (!client.is_open()) continue;
        if (active_clients_.load() >= 32) {
            client.close();
            continue;
        }
        client.set_timeout_ms(3000);
        auto worker = std::make_shared<Worker>();
        worker->abort_handle = client.share_abort_handle();
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            reap_finished_workers_unlocked();
            if (!running_.load()) {
                client.close();
                continue;
            }
            active_clients_.fetch_add(1);
            worker->thread = std::thread([this, worker, c = std::move(client)]() mutable {
                struct Guard {
                    RpcServer& srv;
                    std::shared_ptr<Worker> w;
                    ~Guard() {
                        srv.active_clients_.fetch_sub(1);
                        w->done.store(true);
                    }
                } guard{*this, worker};
                if (running_.load()) {
                    handle_http_client(std::move(c));
                } else {
                    c.close();
                }
            });
            workers_.push_back(worker);
        }
    }
}

void RpcServer::handle_http_client(TcpStream client) {
    std::string headers_lower;
    std::string headers_raw;
    std::string body;
    if (!read_http_message(client, headers_lower, headers_raw, body)) {
        client.close();
        return;
    }
    if (!check_bearer_auth(headers_raw, headers_lower, auth_token_)) {
        JsonValue err = make_rpc_err(JsonValue(nullptr), -32001, "Unauthorized");
        client.send_all(build_http_response(401, err.dump_canonical()));
        client.close();
        return;
    }
    try {
        JsonValue req = JsonValue::parse(body);
        JsonValue resp = handle_request(req);
        client.send_all(build_http_response(200, resp.dump_canonical()));
    } catch (const std::exception& e) {
        JsonValue err = make_rpc_err(JsonValue(nullptr), -32700, e.what());
        client.send_all(build_http_response(400, err.dump_canonical()));
    }
    client.close();
}

JsonValue RpcServer::handle_request(const JsonValue& req) {
    if (!req.is_object()) {
        return make_rpc_err(JsonValue(nullptr), -32600, "Invalid Request");
    }
    const auto& obj = req.as_object();
    JsonValue id = obj.count("id") ? obj.at("id") : JsonValue(nullptr);
    if (!obj.count("method") || !obj.at("method").is_string()) {
        return make_rpc_err(id, -32600, "Missing method");
    }
    const std::string& method = obj.at("method").as_string();
    if (mining_only_) {
        bool allowed = (method == "getblockchaininfo" ||
                        method == "getblocktemplate" ||
                        method == "submitblock" ||
                        method == "pool_get_work" ||
                        method == "pool_submit_share");
        if (!allowed) {
            return make_rpc_err(id, -32601, "Method not permitted on public mining port");
        }
    }
    JsonObject params;
    if (obj.count("params") && obj.at("params").is_object()) {
        params = obj.at("params").as_object();
    }

    if (method == "getblock") {
        std::optional<Block> b;
        if (params.count("hash") && params.at("hash").is_string()) {
            b = node_.get_block_by_hash(params.at("hash").as_string());
        } else if (params.count("height") && params.at("height").is_int() && params.at("height").as_int() >= 0) {
            b = node_.get_block_by_height(static_cast<uint64_t>(params.at("height").as_int()));
        } else {
            return make_rpc_err(id, -32602, "Provide 'hash' or non-negative 'height'");
        }
        if (!b.has_value()) {
            return make_rpc_err(id, -5, "Block not found");
        }
        JsonArray txs;
        for (const auto& tx : b->p2p_txs) {
            if (tx.is_qr_mutual()) {
                txs.emplace_back(tx.to_rpc_json_object());
            } else {
                JsonObject tx_obj = tx.to_json_object();
                tx_obj["tx_id"] = JsonValue(tx.tx_id());
                txs.emplace_back(std::move(tx_obj));
            }
        }
        JsonObject res;
        res["block_hash"] = JsonValue(b->header.block_hash);
        res["coinbase_amount"] = JsonValue(b->header.coinbase_amount.to_string());
        res["coinbase_tx_id"] = JsonValue(b->coinbase_tx_id());
        res["confirmations"] = JsonValue(node_.block_confirmations(b->header.block_hash));
        res["difficulty_prefix"] = JsonValue(b->header.difficulty_prefix);
        res["index"] = JsonValue(b->header.index);
        res["merkle_root"] = JsonValue(b->header.merkle_root);
        res["method"] = JsonValue(b->header.method);
        res["miner"] = JsonValue(b->header.miner);
        res["nonce"] = JsonValue(b->header.nonce);
        res["p2p_tx_count"] = JsonValue(b->header.p2p_tx_count);
        res["p2p_tx_list_hash"] = JsonValue(b->header.p2p_tx_list_hash);
        res["prev_block_hash"] = JsonValue(b->header.prev_block_hash);
        res["timestamp"] = JsonValue(b->header.timestamp);
        res["txs"] = JsonValue(std::move(txs));
        res["version"] = JsonValue(b->header.version);
        res["weight"] = JsonValue(static_cast<uint64_t>(b->compute_weight()));
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "getblockchaininfo") {
        NodeStatus st = node_.get_status();
        JsonObject res;
        res["bytes_recv"] = JsonValue(st.bytes_recv);
        res["bytes_sent"] = JsonValue(st.bytes_sent);
        res["difficulty_prefix"] = JsonValue(st.difficulty_prefix);
        res["height"] = JsonValue(static_cast<uint64_t>(st.height));
        res["last_block_time"] = JsonValue(st.last_block_time);
        res["mempool_bytes"] = JsonValue(static_cast<uint64_t>(st.mempool_bytes));
        res["mempool_size"] = JsonValue(static_cast<uint64_t>(st.mempool_size));
        res["network"] = JsonValue(st.network_name);
        res["orphan_count"] = JsonValue(static_cast<uint64_t>(st.orphan_count));
        res["p2p_port"] = JsonValue(static_cast<uint64_t>(st.p2p_port));
        res["peer_count"] = JsonValue(static_cast<uint64_t>(st.peer_count));
        res["rejected_blocks"] = JsonValue(st.rejected_blocks);
        res["rejected_msgs"] = JsonValue(st.rejected_msgs);
        res["rejected_txs"] = JsonValue(st.rejected_txs);
        res["startup_time"] = JsonValue(st.startup_time);
        res["syncing"] = JsonValue(node_.is_syncing());
        res["tip_hash"] = JsonValue(st.tip_hash);
        const uint64_t tip_h = st.height > 0 ? (st.height - 1) : 0;
        ProtocolUpgrade proto = active_protocol_at(st.version_tag, tip_h);
        res["protocol_version"] = JsonValue(static_cast<uint64_t>(proto.version));
        res["protocol_name"] = JsonValue(std::string(proto.name));
        res["qpl_active"] = JsonValue(is_protocol_active(st.version_tag, tip_h, 8));
        if (st.version_tag == "03") {
            res["qpl_activation_height"] = JsonValue(static_cast<uint64_t>(0));
        }
        res["qpl_cost_qp"] = JsonValue(std::string("256.00000000"));
        res["version_tag"] = JsonValue(st.version_tag);
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "getblocktemplate") {
        uint64_t local_h = 0;
        uint64_t peer_h = 0;
        if (node_.is_syncing(&local_h, &peer_h)) {
            return make_rpc_err(id, -10,
                                "Node is in Initial Block Download (local=" + std::to_string(local_h) +
                                ", network=" + std::to_string(peer_h) + ")");
        }
        BlockTemplate tmpl = node_.get_block_template();
        JsonArray txs_arr;
        for (const auto& tx : tmpl.p2p_txs) {
            txs_arr.emplace_back(tx.to_rpc_json_object());
        }
        JsonObject res;
        res["coinbase_amount"] = JsonValue(tmpl.coinbase_amount.to_string());
        res["difficulty_prefix"] = JsonValue(tmpl.difficulty_prefix);
        res["index"] = JsonValue(tmpl.index);
        res["max_block_weight"] = JsonValue(static_cast<uint64_t>(tmpl.max_block_weight));
        res["p2p_txs"] = JsonValue(std::move(txs_arr));
        res["prev_block_hash"] = JsonValue(tmpl.prev_block_hash);
        res["timestamp"] = JsonValue(tmpl.timestamp);
        res["version"] = JsonValue(tmpl.version);
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "submitblock") {
        if (!params.count("wire_hex") || !params.at("wire_hex").is_string()) {
            return make_rpc_err(id, -32602, "Missing 'wire_hex' parameter");
        }
        std::string wire;
        try {
            std::vector<uint8_t> raw = hex_to_bytes(params.at("wire_hex").as_string());
            wire.assign(raw.begin(), raw.end());
        } catch (const std::exception& e) {
            return make_rpc_err(id, -32602, std::string("Invalid 'wire_hex': ") + e.what());
        }
        ValidationResult vr = node_.submit_wire_block(wire);
        if (!vr.valid) {
            return make_rpc_err(id, -25, "Block rejected (stage " + std::to_string(vr.failed_stage) + "): " + vr.reason);
        }
        JsonObject res;
        res["accepted"] = JsonValue(true);
        res["is_orphan"] = JsonValue(vr.is_orphan);
        res["reorg_occurred"] = JsonValue(vr.reorg_occurred);
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "sendrawtransaction") {
        if (!params.count("tx")) {
            return make_rpc_err(id, -32602, "Missing 'tx' parameter");
        }
        P2PTxQKH tx = params.at("tx").is_string()
                          ? P2PTxQKH::from_json(JsonValue::parse(params.at("tx").as_string()))
                          : P2PTxQKH::from_json(params.at("tx"));
        MempoolResult mr = node_.submit_tx(tx);
        if (!mr.accepted) {
            return make_rpc_err(id, -26, mr.reason);
        }
        JsonObject res;
        res["accepted"] = JsonValue(true);
        res["tx_id"] = JsonValue(mr.tx_id);
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "getbalance") {
        std::string addr;
        std::string pubkey_out;
        if (params.count("address") && params.at("address").is_string()) {
            addr = params.at("address").as_string();
        } else if (params.count("pubkey") && params.at("pubkey").is_string()) {
            std::string pub_hex = params.at("pubkey").as_string();
            for (char& c : pub_hex) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            std::vector<uint8_t> pub_bytes;
            try {
                pub_bytes = hex_to_bytes(pub_hex);
            } catch (...) {
                return make_rpc_err(id, -32602, "Invalid 'pubkey' hex");
            }
            if (pub_bytes.size() != 32 && pub_bytes.size() != 33 && pub_bytes.size() != 65) {
                return make_rpc_err(id, -32602, "Invalid 'pubkey' length (expected compressed 33-byte or 32-byte key)");
            }
            addr = node_.address_for_active_pq_pubkey(pub_hex);
            if (addr.empty()) {
                addr = derive_qkh_address(pub_bytes, node_.network_params().address_prefix_byte);
            }
            pubkey_out = std::move(pub_hex);
        } else {
            return make_rpc_err(id, -32602, "Missing 'address' or 'pubkey' parameter");
        }
        JsonObject res;
        res["address"] = JsonValue(addr);
        if (!pubkey_out.empty()) res["pubkey"] = JsonValue(pubkey_out);
        const Decimal confirmed = node_.balance_of(addr);
        const Decimal pending_out = node_.pending_outgoing_of(addr);
        const Decimal available = (confirmed > pending_out) ? (confirmed - pending_out) : Decimal();
        res["balance"] = JsonValue(available.to_string());
        res["confirmed_balance"] = JsonValue(confirmed.to_string());
        res["pending_outgoing"] = JsonValue(pending_out.to_string());
        res["immature_balance"] = JsonValue(node_.immature_balance_of(addr).to_string());
        res["nonce"] = JsonValue(node_.nonce_of(addr));
        res["pending_nonce"] = JsonValue(node_.nonce_of(addr));
        res["pq_epoch"] = JsonValue(node_.pq_epoch_of(addr));
        std::string active_pk = node_.active_pq_pubkey_of(addr);
        if (!active_pk.empty()) res["active_pq_pubkey"] = JsonValue(active_pk);
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "gettx" || method == "gettransaction") {
        if (!params.count("tx_id") || !params.at("tx_id").is_string()) {
            return make_rpc_err(id, -32602, "Missing 'tx_id' parameter");
        }
        auto info = node_.get_tx_details(params.at("tx_id").as_string());
        if (!info.has_value()) {
            return make_rpc_err(id, -5, "Transaction not found");
        }
        JsonObject res;
        res["amount"] = JsonValue(info->tx.amount.to_string());
        res["block_hash"] = JsonValue(info->block_hash);
        res["block_height"] = JsonValue(info->block_height);
        res["confirmations"] = JsonValue(info->confirmations);
        res["fee"] = JsonValue(info->tx.fee.to_string());
        res["from"] = JsonValue(info->tx.from);
        res["in_mempool"] = JsonValue(info->in_mempool);
        res["nonce"] = JsonValue(info->tx.nonce);
        if (info->tx.is_qr_mutual()) {
            res["payload"] = JsonValue(info->tx.to_qr_payload());
            res["sig"] = JsonValue(info->tx.sig);
        }
        res["script"] = JsonValue(info->tx.script);
        if (info->tx.is_qpl_upgrade() && !info->in_mempool && info->block_height >= 0) {
            if (auto blk = node_.get_block_by_height(static_cast<uint64_t>(info->block_height))) {
                res["credited_to"] = JsonValue(blk->header.miner);
            }
        }
        res["timestamp"] = JsonValue(info->timestamp);
        res["to"] = JsonValue(info->tx.to);
        res["tx"] = JsonValue(info->tx.to_rpc_json_object());
        res["tx_id"] = JsonValue(info->tx_id);
        res["weight"] = JsonValue(static_cast<uint64_t>(info->tx.weight()));
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "getaddresstxs" || method == "searchaddressbypubkey" || method == "getaddressbypubkey") {
        std::string addr;
        std::string pubkey_out;
        if (method == "getaddresstxs" && params.count("address") && params.at("address").is_string()) {
            addr = params.at("address").as_string();
        } else if (params.count("pubkey") && params.at("pubkey").is_string()) {
            std::string pub_hex = params.at("pubkey").as_string();
            for (char& c : pub_hex) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            std::vector<uint8_t> pub_bytes;
            try {
                pub_bytes = hex_to_bytes(pub_hex);
            } catch (...) {
                return make_rpc_err(id, -32602, "Invalid 'pubkey' hex");
            }
            if (pub_bytes.size() != 32 && pub_bytes.size() != 33 && pub_bytes.size() != 65) {
                return make_rpc_err(id, -32602, "Invalid 'pubkey' length (expected compressed 33-byte or 32-byte key)");
            }
            addr = node_.address_for_active_pq_pubkey(pub_hex);
            if (addr.empty()) {
                addr = derive_qkh_address(pub_bytes, node_.network_params().address_prefix_byte);
            }
            pubkey_out = std::move(pub_hex);
        } else {
            return make_rpc_err(id, -32602, method == "getaddresstxs" ? "Missing 'address' or 'pubkey' parameter" : "Missing 'pubkey' parameter");
        }
        size_t limit = 100;
        if (params.count("limit") && params.at("limit").is_int() && params.at("limit").as_int() > 0) {
            limit = std::min<size_t>(500, static_cast<size_t>(params.at("limit").as_int()));
        }
        auto records = node_.get_address_txs(addr, limit);
        JsonArray arr;
        for (const auto& rec : records) {
            JsonObject ro;
            ro["amount"] = JsonValue(rec.amount.to_string());
            ro["block_hash"] = JsonValue(rec.block_hash);
            ro["block_height"] = JsonValue(rec.block_height);
            ro["confirmations"] = JsonValue(rec.confirmations);
            ro["direction"] = JsonValue(rec.direction);
            ro["fee"] = JsonValue(rec.fee.to_string());
            ro["from"] = JsonValue(rec.from);
            ro["in_mempool"] = JsonValue(rec.in_mempool);
            ro["nonce"] = JsonValue(rec.nonce);
            ro["timestamp"] = JsonValue(rec.timestamp);
            ro["to"] = JsonValue(rec.to);
            ro["tx_id"] = JsonValue(rec.tx_id);
            arr.emplace_back(std::move(ro));
        }
        JsonObject res;
        res["address"] = JsonValue(addr);
        if (!pubkey_out.empty()) res["pubkey"] = JsonValue(pubkey_out);
        const Decimal confirmed = node_.balance_of(addr);
        const Decimal pending_out = node_.pending_outgoing_of(addr);
        const Decimal available = (confirmed > pending_out) ? (confirmed - pending_out) : Decimal();
        res["balance"] = JsonValue(available.to_string());
        res["confirmed_balance"] = JsonValue(confirmed.to_string());
        res["pending_outgoing"] = JsonValue(pending_out.to_string());
        res["immature_balance"] = JsonValue(node_.immature_balance_of(addr).to_string());
        res["nonce"] = JsonValue(node_.nonce_of(addr));
        res["pending_nonce"] = JsonValue(node_.nonce_of(addr));
        res["pq_epoch"] = JsonValue(node_.pq_epoch_of(addr));
        std::string active_pk = node_.active_pq_pubkey_of(addr);
        if (!active_pk.empty()) res["active_pq_pubkey"] = JsonValue(active_pk);
        std::string qpl_ref = node_.find_available_qpl_ref_txid(addr);
        if (!qpl_ref.empty()) res["qpl_ref_txid"] = JsonValue(qpl_ref);
        JsonArray used_leaves_arr;
        for (uint32_t l : node_.used_pq_leaves_for_address(addr)) {
            used_leaves_arr.emplace_back(static_cast<uint64_t>(l));
        }
        res["used_pq_leaves"] = JsonValue(std::move(used_leaves_arr));
        res["pq_leaf_db_healthy"] = JsonValue(node_.is_pq_leaf_db_healthy());
        if (!node_.is_pq_leaf_db_healthy()) {
            res["pq_leaf_db_error"] = JsonValue(node_.pq_leaf_db_error());
        }
        res["transactions"] = JsonValue(std::move(arr));
        res["tx_count"] = JsonValue(static_cast<uint64_t>(records.size()));
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "getnetworkinfo") {
        NodeStatus st = node_.get_status();
        const auto& np = node_.network_params();
        JsonObject res;
        res["asert_half_life_sec"] = JsonValue(np.asert_half_life_sec);
        res["client_version"] = JsonValue(std::string("QuickPay Core v1.1.0"));
        res["data_dir"] = JsonValue(node_.config().data_dir);
        res["db_cache_mb"] = JsonValue(static_cast<uint64_t>(node_.config().db_cache_mb));
        res["listen_addr"] = JsonValue(node_.config().listen_addr);
        res["max_block_weight"] = JsonValue(static_cast<uint64_t>(node_.config().max_block_weight));
        res["min_fee_per_weight"] = JsonValue(np.min_fee_per_weight);
        res["network"] = JsonValue(st.network_name);
        res["p2p_port"] = JsonValue(static_cast<uint64_t>(st.p2p_port));
        res["peer_count"] = JsonValue(static_cast<uint64_t>(st.peer_count));
        res["prune_keep_blocks"] = JsonValue(static_cast<uint64_t>(node_.config().prune_keep_blocks));
        res["rpc_port"] = JsonValue(static_cast<uint64_t>(st.rpc_port));
        res["syncing"] = JsonValue(node_.is_syncing());
        res["target_block_time_sec"] = JsonValue(target_block_time_at(np, st.height));
        res["user_agent"] = JsonValue(std::string("/QuickPay:1.1.0/"));
        res["version_tag"] = JsonValue(st.version_tag);
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "estimatefee") {
        int blocks = 1;
        size_t weight = 320;
        if (params.count("blocks") && params.at("blocks").is_int()) {
            blocks = static_cast<int>(params.at("blocks").as_int());
        }
        if (params.count("weight") && params.at("weight").is_int() && params.at("weight").as_int() > 0) {
            weight = static_cast<size_t>(params.at("weight").as_int());
        }
        int clamped = std::clamp(blocks, 1, 10);
        auto [fee_per_w, est_fee] = node_.estimate_fee(clamped, weight);
        JsonObject res;
        res["blocks"] = JsonValue(clamped);
        res["estimated_fee"] = JsonValue(est_fee.to_string());
        res["fee_per_weight"] = JsonValue(fee_per_w.to_string());
        res["weight"] = JsonValue(static_cast<uint64_t>(weight));
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "getmempoolinfo") {
        auto ids = node_.mempool_tx_ids();
        JsonArray arr;
        for (const auto& s : ids) arr.emplace_back(s);
        JsonObject res;
        res["size"] = JsonValue(static_cast<uint64_t>(ids.size()));
        res["tx_ids"] = JsonValue(std::move(arr));
        return make_rpc_ok(id, JsonValue(std::move(res)));
    }

    if (method == "getpeerinfo") {
        auto peers = node_.get_peers();
        JsonArray arr;
        for (const auto& p : peers) {
            JsonObject po;
            po["endpoint"] = JsonValue(p.endpoint);
            po["handshake_ok"] = JsonValue(p.handshake_ok);
            po["height"] = JsonValue(p.height);
            po["id"] = JsonValue(p.id);
            po["inbound"] = JsonValue(p.inbound);
            po["listen_port"] = JsonValue(static_cast<uint64_t>(p.listen_port));
            po["misbehavior_score"] = JsonValue(p.misbehavior_score);
            po["ping_ms"] = JsonValue(p.ping_ms);
            arr.emplace_back(std::move(po));
        }
        return make_rpc_ok(id, JsonValue(std::move(arr)));
    }

    return make_rpc_err(id, -32601, "Method not found: " + method);
}

JsonValue RpcClient::call(const std::string& host,
                          uint16_t port,
                          const std::string& method,
                          const JsonObject& params,
                          const std::string& auth_token) {
    JsonObject req;
    req["id"] = JsonValue(1);
    req["jsonrpc"] = JsonValue("2.0");
    req["method"] = JsonValue(method);
    req["params"] = JsonValue(params);
    std::string body = JsonValue(std::move(req)).dump_canonical();

    std::ostringstream http;
    http << "POST / HTTP/1.1\r\n"
         << "Host: " << host << ":" << port << "\r\n"
         << "Content-Type: application/json\r\n";
    if (!auth_token.empty()) {
        http << "Authorization: Bearer " << auth_token << "\r\n";
    }
    http << "Content-Length: " << body.size() << "\r\n"
         << "Connection: close\r\n\r\n"
         << body;

    TcpStream stream = TcpStream::connect(host, port, 15000);
    stream.set_timeout_ms(15000);
    if (!stream.send_all(http.str())) {
        throw std::runtime_error("Failed to send RPC request");
    }
    std::string h_low;
    std::string h_raw;
    std::string resp_body;
    if (!read_http_message(stream, h_low, h_raw, resp_body)) {
        throw std::runtime_error("Failed to read RPC response");
    }
    return JsonValue::parse(resp_body);
}

}
