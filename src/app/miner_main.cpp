#include "quickpay/chain/block.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/miner/miner_engine.hpp"
#include "quickpay/rpc/rpc_server.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace quickpay;

static std::atomic<bool> g_miner_stop{false};
static void on_miner_signal(int) {
    g_miner_stop.store(true);
}

static std::string now_hms() {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_val{};
#ifdef _WIN32
    localtime_s(&tm_val, &tt);
#else
    localtime_r(&tt, &tm_val);
#endif
    char buf[16];
    std::strftime(buf, sizeof(buf), "%H:%M:%S", &tm_val);
    return std::string(buf);
}

static int run_benchmark(IMinerBackend& backend, uint64_t batch_size, int rounds) {
    std::string prefix = "{\"coinbase_amount\":\"100.00000000\",\"difficulty_prefix\":\"00000000\",\"index\":\"1\",\"merkle_root\":\"" +
                         std::string(64, 'a') + "\",\"method\":\"0\",\"miner\":\"Qh5n5PkqdAP6Z5FN9ynPT1huEYfyyw3X2wV\",\"nonce\":\"";
    std::string suffix = "\",\"prev_block_hash\":\"" + std::string(64, 'b') + "\",\"timestamp\":\"1764835200\",\"version\":\"00\"}";

    std::cout << "Benchmarking " << backend.name() << " [" << backend.device_info()
              << "] batch=" << batch_size << " rounds=" << rounds << "\n";

    uint64_t total_hashes = 0;
    auto t0 = std::chrono::steady_clock::now();
    for (int r = 0; r < rounds; ++r) {
        MineAttemptResult res = backend.mine_batch(
            prefix, suffix, "0000000000000000", static_cast<uint64_t>(r) * batch_size, batch_size);
        total_hashes += res.hashes_computed;
    }
    double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    double hs = (sec > 0.0) ? (static_cast<double>(total_hashes) / sec) : 0.0;
    std::cout << "  Total Hashes : " << total_hashes << "\n"
              << "  Elapsed      : " << sec << " s\n"
              << "  Hashrate     : " << format_hashrate(hs) << "\n";
    return 0;
}

int main(int argc, char* argv[]) {
    std::string rpc_host = "127.0.0.1";
    NetworkParams net = get_network_params(NetworkType::Regtest);
    uint16_t rpc_port = net.default_rpc_port;
    std::string rpc_token;
    std::string miner_qkh;
    int blocks_to_mine = 0;
    bool force_gpu = false;
    bool force_cpu = false;
    bool benchmark = false;
    uint64_t batch_size = 1ULL << 20;
    size_t cpu_threads = 1;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--network" && i + 1 < argc) {
            net = parse_network_name(argv[++i]);
            rpc_port = net.default_rpc_port;
        } else if (arg == "--rpc-host" && i + 1 < argc) rpc_host = argv[++i];
        else if (arg == "--rpc-port" && i + 1 < argc) rpc_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        else if (arg == "--rpc-token" && i + 1 < argc) rpc_token = argv[++i];
        else if (arg == "--miner" && i + 1 < argc) miner_qkh = argv[++i];
        else if (arg == "--blocks" && i + 1 < argc) blocks_to_mine = std::stoi(argv[++i]);
        else if (arg == "--batch" && i + 1 < argc) batch_size = std::stoull(argv[++i]);
        else if (arg == "--threads" && i + 1 < argc) cpu_threads = static_cast<size_t>(std::stoul(argv[++i]));
        else if (arg == "--gpu") force_gpu = true;
        else if (arg == "--cpu") force_cpu = true;
        else if (arg == "--benchmark") benchmark = true;
    }
    if (rpc_token.empty()) {
        if (const char* env_tok = std::getenv("QUICKPAY_RPC_TOKEN")) {
            rpc_token = env_tok;
        }
    }
    if (miner_qkh.empty()) {
        miner_qkh = derive_qkh_address(std::vector<uint8_t>(33, 0x02), net.address_prefix_byte);
        if (!benchmark) {
            std::cerr << "[WARN] No --miner QKH specified; block rewards will go to default test address "
                      << miner_qkh << "\n";
        }
    }

    std::signal(SIGINT, on_miner_signal);
    std::signal(SIGTERM, on_miner_signal);

    auto cuda_backend = std::make_unique<CudaMinerBackend>();
    auto cpu_backend = std::make_unique<CpuMinerBackend>(cpu_threads);

    IMinerBackend* backend = nullptr;
    if (force_gpu) {
        if (!cuda_backend->is_available()) {
            std::cerr << "CUDA backend requested (--gpu) but quickpay_cuda_miner.dll is not available\n";
            return 1;
        }
        backend = cuda_backend.get();
    } else if (force_cpu) {
        backend = cpu_backend.get();
        if (batch_size == (1ULL << 20)) batch_size = 50000;
    } else {
        if (cuda_backend->is_available()) {
            backend = cuda_backend.get();
        } else {
            backend = cpu_backend.get();
            batch_size = 50000;
        }
    }

    if (benchmark) {
        return run_benchmark(*backend, batch_size, 5);
    }

    std::cout << "========================================================================\n"
              << " QuickPay Miner v1.1.0 | Algorithm: QP-Hash256 (Double-SHA3-256)\n"
              << "========================================================================\n"
              << " Device    : " << backend->name() << " [" << backend->device_info() << "]\n"
              << " Node RPC  : " << rpc_host << ":" << rpc_port << "\n"
              << " Payout    : " << miner_qkh << "\n"
              << " Batch     : " << batch_size << " nonces/launch\n"
              << " Mode      : " << (blocks_to_mine <= 0 ? "Continuous (Ctrl+C to stop)" : std::to_string(blocks_to_mine) + " block(s)") << "\n"
              << "========================================================================\n";

    uint64_t accepted_cnt = 0;
    uint64_t rejected_cnt = 0;
    auto session_start = std::chrono::steady_clock::now();

    for (int b = 0; !g_miner_stop.load() && (blocks_to_mine <= 0 || b < blocks_to_mine); ++b) {
        JsonValue tmpl_resp;
        try {
            tmpl_resp = RpcClient::call(rpc_host, rpc_port, "getblocktemplate", {}, rpc_token);
        } catch (const std::exception& e) {
            std::cerr << "[" << now_hms() << "] [NET]    RPC unreachable: " << e.what() << " (retry 2s)\n";
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        const auto& root = tmpl_resp.as_object();
        if (!root.at("error").is_null()) {
            std::string err_str = root.at("error").dump_canonical();
            if (err_str.find("Initial Block Download") != std::string::npos || err_str.find("-10") != std::string::npos) {
                std::cout << "[" << now_hms() << "] [SYNC]   Waiting for node IBD...\n";
            } else {
                std::cerr << "[" << now_hms() << "] [RPC]    getblocktemplate error: " << err_str << "\n";
            }
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        const auto& r = root.at("result").as_object();
        std::string version = r.at("version").as_string();
        uint64_t index = static_cast<uint64_t>(r.at("index").as_int());
        std::string prev_hash = r.at("prev_block_hash").as_string();
        std::string diff = r.at("difficulty_prefix").as_string();
        uint64_t ts = static_cast<uint64_t>(r.at("timestamp").as_int());
        Decimal cb = Decimal::parse(r.at("coinbase_amount").as_string());

        std::vector<P2PTxQKH> txs;
        Decimal total_fees;
        for (const auto& item : r.at("p2p_txs").as_array()) {
            P2PTxQKH tx = P2PTxQKH::from_json(item);
            total_fees += tx.fee;
            txs.push_back(std::move(tx));
        }

        std::cout << "[" << now_hms() << "] [JOB]    height=#" << index
                  << " diff=" << diff << " (16^" << diff.size() << ")"
                  << " txs=" << txs.size()
                  << " reward=" << (cb + total_fees).to_string()
                  << " prev=" << prev_hash.substr(0, 16) << "...\n";

        std::string method = txs.empty() ? "0" : "1";
        Block tmpl_blk;
        tmpl_blk.p2p_txs = std::move(txs);
        tmpl_blk.header.version = version;
        tmpl_blk.header.method = method;
        tmpl_blk.header.index = index;
        tmpl_blk.header.prev_block_hash = prev_hash;
        tmpl_blk.header.merkle_root = compute_commitment_merkle_root(
            index, miner_qkh, cb, total_fees, tmpl_blk.p2p_txs);
        tmpl_blk.header.timestamp = ts;
        tmpl_blk.header.miner = miner_qkh;
        tmpl_blk.header.coinbase_amount = cb;
        tmpl_blk.header.difficulty_prefix = diff;
        tmpl_blk.header.p2p_tx_count = tmpl_blk.p2p_txs.size();
        tmpl_blk.header.p2p_tx_list_hash = hash256_hex(serialize_p2p_txs_canonical(tmpl_blk.p2p_txs));

        double hs = 0.0;
        bool aborted_stale = false;
        auto last_tip_check = std::chrono::steady_clock::now();
        auto mined_opt = mine_block_with_backend_interruptible(
            *backend,
            tmpl_blk,
            batch_size,
            [&]() -> bool {
                if (g_miner_stop.load()) return true;
                auto now = std::chrono::steady_clock::now();
                if (now - last_tip_check >= std::chrono::milliseconds(1500)) {
                    last_tip_check = now;
                    try {
                        JsonValue info = RpcClient::call(rpc_host, rpc_port, "getblockchaininfo", {}, rpc_token);
                        const auto& info_obj = info.as_object();
                        if (info_obj.at("error").is_null() && info_obj.at("result").is_object()) {
                            const auto& res_obj = info_obj.at("result").as_object();
                            auto it_best = res_obj.find("bestblockhash");
                            auto it_mp = res_obj.find("mempool_size");
                            bool mempool_grew = (it_mp != res_obj.end() && it_mp->second.is_int() &&
                                                 it_mp->second.as_int() > static_cast<int64_t>(tmpl_blk.p2p_txs.size()));
                            if ((it_best != res_obj.end() && it_best->second.as_string() != prev_hash) || mempool_grew) {
                                aborted_stale = true;
                                return true;
                            }
                        }
                    } catch (...) {
                    }
                }
                return false;
            },
            &hs);

        if (!mined_opt.has_value()) {
            if (g_miner_stop.load()) break;
            if (aborted_stale) {
                std::cout << "[" << now_hms() << "] [STALE]  Network tip advanced past #" << (index - 1)
                          << " (" << format_hashrate(hs) << "); fetching fresh template\n";
                --b; // Do not consume --blocks quota on stale template abort
            }
            continue;
        }
        const Block& mined = *mined_opt;

        std::string wire = mined.serialize_wire();
        std::string wire_hex = bytes_to_hex(reinterpret_cast<const uint8_t*>(wire.data()), wire.size());

        JsonObject sub_params;
        sub_params["wire_hex"] = JsonValue(wire_hex);
        JsonValue sub_resp;
        try {
            sub_resp = RpcClient::call(rpc_host, rpc_port, "submitblock", sub_params, rpc_token);
        } catch (const std::exception& e) {
            std::cerr << "[" << now_hms() << "] [RPC]    submitblock error: " << e.what() << "\n";
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        if (!sub_resp.as_object().at("error").is_null()) {
            ++rejected_cnt;
            std::cerr << "[" << now_hms() << "] [REJECT] #" << mined.header.index
                      << " " << sub_resp.as_object().at("error").dump_canonical() << "\n";
            continue;
        }

        ++accepted_cnt;
        auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - session_start).count();
        std::cout << "[" << now_hms() << "] [ACCEPT] #" << mined.header.index
                  << " | " << format_hashrate(hs)
                  << " | nonce=" << mined.header.nonce
                  << " | hash=" << mined.header.block_hash.substr(0, 20) << "..."
                  << " | yes=" << accepted_cnt << " no=" << rejected_cnt
                  << " up=" << uptime << "s\n";
    }

    return 0;
}
