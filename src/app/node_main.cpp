#include "quickpay/core/address.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/node/node.hpp"
#include "quickpay/rpc/rpc_server.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace quickpay;

namespace {
std::atomic<bool> g_shutdown_requested{false};
std::mutex g_log_mu;

void handle_signal(int) {
    g_shutdown_requested.store(true);
}

void print_help() {
    std::cout
        << "Interactive Commands:\n"
        << "  getblockchaininfo              Show chain height, tip hash, network, and counters\n"
        << "  getblock <height|hash>         Inspect a block by height or 64-char hash\n"
        << "  getbalance <qkh_addr>          Show balance and nonce for a QKH address\n"
        << "  getmempoolinfo                 Show pending transaction count and IDs\n"
        << "  getpeerinfo                    Show connected P2P peers\n"
        << "  mine <count> [miner]       Mine <count> blocks locally\n"
        << "  stop | quit | exit             Graceful shutdown\n";
}

}

int main(int argc, char* argv[]) {
    NodeConfig cfg;
    NetworkParams net = get_network_params(NetworkType::Regtest);
    uint16_t rpc_port = net.default_rpc_port;
    cfg.network = net.type;
    cfg.listen_addr = "0.0.0.0";
    cfg.p2p_port = net.default_p2p_port;
    cfg.rpc_port = rpc_port;
    std::string rpc_listen = "127.0.0.1";
    std::string rpc_token;
    std::string mining_listen = "0.0.0.0";
    uint16_t mining_port = 0;
    bool daemon_mode = false;
    bool no_dns_seed = false;
    bool in_memory = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--network" && i + 1 < argc) {
            net = parse_network_name(argv[++i]);
            cfg.network = net.type;
            cfg.p2p_port = net.default_p2p_port;
            cfg.rpc_port = net.default_rpc_port;
        } else if (arg == "--listen" && i + 1 < argc) {
            cfg.listen_addr = argv[++i];
        } else if (arg == "--p2p-port" && i + 1 < argc) {
            cfg.p2p_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--rpc-port" && i + 1 < argc) {
            cfg.rpc_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--rpc-listen" && i + 1 < argc) {
            rpc_listen = argv[++i];
        } else if (arg == "--rpc-token" && i + 1 < argc) {
            rpc_token = argv[++i];
        } else if (arg == "--mining-port" && i + 1 < argc) {
            mining_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--mining-listen" && i + 1 < argc) {
            mining_listen = argv[++i];
        } else if (arg == "--data-dir" && i + 1 < argc) {
            cfg.data_dir = argv[++i];
        } else if (arg == "--in-memory") {
            in_memory = true;
        } else if (arg == "--diff" && i + 1 < argc) {
            cfg.difficulty_prefix = argv[++i];
        } else if (arg == "--miner" && i + 1 < argc) {
            cfg.miner = argv[++i];
        } else if (arg == "--mine") {
            cfg.enable_mining = true;
        } else if (arg == "--checkpoint" && i + 1 < argc) {
            std::string ch = argv[++i];
            auto colon = ch.find(':');
            if (colon != std::string::npos) {
                cfg.checkpoints[std::stoull(ch.substr(0, colon))] = ch.substr(colon + 1);
            }
        } else if (arg == "--daemon") {
            daemon_mode = true;
        } else if (arg == "--verify-blocks") {
            cfg.verify_all_blocks_on_load = true;
        } else if (arg == "--no-dns-seed") {
            no_dns_seed = true;
        } else if (arg == "--seed" && i + 1 < argc) {
            std::string hp = argv[++i];
            auto colon = hp.find(':');
            if (colon != std::string::npos) {
                cfg.seed_peers.emplace_back(hp.substr(0, colon),
                                            static_cast<uint16_t>(std::stoi(hp.substr(colon + 1))));
            }
        }
    }

    if (rpc_token.empty()) {
        if (const char* env_tok = std::getenv("QUICKPAY_RPC_TOKEN")) {
            rpc_token = env_tok;
        }
    }

    if (!in_memory && cfg.data_dir.empty() && cfg.network != NetworkType::Regtest) {
        std::filesystem::path base_dir;
#ifdef _WIN32
        if (const char* appdata = std::getenv("LOCALAPPDATA")) {
            base_dir = std::filesystem::path(appdata) / "QuickPay";
        } else if (const char* userprof = std::getenv("USERPROFILE")) {
            base_dir = std::filesystem::path(userprof) / ".quickpay";
        }
#else
        if (const char* home = std::getenv("HOME")) {
            base_dir = std::filesystem::path(home) / ".quickpay";
        }
#endif
        if (base_dir.empty()) {
            base_dir = std::filesystem::current_path();
        }
        cfg.data_dir = (base_dir / ("data_" + net.name)).string();
    }

    if (!no_dns_seed && cfg.seed_peers.empty() && cfg.network == NetworkType::Testnet2) {
        // Testnet2 seeds can be configured via --seed <host:port>
    }

    cfg.on_log = [](const std::string& line) {
        std::lock_guard<std::mutex> lk(g_log_mu);
        std::cout << line << std::endl;
    };

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    QuickPayNode node(cfg);
    node.start();

    RpcServer rpc(node, rpc_listen, cfg.rpc_port, rpc_token);
    rpc.start();

    std::unique_ptr<RpcServer> mining_rpc;
    if (mining_port > 0) {
        mining_rpc = std::make_unique<RpcServer>(node, mining_listen, mining_port, "", true);
        mining_rpc->start();
    }

    NodeStatus st = node.get_status();
    {
        std::lock_guard<std::mutex> lk(g_log_mu);
        std::cout << "========================================================================\n"
                  << " QuickPay Chain Core v1.1.0 (QKH-TLV-3S / QP-Hash256)\n"
                  << "========================================================================\n"
                  << " Network        : " << st.network_name << " (Tag 00='" << st.version_tag << "')\n"
                  << " PoW Prefix     : " << st.difficulty_prefix << "\n"
                  << " Max Weight     : " << cfg.max_block_weight << "\n"
                  << " P2P Listen     : " << cfg.listen_addr << ":" << node.p2p_port() << "\n"
                  << " RPC Listen     : " << rpc_listen << ":" << rpc.port() << "\n"
                  << (mining_rpc ? (" Mining Listen  : " + mining_listen + ":" + std::to_string(mining_rpc->port()) + " (public mining-only)\n") : "")
                  << " Data Dir       : " << (cfg.data_dir.empty() ? "(in-memory)" : cfg.data_dir) << "\n"
                  << " Chain Height   : " << st.height << " (tip=" << st.tip_hash << ")\n"
                  << " Mode           : " << (daemon_mode ? "Daemon (Ctrl+C to stop)" : "Interactive CLI (type 'help')") << "\n"
                  << "========================================================================\n";
    }

    if (daemon_mode) {
        while (!g_shutdown_requested.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    } else {
        std::string line;
        while (!g_shutdown_requested.load() && std::getline(std::cin, line)) {
            std::istringstream iss(line);
            std::string cmd;
            if (!(iss >> cmd)) continue;

            if (cmd == "quit" || cmd == "exit" || cmd == "stop") {
                break;
            } else if (cmd == "help") {
                print_help();
            } else if (cmd == "status" || cmd == "getblockchaininfo") {
                NodeStatus cur = node.get_status();
                std::cout << "{\n"
                          << "  \"network\": \"" << cur.network_name << "\",\n"
                          << "  \"version_tag\": \"" << cur.version_tag << "\",\n"
                          << "  \"height\": " << cur.height << ",\n"
                          << "  \"tip_hash\": \"" << cur.tip_hash << "\",\n"
                          << "  \"difficulty_prefix\": \"" << cur.difficulty_prefix << "\",\n"
                          << "  \"peers\": " << cur.peer_count << ",\n"
                          << "  \"mempool_size\": " << cur.mempool_size << ",\n"
                          << "  \"orphans\": " << cur.orphan_count << ",\n"
                          << "  \"rejected_blocks\": " << cur.rejected_blocks << "\n"
                          << "}\n";
            } else if (cmd == "getblock") {
                std::string arg;
                if (!(iss >> arg)) {
                    std::cout << "Usage: getblock <height|hash>\n";
                    continue;
                }
                std::optional<Block> b = (arg.size() == 64)
                    ? node.get_block_by_hash(arg)
                    : node.get_block_by_height(std::stoull(arg));
                if (!b.has_value()) {
                    std::cout << "Block not found\n";
                } else {
                    std::cout << "Block #" << b->header.index << " hash=" << b->header.block_hash
                              << " method=" << b->header.method << " txs=" << b->p2p_txs.size()
                              << " nonce=" << b->header.nonce << " weight=" << b->compute_weight() << "\n";
                }
            } else if (cmd == "getbalance") {
                std::string addr;
                if (!(iss >> addr)) {
                    std::cout << "Usage: getbalance <qkh_addr>\n";
                    continue;
                }
                std::cout << "balance=" << node.balance_of(addr).to_string()
                          << " nonce=" << node.nonce_of(addr) << "\n";
            } else if (cmd == "getmempoolinfo") {
                auto ids = node.mempool_tx_ids();
                std::cout << "mempool_size=" << ids.size() << "\n";
                for (const auto& id : ids) std::cout << "  " << id << "\n";
            } else if (cmd == "getpeerinfo") {
                auto peers = node.get_peers();
                std::cout << "peers=" << peers.size() << "\n";
                for (const auto& p : peers) {
                    std::cout << "  id=" << p.id << " endpoint=" << p.endpoint
                              << " inbound=" << (p.inbound ? "true" : "false")
                              << " height=" << p.height << " score=" << p.misbehavior_score << "\n";
                }
            } else if (cmd == "mine") {
                int count = 1;
                std::string m_qkh = cfg.miner.empty()
                    ? derive_qkh_address(std::vector<uint8_t>(33, 0x02), net.address_prefix_byte)
                    : cfg.miner;
                iss >> count;
                iss >> m_qkh;
                for (int i = 0; i < count; ++i) {
                    Block blk = node.mine_one_block(m_qkh);
                    std::cout << "Mined #" << blk.header.index << " hash=" << blk.header.block_hash << "\n";
                }
            } else {
                std::cout << "Unknown command '" << cmd << "'. Type 'help'.\n";
            }
        }
    }

    if (mining_rpc) mining_rpc->stop();
    rpc.stop();
    node.stop();
    std::cout << "QuickPay Node stopped cleanly.\n";
    return 0;
}
