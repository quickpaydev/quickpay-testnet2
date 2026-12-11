#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/rpc/rpc_server.hpp"

#include <iostream>
#include <string>
#include <vector>

using namespace quickpay;

static void print_usage() {
    std::cerr << "QuickPay Chain RPC CLI (quickpay_cli)\n"
              << "Usage: quickpay_cli [--rpc-host <host>] [--rpc-port <port>] <method> [args...]\n\n"
              << "Methods:\n"
              << "  getblockchaininfo\n"
              << "  getnetworkinfo\n"
              << "  getblock <height|hash>\n"
              << "  getblocktemplate\n"
              << "  getbalance <qkh_address>\n"
              << "  getaddresstxs <qkh_address> [limit=100]\n"
              << "  gettx <tx_id> | gettransaction <tx_id>\n"
              << "  estimatefee [blocks=1..10] [weight=320]\n"
              << "  getmempoolinfo\n"
              << "  getrawmempool\n"
              << "  getpeerinfo\n"
              << "  sendrawtransaction <tx_json>\n"
              << "  submitblock <wire_hex>\n";
}

int main(int argc, char* argv[]) {
    std::string host = "127.0.0.1";
    uint16_t port = 28401;
    bool port_explicit = false;
    std::string token;
    std::vector<std::string> pos;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--network" && i + 1 < argc) {
            port = parse_network_name(argv[++i]).default_rpc_port;
            port_explicit = true;
        } else if (a == "--rpc-host" && i + 1 < argc) host = argv[++i];
        else if (a == "--rpc-port" && i + 1 < argc) {
            port = static_cast<uint16_t>(std::stoi(argv[++i]));
            port_explicit = true;
        }
        else if (a == "--rpc-token" && i + 1 < argc) token = argv[++i];
        else if (a == "--help" || a == "-h") { print_usage(); return 0; }
        else pos.push_back(a);
    }

    if (pos.empty()) {
        print_usage();
        return 1;
    }

    const std::string& raw_method = pos[0];
    const std::string method = (raw_method == "getrawmempool") ? "getmempoolinfo" : raw_method;
    JsonObject params;

    try {
        if (method == "getblock") {
            if (pos.size() < 2) { std::cerr << "Missing height or hash\n"; return 1; }
            if (pos[1].size() == 64) params["hash"] = JsonValue(pos[1]);
            else params["height"] = JsonValue(static_cast<uint64_t>(std::stoull(pos[1])));
        } else if (method == "getbalance") {
            if (pos.size() < 2) { std::cerr << "Missing QKH address\n"; return 1; }
            params["address"] = JsonValue(pos[1]);
        } else if (method == "gettx" || method == "gettransaction") {
            if (pos.size() < 2) { std::cerr << "Missing tx_id\n"; return 1; }
            params["tx_id"] = JsonValue(pos[1]);
        } else if (method == "getaddresstxs") {
            if (pos.size() < 2) { std::cerr << "Missing QKH address\n"; return 1; }
            params["address"] = JsonValue(pos[1]);
            if (pos.size() >= 3) params["limit"] = JsonValue(std::stoi(pos[2]));
        } else if (method == "estimatefee") {
            if (pos.size() >= 2) params["blocks"] = JsonValue(std::stoi(pos[1]));
            if (pos.size() >= 3) params["weight"] = JsonValue(std::stoi(pos[2]));
        } else if (method == "sendrawtransaction") {
            if (pos.size() < 2) { std::cerr << "Missing tx_json\n"; return 1; }
            params["tx"] = JsonValue(pos[1]);
        } else if (method == "submitblock") {
            if (pos.size() < 2) { std::cerr << "Missing wire_hex\n"; return 1; }
            params["wire_hex"] = JsonValue(pos[1]);
        }

        JsonValue resp;
        if (port_explicit) {
            resp = RpcClient::call(host, port, method, params, token);
        } else {
            const uint16_t candidates[] = {28401, 48401, 18401, 38401};
            bool ok = false;
            for (uint16_t p : candidates) {
                try {
                    resp = RpcClient::call(host, p, method, params, token);
                    ok = true;
                    break;
                } catch (const std::exception& e) {
                    if (std::string(e.what()).find("TCP connect failed") == std::string::npos) {
                        throw;
                    }
                }
            }
            if (!ok) {
                throw std::runtime_error("TCP connect failed to " + host + " (tried ports 28401, 18401, 38401)");
            }
        }
        const auto& obj = resp.as_object();
        if (!obj.at("error").is_null()) {
            std::cerr << obj.at("error").dump_canonical() << "\n";
            return 1;
        }
        std::cout << obj.at("result").dump_canonical() << "\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "RPC error: " << e.what() << "\n";
        return 1;
    }
}
