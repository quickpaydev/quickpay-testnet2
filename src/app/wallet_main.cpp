#include "quickpay/chain/transaction.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/core/qr_code.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/rpc/rpc_server.hpp"
#include "quickpay/wallet/leaf_store.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace quickpay;

struct WalletEntry {
    std::string label;
    std::string address;
    std::string pubkey_hex;
    std::string privkey_hex;
};

static std::vector<uint8_t> derive_proto_pubkey(const std::vector<uint8_t>& priv) {
    return derive_pq_public_key(priv);
}

static int64_t reserve_wallet_leaf_before_sign(const std::string& wallet_path,
                                               const std::string& pubkey_hex,
                                               const std::set<uint32_t>& extra_used = {},
                                               bool reserve_last_for_sweep = true) {
    return quickpay::wallet::reserve_next_wallet_leaf(wallet_path, pubkey_hex, extra_used, reserve_last_for_sweep);
}

static int64_t next_wallet_unused_leaf(const std::string& wallet_path,
                                       const std::string& pubkey_hex,
                                       const std::set<uint32_t>& extra_used = {},
                                       bool reserve_last_for_sweep = true) {
    return quickpay::wallet::next_wallet_unused_leaf(wallet_path, pubkey_hex, extra_used, reserve_last_for_sweep);
}

static size_t wallet_remaining_leaves(const std::string& wallet_path,
                                      const std::string& pubkey_hex,
                                      const std::set<uint32_t>& extra_used = {}) {
    return quickpay::wallet::wallet_remaining_leaves(wallet_path, pubkey_hex, extra_used);
}

static std::set<uint32_t> fetch_rpc_used_pq_leaves(const std::string& host,
                                                   uint16_t port,
                                                   const std::string& token,
                                                   const std::string& address) {
    std::set<uint32_t> out;
    try {
        JsonObject ap;
        ap["address"] = JsonValue(address);
        ap["limit"] = JsonValue(1);
        JsonValue ar = RpcClient::call(host, port, "getaddresstxs", ap, token);
        const auto& ao = ar.as_object().at("result").as_object();
        if (ao.count("used_pq_leaves") && ao.at("used_pq_leaves").is_array()) {
            for (const auto& lv : ao.at("used_pq_leaves").as_array()) {
                if (lv.is_int() && lv.as_int() >= 0 &&
                    static_cast<uint64_t>(lv.as_int()) < QuantumHashSignatureScheme::LEAF_COUNT) {
                    out.insert(static_cast<uint32_t>(lv.as_int()));
                }
            }
        }
    } catch (...) {}
    return out;
}

static std::vector<uint8_t> generate_random_privkey() {
    return crypto_random_bytes(32);
}

struct CliDerivedKeys {
    std::array<uint8_t, 32> enc_key{};
    std::array<uint8_t, 32> mac_key{};
};

static CliDerivedKeys derive_cli_wallet_keys(const std::string& passphrase, const std::vector<uint8_t>& salt) {
    std::vector<uint8_t> buf;
    buf.reserve(64 + salt.size() + passphrase.size());
    buf.insert(buf.end(), salt.begin(), salt.end());
    buf.insert(buf.end(), passphrase.begin(), passphrase.end());
    Digest64 st = sha3_512(buf);
    for (int round = 0; round < 100000; ++round) {
        buf.clear();
        buf.insert(buf.end(), st.begin(), st.end());
        buf.insert(buf.end(), salt.begin(), salt.end());
        buf.insert(buf.end(), passphrase.begin(), passphrase.end());
        st = sha3_512(buf);
    }
    CliDerivedKeys dk;
    std::copy_n(st.begin(), 32, dk.enc_key.begin());
    std::copy_n(st.begin() + 32, 32, dk.mac_key.begin());
    return dk;
}

static std::vector<uint8_t> xor_stream_crypt(const std::array<uint8_t, 32>& enc_key,
                                             const std::vector<uint8_t>& nonce,
                                             const std::vector<uint8_t>& input) {
    std::vector<uint8_t> out(input.size());
    size_t offset = 0;
    uint32_t counter = 0;
    while (offset < input.size()) {
        std::vector<uint8_t> block_in;
        block_in.reserve(32 + nonce.size() + 4);
        block_in.insert(block_in.end(), enc_key.begin(), enc_key.end());
        block_in.insert(block_in.end(), nonce.begin(), nonce.end());
        block_in.push_back(static_cast<uint8_t>((counter >> 24) & 0xFF));
        block_in.push_back(static_cast<uint8_t>((counter >> 16) & 0xFF));
        block_in.push_back(static_cast<uint8_t>((counter >> 8) & 0xFF));
        block_in.push_back(static_cast<uint8_t>(counter & 0xFF));
        Digest32 ks = sha3_256(block_in);
        size_t chunk = std::min<size_t>(32, input.size() - offset);
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = input[offset + i] ^ ks[i];
        }
        offset += chunk;
        ++counter;
    }
    return out;
}

static Digest32 compute_cli_wallet_mac(const std::array<uint8_t, 32>& mac_key,
                                       const std::vector<uint8_t>& nonce,
                                       const std::vector<uint8_t>& ciphertext) {
    std::vector<uint8_t> in;
    in.reserve(32 + nonce.size() + ciphertext.size());
    in.insert(in.end(), mac_key.begin(), mac_key.end());
    in.insert(in.end(), nonce.begin(), nonce.end());
    in.insert(in.end(), ciphertext.begin(), ciphertext.end());
    return sha3_256(in);
}

static void restrict_wallet_file_perms(const std::string& path) {
    std::error_code ec;
    fs::permissions(path,
                    fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace,
                    ec);
}

static std::vector<WalletEntry> load_wallet(const std::string& path, const std::string& passphrase = "") {
    std::vector<WalletEntry> entries;
    if (!fs::exists(path)) return entries;
    std::ifstream ifs(path);
    if (!ifs) throw std::runtime_error("Cannot open wallet file: " + path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string content = oss.str();
    if (content.empty()) return entries;
    JsonValue root = JsonValue::parse(content);
    const auto& obj = root.as_object();
    if (obj.count("encrypted") && obj.at("encrypted").is_bool() && obj.at("encrypted").as_bool()) {
        if (passphrase.empty()) {
            throw std::runtime_error("Wallet is encrypted. Pass --passphrase or set QUICKPAY_WALLET_PASSPHRASE");
        }
        std::vector<uint8_t> salt = hex_to_bytes(obj.at("salt").as_string());
        std::vector<uint8_t> nonce = hex_to_bytes(obj.at("nonce").as_string());
        std::vector<uint8_t> ct = hex_to_bytes(obj.at("ciphertext").as_string());
        std::vector<uint8_t> exp_mac = hex_to_bytes(obj.at("mac").as_string());
        CliDerivedKeys dk = derive_cli_wallet_keys(passphrase, salt);
        Digest32 act_mac = compute_cli_wallet_mac(dk.mac_key, nonce, ct);
        uint8_t diff = (exp_mac.size() == 32) ? 0 : 1;
        if (exp_mac.size() == 32) {
            for (size_t i = 0; i < 32; ++i) diff |= (act_mac[i] ^ exp_mac[i]);
        }
        if (diff != 0) throw std::runtime_error("Incorrect wallet passphrase or tampered wallet MAC");
        std::vector<uint8_t> pt = xor_stream_crypt(dk.enc_key, nonce, ct);
        JsonValue keys_val = JsonValue::parse(std::string(pt.begin(), pt.end()));
        for (const auto& item : keys_val.as_array()) {
            const auto& o = item.as_object();
            entries.push_back({
                o.at("label").as_string(),
                o.at("address").as_string(),
                o.at("pubkey").as_string(),
                o.at("privkey").as_string()
            });
        }
        return entries;
    }
    for (const auto& item : obj.at("keys").as_array()) {
        const auto& o = item.as_object();
        entries.push_back({
            o.at("label").as_string(),
            o.at("address").as_string(),
            o.at("pubkey").as_string(),
            o.at("privkey").as_string()
        });
    }
    return entries;
}

static void save_wallet(const std::string& path,
                        const std::vector<WalletEntry>& entries,
                        const std::string& passphrase = "") {
    JsonObject root;
    if (!passphrase.empty()) {
        JsonArray keys_arr;
        JsonArray pub_arr;
        for (const auto& e : entries) {
            JsonObject o;
            o["address"] = JsonValue(e.address);
            o["label"] = JsonValue(e.label);
            o["privkey"] = JsonValue(e.privkey_hex);
            o["pubkey"] = JsonValue(e.pubkey_hex);
            keys_arr.emplace_back(std::move(o));

            JsonObject po;
            po["address"] = JsonValue(e.address);
            po["label"] = JsonValue(e.label);
            po["pubkey"] = JsonValue(e.pubkey_hex);
            pub_arr.emplace_back(std::move(po));
        }
        std::string plain_json = JsonValue(std::move(keys_arr)).dump_canonical();
        std::vector<uint8_t> pt(plain_json.begin(), plain_json.end());
        std::vector<uint8_t> salt = crypto_random_bytes(16);
        std::vector<uint8_t> nonce = crypto_random_bytes(16);
        CliDerivedKeys dk = derive_cli_wallet_keys(passphrase, salt);
        std::vector<uint8_t> ct = xor_stream_crypt(dk.enc_key, nonce, pt);
        Digest32 mac = compute_cli_wallet_mac(dk.mac_key, nonce, ct);
        root["addresses"] = JsonValue(std::move(pub_arr));
        root["ciphertext"] = JsonValue(bytes_to_hex(ct));
        root["encrypted"] = JsonValue(true);
        root["kdf"] = JsonValue(std::string("QP-SHA3-512-100K"));
        root["mac"] = JsonValue(bytes_to_hex(mac));
        root["nonce"] = JsonValue(bytes_to_hex(nonce));
        root["salt"] = JsonValue(bytes_to_hex(salt));
        root["version"] = JsonValue(2);
    } else {
        JsonArray arr;
        for (const auto& e : entries) {
            JsonObject o;
            o["address"] = JsonValue(e.address);
            o["label"] = JsonValue(e.label);
            o["privkey"] = JsonValue(e.privkey_hex);
            o["pubkey"] = JsonValue(e.pubkey_hex);
            arr.emplace_back(std::move(o));
        }
        root["keys"] = JsonValue(std::move(arr));
        root["version"] = JsonValue(1);
    }
    std::string tmp = path + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) throw std::runtime_error("Cannot write wallet file: " + path);
        ofs << JsonValue(std::move(root)).dump_canonical() << "\n";
    }
    std::error_code ec;
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(path, ec);
        fs::rename(tmp, path, ec);
    }
    restrict_wallet_file_perms(path);
}

static const WalletEntry* find_entry(const std::vector<WalletEntry>& entries, const std::string& query) {
    for (const auto& e : entries) {
        if (e.address == query || (!e.label.empty() && e.label == query)) return &e;
    }
    return nullptr;
}

static void print_usage() {
    std::cerr << "QuickPay Wallet CLI (quickpay_wallet)\n"
              << "Options:\n"
              << "  --network <net>       mainnet (18401), testnet (28401), testnet2 (48401), regtest (38401)\n"
              << "  --wallet <path>       Wallet JSON file (default: quickpay_wallet.json)\n"
              << "  --rpc-host <host>     Node RPC host (default: 127.0.0.1)\n"
              << "  --rpc-port <port>     Node RPC port (auto-detects 28401/48401/18401/38401 if omitted)\n"
              << "  --rpc-token <token>   Node RPC Bearer token (or QUICKPAY_RPC_TOKEN env)\n"
              << "  --passphrase <pass>   Encrypt/decrypt wallet (or QUICKPAY_WALLET_PASSPHRASE env)\n\n"
              << "Commands:\n"
              << "  encrypt <passphrase>                       Encrypt wallet at rest\n"
              << "  new-address [label]                        Generate new keypair & QKH address\n"
              << "  import-key <priv_hex> [label]              Import 32-byte private key\n"
              << "  list-addresses [--live]                    List wallet addresses (with optional live balances)\n"
              << "  export-key <address|label>                 Show public & private key hex\n"
              << "  verify-addr <qkh_address>                  Validate QKH address syntax\n"
              << "  gen-addr <pubkey_hex>                      Derive QKH address from pubkey hex\n"
              << "  balance [address|label]                    Query balance (or total wallet balance)\n"
              << "  send <from_addr|label> <to_qkh> <amt> [fee]\n"
              << "                                             Sign & broadcast P2PTxQKH via RPC\n"
              << "  sweep <from_addr|label>                    Create new address & sweep full balance (uses reserved #127)\n"
              << "  qpl-upgrade <from_addr|label>              Refill 128 WOTS+ leaves via QPL-Upgrade (256 QP + fee)\n"
              << "  sign-tx <from_addr|label> <to_qkh> <amt> <fee> <nonce>\n"
              << "                                             Sign P2PTxQKH offline (prints JSON)\n"
              << "  qr-create <from|label> <to> <amt> <fee> <out.bmp> [nonce]\n"
              << "                                             User A: create signed payment QR (.bmp + ASCII)\n"
              << "  qr-read <qr.bmp|QPQR1:...>                 Inspect & verify User A signature from QR\n"
              << "  qr-accept <to|label> <qr.bmp|QPQR1:...>    User B: counter-sign QR & broadcast to network\n";
}

int main(int argc, char* argv[]) {
    std::string wallet_path = "quickpay_wallet.json";
    std::string host = "127.0.0.1";
    uint16_t port = 48401;
    std::string net_ver = "03";
    bool port_explicit = false;
    std::string token;
    std::string passphrase;
    std::vector<std::string> pos;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--network" && i + 1 < argc) {
            auto np = parse_network_name(argv[++i]);
            port = np.default_rpc_port;
            net_ver = np.version_tag;
            port_explicit = true;
        } else if (a == "--wallet" && i + 1 < argc) wallet_path = argv[++i];
        else if (a == "--rpc-host" && i + 1 < argc) host = argv[++i];
        else if (a == "--rpc-port" && i + 1 < argc) {
            port = static_cast<uint16_t>(std::stoi(argv[++i]));
            port_explicit = true;
        }
        else if (a == "--rpc-token" && i + 1 < argc) token = argv[++i];
        else if (a == "--passphrase" && i + 1 < argc) passphrase = argv[++i];
        else if (a == "--help" || a == "-h") { print_usage(); return 0; }
        else pos.push_back(a);
    }

    if (token.empty()) {
        if (const char* env_tok = std::getenv("QUICKPAY_RPC_TOKEN")) token = env_tok;
    }
    if (passphrase.empty()) {
        if (const char* env_pw = std::getenv("QUICKPAY_WALLET_PASSPHRASE")) passphrase = env_pw;
    }

    if (pos.empty()) {
        print_usage();
        return 1;
    }

    const std::string& cmd = pos[0];
    auto call_rpc = [&](const std::string& method, const JsonObject& params) -> JsonValue {
        if (port_explicit) {
            return RpcClient::call(host, port, method, params, token);
        }
        const uint16_t candidates[] = {28401, 48401, 18401, 38401};
        for (uint16_t p : candidates) {
            try {
                JsonValue res = RpcClient::call(host, p, method, params, token);
                port = p;
                port_explicit = true;
                return res;
            } catch (const std::exception& e) {
                if (std::string(e.what()).find("TCP connect failed") == std::string::npos) {
                    throw;
                }
            }
        }
        throw std::runtime_error("TCP connect failed to " + host +
                                 " (tried ports 28401, 18401, 38401). Start quickpay_node or pass --network / --rpc-port");
    };

    try {
        if (cmd == "encrypt" && pos.size() >= 2) {
            auto entries = load_wallet(wallet_path, passphrase);
            save_wallet(wallet_path, entries, pos[1]);
            std::cout << "Wallet encrypted (" << entries.size() << " keys)\n";
            return 0;
        }

        if (cmd == "new-address") {
            std::string label = (pos.size() >= 2) ? pos[1] : "";
            auto entries = load_wallet(wallet_path, passphrase);
            auto priv = generate_random_privkey();
            auto pub = derive_proto_pubkey(priv);
            std::string addr = derive_qkh_address(pub);
            entries.push_back({label, addr, bytes_to_hex(pub), bytes_to_hex(priv)});
            save_wallet(wallet_path, entries, passphrase);
            std::cout << addr << "\n";
            return 0;
        }

        if (cmd == "import-key" && pos.size() >= 2) {
            std::vector<uint8_t> priv = hex_to_bytes(pos[1]);
            bool all_zero = std::all_of(priv.begin(), priv.end(), [](uint8_t b) { return b == 0; });
            if (priv.size() != 32 || all_zero) {
                std::cerr << "Private key must be 32 non-zero bytes (64 hex chars)\n";
                return 1;
            }
            std::string label = (pos.size() >= 3) ? pos[2] : "";
            auto pub = derive_proto_pubkey(priv);
            std::string addr = derive_qkh_address(pub);
            auto entries = load_wallet(wallet_path, passphrase);
            if (find_entry(entries, addr) == nullptr) {
                entries.push_back({label, addr, bytes_to_hex(pub), bytes_to_hex(priv)});
                save_wallet(wallet_path, entries, passphrase);
            }
            std::cout << addr << "\n";
            return 0;
        }

        if (cmd == "list-addresses") {
            bool live = (pos.size() >= 2 && pos[1] == "--live");
            auto entries = load_wallet(wallet_path, passphrase);
            for (const auto& e : entries) {
                std::cout << e.address << "  label=" << (e.label.empty() ? "-" : e.label);
                std::set<uint32_t> chain_used;
                if (live) {
                    JsonObject p;
                    p["address"] = JsonValue(e.address);
                    JsonValue r = call_rpc("getbalance", p);
                    const auto& res = r.as_object().at("result").as_object();
                    std::cout << "  balance=" << res.at("balance").as_string()
                              << "  nonce=" << res.at("nonce").as_int();
                    chain_used = fetch_rpc_used_pq_leaves(host, port, token, e.address);
                }
                if (is_pq_pubkey_hex(e.pubkey_hex)) {
                    size_t rem = wallet_remaining_leaves(wallet_path, e.pubkey_hex, chain_used);
                    std::cout << "  leaves=" << rem << "/" << QuantumHashSignatureScheme::LEAF_COUNT;
                    if (rem <= 1) std::cout << " [SWEEP_NOW]";
                    else if (rem <= 5) std::cout << " [CRITICAL]";
                    else if (rem <= 20) std::cout << " [LOW]";
                }
                std::cout << "\n";
            }
            return 0;
        }

        if (cmd == "export-key" && pos.size() >= 2) {
            auto entries = load_wallet(wallet_path, passphrase);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Address/label not found in wallet\n"; return 1; }
            std::cout << "address=" << e->address << "\n"
                      << "pubkey=" << e->pubkey_hex << "\n"
                      << "privkey=" << e->privkey_hex << "\n";
            return 0;
        }

        if (cmd == "verify-addr" && pos.size() >= 2) {
            bool ok = is_valid_qkh_address(pos[1]);
            std::cout << (ok ? "valid" : "invalid") << "\n";
            return ok ? 0 : 1;
        }

        if (cmd == "gen-addr" && pos.size() >= 2) {
            std::vector<uint8_t> pub = hex_to_bytes(pos[1]);
            std::cout << derive_qkh_address(pub) << "\n";
            return 0;
        }

        if (cmd == "balance") {
            if (pos.size() >= 2) {
                auto entries = load_wallet(wallet_path, passphrase);
                const WalletEntry* e = find_entry(entries, pos[1]);
                std::string target = e ? e->address : pos[1];
                if (pos.size() >= 4 && std::string(pos[1]).find('.') != std::string::npos) {
                    JsonObject p;
                    p["address"] = JsonValue(pos[3]);
                    std::cout << RpcClient::call(pos[1], static_cast<uint16_t>(std::stoi(pos[2])), "getbalance", p, token).dump_canonical() << "\n";
                    return 0;
                }
                JsonObject p;
                p["address"] = JsonValue(target);
                std::cout << call_rpc("getbalance", p).dump_canonical() << "\n";
                return 0;
            }
            auto entries = load_wallet(wallet_path, passphrase);
            Decimal total;
            for (const auto& e : entries) {
                JsonObject p;
                p["address"] = JsonValue(e.address);
                JsonValue r = RpcClient::call(host, port, "getbalance", p, token);
                total += Decimal::parse(r.as_object().at("result").as_object().at("balance").as_string());
            }
            std::cout << "{\"total_balance\":\"" << total.to_string() << "\",\"addresses\":" << entries.size() << "}\n";
            return 0;
        }

        if (cmd == "sign-tx" && pos.size() >= 6) {
            auto entries = load_wallet(wallet_path, passphrase);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Sender address/label not found in wallet\n"; return 1; }
            P2PTxQKH tx;
            tx.from = e->address;
            tx.to = pos[2];
            tx.amount = Decimal::parse(pos[3]);
            tx.fee = Decimal::parse(pos[4]);
            tx.nonce = std::stoull(pos[5]);
            const bool is_pq = is_pq_pubkey_hex(e->pubkey_hex);
            tx.script = is_pq ? "76a91403" : "76a91400";
            tx.pubkey = e->pubkey_hex;
            int64_t leaf = -1;
            if (is_pq) {
                leaf = reserve_wallet_leaf_before_sign(wallet_path, e->pubkey_hex);
                if (leaf < 0) throw std::runtime_error("All 128 WOTS+ leaves exhausted for this key");
            }
            if (is_protocol_active(net_ver, 0, 7)) {
                tx.sign_for_network(hex_to_bytes(e->privkey_hex), net_ver, default_signature_scheme(), leaf);
            } else {
                tx.sign(hex_to_bytes(e->privkey_hex), default_signature_scheme(), leaf);
            }
            std::cout << tx.canonical_json() << "\n";
            return 0;
        }

        if (cmd == "qr-create" && pos.size() >= 6) {
            auto entries = load_wallet(wallet_path, passphrase);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Sender address/label not found in wallet\n"; return 1; }
            std::string to_qkh = pos[2];
            const WalletEntry* to_e = find_entry(entries, to_qkh);
            if (to_e) to_qkh = to_e->address;

            uint64_t nonce = 0;
            if (pos.size() >= 7) {
                nonce = std::stoull(pos[6]);
            } else {
                JsonObject bp;
                bp["address"] = JsonValue(e->address);
                JsonValue bresp = call_rpc("getbalance", bp);
                const auto& bres = bresp.as_object().at("result").as_object();
                nonce = static_cast<uint64_t>(
                    (bres.count("pending_nonce") ? bres.at("pending_nonce") : bres.at("nonce")).as_int());
            }

            P2PTxQKH tx;
            tx.from = e->address;
            tx.to = to_qkh;
            tx.amount = Decimal::parse(pos[3]);
            tx.fee = Decimal::parse(pos[4]);
            tx.nonce = nonce;
            tx.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
            tx.pubkey = e->pubkey_hex;
            int64_t leaf = -1;
            if (is_pq_pubkey_hex(e->pubkey_hex)) {
                auto chain_used = fetch_rpc_used_pq_leaves(host, port, token, e->address);
                size_t rem = wallet_remaining_leaves(wallet_path, e->pubkey_hex, chain_used);
                if (rem <= 20 && rem > 1) {
                    std::cerr << "WARNING: Only " << rem << " / " << QuantumHashSignatureScheme::LEAF_COUNT
                              << " WOTS+ signatures remaining for " << e->address << ". Run 'sweep' soon.\n";
                }
                leaf = reserve_wallet_leaf_before_sign(wallet_path, e->pubkey_hex, chain_used, true);
                if (leaf < 0) {
                    if (next_wallet_unused_leaf(wallet_path, e->pubkey_hex, chain_used, false) >= 0) {
                        throw std::runtime_error("Only reserved sweep leaf (#127) remains. Run 'quickpay_wallet sweep " + e->address + "' to rotate funds.");
                    }
                    throw std::runtime_error("All 128 WOTS+ leaves exhausted for this key");
                }
            }
            if (is_protocol_active(net_ver, 0, 7)) {
                tx.sign_for_network(hex_to_bytes(e->privkey_hex), net_ver, default_signature_scheme(), leaf);
            } else {
                tx.sign(hex_to_bytes(e->privkey_hex), default_signature_scheme(), leaf);
            }

            std::string qr_payload = tx.to_qr_payload();
            QrMatrix qr = encode_qr_byte_mode(qr_payload);
            save_qr_bmp(qr, pos[5], 6, 4);

            std::cout << "QR Payment Created (awaiting User B counter-signature)\n"
                      << "  File    : " << pos[5] << " (" << qr.size << "x" << qr.size << " modules)\n"
                      << "  From    : " << tx.from << "\n"
                      << "  To      : " << tx.to << "\n"
                      << "  Amount  : " << tx.amount.to_string() << "\n"
                      << "  Fee     : " << tx.fee.to_string() << "\n"
                      << "  Nonce   : " << tx.nonce << "\n"
                      << "  Payload : " << qr_payload << "\n"
                      << render_qr_ascii(qr);
            return 0;
        }

        if (cmd == "qr-read" && pos.size() >= 2) {
            std::string payload = (pos[1].rfind("QPQR1:", 0) == 0 || pos[1].rfind("QPQR-R:", 0) == 0)
                ? pos[1]
                : decode_qr_from_bmp(pos[1]);
            P2PTxQKH tx = P2PTxQKH::from_qr_payload(payload);
            const bool payer_pq = is_pq_pubkey_hex(tx.pubkey);
            const size_t a_sig_len = payer_pq ? QuantumHashSignatureScheme::SIG_HEX_LEN : 128;
            bool a_ok = (tx.sig.size() >= a_sig_len) && (payer_pq
                ? quantum_signature_scheme().verify(tx.pubkey, tx.signing_payload_bytes(), tx.sig.substr(0, a_sig_len))
                : default_signature_scheme().verify(tx.pubkey, tx.signing_payload_bytes(), tx.sig.substr(0, a_sig_len)));
            bool both_ok = tx.verify_signature();
            std::cout << "QR Payment Decoded\n"
                      << "  From          : " << tx.from << "\n"
                      << "  To            : " << tx.to << "\n"
                      << "  Amount        : " << tx.amount.to_string() << "\n"
                      << "  Fee           : " << tx.fee.to_string() << "\n"
                      << "  Nonce         : " << tx.nonce << "\n"
                      << "  Payer Sig OK  : " << (a_ok ? "true" : "false") << "\n"
                      << "  Mutual Sig OK : " << (both_ok ? "true" : "false (awaiting User B)") << "\n";
            return 0;
        }

        if (cmd == "qr-accept" && pos.size() >= 3) {
            auto entries = load_wallet(wallet_path, passphrase);
            const WalletEntry* rec = find_entry(entries, pos[1]);
            if (!rec) { std::cerr << "Recipient address/label not found in wallet\n"; return 1; }
            std::string payload = (pos[2].rfind("QPQR1:", 0) == 0 || pos[2].rfind("QPQR-R:", 0) == 0)
                ? pos[2]
                : decode_qr_from_bmp(pos[2]);
            P2PTxQKH tx = P2PTxQKH::from_qr_payload(payload);
            int64_t rec_leaf = -1;
            if (is_pq_pubkey_hex(rec->pubkey_hex)) {
                auto chain_used = fetch_rpc_used_pq_leaves(host, port, token, rec->address);
                rec_leaf = reserve_wallet_leaf_before_sign(wallet_path, rec->pubkey_hex, chain_used);
                if (rec_leaf < 0) throw std::runtime_error("All 128 WOTS+ leaves exhausted for recipient key");
            }
            if (is_protocol_active(net_ver, 0, 7)) {
                tx.counter_sign_recipient_for_network(hex_to_bytes(rec->privkey_hex), rec->pubkey_hex, net_ver, default_signature_scheme(), rec_leaf);
            } else {
                tx.counter_sign_recipient(hex_to_bytes(rec->privkey_hex), rec->pubkey_hex, default_signature_scheme(), rec_leaf);
            }

            JsonObject sp;
            sp["tx"] = JsonValue(tx.to_json_object());
            JsonValue resp = call_rpc("sendrawtransaction", sp);
            if (!resp.as_object().at("error").is_null()) {
                std::cerr << resp.dump_canonical() << "\n";
                return 1;
            }
            std::cout << resp.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
            return 0;
        }

        if (cmd == "sweep" && pos.size() >= 2) {
            auto entries = load_wallet(wallet_path, passphrase);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) throw std::runtime_error("Source address not found in wallet: " + pos[1]);
            std::vector<uint8_t> priv_bytes = hex_to_bytes(e->privkey_hex);
            int64_t leaf = -1;
            if (is_pq_pubkey_hex(e->pubkey_hex)) {
                auto chain_used = fetch_rpc_used_pq_leaves(host, port, token, e->address);
                leaf = reserve_wallet_leaf_before_sign(wallet_path, e->pubkey_hex, chain_used, false);
                if (leaf < 0) throw std::runtime_error("All 128 WOTS+ leaves exhausted for this key");
            }
            JsonObject bp;
            bp["address"] = JsonValue(e->address);
            JsonValue br = call_rpc("getbalance", bp);
            const auto& bo = br.as_object().at("result").as_object();
            Decimal spendable = Decimal::parse(bo.at("balance").as_string());
            uint64_t nonce = static_cast<uint64_t>(bo.at("nonce").as_int());
            JsonObject ep;
            ep["blocks"] = JsonValue(1);
            ep["weight"] = JsonValue(is_pq_pubkey_hex(e->pubkey_hex) ? 5000 : 320);
            Decimal fee = Decimal::parse(call_rpc("estimatefee", ep).as_object().at("result").as_object().at("estimated_fee").as_string());
            if (spendable <= fee) {
                throw std::runtime_error("Spendable balance does not cover sweep fee (" + fee.to_string() + " QP)");
            }
            auto new_priv = generate_random_privkey();
            auto new_pub = derive_proto_pubkey(new_priv);
            std::string new_addr = derive_qkh_address(new_pub);
            std::string new_label = e->label.empty() ? "Rotated Address" : (e->label + " (Rotated)");
            const std::string from_addr = e->address;
            const std::string from_pub = e->pubkey_hex;
            entries.push_back({new_label, new_addr, bytes_to_hex(new_pub), bytes_to_hex(new_priv)});
            save_wallet(wallet_path, entries, passphrase);

            P2PTxQKH tx;
            tx.from = from_addr;
            tx.to = new_addr;
            tx.amount = spendable - fee;
            tx.fee = fee;
            tx.nonce = nonce;
            tx.script = is_pq_pubkey_hex(from_pub) ? "76a91403" : "76a91400";
            tx.pubkey = from_pub;
            if (is_protocol_active(net_ver, 0, 7)) {
                tx.sign_for_network(priv_bytes, net_ver, default_signature_scheme(), leaf);
            } else {
                tx.sign(priv_bytes, default_signature_scheme(), leaf);
            }

            JsonObject sp;
            sp["tx"] = JsonValue(tx.to_json_object());
            JsonValue sr = call_rpc("sendrawtransaction", sp);
            std::cout << "Swept " << tx.amount.to_string() << " QP to " << new_addr << "\n"
                      << "TxID: " << sr.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
            return 0;
        }

        if (cmd == "qpl-upgrade" && pos.size() >= 2) {
            auto entries = load_wallet(wallet_path, passphrase);
            WalletEntry* e = nullptr;
            for (auto& item : entries) {
                if (item.address == pos[1] || (!item.label.empty() && item.label == pos[1])) {
                    e = &item;
                    break;
                }
            }
            if (!e) throw std::runtime_error("Source address not found in wallet: " + pos[1]);
            if (!is_pq_pubkey_hex(e->pubkey_hex)) {
                throw std::runtime_error("QPL-Upgrade only applies to QP-PQ-SHA3 quantum accounts.");
            }
            const std::string from_addr = e->address;
            const std::string from_pub = e->pubkey_hex;
            const std::vector<uint8_t> priv_bytes = hex_to_bytes(e->privkey_hex);

            JsonObject bp;
            bp["address"] = JsonValue(from_addr);
            JsonValue bresp = call_rpc("getbalance", bp);
            const auto& bo = bresp.as_object().at("result").as_object();
            Decimal spendable = Decimal::parse(bo.at("balance").as_string());
            uint64_t nonce = static_cast<uint64_t>(bo.at("nonce").as_int());

            JsonObject ap;
            ap["address"] = JsonValue(from_addr);
            ap["page"] = JsonValue(1);
            ap["limit"] = JsonValue(50);
            JsonValue aresp = call_rpc("getaddresstxs", ap);
            const auto& ao = aresp.as_object().at("result").as_object();
            uint64_t epoch = ao.count("pq_epoch") ? static_cast<uint64_t>(ao.at("pq_epoch").as_int()) : 0;
            if (ao.count("active_pq_pubkey") && ao.at("active_pq_pubkey").is_string()) {
                std::string active_pk = ao.at("active_pq_pubkey").as_string();
                if (!active_pk.empty() && active_pk != from_pub) {
                    throw std::runtime_error("Wallet key is out of sync with on-chain Epoch " + std::to_string(epoch) + " active pubkey.");
                }
            }
            std::set<uint32_t> chain_used;
            if (ao.count("used_pq_leaves") && ao.at("used_pq_leaves").is_array()) {
                for (const auto& lv : ao.at("used_pq_leaves").as_array()) {
                    if (lv.is_int() && lv.as_int() >= 0 &&
                        static_cast<uint64_t>(lv.as_int()) < QuantumHashSignatureScheme::LEAF_COUNT) {
                        chain_used.insert(static_cast<uint32_t>(lv.as_int()));
                    }
                }
            }
            if (chain_used.size() < P2PTxQKH::QPL_MIN_USED_LEAVES) {
                throw std::runtime_error("QPL-Upgrade requires at least 13/128 used leaves on-chain.");
            }
            std::string ref_txid;
            if (ao.count("qpl_ref_txid") && ao.at("qpl_ref_txid").is_string()) {
                std::string cand = ao.at("qpl_ref_txid").as_string();
                if (cand.size() == 64) ref_txid = cand;
            }
            if (ref_txid.empty() && ao.count("transactions") && ao.at("transactions").is_array()) {
                for (const auto& tv : ao.at("transactions").as_array()) {
                    const auto& to = tv.as_object();
                    int64_t confs = to.at("confirmations").as_int();
                    std::string dir = to.at("direction").as_string();
                    std::string to_a = to.at("to").as_string();
                    if (confs > 0 && (dir == "coinbase" || dir == "receive" || to_a == from_addr)) {
                        std::string cand = to.at("tx_id").as_string();
                        if (cand.size() == 64) { ref_txid = cand; break; }
                    }
                }
            }
            if (ref_txid.empty()) {
                throw std::runtime_error("No confirmed incoming/coinbase txid for QPL-Upgrade reference.");
            }

            JsonObject ep;
            ep["blocks"] = JsonValue(1);
            ep["weight"] = JsonValue(5600);
            Decimal fee = Decimal::parse(call_rpc("estimatefee", ep).as_object().at("result").as_object().at("estimated_fee").as_string());
            Decimal cost = Decimal::from_raw(P2PTxQKH::QPL_UPGRADE_COST_RAW);
            if (spendable < cost + fee) {
                throw std::runtime_error("Insufficient spendable balance for QPL-Upgrade");
            }

            int64_t leaf = reserve_wallet_leaf_before_sign(wallet_path, from_pub, chain_used, false);
            if (leaf < 0) throw std::runtime_error("No unused WOTS+ leaf available to sign QPL-Upgrade.");

            auto new_priv = generate_random_privkey();
            auto new_pub = derive_proto_pubkey(new_priv);
            std::string new_pub_hex = bytes_to_hex(new_pub);
            std::string new_priv_hex = bytes_to_hex(new_priv);

            P2PTxQKH tx;
            tx.from = from_addr;
            tx.to = P2PTxQKH::build_qpl_upgrade_to_field(net_ver, from_addr, from_pub, epoch, new_pub_hex, ref_txid);
            tx.amount = cost;
            tx.fee = fee;
            tx.nonce = nonce;
            tx.script = P2PTxQKH::QPL_UPGRADE_SCRIPT;
            tx.pubkey = from_pub;
            if (is_protocol_active(net_ver, 0, 7)) {
                tx.sign_for_network(priv_bytes, net_ver, default_signature_scheme(), leaf);
            } else {
                tx.sign(priv_bytes, default_signature_scheme(), leaf);
            }

            JsonObject sp;
            sp["tx"] = JsonValue(tx.to_json_object());
            JsonValue resp = call_rpc("sendrawtransaction", sp);
            if (!resp.as_object().at("error").is_null()) {
                std::cerr << resp.dump_canonical() << "\n";
                return 1;
            }
            e->pubkey_hex = new_pub_hex;
            e->privkey_hex = new_priv_hex;
            save_wallet(wallet_path, entries, passphrase);
            std::cout << "QPL-Upgrade broadcasted! Epoch " << epoch << " -> " << (epoch + 1)
                      << " | txid=" << resp.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
            return 0;
        }

        if (cmd == "send" && pos.size() >= 4) {
            if (pos.size() >= 8 && std::string(pos[1]).find('.') != std::string::npos) {
                std::string r_host = pos[1];
                uint16_t r_port = static_cast<uint16_t>(std::stoi(pos[2]));
                std::vector<uint8_t> priv = hex_to_bytes(pos[3]);
                std::string pub_hex = pos[4];
                std::string from_qkh = derive_qkh_address(hex_to_bytes(pub_hex));
                JsonObject bp;
                bp["address"] = JsonValue(from_qkh);
                JsonValue rbresp = RpcClient::call(r_host, r_port, "getbalance", bp, token);
                const auto& rbres = rbresp.as_object().at("result").as_object();
                uint64_t nonce = static_cast<uint64_t>(
                    (rbres.count("pending_nonce") ? rbres.at("pending_nonce") : rbres.at("nonce")).as_int());
                P2PTxQKH tx;
                tx.from = from_qkh;
                tx.to = pos[5];
                tx.amount = Decimal::parse(pos[6]);
                tx.fee = Decimal::parse(pos[7]);
                tx.nonce = nonce;
                tx.script = is_pq_pubkey_hex(pub_hex) ? "76a91403" : "76a91400";
                tx.pubkey = pub_hex;
                int64_t direct_leaf = -1;
                if (is_pq_pubkey_hex(pub_hex)) {
                    auto used = fetch_rpc_used_pq_leaves(r_host, r_port, token, from_qkh);
                    for (uint32_t i = 0; i < static_cast<uint32_t>(QuantumHashSignatureScheme::LEAF_COUNT); ++i) {
                        if (used.count(i) == 0) {
                            direct_leaf = static_cast<int64_t>(i);
                            break;
                        }
                    }
                    if (direct_leaf < 0) {
                        throw std::runtime_error("All 128 WOTS+ leaves exhausted for this key");
                    }
                }
                if (is_protocol_active(net_ver, 0, 7)) {
                    tx.sign_for_network(priv, net_ver, default_signature_scheme(), direct_leaf);
                } else {
                    tx.sign(priv, default_signature_scheme(), direct_leaf);
                }
                JsonObject sp;
                sp["tx"] = JsonValue(tx.to_json_object());
                JsonValue resp = RpcClient::call(r_host, r_port, "sendrawtransaction", sp, token);
                if (!resp.as_object().at("error").is_null()) {
                    std::cerr << resp.dump_canonical() << "\n";
                    return 1;
                }
                std::cout << resp.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
                return 0;
            }

            auto entries = load_wallet(wallet_path, passphrase);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Sender address/label not found in wallet\n"; return 1; }
            std::string to_qkh = pos[2];
            const WalletEntry* to_e = find_entry(entries, to_qkh);
            if (to_e) to_qkh = to_e->address;

            Decimal amount = Decimal::parse(pos[3]);
            Decimal fee = (pos.size() >= 5) ? Decimal::parse(pos[4]) : Decimal::parse("0.01000000");

            JsonObject bp;
            bp["address"] = JsonValue(e->address);
            JsonValue bal_resp = call_rpc("getbalance", bp);
            const auto& bres = bal_resp.as_object().at("result").as_object();
            uint64_t nonce = static_cast<uint64_t>(
                (bres.count("pending_nonce") ? bres.at("pending_nonce") : bres.at("nonce")).as_int());

            P2PTxQKH tx;
            tx.from = e->address;
            tx.to = to_qkh;
            tx.amount = amount;
            tx.fee = fee;
            tx.nonce = nonce;
            const bool is_pq = is_pq_pubkey_hex(e->pubkey_hex);
            tx.script = is_pq ? "76a91403" : "76a91400";
            tx.pubkey = e->pubkey_hex;
            int64_t leaf = -1;
            if (is_pq) {
                auto chain_used = fetch_rpc_used_pq_leaves(host, port, token, e->address);
                leaf = reserve_wallet_leaf_before_sign(wallet_path, e->pubkey_hex, chain_used);
                if (leaf < 0) throw std::runtime_error("All 128 WOTS+ leaves exhausted for this key");
            }
            if (is_protocol_active(net_ver, 0, 7)) {
                tx.sign_for_network(hex_to_bytes(e->privkey_hex), net_ver, default_signature_scheme(), leaf);
            } else {
                tx.sign(hex_to_bytes(e->privkey_hex), default_signature_scheme(), leaf);
            }

            JsonObject sp;
            sp["tx"] = JsonValue(tx.to_json_object());
            JsonValue resp = call_rpc("sendrawtransaction", sp);
            if (!resp.as_object().at("error").is_null()) {
                std::cerr << resp.dump_canonical() << "\n";
                return 1;
            }
            std::cout << resp.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
            return 0;
        }

        print_usage();
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Wallet error: " << ex.what() << "\n";
        return 1;
    }
}
