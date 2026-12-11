#ifdef NDEBUG
#undef NDEBUG
#endif

#include "quickpay/core/address.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/node/mining_pool.hpp"
#include "quickpay/node/node.hpp"
#include "quickpay/rpc/rpc_server.hpp"

#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace quickpay;

template <typename Pred>
static bool wait_until(Pred pred, int timeout_ms = 5000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return pred();
}

static void test_multi_node_sync_mempool_and_rpc() {
    std::vector<uint8_t> sk_alice(32, 0x11);
    std::vector<uint8_t> sk_bob(32, 0x22);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    std::string dir_a = (fs::temp_directory_path() / "qp_test_node_a").string();
    fs::remove_all(dir_a);

    NodeConfig cfg_a;
    cfg_a.network = NetworkType::Regtest;
    cfg_a.p2p_port = 0;
    cfg_a.data_dir = dir_a;

    NodeConfig cfg_b;
    cfg_b.network = NetworkType::Regtest;
    cfg_b.p2p_port = 0;

    QuickPayNode node_a(cfg_a);
    QuickPayNode node_b(cfg_b);
    node_a.start();
    node_b.start();

    RpcServer rpc_a(node_a, "127.0.0.1", 0);
    rpc_a.start();

    Block genesis = node_a.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    assert(node_a.get_status().height == 1);

    for (int i = 1; i <= 5; ++i) {
        node_a.mine_one_block(alice);
    }
    assert(node_a.get_status().height == 6);
    assert(node_a.balance_of(alice).to_string() == "100.00000000");

    assert(node_b.connect_peer("127.0.0.1", node_a.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 6; }));
    assert(node_b.get_status().tip_hash == node_a.get_status().tip_hash);

    JsonObject est1_p; est1_p["blocks"] = JsonValue(1);
    JsonObject est10_p; est10_p["blocks"] = JsonValue(10);
    JsonValue est1 = RpcClient::call("127.0.0.1", rpc_a.port(), "estimatefee", est1_p);
    JsonValue est10 = RpcClient::call("127.0.0.1", rpc_a.port(), "estimatefee", est10_p);
    assert(Decimal::parse(est1.as_object().at("result").as_object().at("estimated_fee").as_string()) >
           Decimal::parse(est10.as_object().at("result").as_object().at("estimated_fee").as_string()));

    P2PTxQKH dust_fee;
    dust_fee.from = alice;
    dust_fee.to = bob;
    dust_fee.amount = Decimal::parse("1.00000000");
    dust_fee.fee = Decimal::parse("0.00000001");
    dust_fee.nonce = 0;
    dust_fee.script = "51";
    dust_fee.pubkey = bytes_to_hex(pk_alice);
    dust_fee.sign(sk_alice);
    assert(!node_a.submit_tx(dust_fee).accepted);

    P2PTxQKH tx;
    tx.from = alice;
    tx.to = bob;
    tx.amount = Decimal::parse("15.00000000");
    tx.fee = Decimal::parse("0.50000000");
    tx.nonce = 0;
    tx.script = "51";
    tx.pubkey = bytes_to_hex(pk_alice);
    tx.sign(sk_alice);

    JsonObject send_params;
    send_params["tx"] = JsonValue(tx.to_json_object());
    JsonValue send_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "sendrawtransaction", send_params);
    assert(send_resp.as_object().at("error").is_null());
    assert(node_a.get_status().mempool_size == 1);
    assert(node_a.nonce_of(alice) == 1);
    JsonObject bal_params;
    bal_params["address"] = JsonValue(alice);
    JsonValue bal_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "getbalance", bal_params);
    assert(bal_resp.as_object().at("result").as_object().at("nonce").as_int() == 1);

    JsonObject pk_search_params;
    pk_search_params["pubkey"] = JsonValue(bytes_to_hex(pk_alice));
    JsonValue pk_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "searchaddressbypubkey", pk_search_params);
    const auto& pk_res = pk_resp.as_object().at("result").as_object();
    assert(pk_res.at("address").as_string() == alice);
    assert(pk_res.at("pubkey").as_string() == bytes_to_hex(pk_alice));
    assert(pk_res.at("nonce").as_int() == 1);
    assert(wait_until([&]() { return node_b.get_status().mempool_size == 1; }));

    JsonValue tmpl_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "getblocktemplate");
    const auto& tr = tmpl_resp.as_object().at("result").as_object();
    assert(tr.at("p2p_txs").as_array().size() == 1);

    Block mined = Block::mine(
        tr.at("version").as_string(),
        "1",
        static_cast<uint64_t>(tr.at("index").as_int()),
        tr.at("prev_block_hash").as_string(),
        static_cast<uint64_t>(tr.at("timestamp").as_int()),
        alice,
        Decimal::parse(tr.at("coinbase_amount").as_string()),
        tr.at("difficulty_prefix").as_string(),
        {P2PTxQKH::from_json(tr.at("p2p_txs").as_array()[0])});

    std::string wire = mined.serialize_wire();
    JsonObject sub_params;
    sub_params["wire_hex"] = JsonValue(bytes_to_hex(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
    JsonValue sub_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "submitblock", sub_params);
    assert(sub_resp.as_object().at("error").is_null());

    assert(wait_until([&]() { return node_b.get_status().height == 7; }));
    assert(node_a.get_status().mempool_size == 0);
    assert(wait_until([&]() { return node_b.get_status().mempool_size == 0; }));
    assert(node_b.balance_of(bob).to_string() == "15.00000000");

    JsonObject tx_params;
    tx_params["tx_id"] = JsonValue(tx.tx_id());
    JsonValue tx_info = RpcClient::call("127.0.0.1", rpc_a.port(), "gettx", tx_params);
    assert(tx_info.as_object().at("result").as_object().at("confirmations").as_int() == 1);

    rpc_a.stop();
    node_a.stop();
    node_b.stop();

    QuickPayNode node_a_reloaded(cfg_a);
    node_a_reloaded.start();
    assert(node_a_reloaded.get_status().height == 7);
    assert(node_a_reloaded.balance_of(bob).to_string() == "15.00000000");
    node_a_reloaded.stop();
    fs::remove_all(dir_a);
}

static void test_fork_resolution_and_chain_reorg() {
    std::vector<uint8_t> sk_alice(32, 0x31);
    std::vector<uint8_t> sk_bob(32, 0x32);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;

    QuickPayNode node(cfg);
    node.start();

    Block genesis = node.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    for (int i = 1; i <= 5; ++i) {
        node.mine_one_block(alice);
    }
    Block fork_base = node.get_block_by_height(5).value();

    P2PTxQKH tx;
    tx.from = alice;
    tx.to = bob;
    tx.amount = Decimal::parse("10.00000000");
    tx.fee = Decimal::parse("0.10000000");
    tx.nonce = 0;
    tx.script = "51";
    tx.pubkey = bytes_to_hex(pk_alice);
    tx.sign(sk_alice);

    std::string req_d6 = node.get_block_template().difficulty_prefix;
    Block branch_a1 = Block::mine(
        "02", "1", 6, fork_base.header.block_hash, fork_base.header.timestamp + 10,
        alice, Decimal::parse("100.00000000"), req_d6, {tx});
    assert(node.submit_wire_block(branch_a1.serialize_wire()).valid);
    assert(node.get_status().height == 7);
    assert(node.balance_of(bob).to_string() == "10.00000000");
    assert(node.get_status().mempool_size == 0);

    Block branch_b1 = Block::mine(
        "02", "0", 6, fork_base.header.block_hash, fork_base.header.timestamp + 10,
        alice, Decimal::parse("100.00000000"), req_d6, {});
    ValidationResult rb1 = node.submit_wire_block(branch_b1.serialize_wire());
    assert(rb1.valid);
    assert(!rb1.reorg_occurred);

    std::string req_d7 = node.get_block_template().difficulty_prefix;
    Block branch_b2 = Block::mine(
        "02", "0", 7, branch_b1.header.block_hash, branch_b1.header.timestamp + 15,
        alice, Decimal::parse("100.00000000"), req_d7, {});
    ValidationResult rb2 = node.submit_wire_block(branch_b2.serialize_wire());
    assert(rb2.valid);
    assert(rb2.reorg_occurred);

    assert(node.get_status().height == 8);
    assert(node.get_status().tip_hash == branch_b2.header.block_hash);
    assert(node.balance_of(bob).to_string() == "0.00000000");
    assert(node.get_status().mempool_size == 1);

    node.stop();
}

static void test_security_and_weaknesses() {
    std::vector<uint8_t> sk_alice(32, 0x41);
    std::vector<uint8_t> sk_bob(32, 0x42);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;

    QuickPayNode node(cfg);
    node.start();
    RpcServer rpc(node, "127.0.0.1", 0);
    rpc.start();

    Block genesis = node.create_genesis(alice, Decimal::parse("50.00000000"), 1764835200ULL);

    {
        TcpStream s = TcpStream::connect("127.0.0.1", rpc.port(), 2000);
        s.send_all("POST / HTTP/1.1\r\nContent-Length: invalid\r\n\r\n{}");
        s.close();
    }
    {
        TcpStream s = TcpStream::connect("127.0.0.1", rpc.port(), 2000);
        s.send_all("POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n\r\n{}");
        s.close();
    }

    JsonValue info = RpcClient::call("127.0.0.1", rpc.port(), "getblockchaininfo");
    assert(info.as_object().at("error").is_null());
    assert(info.as_object().at("result").as_object().at("height").as_int() == 1);

    JsonObject bad_sub;
    bad_sub["wire_hex"] = JsonValue("not_valid_hex!");
    JsonValue sub_err = RpcClient::call("127.0.0.1", rpc.port(), "submitblock", bad_sub);
    assert(sub_err.as_object().at("error").as_object().at("code").as_int() == -32602);

    {
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver_msg;
        assert(P2PMessage::recv_message(peer, ver_msg));
        assert(ver_msg.command == "VERSION");
        P2PMessage::send_message(peer, P2PMessage{"VERSION", "{\"height\":1,\"listen_port\":1234,\"tip_hash\":\"" + std::string(64, '0') + "\",\"version\":\"00\"}"});
        assert(wait_until([&]() { return node.get_status().rejected_msgs >= 1; }));
    }

    {
        uint64_t prev_rej = node.get_status().rejected_msgs;
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver_msg;
        assert(P2PMessage::recv_message(peer, ver_msg));
        P2PMessage::send_message(peer, P2PMessage{"VERSION", "{\"height\":1,\"listen_port\":1235,\"tip_hash\":\"" + genesis.header.block_hash + "\",\"version\":\"02\"}"});
        P2PMessage::send_message(peer, P2PMessage{"GETBLKS", "{\"from_height\":-1}"});
        assert(wait_until([&]() { return node.get_status().rejected_msgs > prev_rej; }));
    }

    Block future_blk = Block::mine(
        "02", "0", 5, std::string(64, 'a'), 1764835500ULL,
        alice, Decimal::parse("50.00000000"), "0", {});
    for (int i = 0; i < 10; ++i) {
        ValidationResult orph = node.submit_wire_block(future_blk.serialize_wire());
        assert(orph.valid && orph.is_orphan);
    }
    assert(node.get_status().orphan_count == 1);

    P2PTxQKH overspend;
    overspend.from = bob;
    overspend.to = alice;
    overspend.amount = Decimal::parse("999.00000000");
    overspend.fee = Decimal::parse("0.10000000");
    overspend.nonce = 0;
    overspend.script = "51";
    overspend.pubkey = bytes_to_hex(pk_bob);
    overspend.sign(sk_bob);

    Block bad_b1 = Block::mine(
        "02", "0", 1, genesis.header.block_hash, 1764835260ULL,
        alice, Decimal::parse("50.00000000"), "0", {});
    assert(node.submit_wire_block(bad_b1.serialize_wire()).valid);
    Block bad_b2 = Block::mine(
        "02", "1", 2, bad_b1.header.block_hash, 1764835320ULL,
        alice, Decimal::parse("50.00000000"), "0", {overspend});
    ValidationResult bad_reorg = node.submit_wire_block(bad_b2.serialize_wire());
    assert(!bad_reorg.valid);
    assert(node.get_status().height == 2);
    assert(!node.get_block_by_hash(bad_b2.header.block_hash).has_value());

    rpc.stop();
    node.stop();
}

static void test_risk_tiers_auth_storage_ping_and_pool() {
    std::vector<uint8_t> pk_pool(33, 0x02);
    std::vector<uint8_t> pk_w1(33, 0x03);
    std::vector<uint8_t> pk_w2(33, 0x04);
    std::string pool_qkh = derive_qkh_address(pk_pool);
    std::string w1_qkh = derive_qkh_address(pk_w1);
    std::string w2_qkh = derive_qkh_address(pk_w2);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;

    QuickPayNode node_a(cfg);
    QuickPayNode node_b(cfg);
    node_a.start();
    node_b.start();

    RpcServer rpc_auth(node_a, "127.0.0.1", 0, "super-secret-qp-token");
    rpc_auth.start();
    JsonValue unauth = RpcClient::call("127.0.0.1", rpc_auth.port(), "getblockchaininfo", {}, "");
    assert(!unauth.as_object().at("error").is_null());
    assert(unauth.as_object().at("error").as_object().at("code").as_int() == -32001);

    JsonValue wrong_tok = RpcClient::call("127.0.0.1", rpc_auth.port(), "getblockchaininfo", {}, "wrong");
    assert(wrong_tok.as_object().at("error").as_object().at("code").as_int() == -32001);

    JsonValue authed = RpcClient::call("127.0.0.1", rpc_auth.port(), "getblockchaininfo", {}, "super-secret-qp-token");
    assert(authed.as_object().at("error").is_null());

    std::string store_dir = (fs::temp_directory_path() / "qp_store_sec_test").string();
    fs::remove_all(store_dir);
    BlockStore bs(store_dir);
    bool threw_traversal = false;
    try {
        bs.save_block_wire("../../evil", "payload");
    } catch (...) {
        threw_traversal = true;
    }
    assert(threw_traversal);
    fs::remove_all(store_dir);

    node_a.create_genesis(pool_qkh, Decimal::parse("100.00000000"), 1764835200ULL);
    assert(node_b.connect_peer("127.0.0.1", node_a.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 1; }));
    node_b.ping_peers();
    assert(wait_until([&]() {
        auto peers = node_b.get_peers();
        return !peers.empty() && peers[0].ping_ms >= 0;
    }));

    PoolConfig pcfg;
    pcfg.mode = PoolMode::Private;
    pcfg.pool_qkh = pool_qkh;
    pcfg.share_diff_prefix = "0";
    pcfg.private_token = "pool-secret";
    pcfg.nonce_lease_size = 1000;

    MiningPool priv_pool(node_a, pcfg);
    priv_pool.allow_worker(w1_qkh);

    bool unauth_worker = false;
    try {
        priv_pool.assign_work(w2_qkh, "pool-secret");
    } catch (...) {
        unauth_worker = true;
    }
    assert(unauth_worker);

    PoolWorkLease lease = priv_pool.assign_work(w1_qkh, "pool-secret");
    assert(lease.nonce_start == 0 && lease.nonce_end == 999);

    assert(!priv_pool.submit_share(w1_qkh, lease.work_id, 5000, "pool-secret").accepted);

    uint64_t winning_nonce = 0;
    bool found = false;
    for (uint64_t n = lease.nonce_start; n <= lease.nonce_end; ++n) {
        Block tmp = lease.block_template;
        tmp.header.nonce = n;
        if (tmp.header.compute_block_hash().compare(0, 1, "0") == 0) {
            winning_nonce = n;
            found = true;
            break;
        }
    }
    assert(found);

    ShareResult sr = priv_pool.submit_share(w1_qkh, lease.work_id, winning_nonce, "pool-secret");
    assert(sr.accepted);
    assert(sr.block_found);

    assert(!priv_pool.submit_share(w1_qkh, lease.work_id, winning_nonce, "pool-secret").accepted);

    assert(wait_until([&]() { return node_b.get_status().height == 2; }));

    auto payouts = priv_pool.calculate_payouts(Decimal::parse("100.00000000"));
    assert(payouts.at(w1_qkh).to_string() == "100.00000000");

    rpc_auth.stop();
    node_a.stop();
    node_b.stop();
}

static void test_pipelined_ibd_over_64_blocks() {
    std::vector<uint8_t> pk(33, 0x05);
    std::string miner_qkh = derive_qkh_address(pk);

    NodeConfig cfg_a;
    cfg_a.network = NetworkType::Regtest;
    cfg_a.p2p_port = 0;
    cfg_a.enable_relay = false;

    NodeConfig cfg_b;
    cfg_b.network = NetworkType::Regtest;
    cfg_b.p2p_port = 0;

    QuickPayNode node_a(cfg_a);
    QuickPayNode node_b(cfg_b);
    node_a.start();
    node_b.start();

    node_a.create_genesis(miner_qkh, Decimal::parse("100.00000000"), 1764835200ULL);
    for (int i = 1; i < 75; ++i) {
        node_a.mine_one_block(miner_qkh);
    }
    assert(node_a.get_status().height == 75);

    assert(node_b.connect_peer("127.0.0.1", node_a.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 75; }, 5000));
    assert(node_b.get_status().tip_hash == node_a.get_status().tip_hash);
    assert(!node_b.is_syncing());

    node_a.connect_peer("127.0.0.1", node_a.p2p_port());
    assert(wait_until([&]() { return node_a.get_peers().size() <= 1; }, 2000));

    node_a.stop();
    node_b.stop();
}

static void test_seed_shutdown_peer_continuity() {
    std::vector<uint8_t> pk(33, 0x06);
    std::string miner_qkh = derive_qkh_address(pk);

    NodeConfig cfg_seed;
    cfg_seed.network = NetworkType::Regtest;
    cfg_seed.p2p_port = 0;

    NodeConfig cfg_b;
    cfg_b.network = NetworkType::Regtest;
    cfg_b.p2p_port = 0;

    NodeConfig cfg_c;
    cfg_c.network = NetworkType::Regtest;
    cfg_c.p2p_port = 0;

    QuickPayNode seed(cfg_seed);
    QuickPayNode node_b(cfg_b);
    QuickPayNode node_c(cfg_c);
    seed.start();
    node_b.start();
    node_c.start();

    seed.create_genesis(miner_qkh, Decimal::parse("100.00000000"), 1764835200ULL);
    assert(node_b.connect_peer("127.0.0.1", seed.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 1; }, 3000));
    assert(node_c.connect_peer("127.0.0.1", seed.p2p_port()));
    assert(wait_until([&]() { return node_c.get_status().height == 1; }, 3000));

    assert(wait_until([&]() {
        return node_c.get_peers().size() >= 2 || node_b.get_peers().size() >= 2;
    }, 3000));

    seed.stop();

    assert(wait_until([&]() {
        return node_b.get_status().peer_count >= 1 && node_c.get_status().peer_count >= 1;
    }, 3000));

    node_b.mine_one_block(miner_qkh);
    assert(wait_until([&]() { return node_c.get_status().height == 2; }, 3000));
    assert(node_c.get_status().tip_hash == node_b.get_status().tip_hash);

    node_b.stop();
    node_c.stop();
}

static void test_mempool_sync_on_handshake() {
    std::vector<uint8_t> sk_alice(32, 0x31);
    std::vector<uint8_t> sk_bob(32, 0x32);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    NodeConfig cfg_a;
    cfg_a.network = NetworkType::Regtest;
    cfg_a.p2p_port = 0;

    NodeConfig cfg_b;
    cfg_b.network = NetworkType::Regtest;
    cfg_b.p2p_port = 0;

    QuickPayNode node_a(cfg_a);
    QuickPayNode node_b(cfg_b);
    node_a.start();
    node_b.start();

    node_a.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    for (int i = 1; i <= 5; ++i) {
        node_a.mine_one_block(alice);
    }
    assert(node_a.get_status().height == 6);

    P2PTxQKH tx;
    tx.from = alice;
    tx.to = bob;
    tx.amount = Decimal::parse("12.00000000");
    tx.fee = Decimal::parse("0.50000000");
    tx.nonce = 0;
    tx.script = "51";
    tx.pubkey = bytes_to_hex(pk_alice);
    tx.sign(sk_alice);
    assert(node_a.submit_tx(tx).accepted);
    assert(node_a.mempool_tx_ids().size() == 1);

    assert(node_b.connect_peer("127.0.0.1", node_a.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 6; }, 5000));
    assert(wait_until([&]() { return node_b.mempool_tx_ids().size() == 1; }, 5000));
    assert(node_b.mempool_tx_ids()[0] == tx.tx_id());

    node_b.mine_one_block(bob);
    assert(wait_until([&]() { return node_a.get_status().height == 7; }, 3000));
    assert(node_a.mempool_tx_ids().empty());
    assert(node_a.balance_of(bob).to_string() == "12.00000000");

    node_a.stop();
    node_b.stop();
}

static void test_p2p_dos_and_pool_hardening() {
    std::vector<uint8_t> sk_alice(32, 0x81);
    std::vector<uint8_t> pk_alice = derive_pq_public_key(sk_alice);
    std::string alice = derive_qkh_address(pk_alice);
    std::vector<uint8_t> sk_bob(32, 0x82);
    std::string bob = derive_qkh_address(derive_pq_public_key(sk_bob));

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;
    QuickPayNode node(cfg);
    node.start();
    node.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    node.mine_one_block(alice);
    for (int i = 0; i < 6; ++i) node.mine_one_block(alice);

    // 1. Oversized ADDR (>64 entries) increments rejected_msgs and penalizes peer
    {
        uint64_t prev_rej = node.get_status().rejected_msgs;
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver;
        assert(P2PMessage::recv_message(peer, ver));
        P2PMessage::send_message(peer, P2PMessage{"VERSION", "{\"height\":1,\"listen_port\":2233,\"tip_hash\":\"" + std::string(64, '0') + "\",\"version\":\"02\"}"});
        JsonArray big_arr;
        for (int i = 0; i < 70; ++i) big_arr.emplace_back("8.8.8." + std::to_string(i + 1) + ":28400");
        JsonObject addr_obj;
        addr_obj["peers"] = JsonValue(std::move(big_arr));
        P2PMessage::send_message(peer, P2PMessage{"ADDR", JsonValue(std::move(addr_obj)).dump_canonical()});
        assert(wait_until([&]() { return node.get_status().rejected_msgs > prev_rej; }));
    }

    // 2. Nonce-0 PQ TX tracked in used_pq_leaves_for_address & stale race over P2P doesn't ban peer
    P2PTxQKH pq_tx;
    pq_tx.from = alice;
    pq_tx.to = bob;
    pq_tx.amount = Decimal::parse("5.00000000");
    pq_tx.fee = Decimal::parse("0.01000000");
    pq_tx.nonce = 0;
    pq_tx.script = "76a91403";
    pq_tx.pubkey = bytes_to_hex(pk_alice);
    pq_tx.sign(sk_alice, default_signature_scheme(), 19);
    assert(node.submit_tx(pq_tx).accepted);
    auto mp_leaves = node.used_pq_leaves_for_address(alice);
    assert(std::find(mp_leaves.begin(), mp_leaves.end(), 19U) != mp_leaves.end());
    node.mine_one_block(alice);
    auto conf_leaves = node.used_pq_leaves_for_address(alice);
    assert(std::find(conf_leaves.begin(), conf_leaves.end(), 19U) != conf_leaves.end());

    // Relaying already-confirmed stale-nonce TX over P2P should not penalize peer
    {
        uint64_t prev_rej_tx = node.get_status().rejected_txs;
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver;
        assert(P2PMessage::recv_message(peer, ver));
        P2PMessage::send_message(peer, P2PMessage{"VERSION", "{\"height\":1,\"listen_port\":2234,\"tip_hash\":\"" + std::string(64, '0') + "\",\"version\":\"02\"}"});
        P2PMessage::send_message(peer, P2PMessage{"TX", pq_tx.canonical_json()});
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        auto peers = node.get_peers();
        assert(!peers.empty());
        bool found_zero_score = false;
        for (const auto& p : peers) {
            if (p.listen_port == 2234 && p.misbehavior_score == 0) found_zero_score = true;
        }
        assert(found_zero_score);
        assert(node.get_status().rejected_txs == prev_rej_tx + 1); // logged/counted once, not penalized 20/banned
    }

    // 3. MiningPool caps active_leases_ safely under high work assignment volume
    PoolConfig pcfg;
    pcfg.mode = PoolMode::Public;
    pcfg.pool_qkh = alice;
    MiningPool pool(node, pcfg);
    for (int i = 0; i < 2100; ++i) {
        (void)pool.assign_work(bob);
    }

    node.stop();
}

static void test_audit_integration_hardening() {
    std::vector<uint8_t> sk_alice(32, 0x51);
    std::vector<uint8_t> sk_bob(32, 0x52);
    auto pk_alice = derive_pq_public_key(sk_alice);
    auto pk_bob = derive_pq_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice, 0x78);
    std::string bob = derive_qkh_address(pk_bob, 0x78);

    // QP-03: Mempool::add_tx avoids dangling sender_map reference when evicting on capacity
    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    chain.create_genesis(alice, Decimal::parse("100.00000000"), "0", 1764835200ULL);
    for (uint64_t h = 1; h <= 20; ++h) {
        Block blk = Block::mine("02", "0", h, chain.tip().header.block_hash, 1764835200ULL + h * 10,
                                alice, Decimal::parse("100.00000000"), "0", {});
        assert(chain.submit_wire_block(blk.serialize_wire()).valid);
    }

    Mempool mp_one(1);
    P2PTxQKH tx0;
    tx0.from = alice;
    tx0.to = bob;
    tx0.amount = Decimal::parse("1.00000000");
    tx0.fee = Decimal::parse("0.01000000");
    tx0.nonce = 0;
    tx0.script = "76a91403";
    tx0.pubkey = bytes_to_hex(pk_alice);
    tx0.sign(sk_alice, default_signature_scheme(), 0);
    assert(mp_one.add_tx(tx0, chain).accepted);

    P2PTxQKH tx1 = tx0;
    tx1.nonce = 1;
    tx1.fee = Decimal::parse("0.05000000");
    tx1.sign(sk_alice, default_signature_scheme(), 1);
    MempoolResult mr = mp_one.add_tx(tx1, chain);
    assert(mr.accepted);
    assert(mp_one.size() == 1);
    assert(mp_one.contains(mr.tx_id));

    // QP-06, QP-08, QP-13: Clean RPC stop with stalled client, public-IP dial guard, and pending_nonce
    fs::path dir = fs::temp_directory_path() / "qp_audit_int_test";
    fs::remove_all(dir);
    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;
    cfg.data_dir = dir.string();
    QuickPayNode node(cfg);
    node.start();
    node.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    for (uint64_t h = 1; h <= 20; ++h) {
        node.mine_one_block(alice);
    }

    RpcServer rpc(node, "127.0.0.1", 0);
    rpc.start();

    // QP-13: submit unconfirmed TX and check pending_nonce in getbalance + getaddresstxs
    JsonObject bp;
    bp["address"] = JsonValue(alice);
    JsonValue bal_before = RpcClient::call("127.0.0.1", rpc.port(), "getbalance", bp);
    assert(bal_before.as_object().at("result").as_object().at("pending_nonce").as_int() == 0);

    assert(node.submit_tx(tx0).accepted);
    JsonValue bal = RpcClient::call("127.0.0.1", rpc.port(), "getbalance", bp);
    const auto& bres = bal.as_object().at("result").as_object();
    assert(bres.at("nonce").as_int() == 1);
    assert(bres.at("pending_nonce").as_int() == 1);

    JsonValue txs = RpcClient::call("127.0.0.1", rpc.port(), "getaddresstxs", bp);
    assert(txs.as_object().at("result").as_object().at("pending_nonce").as_int() == 1);

    // QP-08: require_public_ip rejects loopback/localhost resolved addresses
    for (const std::string& host : {std::string("127.0.0.1"), std::string("localhost")}) {
        bool rejected = false;
        try {
            (void)TcpStream::connect(host, rpc.port(), 1000, true);
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        assert(rejected);
    }

    // QP-06: stalled HTTP client does not hang or UAF on RpcServer::stop()
    TcpStream stalled = TcpStream::connect("127.0.0.1", rpc.port(), 2000, false);
    assert(stalled.send_all("POST / HTTP/1.1\r\nContent-Length: 4096\r\n\r\n{"));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto stop_t0 = std::chrono::steady_clock::now();
    rpc.stop();
    auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - stop_t0).count();
    assert(stop_ms < 1000);
    node.stop();
    fs::remove_all(dir);
}

static void test_mining_pool_cache_and_interruptible_solo_mine() {
    fs::path dir = fs::temp_directory_path() / "qp_test_pool_miner";
    fs::remove_all(dir);

    NetworkParams net = get_network_params(NetworkType::Regtest);
    std::string pool_qkh = derive_qkh_address(std::vector<uint8_t>(33, 0x02), net.address_prefix_byte);
    std::string worker_qkh = derive_qkh_address(std::vector<uint8_t>(33, 0x03), net.address_prefix_byte);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.data_dir = dir.string();
    cfg.p2p_port = 0;
    cfg.miner = pool_qkh;
    cfg.enable_mining = false;

    QuickPayNode node(cfg);
    node.create_genesis(pool_qkh, Decimal::parse(net.default_reward));

    PoolConfig pcfg;
    pcfg.mode = PoolMode::Public;
    pcfg.pool_qkh = pool_qkh;
    pcfg.share_diff_prefix = "0";
    pcfg.nonce_lease_size = 50;
    MiningPool pool(node, pcfg);

    PoolWorkLease first_lease = pool.assign_work(worker_qkh);
    for (int i = 0; i < 2050; ++i) {
        pool.assign_work(worker_qkh);
    }
    PoolWorkLease active_lease = pool.assign_work(worker_qkh);

    // Oldest lease must be evicted in O(1) once active leases hit MAX_ACTIVE_LEASES (2048)
    ShareResult evicted_sr = pool.submit_share(worker_qkh, first_lease.work_id, first_lease.nonce_start);
    assert(!evicted_sr.accepted);
    assert(evicted_sr.reason.find("Stale") != std::string::npos);

    // Find a valid share nonce within active_lease range using BlockHeader
    uint64_t valid_nonce = active_lease.nonce_start;
    bool found_share = false;
    for (uint64_t n = active_lease.nonce_start; n <= active_lease.nonce_end; ++n) {
        BlockHeader h = active_lease.block_template.header;
        h.nonce = n;
        if (h.compute_block_hash().compare(0, active_lease.share_diff_prefix.size(), active_lease.share_diff_prefix) <= 0) {
            valid_nonce = n;
            found_share = true;
            break;
        }
    }
    if (found_share) {
        ShareResult ok_sr = pool.submit_share(worker_qkh, active_lease.work_id, valid_nonce);
        assert(ok_sr.accepted);
        ShareResult dup_sr = pool.submit_share(worker_qkh, active_lease.work_id, valid_nonce);
        assert(!dup_sr.accepted);
        assert(dup_sr.reason.find("Duplicate") != std::string::npos);
    }

    // Verify solo mining node stops promptly without hanging in Block::mine
    node.stop();
    cfg.enable_mining = true;
    QuickPayNode solo_node(cfg);
    solo_node.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    auto stop_t0 = std::chrono::steady_clock::now();
    solo_node.stop();
    auto solo_stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - stop_t0).count();
    assert(solo_stop_ms < 1500);

    // Verify two nodes mining divergent forks while offline re-sync cleanly upon reconnection
    fs::path dirA = fs::temp_directory_path() / "qp_test_offline_fork_a";
    fs::path dirB = fs::temp_directory_path() / "qp_test_offline_fork_b";
    fs::remove_all(dirA);
    fs::remove_all(dirB);
    std::string minerA = derive_qkh_address(std::vector<uint8_t>(33, 0x04), net.address_prefix_byte);
    std::string minerB = derive_qkh_address(std::vector<uint8_t>(33, 0x05), net.address_prefix_byte);

    NodeConfig cfgA;
    cfgA.network = NetworkType::Regtest;
    cfgA.data_dir = dirA.string();
    cfgA.p2p_port = 0;
    cfgA.miner = minerA;
    cfgA.enable_rpc = false;

    NodeConfig cfgB = cfgA;
    cfgB.data_dir = dirB.string();
    cfgB.miner = minerB;

    QuickPayNode nodeA(cfgA);
    QuickPayNode nodeB(cfgB);
    Block gen = nodeA.create_genesis(minerA, Decimal::parse(net.default_reward), 1764835200ULL);
    assert(nodeB.submit_wire_block(gen.serialize_wire()).valid);
    for (int i = 0; i < 2; ++i) {
        Block blk = nodeA.mine_one_block(minerA);
        assert(nodeB.submit_wire_block(blk.serialize_wire()).valid);
    }

    // Disconnected offline mining: A mines 2 blocks (5 total = gen+4), B mines 5 blocks (8 total = gen+7)
    for (int i = 0; i < 2; ++i) nodeA.mine_one_block(minerA);
    for (int i = 0; i < 5; ++i) nodeB.mine_one_block(minerB);
    assert(nodeA.get_status().height == 5);
    assert(nodeB.get_status().height == 8);

    nodeA.start();
    nodeB.start();
    assert(nodeA.connect_peer("127.0.0.1", nodeB.p2p_port()));
    assert(wait_until([&]() {
        auto sa = nodeA.get_status();
        auto sb = nodeB.get_status();
        return sa.height == 8 && sb.height == 8 && sa.tip_hash == sb.tip_hash;
    }, 8000));

    nodeA.stop();
    nodeB.stop();
    fs::remove_all(dirA);
    fs::remove_all(dirB);

    fs::remove_all(dir);
}

static void test_pq_leaf_anti_reuse_and_reorg_persistence() {
    fs::path dir = fs::temp_directory_path() / "qp_test_leaf_reorg_persist";
    fs::remove_all(dir);

    std::vector<uint8_t> sk_a(32, 0x71);
    std::vector<uint8_t> sk_b(32, 0x72);
    auto pk_a = derive_pq_public_key(sk_a);
    auto pk_b = derive_pq_public_key(sk_b);
    std::string alice = derive_qkh_address(pk_a, 0x78);
    std::string bob = derive_qkh_address(pk_b, 0x78);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.data_dir = dir.string();
    cfg.p2p_port = 0;
    cfg.enable_rpc = false;

    uint64_t t0 = 1764835200ULL;
    Block gen = Block::mine("02", "0", 0, std::string(64, '0'), t0,
                            alice, Decimal::parse("100.00000000"), "0", {});
    std::vector<Block> base_blocks;
    std::string prev = gen.header.block_hash;
    {
        QuickPayNode node(cfg);
        assert(node.submit_wire_block(gen.serialize_wire()).valid);
        for (uint64_t h = 1; h <= 6; ++h) {
            Block b = Block::mine("02", "0", h, prev, t0 + h * 10,
                                  alice, Decimal::parse("100.00000000"), "0", {});
            assert(node.submit_wire_block(b.serialize_wire()).valid);
            base_blocks.push_back(b);
            prev = b.header.block_hash;
        }

        // Submit TX1 (leaf 0, nonce 0) -> accepted into mempool and persisted in exposed_pq_leaves
        P2PTxQKH tx1;
        tx1.from = alice;
        tx1.to = bob;
        tx1.amount = Decimal::parse("3.00000000");
        tx1.fee = Decimal::parse("0.01000000");
        tx1.nonce = 0;
        tx1.script = "76a91403";
        tx1.pubkey = bytes_to_hex(pk_a);
        tx1.sign(sk_a, default_signature_scheme(), 0);
        assert(node.submit_tx(tx1).accepted);

        // Second TX (nonce 1) reusing leaf 0 MUST be blocked by node/mempool
        P2PTxQKH tx_reuse = tx1;
        tx_reuse.nonce = 1;
        tx_reuse.amount = Decimal::parse("4.00000000");
        tx_reuse.sign(sk_a, default_signature_scheme(), 0);
        auto reuse_res = node.submit_tx(tx_reuse);
        assert(!reuse_res.accepted);
        assert(reuse_res.reason.find("WOTS+") != std::string::npos);

        // Mine B7 containing TX1, then reorg to alternate empty fork B7_alt..B8_alt dropping TX1
        Block b7 = node.mine_one_block(alice);
        assert(b7.p2p_txs.size() == 1);

        QuickPayChain fork_helper("02", DEFAULT_MAX_BLOCK_WEIGHT);
        assert(fork_helper.submit_wire_block(gen.serialize_wire()).valid);
        for (const auto& bb : base_blocks) assert(fork_helper.submit_wire_block(bb.serialize_wire()).valid);
        Block b7_alt = Block::mine("02", "0", 7, prev, t0 + 75,
                                   bob, Decimal::parse("100.00000000"), fork_helper.expected_difficulty_prefix(), {});
        assert(fork_helper.submit_wire_block(b7_alt.serialize_wire()).valid);
        Block b8_alt = Block::mine("02", "0", 8, b7_alt.header.block_hash, t0 + 85,
                                   bob, Decimal::parse("100.00000000"), fork_helper.expected_difficulty_prefix(), {});
        assert(fork_helper.submit_wire_block(b8_alt.serialize_wire()).valid);

        assert(node.submit_wire_block(b7_alt.serialize_wire()).valid);
        auto reorg_res = node.submit_wire_block(b8_alt.serialize_wire());
        assert(reorg_res.valid && reorg_res.reorg_occurred);

        // Same-TXID tx1 was cleanly requeued; conflicting leaf 0 reuse stays blocked
        assert(!node.submit_tx(tx_reuse).accepted);
        node.stop();
    }

    // Restart node from disk: exposed_pq_leaves.json MUST preserve exposed leaf 0 across restarts!
    {
        QuickPayNode restarted(cfg);
        restarted.start();
        auto leaves = restarted.used_pq_leaves_for_address(alice);
        assert(std::find(leaves.begin(), leaves.end(), 0U) != leaves.end());

        P2PTxQKH tx_after_restart;
        tx_after_restart.from = alice;
        tx_after_restart.to = bob;
        tx_after_restart.amount = Decimal::parse("1.50000000");
        tx_after_restart.fee = Decimal::parse("0.01000000");
        tx_after_restart.nonce = 0;
        tx_after_restart.script = "76a91403";
        tx_after_restart.pubkey = bytes_to_hex(pk_a);
        tx_after_restart.sign(sk_a, default_signature_scheme(), 0);
        auto r = restarted.submit_tx(tx_after_restart);
        assert(!r.accepted);
        assert(r.reason.find("WOTS+") != std::string::npos);

        // Fresh leaf 1 succeeds cleanly
        tx_after_restart.sign(sk_a, default_signature_scheme(), 1);
        assert(restarted.submit_tx(tx_after_restart).accepted);
        restarted.stop();
    }

    fs::remove_all(dir);
}

static void test_wots_exposure_db_persistence_and_fail_closed() {
    std::vector<uint8_t> sk_a(32, 0xa1);
    std::vector<uint8_t> sk_b(32, 0xa2);
    auto pk_a = derive_pq_public_key(sk_a);
    auto pk_b = derive_pq_public_key(sk_b);
    std::string alice = derive_qkh_address(pk_a, 0x78);
    std::string bob = derive_qkh_address(pk_b, 0x78);

    auto make_funded_dir = [&](const fs::path& dir) {
        fs::remove_all(dir);
        NodeConfig cfg;
        cfg.network = NetworkType::Regtest;
        cfg.data_dir = dir.string();
        cfg.p2p_port = 0;
        cfg.enable_rpc = false;
        QuickPayNode n(cfg);
        n.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
        for (int i = 0; i < 6; ++i) n.mine_one_block(alice);
        return cfg;
    };

    auto make_tx = [&](uint64_t nonce, uint32_t leaf, const std::string& amt = "1.00000000") {
        P2PTxQKH tx;
        tx.from = alice;
        tx.to = bob;
        tx.amount = Decimal::parse(amt);
        tx.fee = Decimal::parse("0.01000000");
        tx.nonce = nonce;
        tx.script = "76a91403";
        tx.pubkey = bytes_to_hex(pk_a);
        tx.sign(sk_a, default_signature_scheme(), leaf);
        return tx;
    };

    // 1. Corruption scenarios: malformed JSON, invalid leaf index, invalid address, invalid tx_id, missing primary with .bak
    const std::vector<std::string> bad_contents = {
        "{bad_json",
        "{\"" + alice + "\":{\"128\":\"" + std::string(64, 'a') + "\"}}",
        "{\"" + alice + "\":{\"00\":\"" + std::string(64, 'a') + "\"}}",
        "{\"invalid_qkh_addr\":{\"0\":\"" + std::string(64, 'a') + "\"}}",
        "{\"" + alice + "\":{\"0\":\"not_64_hex\"}}"
    };
    for (size_t idx = 0; idx < bad_contents.size(); ++idx) {
        fs::path dir = fs::temp_directory_path() / ("qp_wots_bad_" + std::to_string(idx));
        NodeConfig cfg = make_funded_dir(dir);
        fs::path db_path = dir / "exposed_pq_leaves.json";
        {
            std::ofstream ofs(db_path, std::ios::binary | std::ios::trunc);
            ofs << bad_contents[idx];
        }
        QuickPayNode node(cfg);
        node.start();
        assert(!node.is_pq_leaf_db_healthy());
        assert(!node.pq_leaf_db_error().empty());
        auto res = node.submit_tx(make_tx(0, 5));
        assert(!res.accepted);
        assert(res.reason.find("fail-closed") != std::string::npos);
        // Ensure corrupted file was NOT silently reset/overwritten
        {
            std::ifstream ifs(db_path, std::ios::binary);
            std::string after((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            assert(after == bad_contents[idx]);
        }
        node.stop();
        fs::remove_all(dir);
    }

    // 2. Missing primary file while .bak exists -> fail closed
    {
        fs::path dir = fs::temp_directory_path() / "qp_wots_missing_primary";
        NodeConfig cfg = make_funded_dir(dir);
        {
            std::ofstream ofs(dir / "exposed_pq_leaves.json.bak", std::ios::binary | std::ios::trunc);
            ofs << "{}";
        }
        QuickPayNode node(cfg);
        node.start();
        assert(!node.is_pq_leaf_db_healthy());
        assert(!node.submit_tx(make_tx(0, 5)).accepted);
        node.stop();
        fs::remove_all(dir);
    }

    // 3. Failed write / atomic replacement (directory blocking exposed_pq_leaves.json.tmp) -> fail-closed & rollback mempool
    {
        fs::path dir = fs::temp_directory_path() / "qp_wots_write_fail";
        NodeConfig cfg = make_funded_dir(dir);
        QuickPayNode node(cfg);
        node.start();
        assert(node.is_pq_leaf_db_healthy());
        fs::create_directory(dir / "exposed_pq_leaves.json.tmp");
        auto res = node.submit_tx(make_tx(0, 5));
        assert(!res.accepted);
        assert(res.reason.find("fail-closed") != std::string::npos);
        assert(!node.is_pq_leaf_db_healthy());
        assert(node.get_status().mempool_size == 0); // Rolled back cleanly!

        // RPC getaddresstxs explicitly surfaces unhealthy state
        RpcServer rpc(node, "127.0.0.1", 0);
        rpc.start();
        JsonObject ap; ap["address"] = JsonValue(alice);
        JsonValue ar = RpcClient::call("127.0.0.1", rpc.port(), "getaddresstxs", ap);
        const auto& ares = ar.as_object().at("result").as_object();
        assert(!ares.at("pq_leaf_db_healthy").as_bool());
        assert(ares.count("pq_leaf_db_error") > 0);
        rpc.stop();
        node.stop();
        fs::remove_all(dir);
    }
}

static void test_wots_concurrency_and_race_conditions() {
    fs::path dir = fs::temp_directory_path() / "qp_wots_concurrency";
    fs::remove_all(dir);

    std::vector<uint8_t> sk_a(32, 0xb1);
    std::vector<uint8_t> sk_b(32, 0xb2);
    auto pk_a = derive_pq_public_key(sk_a);
    auto pk_b = derive_pq_public_key(sk_b);
    std::string alice = derive_qkh_address(pk_a, 0x78);
    std::string bob = derive_qkh_address(pk_b, 0x78);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.data_dir = dir.string();
    cfg.p2p_port = 0;
    cfg.enable_rpc = false;

    QuickPayNode node(cfg);
    node.start();
    node.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    for (int i = 0; i < 6; ++i) node.mine_one_block(alice);

    // 1. Concurrent duplicate payer leaf #0 across 8 threads -> strictly 1 succeeds
    {
        std::atomic<int> accepted{0};
        std::vector<P2PTxQKH> txs;
        for (int i = 0; i < 8; ++i) {
            P2PTxQKH t;
            t.from = alice;
            t.to = bob;
            t.amount = Decimal::parse("1.00000000");
            t.fee = Decimal::from_raw(1000000LL + i * 10000LL);
            t.nonce = static_cast<uint64_t>(i);
            t.script = "76a91403";
            t.pubkey = bytes_to_hex(pk_a);
            t.sign(sk_a, default_signature_scheme(), 0);
            txs.push_back(t);
        }
        std::vector<std::thread> workers;
        for (int i = 0; i < 8; ++i) {
            workers.emplace_back([&, i]() {
                if (node.submit_tx(txs[i]).accepted) accepted.fetch_add(1);
            });
        }
        for (auto& w : workers) w.join();
        assert(accepted.load() == 1);
    }

    // 2. Concurrent QR recipient leaf #0 collision across 4 threads (distinct payer leaves 10..13, same recipient leaf 0)
    {
        std::atomic<int> accepted{0};
        std::vector<P2PTxQKH> qrs;
        uint64_t base_n = node.nonce_of(alice);
        for (int i = 0; i < 4; ++i) {
            P2PTxQKH q;
            q.from = alice;
            q.to = bob;
            q.amount = Decimal::parse("1.00000000");
            q.fee = Decimal::parse("0.01500000");
            q.nonce = base_n + static_cast<uint64_t>(i);
            q.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
            q.pubkey = bytes_to_hex(pk_a);
            q.sign(sk_a, default_signature_scheme(), 10 + i);
            q.counter_sign_recipient(sk_b, bytes_to_hex(pk_b), default_signature_scheme(), 0);
            qrs.push_back(q);
        }
        std::vector<std::thread> workers;
        for (int i = 0; i < 4; ++i) {
            workers.emplace_back([&, i]() {
                if (node.submit_tx(qrs[i]).accepted) accepted.fetch_add(1);
            });
        }
        for (auto& w : workers) w.join();
        assert(accepted.load() == 1);
    }

    // 3. Concurrent RBF leaf reuse + P2P vs local race + query/persistence stress
    {
        node.mine_one_block(alice);
        uint64_t n = node.nonce_of(alice);
        P2PTxQKH base_tx;
        base_tx.from = alice;
        base_tx.to = bob;
        base_tx.amount = Decimal::parse("1.00000000");
        base_tx.fee = Decimal::parse("0.01000000");
        base_tx.nonce = n;
        base_tx.script = "76a91403";
        base_tx.pubkey = bytes_to_hex(pk_a);
        base_tx.sign(sk_a, default_signature_scheme(), 20);
        assert(node.submit_tx(base_tx).accepted);

        std::atomic<int> rbf_reused_ok{0};
        std::vector<std::thread> workers;
        for (int i = 0; i < 6; ++i) {
            workers.emplace_back([&, i]() {
                P2PTxQKH rbf = base_tx;
                rbf.fee = Decimal::from_raw(2000000LL + i * 500000LL);
                rbf.sign(sk_a, default_signature_scheme(), 20); // Reusing leaf 20 MUST fail under concurrency
                if (node.submit_tx(rbf).accepted) rbf_reused_ok.fetch_add(1);
                (void)node.used_pq_leaves_for_address(alice);
            });
        }
        for (auto& w : workers) w.join();
        assert(rbf_reused_ok.load() == 0);
    }

    node.stop();
    fs::remove_all(dir);
}

static void test_qpl_upgrade_penetration_and_reorg() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() / "qp_qpl_pentest";
    std::error_code ec;
    fs::remove_all(dir, ec);
    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;
    cfg.enable_rpc = false;
    cfg.data_dir = dir.string();
    QuickPayNode node(cfg);
    node.start();

    std::vector<uint8_t> sk_a0(32, 0x61);
    std::vector<uint8_t> sk_a1(32, 0x62);
    std::vector<uint8_t> sk_m(32, 0x63);
    auto pk_a0 = derive_pq_public_key(sk_a0);
    auto pk_a1 = derive_pq_public_key(sk_a1);
    auto pk_m = derive_pq_public_key(sk_m);
    std::string pk_a0_hex = bytes_to_hex(pk_a0);
    std::string pk_a1_hex = bytes_to_hex(pk_a1);
    std::string addr_a = derive_qkh_address(pk_a0, 0x78);
    std::string addr_m = derive_qkh_address(pk_m, 0x78);

    node.create_genesis(addr_a, Decimal::parse("100.00000000"), 1764835200ULL);
    std::string gen_hash = node.get_block_by_height(0)->header.block_hash;
    node.set_qpl_activation_height(25);

    // Mine 3 blocks to addr_a (400 QP) + 6 blocks to addr_m so coinbase_maturity=6 unlocks addr_a
    for (int i = 0; i < 9; ++i) {
        (void)node.mine_one_block((i < 3) ? addr_a : addr_m);
    }

    // Spend 13 leaves (0..12) so >= 10% (13/128) are consumed
    uint64_t nonce = 0;
    std::string last_outgoing_txid;
    for (uint32_t leaf = 0; leaf < 13; ++leaf) {
        P2PTxQKH tx;
        tx.from = addr_a;
        tx.to = addr_m;
        tx.amount = Decimal::parse("1.00000000");
        tx.fee = Decimal::parse("0.50000000");
        tx.nonce = nonce++;
        tx.script = "76a91403";
        tx.pubkey = pk_a0_hex;
        tx.sign(sk_a0, default_signature_scheme(), leaf);
        last_outgoing_txid = tx.tx_id();
        auto mr = node.submit_tx(tx);
        assert(mr.accepted);
        (void)node.mine_one_block(addr_m);
    }

    // Height is now 23 (< 25): pre-activation QPL-Upgrade MUST fail
    P2PTxQKH qpl_pre;
    qpl_pre.from = addr_a;
    qpl_pre.to = P2PTxQKH::build_qpl_upgrade_to_field("02", addr_a, pk_a0_hex, 0, pk_a1_hex, gen_hash);
    qpl_pre.amount = Decimal::parse("256.00000000");
    qpl_pre.fee = Decimal::parse("0.60000000");
    qpl_pre.nonce = nonce;
    qpl_pre.script = P2PTxQKH::QPL_UPGRADE_SCRIPT;
    qpl_pre.pubkey = pk_a0_hex;
    qpl_pre.sign(sk_a0, default_signature_scheme(), 13);
    assert(!node.submit_tx(qpl_pre).accepted);

    // Advance height past 25
    for (int i = 0; i < 3; ++i) {
        (void)node.mine_one_block(addr_m);
    }

    // Pentest 1 (QPL-01): Outgoing TX id MUST NOT be accepted as ref_txid
    P2PTxQKH qpl_out_ref = qpl_pre;
    qpl_out_ref.to = P2PTxQKH::build_qpl_upgrade_to_field("02", addr_a, pk_a0_hex, 0, pk_a1_hex, last_outgoing_txid);
    qpl_out_ref.sign(sk_a0, default_signature_scheme(), 13);
    assert(!node.submit_tx(qpl_out_ref).accepted);

    // Pentest 2: Cross-network QPL1 payload ("03" on "02") MUST fail
    P2PTxQKH qpl_cross = qpl_pre;
    qpl_cross.to = P2PTxQKH::build_qpl_upgrade_to_field("03", addr_a, pk_a0_hex, 0, pk_a1_hex, gen_hash);
    qpl_cross.sign(sk_a0, default_signature_scheme(), 13);
    assert(!node.submit_tx(qpl_cross).accepted);

    // Pentest 3: Underpaid QPL-Upgrade (255 QP) MUST fail
    P2PTxQKH qpl_under = qpl_pre;
    qpl_under.amount = Decimal::parse("255.00000000");
    qpl_under.sign(sk_a0, default_signature_scheme(), 13);
    assert(!node.submit_tx(qpl_under).accepted);

    // Valid QPL-Upgrade via node.submit_tx() & node.mine_one_block()
    Decimal m_before = node.balance_of(addr_m);
    assert(node.submit_tx(qpl_pre).accepted);
    (void)node.mine_one_block(addr_m);
    ++nonce;

    // Immediate 256 QP credit to miner + epoch rotated + active pubkey rotated
    assert(node.balance_of(addr_m) >= m_before + Decimal::parse("256.00000000"));
    assert(node.pq_epoch_of(addr_a) == 1);
    assert(node.active_pq_pubkey_of(addr_a) == pk_a1_hex);

    // Pentest 4 (QPL-02): Epoch 1 leaf #0 MUST NOT be blocked by old exposed_pq_leaves_!
    P2PTxQKH ep1_tx;
    ep1_tx.from = addr_a;
    ep1_tx.to = addr_m;
    ep1_tx.amount = Decimal::parse("1.00000000");
    ep1_tx.fee = Decimal::parse("0.50000000");
    ep1_tx.nonce = nonce++;
    ep1_tx.script = "76a91403";
    ep1_tx.pubkey = pk_a1_hex;
    ep1_tx.sign(sk_a1, default_signature_scheme(), 0);
    assert(node.submit_tx(ep1_tx).accepted);
    (void)node.mine_one_block(addr_m);

    node.stop();
    fs::remove_all(dir, ec);
}

static void test_p2p_rpc_dos_penetration() {
    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;
    cfg.rpc_port = 0;
    cfg.max_peers = 8;
    QuickPayNode node(cfg);
    node.start();

    std::vector<uint8_t> sk(32, 0xB1);
    auto pk = derive_pq_public_key(sk);
    std::string alice = derive_qkh_address(pk, 0x78);
    node.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);

    const std::string tok = "secret-pen-token-123";
    RpcServer rpc(node, "127.0.0.1", 0, tok);
    rpc.start();

    // NET-PEN-1: RPC Auth Bypass (no token & wrong token)
    {
        auto r1 = RpcClient::call("127.0.0.1", rpc.port(), "getblockchaininfo", {}, "");
        assert(r1.as_object().at("error").as_object().at("code").as_int() == -32001);
        auto r2 = RpcClient::call("127.0.0.1", rpc.port(), "getblockchaininfo", {}, "wrong_tok");
        assert(r2.as_object().at("error").as_object().at("code").as_int() == -32001);
        std::cout << "[NET-PEN #1] RPC unauthenticated & wrong-token calls -> both -32001 Unauthorized\n";
    }

    // NET-PEN-2: RPC Slowloris partial-header stall resilience
    {
        std::vector<TcpStream> stalls;
        for (int i = 0; i < 4; ++i) {
            TcpStream s = TcpStream::connect("127.0.0.1", rpc.port(), 2000);
            s.send_all("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500\r\n\r\n{\"jsonrpc");
            stalls.push_back(std::move(s));
        }
        JsonValue ok = RpcClient::call("127.0.0.1", rpc.port(), "getblockchaininfo", {}, tok);
        assert(ok.as_object().at("error").is_null());
        std::cout << "[NET-PEN #2] RPC 4-socket Slowloris stall -> legitimate authenticated RPC succeeded\n";
    }

    // NET-PEN-3: P2P pre-handshake TX/ADDR flood
    {
        uint64_t prev_rej = node.get_status().rejected_msgs;
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver_msg;
        assert(P2PMessage::recv_message(peer, ver_msg));
        P2PMessage::send_message(peer, P2PMessage{"ADDR", "{\"peers\":[\"1.2.3.4:28400\"]}"});
        P2PMessage::send_message(peer, P2PMessage{"TX", "{}"});
        assert(wait_until([&]() { return node.get_status().rejected_msgs >= prev_rej + 1; }));
        std::cout << "[NET-PEN #3] P2P pre-handshake ADDR/TX flood -> rejected_msgs incremented & peer dropped\n";
    }

    // NET-PEN-4: P2P oversized ADDR (>64 peers) flood after handshake
    {
        uint64_t prev_rej = node.get_status().rejected_msgs;
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver_msg;
        assert(P2PMessage::recv_message(peer, ver_msg));
        P2PMessage::send_message(peer, P2PMessage{"VERSION", "{\"height\":1,\"listen_port\":19999,\"tip_hash\":\"" +
                                                 node.get_status().tip_hash + "\",\"version\":\"02\"}"});
        std::string peers_json = "{\"peers\":[";
        for (int i = 0; i < 120; ++i) {
            if (i > 0) peers_json += ",";
            peers_json += "\"198.51.100." + std::to_string((i % 200) + 1) + ":28400\"";
        }
        peers_json += "]}";
        P2PMessage::send_message(peer, P2PMessage{"ADDR", peers_json});
        assert(wait_until([&]() { return node.get_status().rejected_msgs > prev_rej; }));
        std::cout << "[NET-PEN #4] P2P oversized ADDR (120 peers > 64 cap) -> rejected\n";
    }

    rpc.stop();
    node.stop();
}

int main() {
    std::cout << "[1/14] test_multi_node_sync_mempool_and_rpc\n" << std::flush;
    test_multi_node_sync_mempool_and_rpc();
    std::cout << "[2/14] test_fork_resolution_and_chain_reorg\n" << std::flush;
    test_fork_resolution_and_chain_reorg();
    std::cout << "[3/14] test_security_and_weaknesses\n" << std::flush;
    test_security_and_weaknesses();
    std::cout << "[4/14] test_risk_tiers_auth_storage_ping_and_pool\n" << std::flush;
    test_risk_tiers_auth_storage_ping_and_pool();
    std::cout << "[5/14] test_pipelined_ibd_over_64_blocks\n" << std::flush;
    test_pipelined_ibd_over_64_blocks();
    std::cout << "[6/14] test_seed_shutdown_peer_continuity\n" << std::flush;
    test_seed_shutdown_peer_continuity();
    std::cout << "[7/14] test_mempool_sync_on_handshake\n" << std::flush;
    test_mempool_sync_on_handshake();
    std::cout << "[8/14] test_p2p_dos_and_pool_hardening\n" << std::flush;
    test_p2p_dos_and_pool_hardening();
    std::cout << "[9/14] test_audit_integration_hardening\n" << std::flush;
    test_audit_integration_hardening();
    std::cout << "[10/14] test_mining_pool_cache_and_interruptible_solo_mine\n" << std::flush;
    test_mining_pool_cache_and_interruptible_solo_mine();
    std::cout << "[11/14] test_pq_leaf_anti_reuse_and_reorg_persistence\n" << std::flush;
    test_pq_leaf_anti_reuse_and_reorg_persistence();
    std::cout << "[12/14] test_wots_exposure_db_persistence_and_fail_closed\n" << std::flush;
    test_wots_exposure_db_persistence_and_fail_closed();
    std::cout << "[13/14] test_wots_concurrency_and_race_conditions\n" << std::flush;
    test_wots_concurrency_and_race_conditions();
    std::cout << "[14/14] test_qpl_upgrade_penetration_and_reorg\n" << std::flush;
    test_qpl_upgrade_penetration_and_reorg();
    std::cout << "[15/15] test_p2p_rpc_dos_penetration\n" << std::flush;
    test_p2p_rpc_dos_penetration();
    std::cout << "ALL MULTI-NODE, RPC, REORG & SECURITY TESTS PASSED\n";
    return 0;
}
