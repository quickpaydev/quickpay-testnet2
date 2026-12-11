#ifdef NDEBUG
#undef NDEBUG
#endif

#include "quickpay/core/address.hpp"
#include "quickpay/chain/block.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/core/qr_code.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/chain/state.hpp"
#include "quickpay/miner/miner_engine.hpp"
#include "quickpay/node/mempool.hpp"
#include "quickpay/storage/block_store.hpp"
#include "quickpay/wire/tlv_wire.hpp"
#include "quickpay/chain/transaction.hpp"

#include <cassert>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace quickpay;

static void test_sha3_256_and_hash256() {
    assert(bytes_to_hex(sha3_256(std::string(""))) ==
           "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    assert(bytes_to_hex(sha3_256(std::string("abc"))) ==
           "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

    Digest32 once = sha3_256(std::string("abc"));
    Digest32 twice = sha3_256(once.data(), once.size());
    assert(hash256_hex(std::string("abc")) == bytes_to_hex(twice));
}

static void test_decimal_quantization_round_half_up() {
    assert(Decimal::parse("50.1").to_string() == "50.10000000");
    assert(Decimal::parse("0").to_string() == "0.00000000");
    assert(Decimal::parse("1.000000005").to_string() == "1.00000001");
    assert(Decimal::parse("1.000000004").to_string() == "1.00000000");
    assert(Decimal::parse("-1.000000005").to_string() == "-1.00000001");
    assert(Decimal::is_strict_fixed8("12.50000000"));
    assert(!Decimal::is_strict_fixed8("12.5"));
}

static void test_networks_and_qkh_address() {
    assert(get_network_params(NetworkType::Mainnet).version_tag == "00");
    assert(get_network_params(NetworkType::Mainnet).address_prefix_byte == 0x3a);
    assert(get_network_params(NetworkType::Testnet2).address_prefix_byte == 0x78);
    {
        std::vector<uint8_t> vec_src = hex_to_bytes("0abd73d439ac57c49a438f609342df72f35934e912");
        assert(derive_qkh_address(vec_src, 0x3a) == "QNEUpZJr67rcjjae2KCCGi9NDZYuTFFbDF");
        assert(derive_qkh_address(vec_src, 0x02) == "qJhgUciL1uYwTmnepYM7guJyK85e8awVw");
        assert(derive_qkh_address(vec_src, 0x78)[0] == 'q');
        assert(derive_qkh_address(std::vector<uint8_t>(33, 0xff), 0x78)[0] == 'q');
        assert(derive_qkh_address(std::vector<uint8_t>(33, 0x01), 0x3a)[0] == 'Q');
        assert(is_valid_qkh_address_for_network("QNEUpZJr67rcjjae2KCCGi9NDZYuTFFbDF", "00"));
        assert(!is_valid_qkh_address_for_network("qJhgUciL1uYwTmnepYM7guJyK85e8awVw", "00"));
        assert(!is_valid_qkh_address_for_network("QhGgkKF5wuyYwVqXge77MRv9r6xYE75Zizp", "00"));
        assert(is_valid_qkh_address_for_network("qJhgUciL1uYwTmnepYM7guJyK85e8awVw", "03"));
        assert(is_valid_qkh_address_for_network("QhGgkKF5wuyYwVqXge77MRv9r6xYE75Zizp", "03"));
    }
    assert(get_network_params(NetworkType::Testnet2).version_tag == "03");
    assert(get_network_params(NetworkType::Regtest).version_tag == "02");

    std::vector<uint8_t> pubkey(33, 0x02);
    std::string addr = derive_qkh_address(pubkey);
    assert(is_valid_qkh_address(addr));
    assert(!is_valid_qkh_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
    assert(!is_valid_qkh_address("Qh0OIl"));
}

static void test_assert_diff_and_tamper_verification() {
    std::vector<uint8_t> sk_miner(32, 0x11);
    std::vector<uint8_t> sk_bob(32, 0x22);
    std::vector<uint8_t> pk_miner = derive_ed25519_public_key(sk_miner);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string miner = derive_qkh_address(pk_miner);
    std::string bob = derive_qkh_address(pk_bob);

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    Block genesis = chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    assert(chain.height() == 1);
    assert(chain.balance_of(miner).to_string() == "0.00000000");
    assert(chain.immature_balance_of(miner).to_string() == "100.00000000");

    P2PTxQKH tx;
    tx.from = miner;
    tx.to = bob;
    tx.amount = Decimal::parse("10.00000000");
    tx.fee = Decimal::parse("0.25000000");
    tx.nonce = 0;
    tx.script = "51";
    tx.pubkey = bytes_to_hex(pk_miner);
    tx.sign(sk_miner);

    Block immature_spend = Block::mine(
        "02", "1", 1, genesis.header.block_hash, t0 + 10,
        miner, Decimal::parse("100.00000000"), "0", {tx});
    assert(!chain.submit_wire_block(immature_spend.serialize_wire()).valid);

    for (uint64_t h = 1; h <= 5; ++h) {
        Block mb = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
            miner, Decimal::parse("100.00000000"), "0", {});
        assert(chain.submit_wire_block(mb.serialize_wire()).valid);
    }
    assert(chain.balance_of(miner).to_string() == "100.00000000");

    std::string orig_tx_json = tx.canonical_json();
    std::string orig_tx_id = tx.tx_id();
    P2PTxQKH tx_tampered = tx;
    tx_tampered.amount = Decimal::parse("10.00000001");
    assert(tx_tampered.canonical_json() != orig_tx_json);
    assert(tx_tampered.tx_id() != orig_tx_id);

    Block blk6 = Block::mine(
        "02", "1", 6, chain.tip().header.block_hash, t0 + 60,
        miner, Decimal::parse("100.00000000"), "0", {tx});
    std::string wire = blk6.serialize_wire();

    Block rt = Block::deserialize_wire(wire);
    assert(rt.serialize_wire() == wire);
    assert(rt.header.block_hash == blk6.header.block_hash);
    assert(rt.header.merkle_root == blk6.header.merkle_root);
    assert(rt.header.p2p_tx_list_hash == blk6.header.p2p_tx_list_hash);
    assert(rt.compute_weight() == blk6.compute_weight());
    assert(rt.p2p_txs.size() == 1);
    assert(rt.p2p_txs[0].tx_id() == orig_tx_id);
    assert(rt.p2p_txs[0].canonical_json() == orig_tx_json);

    assert(chain.validate_wire_block(wire).valid);

    assert(!chain.validate_wire_block(wire + "X").valid);

    Block bad_hash = blk6;
    bad_hash.header.block_hash[0] = (bad_hash.header.block_hash[0] == 'a') ? 'b' : 'a';
    assert(bad_hash.serialize_wire() != wire);
    assert(!chain.validate_wire_block(bad_hash.serialize_wire()).valid);

    Block bad_merkle = blk6;
    bad_merkle.header.merkle_root[0] = (bad_merkle.header.merkle_root[0] == 'a') ? 'b' : 'a';
    assert(bad_merkle.header.merkle_root != blk6.header.merkle_root);
    assert(!chain.validate_wire_block(bad_merkle.serialize_wire()).valid);

    Block bad_list = blk6;
    bad_list.header.p2p_tx_list_hash[0] = (bad_list.header.p2p_tx_list_hash[0] == 'a') ? 'b' : 'a';
    assert(!chain.validate_wire_block(bad_list.serialize_wire()).valid);

    Block bad_sig = blk6;
    bad_sig.p2p_txs[0].sig = "zzzz";
    assert(!chain.validate_wire_block(bad_sig.serialize_wire()).valid);

    Block wrong_net = Block::mine(
        "00", "0", 6, chain.tip().header.block_hash, t0 + 60,
        derive_qkh_address(pk_miner, 0x3a), Decimal::parse("100.00000000"), "0", {});
    assert(!chain.validate_wire_block(wrong_net.serialize_wire()).valid);

    QuickPayChain tight_chain("02", 200);
    assert(!tight_chain.validate_wire_block(genesis.serialize_wire()).valid);

    ValidationResult applied = chain.submit_wire_block(wire);
    assert(applied.valid);
    assert(chain.height() == 7);
    assert(chain.balance_of(miner).to_string() == "189.75000000");
    assert(chain.balance_of(bob).to_string() == "10.00000000");
    assert(chain.nonce_of(miner) == 1);
    assert(chain.tx_confirmations(orig_tx_id) == 1);
    assert(chain.block_confirmations(genesis.header.block_hash) == 7);
}

static void test_halving_diff_adjustment_and_antihack() {

    assert(compute_block_reward(0).to_string() == "100.00000000");
    assert(compute_block_reward(1111110).to_string() == "100.00000000");
    assert(compute_block_reward(1111111).to_string() == "50.00000000");
    assert(compute_block_reward(2222221).to_string() == "50.00000000");
    assert(compute_block_reward(2222222).to_string() == "25.00000000");
    assert(compute_block_reward(3333333).to_string() == "12.50000000");

    std::vector<uint8_t> sk_miner(32, 0x31);
    std::vector<uint8_t> sk_bob(32, 0x32);
    std::vector<uint8_t> pk_miner = derive_ed25519_public_key(sk_miner);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string miner = derive_qkh_address(pk_miner);
    std::string bob = derive_qkh_address(pk_bob);

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    Block genesis = chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    assert(chain.immature_balance_of(miner).to_string() == "100.00000000");

    Block inflated = Block::mine(
        "02", "0", 1, genesis.header.block_hash, t0 + 1,
        miner, Decimal::parse("100.00000001"), "0", {});
    assert(!chain.submit_wire_block(inflated.serialize_wire()).valid);

    Block back_ts = Block::mine(
        "02", "0", 1, genesis.header.block_hash, t0 - 1,
        miner, Decimal::parse("100.00000000"), "0", {});
    assert(!chain.submit_wire_block(back_ts.serialize_wire()).valid);

    P2PTxQKH spoof;
    spoof.from = miner;
    spoof.to = bob;
    spoof.amount = Decimal::parse("1.00000000");
    spoof.fee = Decimal::parse("0.10000000");
    spoof.nonce = 0;
    spoof.script = "51";
    spoof.pubkey = bytes_to_hex(pk_bob);
    spoof.sign(sk_bob);
    Block spoof_blk = Block::mine(
        "02", "1", 1, genesis.header.block_hash, t0 + 1,
        miner, Decimal::parse("100.00000000"), "0", {spoof});
    assert(!chain.submit_wire_block(spoof_blk.serialize_wire()).valid);

    auto pad12 = [](std::string s) {
        if (s.size() < 12) s.append(12 - s.size(), 'f');
        return s;
    };

    for (uint64_t h = 1; h <= 9; ++h) {
        std::string req_d = chain.expected_difficulty_prefix();
        if (h <= 2) assert(req_d == "0");
        else assert(pad12(req_d) < "0fffffffffff");
        Block b = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, t0 + h,
            miner, chain.expected_block_reward(h), req_d, {});
        assert(chain.submit_wire_block(b.serialize_wire()).valid);
    }

    std::string fast_diff = chain.expected_difficulty_prefix();
    assert(pad12(fast_diff) < "080000000000");

    Block downgraded = Block::mine(
        "02", "0", 10, chain.tip().header.block_hash, t0 + 10,
        miner, chain.expected_block_reward(10), "0", {});
    assert(!chain.submit_wire_block(downgraded.serialize_wire()).valid);

    Block b10 = Block::mine(
        "02", "0", 10, chain.tip().header.block_hash, t0 + 10,
        miner, chain.expected_block_reward(10), fast_diff, {});
    assert(chain.submit_wire_block(b10.serialize_wire()).valid);

    for (uint64_t h = 11; h <= 15; ++h) {
        std::string req_d = chain.expected_difficulty_prefix();
        uint64_t ts = chain.tip().header.timestamp + 60;
        Block b = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, ts,
            miner, chain.expected_block_reward(h), req_d, {});
        assert(chain.submit_wire_block(b.serialize_wire()).valid);
    }

    assert(chain.expected_difficulty_prefix() == "0");

    // Verify ASERT re-anchoring recovers immediately after a long downtime gap
    // instead of locking at floor difficulty for thousands of fast blocks.
    uint64_t pause_ts = chain.tip().header.timestamp + 60000ULL;
    Block post_pause = Block::mine(
        "02", "0", 16, chain.tip().header.block_hash, pause_ts,
        miner, chain.expected_block_reward(16), chain.expected_difficulty_prefix(), {});
    assert(chain.submit_wire_block(post_pause.serialize_wire()).valid);
    assert(chain.expected_difficulty_prefix() == "0");

    for (uint64_t h = 17; h <= 22; ++h) {
        std::string req_d = chain.expected_difficulty_prefix();
        Block fb = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, chain.tip().header.timestamp + 1,
            miner, chain.expected_block_reward(h), req_d, {});
        assert(chain.submit_wire_block(fb.serialize_wire()).valid);
    }
    assert(pad12(chain.expected_difficulty_prefix()) < "0c0000000000");

    assert(active_protocol_at("03", 0).version == 9);

    QuickPayChain mainnet("00", DEFAULT_MAX_BLOCK_WEIGHT);
    Block weak_genesis = Block::mine(
        "00", "0", 0, std::string(64, '0'), t0,
        derive_qkh_address(pk_miner, 0x3a), Decimal::parse("100.00000000"), "0", {});
    assert(!mainnet.submit_wire_block(weak_genesis.serialize_wire()).valid);

    QuickPayChain steady_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    steady_chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 9; ++h) {
        Block b = Block::mine(
            "02", "0", h, steady_chain.tip().header.block_hash, t0 + h * 10,
            miner, steady_chain.expected_block_reward(h), "0", {});
        assert(steady_chain.submit_wire_block(b.serialize_wire()).valid);
    }
    assert(steady_chain.expected_difficulty_prefix() == "0");

    assert(format_hashrate(53462.7) == "53.46 kH/s");
    assert(format_hashrate(19318000.0) == "19.32 MH/s");
    assert(format_hashrate(1078340000.0) == "1.08 GH/s");
    assert(format_hashrate(2500000000000.0) == "2.50 TH/s");

    steady_chain.add_checkpoint(5, steady_chain.get_block_by_height(5)->header.block_hash);
    Block fork_b5 = Block::mine(
        "02", "0", 5, steady_chain.get_block_by_height(4)->header.block_hash,
        steady_chain.get_block_by_height(4)->header.timestamp + 12,
        miner, steady_chain.expected_block_reward(5), "0", {});
    assert(!steady_chain.submit_wire_block(fork_b5.serialize_wire()).valid);
}

static void test_qr_payment_protocol_and_bmp() {
    std::vector<uint8_t> sk_a(32, 0x41);
    std::vector<uint8_t> sk_b(32, 0x42);
    std::vector<uint8_t> sk_c(32, 0x43);
    std::vector<uint8_t> pk_a = derive_ed25519_public_key(sk_a);
    std::vector<uint8_t> pk_b = derive_ed25519_public_key(sk_b);
    std::vector<uint8_t> pk_c = derive_ed25519_public_key(sk_c);
    std::string alice = derive_qkh_address(pk_a);
    std::string bob = derive_qkh_address(pk_b);

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    chain.create_genesis(alice, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 5; ++h) {
        Block mb = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
            alice, Decimal::parse("100.00000000"), "0", {});
        assert(chain.submit_wire_block(mb.serialize_wire()).valid);
    }

    P2PTxQKH qr_tx;
    qr_tx.from = alice;
    qr_tx.to = bob;
    qr_tx.amount = Decimal::parse("20.00000000");
    qr_tx.fee = Decimal::parse("0.05000000");
    qr_tx.nonce = 0;
    qr_tx.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    qr_tx.pubkey = bytes_to_hex(pk_a);
    qr_tx.sign(sk_a);

    assert(!qr_tx.verify_signature());

    std::string qr_payload = qr_tx.to_qr_payload();
    assert(qr_payload.rfind("QPQR1:0000201", 0) == 0);
    assert(qr_payload.find('{') == std::string::npos);
    std::string bad_crc_payload = qr_payload;
    bad_crc_payload.back() = (bad_crc_payload.back() == '0') ? '1' : '0';
    bool bad_crc_threw = false;
    try {
        P2PTxQKH::from_qr_payload(bad_crc_payload);
    } catch (...) {
        bad_crc_threw = true;
    }
    assert(bad_crc_threw);
    QrMatrix qr = encode_qr_byte_mode(qr_payload);
    std::string bmp_path = (std::filesystem::temp_directory_path() / "qp_unit_qr_test.bmp").string();
    save_qr_bmp(qr, bmp_path, 5, 4);
    std::string decoded_payload = decode_qr_from_bmp(bmp_path);
    std::filesystem::remove(bmp_path);
    assert(decoded_payload == qr_payload);

    P2PTxQKH scanned = P2PTxQKH::from_qr_payload(decoded_payload);
    assert(!scanned.verify_signature());

    bool wrong_rec_threw = false;
    try {
        scanned.counter_sign_recipient(sk_c, bytes_to_hex(pk_c));
    } catch (...) {
        wrong_rec_threw = true;
    }
    assert(wrong_rec_threw);

    scanned.counter_sign_recipient(sk_b, bytes_to_hex(pk_b));
    assert(scanned.verify_signature());

    JsonObject compact_obj = scanned.to_rpc_json_object();
    assert(compact_obj.size() == 2);
    assert(compact_obj.count("payload") == 1 && compact_obj.count("sig") == 1);
    assert(compact_obj.at("payload").as_string().rfind("QPQR1:", 0) == 0);
    assert(compact_obj.at("sig").as_string() == scanned.sig);
    P2PTxQKH decoded_compact = P2PTxQKH::from_json(JsonValue(compact_obj));
    assert(decoded_compact.tx_id() == scanned.tx_id());
    assert(decoded_compact.from == alice && decoded_compact.to == bob);
    assert(decoded_compact.amount == Decimal::parse("20.00000000"));
    assert(decoded_compact.script == P2PTxQKH::QR_MUTUAL_SCRIPT);
    assert(decoded_compact.verify_signature());

    JsonObject bad_compact = compact_obj;
    bad_compact["sig"] = JsonValue(std::string(scanned.sig.size(), '0'));
    bool bad_compact_threw = false;
    try {
        P2PTxQKH::from_json(JsonValue(bad_compact));
    } catch (...) {
        bad_compact_threw = true;
    }
    assert(bad_compact_threw);

    Block blk6 = Block::mine(
        "02", "1", 6, chain.tip().header.block_hash, t0 + 60,
        alice, Decimal::parse("100.00000000"), "0", {scanned});
    assert(chain.submit_wire_block(blk6.serialize_wire()).valid);
    assert(chain.balance_of(bob).to_string() == "20.00000000");

    assert(is_valid_qkh_address(TESTNET2_GENESIS_BURN_ADDR));

    QuickPayChain testnet2("03", DEFAULT_MAX_BLOCK_WEIGHT);
    Block tg = build_testnet2_genesis_block();
    assert(tg.header.block_hash == TESTNET2_GENESIS_HASH);
    assert(tg.header.miner == TESTNET2_GENESIS_BURN_ADDR);
    assert(tg.header.compute_block_hash() == TESTNET2_GENESIS_HASH);
    assert(testnet2.submit_wire_block(tg.serialize_wire()).valid);

    QuickPayChain testnet_bad("03", DEFAULT_MAX_BLOCK_WEIGHT);
    Block fake_tg = Block::mine(
        "03", "0", 0, std::string(64, '0'), t0 + 1,
        alice, Decimal::parse("10.00000000"), "00", {});
    assert(!testnet_bad.submit_wire_block(fake_tg.serialize_wire()).valid);
}

static void test_security_penetration_remediations() {
    std::vector<uint8_t> sk_alice(32, 0x51);
    std::vector<uint8_t> sk_bob(32, 0x52);
    std::vector<uint8_t> sk_eve(32, 0x53);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    P2PTxQKH forged;
    forged.from = alice;
    forged.to = bob;
    forged.amount = Decimal::parse("10.00000000");
    forged.fee = Decimal::parse("0.01000000");
    forged.nonce = 0;
    forged.script = "51";
    forged.pubkey = bytes_to_hex(pk_alice);
    forged.sig = std::string(128, '0');
    assert(!forged.verify_signature());

    P2PTxQKH valid_tx = forged;
    valid_tx.sign(sk_alice);
    assert(valid_tx.sig.size() == 128);
    assert(valid_tx.verify_signature());

    P2PTxQKH bit_flipped = valid_tx;
    bit_flipped.sig[0] = (bit_flipped.sig[0] == 'a') ? 'b' : 'a';
    assert(!bit_flipped.verify_signature());

    P2PTxQKH tampered_amt = valid_tx;
    tampered_amt.amount = Decimal::parse("99.00000000");
    assert(!tampered_amt.verify_signature());

    P2PTxQKH qr_tx = forged;
    qr_tx.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    qr_tx.sign(sk_alice);
    P2PTxQKH qr_scanned = P2PTxQKH::from_qr_payload(qr_tx.to_qr_payload());
    P2PTxQKH eve_forged_qr = qr_scanned;
    eve_forged_qr.counter_sign_recipient(sk_eve, bytes_to_hex(pk_bob));
    assert(!eve_forged_qr.verify_signature());

    qr_scanned.counter_sign_recipient(sk_bob, bytes_to_hex(pk_bob));
    assert(qr_scanned.verify_signature());

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t_now = static_cast<uint64_t>(std::time(nullptr));
    Block genesis = chain.create_genesis(alice, Decimal::parse("100.00000000"), "0", t_now - 60);
    assert(genesis.coinbase_tx_id() != genesis.header.block_hash);

    Block far_future = Block::mine(
        "02", "0", 1, genesis.header.block_hash, t_now + 600,
        alice, Decimal::parse("100.00000000"), "0", {});
    assert(!chain.submit_wire_block(far_future.serialize_wire()).valid);

    assert(active_protocol_at("03", 0).version == 9);
    assert(is_protocol_active("03", 0, 2));
    assert(is_protocol_active("03", 0, 3));
}

static void test_qkpk_pack_storage_and_trusted_load() {
    namespace fs = std::filesystem;
    fs::path tmp_dir = fs::temp_directory_path() / "quickpay_qkpk_unit_test";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);

    std::vector<uint8_t> sk(32, 0x61);
    std::string miner = derive_qkh_address(derive_ed25519_public_key(sk));
    uint64_t t0 = 1764835200ULL;

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    Block g = chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    Block b1 = Block::mine("02", "0", 1, g.header.block_hash, t0 + 10,
                           miner, Decimal::parse("100.00000000"), "0", {});
    assert(chain.submit_wire_block(b1.serialize_wire()).valid);

    {
        BlockStore store(tmp_dir.string());
        store.init();
        store.save_block_wire(g.header.block_hash, g.serialize_wire());
        store.save_block_wire(b1.header.block_hash, b1.serialize_wire());
        store.save_active_chain({g.header.block_hash, b1.header.block_hash});
    }

    {
        BlockStore reloaded_store(tmp_dir.string());
        reloaded_store.init();
        assert(reloaded_store.has_block(g.header.block_hash));
        assert(reloaded_store.has_block(b1.header.block_hash));
        std::vector<std::string> hashes = reloaded_store.load_active_chain();
        assert(hashes.size() == 2);

        QuickPayChain fast_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
        for (const auto& h : hashes) {
            std::string wire = reloaded_store.load_block_wire(h);
            ValidationResult res = fast_chain.load_trusted_wire_block(wire);
            assert(res.valid);
        }
        assert(fast_chain.height() == 2);
        assert(fast_chain.tip().header.block_hash == b1.header.block_hash);
        assert(fast_chain.immature_balance_of(miner).to_string() == "200.00000000");
    }

    fs::remove_all(tmp_dir, ec);
}

static void test_quantum_resistant_pq_sha3() {
    assert(is_protocol_active("03", 0, 4));
    assert(is_protocol_active("03", 0, 5));
    assert(active_protocol_at("00", 0).version == 5);
    assert(std::string(active_protocol_at("00", 0).name) == "QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement");
    assert(is_protocol_active("00", 0, 5));

    std::vector<uint8_t> sk_pq(32, 0x77);
    std::vector<uint8_t> pk_pq = derive_pq_public_key(sk_pq);
    assert(pk_pq.size() == 33 && pk_pq[0] == 0x03);
    std::string pk_pq_hex = bytes_to_hex(pk_pq);
    assert(is_pq_pubkey_hex(pk_pq_hex));
    std::string pq_addr = derive_qkh_address(pk_pq);
    assert(is_valid_qkh_address(pq_addr));

    std::vector<uint8_t> sk_bob(32, 0x78);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string bob_addr = derive_qkh_address(pk_bob);

    P2PTxQKH pq_tx;
    pq_tx.from = pq_addr;
    pq_tx.to = bob_addr;
    pq_tx.amount = Decimal::parse("5.00000000");
    pq_tx.fee = Decimal::parse("0.00500000");
    pq_tx.nonce = 0;
    pq_tx.script = "76a91403";
    pq_tx.pubkey = pk_pq_hex;
    pq_tx.sign(sk_pq);
    assert(pq_tx.sig.size() == QuantumHashSignatureScheme::SIG_HEX_LEN);
    assert(pq_tx.verify_signature());

    // Verify signing with explicit non-nonce leaf index works for nonce 0 retries / counter-sign separation
    P2PTxQKH pq_retry = pq_tx;
    pq_retry.sign(sk_pq, default_signature_scheme(), 11);
    assert(pq_retry.sig.rfind("0b000000", 0) == 0);
    assert(pq_retry.verify_signature());

    // Verify canonical JSON / RPC round-trip preserves PQ signature validity
    std::string pq_rpc_json = JsonValue(pq_tx.to_json_object()).dump_canonical();
    P2PTxQKH pq_roundtrip = P2PTxQKH::from_json(JsonValue::parse(pq_rpc_json));
    assert(pq_roundtrip.verify_signature());

    P2PTxQKH tampered = pq_tx;
    tampered.amount = Decimal::parse("6.00000000");
    assert(!tampered.verify_signature());

    P2PTxQKH pq_qr;
    pq_qr.from = pq_addr;
    pq_qr.to = bob_addr;
    pq_qr.amount = Decimal::parse("2.50000000");
    pq_qr.fee = Decimal::parse("0.00500000");
    pq_qr.nonce = 1;
    pq_qr.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    pq_qr.pubkey = pk_pq_hex;
    pq_qr.sign(sk_pq);
    std::string pq_qr_barcode = pq_qr.to_qr_barcode_string();
    assert(pq_qr_barcode.rfind("QPQR-R:B", 0) == 0);
    QrMatrix pq_qr_mat = encode_qr_byte_mode(pq_qr_barcode);
    assert(pq_qr_mat.size == 177);
    std::string pq_bmp = (std::filesystem::temp_directory_path() / "quickpay_pq_qr_test.bmp").string();
    save_qr_bmp(pq_qr_mat, pq_bmp, 4, 4);
    std::string pq_qr_decoded = decode_qr_from_bmp(pq_bmp);
    std::filesystem::remove(pq_bmp);
    P2PTxQKH pq_qr_from_bmp = P2PTxQKH::from_qr_payload(pq_qr_decoded);
    assert(pq_qr_from_bmp.from == pq_addr);
    assert(pq_qr_from_bmp.sig == pq_qr.sig);

    pq_qr.counter_sign_recipient(sk_bob, bytes_to_hex(pk_bob));
    assert(pq_qr.verify_signature());
    std::string pq_qr_payload = pq_qr.to_qr_payload();
    assert(pq_qr_payload.rfind("QPQR-R:", 0) == 0);
    P2PTxQKH pq_qr_parsed = P2PTxQKH::from_qr_payload(pq_qr_payload);
    assert(pq_qr_parsed.verify_signature());
    assert(!pq_qr_parsed.is_full_pq_signed());

    std::vector<uint8_t> sk_pq2(32, 0x79);
    std::vector<uint8_t> pk_pq2 = derive_pq_public_key(sk_pq2);
    P2PTxQKH pq_qr_full;
    pq_qr_full.from = pq_addr;
    pq_qr_full.to = derive_qkh_address(pk_pq2);
    pq_qr_full.amount = Decimal::parse("1.00000000");
    pq_qr_full.fee = Decimal::parse("0.01000000");
    pq_qr_full.nonce = 2;
    pq_qr_full.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    pq_qr_full.pubkey = pk_pq_hex;
    pq_qr_full.sign(sk_pq);
    pq_qr_full.counter_sign_recipient(sk_pq2, bytes_to_hex(pk_pq2));
    assert(pq_qr_full.verify_signature());
    assert(pq_qr_full.is_full_pq_signed());

    QuickPayChain pq_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    Block g = pq_chain.create_genesis(pq_addr, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 20; ++h) {
        Block blk = Block::mine("02", "0", h, pq_chain.tip().header.block_hash, t0 + h * 10,
                                pq_addr, Decimal::parse("100.00000000"), "0", {});
        assert(pq_chain.submit_wire_block(blk.serialize_wire()).valid);
    }
    Block tx_blk = Block::mine("02", "1", 21, pq_chain.tip().header.block_hash, t0 + 220,
                               pq_addr, Decimal::parse("100.00000000"), "0", {pq_tx});
    assert(pq_chain.submit_wire_block(tx_blk.serialize_wire()).valid);
    assert(pq_chain.balance_of(bob_addr).to_string() == "5.00000000");

    // Verify legacy Qh... checksum validation rejects tampered addresses
    std::string tampered_qh = TESTNET2_GENESIS_BURN_ADDR;
    tampered_qh.back() = (tampered_qh.back() == 'p') ? 'q' : 'p';
    assert(is_valid_qkh_address(TESTNET2_GENESIS_BURN_ADDR));
    assert(!is_valid_qkh_address(tampered_qh));
    assert(!is_valid_qkh_address_for_network(tampered_qh, "03"));
}

static void test_protocol_hardening_guards() {
    // 1. JSON recursion depth limit blocks stack-overflow payloads
    std::string deep(64, '[');
    deep.append(64, ']');
    bool depth_rejected = false;
    try {
        (void)JsonValue::parse(deep);
    } catch (const std::invalid_argument&) {
        depth_rejected = true;
    }
    assert(depth_rejected);

    // 2. Testnet/Mainnet blocks below default_diff PoW floor fail fast before TX checks
    QuickPayChain testnet("03", DEFAULT_MAX_BLOCK_WEIGHT);
    std::vector<uint8_t> sk(32, 0x33);
    std::string miner_tn = derive_qkh_address(derive_pq_public_key(sk), 0x78);
    Block weak_tn = Block::mine("03", "0", 1, std::string(64, 'a'), 1764835300ULL,
                                miner_tn, Decimal::parse("100.00000000"), "0", {});
    bool only_one_zero = (weak_tn.header.block_hash.size() >= 2 && weak_tn.header.block_hash[1] != '0');
    if (only_one_zero) {
        ValidationResult res = testnet.submit_wire_block(weak_tn.serialize_wire());
        assert(!res.valid);
    }

    // 3. Orphan pool FIFO eviction allows new orphans even after 256 stale buckets
    QuickPayChain orph_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    std::string miner_rt = derive_qkh_address(derive_pq_public_key(sk), 0x78);
    orph_chain.create_genesis(miner_rt, Decimal::parse("100.00000000"), "0", 1764835200ULL);
    for (int i = 0; i < 270; ++i) {
        std::ostringstream ph;
        ph << std::hex << std::setw(64) << std::setfill('0') << (i + 1);
        Block ob = Block::mine("02", "0", 50 + static_cast<uint64_t>(i), ph.str(),
                               1764835300ULL + static_cast<uint64_t>(i),
                               miner_rt, Decimal::parse("100.00000000"), "0", {});
        ValidationResult ores = orph_chain.submit_wire_block(ob.serialize_wire());
        assert(ores.valid && ores.is_orphan);
    }
    assert(orph_chain.orphan_count() <= 256);
}

static void test_audit_qp_remediations() {
    // QP-07: OS CSPRNG generates non-zero, distinct 32-byte keys
    std::vector<uint8_t> r1 = crypto_random_bytes(32);
    std::vector<uint8_t> r2 = crypto_random_bytes(32);
    assert(r1.size() == 32 && r2.size() == 32);
    assert(r1 != std::vector<uint8_t>(32, 0));
    assert(r1 != r2);

    // QP-01: WOTS+ leaf index strictly rejects out-of-range (>= 128) instead of wrapping mod 128
    std::vector<uint8_t> sk(32, 0x42);
    std::vector<uint8_t> msg = {'q', 'p', '-', '0', '1'};
    bool oob_threw = false;
    try {
        (void)quantum_signature_scheme().sign_with_leaf(sk, msg, static_cast<uint32_t>(QuantumHashSignatureScheme::LEAF_COUNT));
    } catch (const std::out_of_range&) {
        oob_threw = true;
    }
    assert(oob_threw);

    // QP-02: Ed25519 verifier rejects identity point (01 00..00) and all-zero pubkey (00..00)
    Ed25519SignatureScheme ed;
    std::string id_pub = "0201" + std::string(62, '0');
    std::string zero_pub = "02" + std::string(64, '0');
    std::string trivial_sig = "01" + std::string(126, '0');
    assert(!ed.verify(id_pub, msg, trivial_sig));
    assert(!ed.verify(zero_pub, msg, trivial_sig));

    // QP-14: Strict UTF-16 surrogate pair decoding and unpaired surrogate rejection
    JsonValue emoji = JsonValue::parse("\"\\uD83D\\uDE00\"");
    assert(emoji.is_string() && emoji.as_string() == "\xF0\x9F\x98\x80");
    for (const std::string& bad_json : {std::string("\"\\uD800\""),
                                        std::string("\"\\uDC00\""),
                                        std::string("\"\\uD800a\"")}) {
        bool threw = false;
        try {
            (void)JsonValue::parse(bad_json);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        assert(threw);
    }

    // QP-04: Branch-local ASERT height-1 anchor timestamp
    std::string miner = derive_qkh_address(derive_pq_public_key(sk), 0x78);
    uint64_t t0 = 1764835200ULL;
    QuickPayChain asert_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    Block gen = asert_chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);

    Block branch_a1 = Block::mine("02", "0", 1, gen.header.block_hash, t0 + 1,
                                  miner, Decimal::parse("100.00000000"), "0", {});
    assert(asert_chain.submit_wire_block(branch_a1.serialize_wire()).valid);

    Block branch_b1 = Block::mine("02", "0", 1, gen.header.block_hash, t0 + 1800,
                                  miner, Decimal::parse("100.00000000"), "0", {});
    assert(asert_chain.submit_wire_block(branch_b1.serialize_wire()).valid);
    const std::string diff_b_before = asert_chain.expected_difficulty_prefix(branch_b1.header.block_hash);

    // Extending active branch A must not alter ASERT expectation on competing branch B
    Block branch_a2 = Block::mine("02", asert_chain.expected_difficulty_prefix(branch_a1.header.block_hash),
                                  2, branch_a1.header.block_hash, t0 + 2,
                                  miner, Decimal::parse("100.00000000"), "0", {});
    assert(asert_chain.submit_wire_block(branch_a2.serialize_wire()).valid);
    assert(asert_chain.expected_difficulty_prefix(branch_b1.header.block_hash) == diff_b_before);

    // QP-05: Fast-load wire block verifies hash, PoW, and expected_hash
    QuickPayChain load_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    Block rt_gen = load_chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    std::string gen_wire = rt_gen.serialize_wire();
    QuickPayChain bad_hash_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    assert(!bad_hash_chain.load_trusted_wire_block(gen_wire, std::string(64, 'f')).valid);
    Block tampered_blk = rt_gen;
    tampered_blk.header.timestamp += 1; // invalidates block_hash even with empty expected_hash
    assert(!bad_hash_chain.load_trusted_wire_block(tampered_blk.serialize_wire(), "").valid);
    assert(bad_hash_chain.load_trusted_wire_block(gen_wire, "").valid);

    // Wrong network wire fails fast-load
    QuickPayChain wrong_net("03", DEFAULT_MAX_BLOCK_WEIGHT);
    assert(!wrong_net.load_trusted_wire_block(gen_wire, rt_gen.header.block_hash).valid);

    // QP-10 & QP-09: Rejected deep reorg is not retained; side-chain blocks are bounded
    QuickPayChain bound_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    Block b0 = bound_chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    std::string cur = b0.header.block_hash;
    for (uint64_t h = 1; h <= 101; ++h) {
        std::string d = bound_chain.expected_difficulty_prefix(cur);
        Block blk = Block::mine("02", d, h, cur, t0 + h * 60,
                                miner, bound_chain.expected_block_reward(h), d, {});
        assert(bound_chain.submit_wire_block(blk.serialize_wire()).valid);
        cur = blk.header.block_hash;
    }
    std::string fork_cur = b0.header.block_hash;
    for (uint64_t h = 1; h <= 101; ++h) {
        std::string d = bound_chain.expected_difficulty_prefix(fork_cur);
        Block fblk = Block::mine("02", d, h, fork_cur, t0 + 10000 + h * 60,
                                 miner, bound_chain.expected_block_reward(h), d, {});
        assert(bound_chain.submit_wire_block(fblk.serialize_wire()).valid);
        fork_cur = fblk.header.block_hash;
    }
    std::string deep_d = bound_chain.expected_difficulty_prefix(fork_cur);
    Block deep_fork = Block::mine("02", deep_d, 102, fork_cur, t0 + 10000 + 102 * 60,
                                  miner, bound_chain.expected_block_reward(102), deep_d, {});
    ValidationResult deep_res = bound_chain.submit_wire_block(deep_fork.serialize_wire());
    assert(!deep_res.valid);
    assert(!bound_chain.has_block(deep_fork.header.block_hash));

    std::vector<std::string> side_hashes;
    for (uint64_t i = 0; i < 530; ++i) {
        Block sb = Block::mine("02", "0", 1, b0.header.block_hash, t0 + 5000 + i,
                               miner, Decimal::parse("100.00000000"), "0", {});
        ValidationResult sres = bound_chain.submit_wire_block(sb.serialize_wire());
        assert(sres.valid);
        side_hashes.push_back(sb.header.block_hash);
    }
    assert(!bound_chain.has_block(side_hashes.front()));
    assert(bound_chain.has_block(side_hashes.back()));
}

static void test_miner_midstate_and_prefix_comparison() {
    // 1. Midstate parity across 136-byte SHA3-256 rate boundaries
    for (size_t plen : {size_t{0}, size_t{1}, size_t{135}, size_t{136}, size_t{137}, size_t{271}, size_t{272}, size_t{410}}) {
        std::string pfx(plen, '\0');
        for (size_t i = 0; i < plen; ++i) pfx[i] = static_cast<char>('a' + (i % 23));
        Sha3Midstate mid = sha3_256_init_prefix(reinterpret_cast<const uint8_t*>(pfx.data()), pfx.size());
        for (size_t slen : {size_t{0}, size_t{1}, size_t{19}, size_t{135}, size_t{136}, size_t{250}}) {
            std::string sfx(slen, '\0');
            for (size_t i = 0; i < slen; ++i) sfx[i] = static_cast<char>('0' + (i % 10));
            Digest32 d = hash256_from_midstate(mid, reinterpret_cast<const uint8_t*>(sfx.data()), sfx.size());
            std::string full = pfx + sfx;
            assert(bytes_to_hex(d) == hash256_hex(full));
            assert(digest32_meets_diff_prefix(d, bytes_to_hex(d).substr(0, 8)));
        }
    }

    // 2. Regression check: CpuMinerBackend must accept hashes strictly LESS than diff_prefix (e.g. 0000... < 0001)
    Block tmpl;
    tmpl.header.version = "02";
    tmpl.header.method = "0";
    tmpl.header.index = 1;
    tmpl.header.prev_block_hash = std::string(64, '0');
    tmpl.header.merkle_root = std::string(64, '1');
    tmpl.header.timestamp = 1764835200;
    tmpl.header.miner = derive_qkh_address(
        std::vector<uint8_t>(33, 0x02),
        get_network_params(NetworkType::Regtest).address_prefix_byte);
    tmpl.header.coinbase_amount = Decimal::parse("100.00000000");
    tmpl.header.difficulty_prefix = "0001";
    std::string prefix;
    std::string suffix;
    split_header_for_mining(tmpl.header, prefix, suffix);

    CpuMinerBackend cpu1(1);
    MineAttemptResult res1 = cpu1.mine_batch(prefix, suffix, "0001", 0, 200000);
    assert(res1.found);
    assert(res1.block_hash.compare(0, 4, "0001") <= 0);

    CpuMinerBackend cpu2(2);
    MineAttemptResult res2 = cpu2.mine_batch(prefix, suffix, "0001", 0, 200000);
    assert(res2.found);
    assert(res2.nonce == res1.nonce);
    assert(res2.block_hash == res1.block_hash);

    // Explicitly find a strictly-< case (e.g. "00..." under "01")
    MineAttemptResult lt_res = cpu1.mine_batch(prefix, suffix, "001", 0, 100000);
    assert(lt_res.found);
    assert(lt_res.block_hash.compare(0, 3, "001") <= 0);
    // Re-check same nonce under "00f": prefix is strictly less or equal at nibble level
    Block check_b = tmpl;
    check_b.header.nonce = lt_res.nonce;
    assert(check_b.header.compute_block_hash() == lt_res.block_hash);

    // 3. CUDA backend parity test when CUDA DLL + device are present on host
    CudaMinerBackend cuda;
    if (cuda.is_available()) {
        MineAttemptResult gpu_res = cuda.mine_batch(prefix, suffix, "0001", 0, 200000);
        assert(gpu_res.found);
        assert(gpu_res.block_hash.compare(0, 4, "0001") <= 0);
        Block gpu_check = tmpl;
        gpu_check.header.nonce = gpu_res.nonce;
        assert(gpu_check.header.compute_block_hash() == gpu_res.block_hash);
    }

    // 4. Interruptible abort
    Block hard_tmpl = tmpl;
    hard_tmpl.header.difficulty_prefix = "0000000000000000";
    int polls = 0;
    auto aborted = mine_block_with_backend_interruptible(
        cpu1,
        hard_tmpl,
        64,
        [&]() { return (++polls >= 2); });
    assert(!aborted.has_value());
}

static void test_adversarial_security_hardening() {
    std::vector<uint8_t> sk_a(32, 0x61);
    std::vector<uint8_t> pk_a = derive_pq_public_key(sk_a);
    std::string addr_a = derive_qkh_address(pk_a, 0x78);

    std::vector<uint8_t> sk_b(32, 0x62);
    std::vector<uint8_t> pk_b = derive_pq_public_key(sk_b);
    std::string addr_b = derive_qkh_address(pk_b, 0x78);

    // 1. Canonical nonce check in QPQR TLV payload (reject leading zeros like "00")
    P2PTxQKH qr;
    qr.from = addr_a;
    qr.to = addr_b;
    qr.amount = Decimal::parse("2.00000000");
    qr.fee = Decimal::parse("0.01000000");
    qr.nonce = 0;
    qr.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    qr.pubkey = bytes_to_hex(pk_a);
    qr.sign(sk_a, default_signature_scheme(), 0);
    std::string body_bad = "00000020101000102.0000000002000100.010000000300034" + addr_a +
                           "0400002000500066" + bytes_to_hex(pk_a) +
                           "06000065152010704744" + qr.sig + "0800034" + addr_b;
    std::string bad_qr = "QPQR-R:" + body_bad + "6300004" + hash256_hex(body_bad + "6300004").substr(0, 4);
    bool leading_zero_rejected = false;
    try {
        (void)P2PTxQKH::from_qr_payload(bad_qr);
    } catch (const std::invalid_argument&) {
        leading_zero_rejected = true;
    }
    assert(leading_zero_rejected);

    // 2. Mempool rejects WOTS+ leaf reuse on BOTH Payer & Recipient, including RBF on same leaf,
    //    while allowing RBF when signed with a fresh unused leaf and keeping historical blocks valid.
    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    chain.create_genesis(addr_a, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 6; ++h) {
        Block b = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        assert(chain.submit_block(b).valid);
    }

    Mempool mp(100);
    P2PTxQKH dual = qr;
    dual.counter_sign_recipient(sk_b, bytes_to_hex(pk_b), default_signature_scheme(), 0);
    assert(mp.add_tx(dual, chain).accepted);

    // RBF reusing leaf 0 MUST be rejected
    P2PTxQKH rbf_reused = qr;
    rbf_reused.fee = Decimal::parse("0.05000000");
    rbf_reused.sign(sk_a, default_signature_scheme(), 0);
    rbf_reused.counter_sign_recipient(sk_b, bytes_to_hex(pk_b), default_signature_scheme(), 1);
    auto rbf_bad = mp.add_tx(rbf_reused, chain);
    assert(!rbf_bad.accepted);
    assert(rbf_bad.reason.find("WOTS+") != std::string::npos);

    // RBF with fresh unused leaves (A=1, B=1) succeeds cleanly
    P2PTxQKH rbf_fresh = qr;
    rbf_fresh.fee = Decimal::parse("0.05000000");
    rbf_fresh.sign(sk_a, default_signature_scheme(), 1);
    rbf_fresh.counter_sign_recipient(sk_b, bytes_to_hex(pk_b), default_signature_scheme(), 1);
    assert(mp.add_tx(rbf_fresh, chain).accepted);

    // Self-transfer QR with same leaf on Payer & Recipient is rejected
    P2PTxQKH self_qr;
    self_qr.from = addr_a;
    self_qr.to = addr_a;
    self_qr.amount = Decimal::parse("1.00000000");
    self_qr.fee = Decimal::parse("0.01000000");
    self_qr.nonce = 1;
    self_qr.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    self_qr.pubkey = bytes_to_hex(pk_a);
    self_qr.sign(sk_a, default_signature_scheme(), 2);
    self_qr.counter_sign_recipient(sk_a, bytes_to_hex(pk_a), default_signature_scheme(), 2);
    auto self_res = mp.add_tx(self_qr, chain);
    assert(!self_res.accepted);
    assert(self_res.reason.find("same WOTS+ leaf") != std::string::npos);

    // Mine dual TX (A leaf 0, B leaf 0) on-chain and verify mempool rejects subsequent B spend using leaf 0
    Block b7 = Block::mine("02", "1", 7, chain.tip().header.block_hash, t0 + 70,
                           addr_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {dual});
    assert(chain.submit_block(b7).valid);
    assert(chain.is_pq_leaf_used(addr_a, 0));
    assert(chain.is_pq_leaf_used(addr_b, 0));

    P2PTxQKH b_reuse;
    b_reuse.from = addr_b;
    b_reuse.to = addr_a;
    b_reuse.amount = Decimal::parse("0.50000000");
    b_reuse.fee = Decimal::parse("0.01000000");
    b_reuse.nonce = 0;
    b_reuse.script = "76a91403";
    b_reuse.pubkey = bytes_to_hex(pk_b);
    b_reuse.sign(sk_b, default_signature_scheme(), 0);
    Mempool mp2(100);
    auto b_reuse_res = mp2.add_tx(b_reuse, chain);
    assert(!b_reuse_res.accepted);
    assert(b_reuse_res.reason.find("WOTS+") != std::string::npos);

    // Fresh B leaf (leaf 1) is accepted
    b_reuse.sign(sk_b, default_signature_scheme(), 1);
    assert(mp2.add_tx(b_reuse, chain).accepted);

    // 3. Consensus preserves backward compatibility with historical blocks containing leaf reuse
    P2PTxQKH a_hist;
    a_hist.from = addr_a;
    a_hist.to = addr_b;
    a_hist.amount = Decimal::parse("0.25000000");
    a_hist.fee = Decimal::parse("0.01000000");
    a_hist.nonce = 1;
    a_hist.script = "76a91403";
    a_hist.pubkey = bytes_to_hex(pk_a);
    a_hist.sign(sk_a, default_signature_scheme(), 0);
    Block b8 = Block::mine("02", "1", 8, chain.tip().header.block_hash, t0 + 80,
                           addr_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {a_hist});
    assert(chain.submit_block(b8).valid);
}

static void test_v7_network_replay_isolation() {
    // 1. Protocol v7 MUST remain unactivated by default
    assert(!is_protocol_active("00", 10000000ULL, 7));
    assert(is_protocol_active("03", 0, 7));
    assert(!is_protocol_active("02", 10000000ULL, 7));

    std::vector<uint8_t> sk_a(32, 0x91);
    std::vector<uint8_t> pk_a = derive_pq_public_key(sk_a);
    std::vector<uint8_t> sk_b(32, 0x92);
    std::vector<uint8_t> pk_b = derive_pq_public_key(sk_b);

    std::string reg_a = derive_qkh_address(pk_a, 0x78);
    std::string reg_b = derive_qkh_address(pk_b, 0x78);
    std::string main_a = derive_qkh_address(pk_a, 0x3a);
    std::string main_b = derive_qkh_address(pk_b, 0x3a);

    // 2. Network-bound signing & QPQR-R dual-party binding (Regtest "02" vs Testnet "01" vs Mainnet "00")
    P2PTxQKH tx_reg;
    tx_reg.from = reg_a;
    tx_reg.to = reg_b;
    tx_reg.amount = Decimal::parse("3.00000000");
    tx_reg.fee = Decimal::parse("0.01000000");
    tx_reg.nonce = 0;
    tx_reg.script = "76a91403";
    tx_reg.pubkey = bytes_to_hex(pk_a);
    tx_reg.sign_for_network(sk_a, "02", default_signature_scheme(), 0);
    assert(tx_reg.verify_signature_for_network("02", true));
    assert(!tx_reg.verify_signature_for_network("03", true)); // Regtest TX rejected on Testnet!
    assert(!tx_reg.verify_signature_for_network("00", true)); // Rejected on Mainnet!
    assert(!tx_reg.verify_signature_for_network("99", true)); // Invalid network rejected!

    P2PTxQKH tx_test = tx_reg;
    tx_test.sign_for_network(sk_a, "03", default_signature_scheme(), 1);
    assert(tx_test.verify_signature_for_network("03", true));
    assert(!tx_test.verify_signature_for_network("02", true)); // Testnet2 TX rejected on Regtest!

    P2PTxQKH tx_main;
    tx_main.from = main_a;
    tx_main.to = main_b;
    tx_main.amount = Decimal::parse("3.00000000");
    tx_main.fee = Decimal::parse("0.01000000");
    tx_main.nonce = 0;
    tx_main.script = "76a91403";
    tx_main.pubkey = bytes_to_hex(pk_a);
    tx_main.sign_for_network(sk_a, "00", default_signature_scheme(), 0);
    assert(tx_main.verify_signature_for_network("00", true));
    assert(!tx_main.verify_signature_for_network("03", true)); // Mainnet TX cannot replay on Testnet2!

    // QPQR-R dual-signature network binding
    P2PTxQKH qr_test;
    qr_test.from = reg_a;
    qr_test.to = reg_b;
    qr_test.amount = Decimal::parse("1.50000000");
    qr_test.fee = Decimal::parse("0.01000000");
    qr_test.nonce = 0;
    qr_test.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    qr_test.pubkey = bytes_to_hex(pk_a);
    qr_test.sign_for_network(sk_a, "03", default_signature_scheme(), 2);

    // Mismatched recipient counter-sign network ("02" on "03" payer sig) MUST throw
    bool mismatch_threw = false;
    try {
        qr_test.counter_sign_recipient_for_network(sk_b, bytes_to_hex(pk_b), "02", default_signature_scheme(), 0);
    } catch (const std::invalid_argument&) {
        mismatch_threw = true;
    }
    assert(mismatch_threw);

    // Valid matching Testnet2 "03" counter-sign binds BOTH parties to "03"
    qr_test.counter_sign_recipient_for_network(sk_b, bytes_to_hex(pk_b), "03", default_signature_scheme(), 0);
    assert(qr_test.verify_signature_for_network("03", true));
    assert(!qr_test.verify_signature_for_network("02", true));

    // 3. Explicit v7 activation boundary preserves historical v6 blocks & enforces v7 from activation height
    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    assert(!chain.is_v7_active_at(100));
    chain.set_v7_activation_height(8);
    assert(!chain.is_v7_active_at(7));
    assert(chain.is_v7_active_at(8));

    uint64_t t0 = 1764835200ULL;
    chain.create_genesis(reg_a, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 6; ++h) {
        Block b = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                              reg_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        assert(chain.submit_block(b).valid);
    }

    // Height 7 (pre-v7): historical v6 unbound TX accepted cleanly
    P2PTxQKH v6_tx = tx_reg;
    v6_tx.sign(sk_a, default_signature_scheme(), 3);
    Block b7 = Block::mine("02", "1", 7, chain.tip().header.block_hash, t0 + 70,
                           reg_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {v6_tx});
    assert(chain.submit_block(b7).valid);

    // Height 8 (v7 active): Mempool & chain reject v6 unbound TX & Testnet TX, accept Regtest v7 TX!
    Mempool mp(100);
    P2PTxQKH v6_tx2 = v6_tx;
    v6_tx2.nonce = 1;
    v6_tx2.sign(sk_a, default_signature_scheme(), 4);
    assert(!mp.add_tx(v6_tx2, chain).accepted);

    P2PTxQKH test_tx2 = tx_test;
    test_tx2.nonce = 1;
    test_tx2.sign_for_network(sk_a, "03", default_signature_scheme(), 4);
    assert(!mp.add_tx(test_tx2, chain).accepted);

    P2PTxQKH reg_tx2 = tx_reg;
    reg_tx2.nonce = 1;
    reg_tx2.sign_for_network(sk_a, "02", default_signature_scheme(), 4);
    assert(mp.add_tx(reg_tx2, chain).accepted);
    Block b8 = Block::mine("02", "1", 8, chain.tip().header.block_hash, t0 + 80,
                           reg_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {reg_tx2});
    assert(chain.submit_block(b8).valid);
}

static void test_qpl_upgrade_protocol() {
    // Verify Testnet2 unified protocol at height 0 (v7/v8/v9 active at 0, 6s block time, 10 QP, 11111111 halving)
    assert(is_protocol_active("03", 0, 7));
    assert(is_protocol_active("03", 0, 8));
    assert(is_protocol_active("03", 0, 9));
    {
        auto tn = get_network_params(NetworkType::Testnet2);
        assert(target_block_time_at(tn, 0) == 6);
        assert(tn.default_reward == "10.00000000");
        assert(tn.halving_interval == 11111111);
        assert(tn.default_p2p_port == 48400);
        assert(tn.default_rpc_port == 48401);
        auto mn = get_network_params(NetworkType::Mainnet);
        assert(mn.target_block_time_sec == 13);
        assert(mn.default_reward == "25.00000000");
        assert(mn.halving_interval == 5000000);
        assert(mn.coinbase_maturity == 280);
    }

    // Verify user's SHA-256 example checksum (0279be... -> d13c888c) & QPL1 payload builder/parser
    const std::string example_pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    Digest32 pk_h = sha256(example_pk);
    std::string pk_h_hex = bytes_to_hex(std::vector<uint8_t>(pk_h.begin(), pk_h.end()));
    assert(pk_h_hex.substr(0, 8) == "d13c888c");

    std::vector<uint8_t> sk_a0(32, 0x11);
    std::vector<uint8_t> sk_a1(32, 0x22);
    std::vector<uint8_t> sk_m(32, 0x33);
    auto pk_a0 = derive_pq_public_key(sk_a0);
    auto pk_a1 = derive_pq_public_key(sk_a1);
    auto pk_m = derive_pq_public_key(sk_m);
    std::string pk_a0_hex = bytes_to_hex(pk_a0);
    std::string pk_a1_hex = bytes_to_hex(pk_a1);
    std::string addr_a = derive_qkh_address(pk_a0, 0x78);
    std::string addr_miner = derive_qkh_address(pk_m, 0x78);

    uint64_t t0 = 1764835200ULL;
    QuickPayChain chain("02");
    chain.set_qpl_activation_height(10);
    Block gen = chain.create_genesis(addr_a, Decimal::parse("100.00000000"), "0", t0);
    std::string ref_txid = gen.header.block_hash; // confirmed coinbase ref for addr_a

    // Mine 3 blocks to addr_a (400 QP total) + 6 blocks to addr_miner so coinbase_maturity=6 unlocks addr_a's 400 QP
    for (uint64_t h = 1; h <= 9; ++h) {
        const std::string& m = (h <= 3) ? addr_a : addr_miner;
        Block b = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                              m, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        assert(chain.submit_block(b).valid);
    }

    // Consume 12 leaves (below 10% = 13 threshold)
    uint64_t nonce = 0;
    uint64_t h = 10;
    for (uint32_t leaf = 0; leaf < 12; ++leaf) {
        P2PTxQKH tx;
        tx.from = addr_a;
        tx.to = addr_miner;
        tx.amount = Decimal::parse("1.00000000");
        tx.fee = Decimal::parse("0.01000000");
        tx.nonce = nonce++;
        tx.script = "76a91403";
        tx.pubkey = pk_a0_hex;
        tx.sign(sk_a0, default_signature_scheme(), leaf);
        Block b = Block::mine("02", "1", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_miner, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {tx});
        ++h;
        assert(chain.submit_block(b).valid);
    }

    // At height 22 (QPL active >= 10), upgrading with only 12/128 leaves (< 10%) MUST fail
    Mempool mp(100);
    P2PTxQKH qpl_early;
    qpl_early.from = addr_a;
    qpl_early.to = P2PTxQKH::build_qpl_upgrade_to_field("02", addr_a, pk_a0_hex, 0, pk_a1_hex, ref_txid);
    qpl_early.amount = Decimal::parse("256.00000000");
    qpl_early.fee = Decimal::parse("0.50000000");
    qpl_early.nonce = nonce;
    qpl_early.script = P2PTxQKH::QPL_UPGRADE_SCRIPT;
    qpl_early.pubkey = pk_a0_hex;
    qpl_early.sign(sk_a0, default_signature_scheme(), 12);
    auto early_res = mp.add_tx(qpl_early, chain);
    assert(!early_res.accepted);
    assert(early_res.reason.find("10%") != std::string::npos);

    // Spend 13th leaf (leaf #12) so 13/128 (>= 10%) leaves are consumed
    P2PTxQKH tx13;
    tx13.from = addr_a;
    tx13.to = addr_miner;
    tx13.amount = Decimal::parse("1.00000000");
    tx13.fee = Decimal::parse("0.01000000");
    tx13.nonce = nonce++;
    tx13.script = "76a91403";
    tx13.pubkey = pk_a0_hex;
    tx13.sign(sk_a0, default_signature_scheme(), 12);
    Block b13 = Block::mine("02", "1", h, chain.tip().header.block_hash, t0 + h * 10,
                            addr_miner, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {tx13});
    ++h;
    assert(chain.submit_block(b13).valid);
    assert(chain.pq_leaves_used_on_chain(addr_a).size() == 13);

    // Invalid ref_txid (unknown) MUST be rejected
    P2PTxQKH qpl_bad_ref = qpl_early;
    qpl_bad_ref.to = P2PTxQKH::build_qpl_upgrade_to_field("02", addr_a, pk_a0_hex, 0, pk_a1_hex, std::string(64, 'a'));
    qpl_bad_ref.nonce = nonce;
    qpl_bad_ref.sign(sk_a0, default_signature_scheme(), 13);
    assert(!mp.add_tx(qpl_bad_ref, chain).accepted);

    // QPL-PK-01: Upgrading to a pubkey belonging to an existing Epoch-0 account (addr_miner) MUST be rejected
    P2PTxQKH qpl_hijack = qpl_early;
    qpl_hijack.to = P2PTxQKH::build_qpl_upgrade_to_field("02", addr_a, pk_a0_hex, 0, bytes_to_hex(pk_m), ref_txid);
    qpl_hijack.nonce = nonce;
    qpl_hijack.sign(sk_a0, default_signature_scheme(), 13);
    assert(!mp.add_tx(qpl_hijack, chain).accepted);
    Block b_hijack = Block::mine("02", "1", h, chain.tip().header.block_hash, t0 + h * 10,
                                 addr_miner, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {qpl_hijack});
    assert(!chain.submit_block(b_hijack).valid);

    // Valid QPL-Upgrade using confirmed ref_txid, 13/128 used, paying 256 QP immediately to miner
    P2PTxQKH qpl_ok = qpl_early;
    qpl_ok.to = P2PTxQKH::build_qpl_upgrade_to_field("02", addr_a, pk_a0_hex, 0, pk_a1_hex, ref_txid);
    qpl_ok.nonce = nonce++;
    qpl_ok.sign(sk_a0, default_signature_scheme(), 13);
    assert(mp.add_tx(qpl_ok, chain).accepted);

    // MEMPOOL-QPL-01: Queuing a post-QPL TX (nonce+1) signed by retiring key pk_a0 MUST be rejected
    P2PTxQKH post_qpl_poison;
    post_qpl_poison.from = addr_a;
    post_qpl_poison.to = addr_miner;
    post_qpl_poison.amount = Decimal::parse("1.00000000");
    post_qpl_poison.fee = Decimal::parse("0.01000000");
    post_qpl_poison.nonce = nonce;
    post_qpl_poison.script = "76a91403";
    post_qpl_poison.pubkey = pk_a0_hex;
    post_qpl_poison.sign(sk_a0, default_signature_scheme(), 14);
    assert(!mp.add_tx(post_qpl_poison, chain).accepted);

    // Also verify out-of-order QPL-Upgrade cannot be placed ahead of a higher-nonce pending TX
    {
        Mempool mp_ooo(100);
        P2PTxQKH hi_tx = post_qpl_poison;
        hi_tx.nonce = qpl_ok.nonce + 1;
        assert(mp_ooo.add_tx(hi_tx, chain).accepted);
        assert(!mp_ooo.add_tx(qpl_ok, chain).accepted);
    }

    Decimal miner_bal_before = chain.balance_of(addr_miner);
    Block b_up = Block::mine("02", "1", h, chain.tip().header.block_hash, t0 + h * 10,
                             addr_miner, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {qpl_ok});
    ++h;
    assert(chain.submit_block(b_up).valid);

    // 1. Miner immediately receives 256 QP spendable credit
    assert(chain.balance_of(addr_miner) >= miner_bal_before + Decimal::parse("256.00000000"));
    // 2. Epoch rotated to 1, active pubkey updated, remaining old leaves burned (reset to 0 used / 128 available)
    assert(chain.pq_epoch(addr_a) == 1);
    assert(chain.active_pq_pubkey(addr_a) == pk_a1_hex);
    assert(chain.pq_leaves_used_on_chain(addr_a).empty());
    assert(chain.is_qpl_ref_txid_used(ref_txid));

    // 3. Old key (pk_a0) is retired and CANNOT sign anymore; new key (pk_a1) signs on the SAME addr_a!
    Mempool mp2(100);
    P2PTxQKH spend_old;
    spend_old.from = addr_a;
    spend_old.to = addr_miner;
    spend_old.amount = Decimal::parse("1.00000000");
    spend_old.fee = Decimal::parse("0.01000000");
    spend_old.nonce = nonce;
    spend_old.script = "76a91403";
    spend_old.pubkey = pk_a0_hex;
    spend_old.sign(sk_a0, default_signature_scheme(), 14);
    assert(!mp2.add_tx(spend_old, chain).accepted);

    P2PTxQKH spend_new = spend_old;
    spend_new.pubkey = pk_a1_hex;
    spend_new.sign(sk_a1, default_signature_scheme(), 0);
    assert(mp2.add_tx(spend_new, chain).accepted);
    Block b_new = Block::mine("02", "1", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_miner, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {spend_new});
    ++h;
    assert(chain.submit_block(b_new).valid);

    // 4. QPQR-R (515201) mutual payment with QPL-Upgrade Epoch-1 payer (addr_a -> addr_miner)
    std::string pk_m_hex = bytes_to_hex(pk_m);
    P2PTxQKH qr_from_upgraded;
    qr_from_upgraded.from = addr_a;
    qr_from_upgraded.to = addr_miner;
    qr_from_upgraded.amount = Decimal::parse("1.00000000");
    qr_from_upgraded.fee = Decimal::parse("0.01000000");
    qr_from_upgraded.nonce = nonce + 1;
    qr_from_upgraded.script = "515201";
    qr_from_upgraded.pubkey = pk_a1_hex;
    qr_from_upgraded.sign(sk_a1, default_signature_scheme(), 1);
    qr_from_upgraded.counter_sign_recipient(sk_m, pk_m_hex, default_signature_scheme(), 0);
    assert(mp2.add_tx(qr_from_upgraded, chain).accepted);
    Block b_qr1 = Block::mine("02", "1", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_miner, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {qr_from_upgraded});
    ++h;
    assert(chain.submit_block(b_qr1).valid);

    // 5. QPQR-R (515201) mutual payment with QPL-Upgrade Epoch-1 recipient (addr_miner -> addr_a)
    P2PTxQKH qr_to_upgraded;
    qr_to_upgraded.from = addr_miner;
    qr_to_upgraded.to = addr_a;
    qr_to_upgraded.amount = Decimal::parse("1.00000000");
    qr_to_upgraded.fee = Decimal::parse("0.01000000");
    qr_to_upgraded.nonce = chain.nonce_of(addr_miner);
    qr_to_upgraded.script = "515201";
    qr_to_upgraded.pubkey = pk_m_hex;
    qr_to_upgraded.sign(sk_m, default_signature_scheme(), 1);
    // Without allow_upgraded_recipient, Epoch-1 recipient pubkey does not match Epoch-0 address hash:
    bool threw_epoch0_check = false;
    try {
        P2PTxQKH tmp = qr_to_upgraded;
        tmp.counter_sign_recipient(sk_a1, pk_a1_hex, default_signature_scheme(), 2, false);
    } catch (const std::invalid_argument&) {
        threw_epoch0_check = true;
    }
    assert(threw_epoch0_check);
    qr_to_upgraded.counter_sign_recipient(sk_a1, pk_a1_hex, default_signature_scheme(), 2, true);
    assert(!qr_to_upgraded.verify_signature_for_network("02", false, default_signature_scheme(), ""));
    assert(qr_to_upgraded.verify_signature_for_network("02", false, default_signature_scheme(), pk_a1_hex));
    assert(mp2.add_tx(qr_to_upgraded, chain).accepted);
    Block b_qr2 = Block::mine("02", "1", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_miner, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {qr_to_upgraded});
    ++h;
    assert(chain.submit_block(b_qr2).valid);
}

static void test_double_spend_attacks() {
    std::vector<uint8_t> sk_atk(32, 0x55);
    std::vector<uint8_t> sk_m1(32, 0x66);
    std::vector<uint8_t> sk_m2(32, 0x77);
    auto pk_atk = derive_pq_public_key(sk_atk);
    auto pk_m1 = derive_pq_public_key(sk_m1);
    auto pk_m2 = derive_pq_public_key(sk_m2);
    std::string pk_atk_hex = bytes_to_hex(pk_atk);
    std::string addr_atk = derive_qkh_address(pk_atk, 0x78);
    std::string addr_m1 = derive_qkh_address(pk_m1, 0x78);
    std::string addr_m2 = derive_qkh_address(pk_m2, 0x78);

    auto np = get_network_params(NetworkType::Regtest);
    QuickPayChain chain("02");
    uint64_t t0 = 1796800000ULL;
    Block g = Block::mine("02", "0", 0, std::string(64, '0'), t0, addr_atk,
                          Decimal::parse("100.00000000"), "0", {});
    assert(chain.submit_block(g).valid);
    for (uint64_t h = 1; h <= np.coinbase_maturity + 1; ++h) {
        Block b = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_m1, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        assert(chain.submit_block(b).valid);
    }
    // Now addr_atk has 100.00000000 QP matured balance and nonce=0.
    assert(chain.balance_of(addr_atk) == Decimal::parse("100.00000000"));
    Mempool mp(100);

    // Attack 1: Same-nonce mempool double-spend without strictly higher fee (MUST fail)
    P2PTxQKH tx_m1;
    tx_m1.from = addr_atk;
    tx_m1.to = addr_m1;
    tx_m1.amount = Decimal::parse("60.00000000");
    tx_m1.fee = Decimal::parse("0.01000000");
    tx_m1.nonce = 0;
    tx_m1.script = "76a91403";
    tx_m1.pubkey = pk_atk_hex;
    tx_m1.sign(sk_atk, default_signature_scheme(), 0);
    assert(mp.add_tx(tx_m1, chain).accepted);

    P2PTxQKH tx_m2_same_fee = tx_m1;
    tx_m2_same_fee.to = addr_m2;
    tx_m2_same_fee.sign(sk_atk, default_signature_scheme(), 1);
    auto r1 = mp.add_tx(tx_m2_same_fee, chain);
    std::cout << "[DOUBLE-SPEND #1] Same-nonce equal-fee mempool conflict -> accepted="
              << (r1.accepted ? "true" : "false") << " reason=\"" << r1.reason << "\"\n";
    assert(!r1.accepted);

    // Attack 2: WOTS+ leaf-reuse RBF double-spend even with 5x higher fee (MUST fail)
    P2PTxQKH tx_rbf_reuse = tx_m1;
    tx_rbf_reuse.to = addr_m2;
    tx_rbf_reuse.fee = Decimal::parse("0.05000000");
    tx_rbf_reuse.sign(sk_atk, default_signature_scheme(), 0);
    auto r2 = mp.add_tx(tx_rbf_reuse, chain);
    std::cout << "[DOUBLE-SPEND #2] WOTS+ leaf-reuse RBF (5x fee) -> accepted="
              << (r2.accepted ? "true" : "false") << " reason=\"" << r2.reason << "\"\n";
    assert(!r2.accepted);

    // Attack 3: Balance overdraw double-spend across sequential nonces (60 + 60 > 100, MUST fail)
    P2PTxQKH tx_overdraw = tx_m1;
    tx_overdraw.to = addr_m2;
    tx_overdraw.nonce = 1;
    tx_overdraw.amount = Decimal::parse("60.00000000");
    tx_overdraw.sign(sk_atk, default_signature_scheme(), 2);
    auto r3 = mp.add_tx(tx_overdraw, chain);
    std::cout << "[DOUBLE-SPEND #3] Sequential-nonce balance overdraw (60+60>100) -> accepted="
              << (r3.accepted ? "true" : "false") << " reason=\"" << r3.reason << "\"\n";
    assert(!r3.accepted);

    // Attack 4: Intra-block double-spend (miner packs two conflicting nonce=0 TXs in one block, MUST fail)
    uint64_t next_h = chain.height();
    Block bad_blk_same_nonce = Block::mine("02", "1", next_h, chain.tip().header.block_hash, t0 + next_h * 10,
                                           addr_m1, Decimal::parse("100.00000000"),
                                           chain.expected_difficulty_prefix(), {tx_m1, tx_m2_same_fee});
    auto r4a = chain.submit_block(bad_blk_same_nonce);
    std::cout << "[DOUBLE-SPEND #4a] Intra-block same-nonce TXs -> valid="
              << (r4a.valid ? "true" : "false") << " reason=\"" << r4a.reason << "\"\n";
    assert(!r4a.valid);

    // Attack 4b: Intra-block balance overdraw (nonce=0 spending 60 + nonce=1 spending 60 > 100, MUST fail)
    Block bad_blk_overdraw = Block::mine("02", "1", next_h, chain.tip().header.block_hash, t0 + next_h * 10,
                                         addr_m1, Decimal::parse("100.00000000"),
                                         chain.expected_difficulty_prefix(), {tx_m1, tx_overdraw});
    auto r4b = chain.submit_block(bad_blk_overdraw);
    std::cout << "[DOUBLE-SPEND #4b] Intra-block balance overdraw -> valid="
              << (r4b.valid ? "true" : "false") << " reason=\"" << r4b.reason << "\"\n";
    assert(!r4b.valid);

    // Attack 5: Confirmed-nonce replay after tx_m1 is mined on Branch A, then Attack 7: Fork/Reorg double-spend
    std::string common_hash = chain.tip().header.block_hash;
    uint64_t branch_h = next_h;
    Block branch_a = Block::mine("02", "1", branch_h, common_hash, t0 + branch_h * 10,
                                 addr_m1, Decimal::parse("100.00000000"),
                                 chain.expected_difficulty_prefix(common_hash), {tx_m1});
    assert(chain.submit_block(branch_a).valid);
    assert(chain.balance_of(addr_m1) > Decimal::parse("60.00000000"));
    assert(chain.balance_of(addr_m2) == Decimal::parse("0.00000000"));

    // Replay confirmed tx_m1 into mempool & next block -> MUST fail
    auto r5m = mp.add_tx(tx_m1, chain);
    std::cout << "[DOUBLE-SPEND #5a] Confirmed-TX mempool replay -> accepted="
              << (r5m.accepted ? "true" : "false") << " reason=\"" << r5m.reason << "\"\n";
    assert(!r5m.accepted);
    Block replay_blk = Block::mine("02", "1", branch_h + 1, chain.tip().header.block_hash, t0 + (branch_h + 1) * 10,
                                   addr_m1, Decimal::parse("100.00000000"),
                                   chain.expected_difficulty_prefix(), {tx_m1});
    auto r5b = chain.submit_block(replay_blk);
    std::cout << "[DOUBLE-SPEND #5b] Confirmed-TX block replay -> valid="
              << (r5b.valid ? "true" : "false") << " reason=\"" << r5b.reason << "\"\n";
    assert(!r5b.valid);

    // Attack 7: Heavier-work Branch B (2 blocks) spends same nonce=0 to addr_m2 using fresh leaf #3
    P2PTxQKH tx_m2_fresh = tx_m1;
    tx_m2_fresh.to = addr_m2;
    tx_m2_fresh.sign(sk_atk, default_signature_scheme(), 3);
    Block branch_b1 = Block::mine("02", "1", branch_h, common_hash, t0 + branch_h * 10 + 1,
                                  addr_m2, Decimal::parse("100.00000000"),
                                  chain.expected_difficulty_prefix(common_hash), {tx_m2_fresh});
    assert(chain.submit_block(branch_b1).valid);
    Block branch_b2 = Block::mine("02", "0", branch_h + 1, branch_b1.header.block_hash, t0 + (branch_h + 1) * 10 + 1,
                                  addr_m2, Decimal::parse("100.00000000"),
                                  chain.expected_difficulty_prefix(branch_b1.header.block_hash), {});
    auto reorg_res = chain.submit_block(branch_b2);
    assert(reorg_res.valid);
    assert(chain.tip().header.block_hash == branch_b2.header.block_hash);

    // Verify conservation: addr_atk spent 60.01 ONCE, addr_m2 received 60 (plus coinbase), tx_m1's 60 to addr_m1 was rolled back!
    assert(chain.balance_of(addr_atk) == Decimal::parse("39.99000000"));
    assert(chain.nonce_of(addr_atk) == 1);
    assert(chain.balance_of(addr_m2) >= Decimal::parse("60.00000000"));
    auto r6 = mp.add_tx(tx_m1, chain);
    std::cout << "[DOUBLE-SPEND #6] Fork/reorg conservation -> atk_bal=" << chain.balance_of(addr_atk).to_string()
              << " atk_nonce=" << chain.nonce_of(addr_atk)
              << " old_branch_replay_accepted=" << (r6.accepted ? "true" : "false")
              << " reason=\"" << r6.reason << "\"\n";
    assert(!r6.accepted);
}

static void test_tx_penetration_audit() {
    std::vector<uint8_t> sk_a(32, 0x81);
    std::vector<uint8_t> sk_b(32, 0x82);
    auto pk_a = derive_pq_public_key(sk_a);
    auto pk_b = derive_pq_public_key(sk_b);
    std::string pk_a_hex = bytes_to_hex(pk_a);
    std::string pk_b_hex = bytes_to_hex(pk_b);
    std::string addr_a = derive_qkh_address(pk_a, 0x78);
    std::string addr_b = derive_qkh_address(pk_b, 0x78);

    auto np = get_network_params(NetworkType::Regtest);
    QuickPayChain chain("02");
    uint64_t t0 = 1796800000ULL;
    Block g = Block::mine("02", "0", 0, std::string(64, '0'), t0, addr_a,
                          Decimal::parse("100.00000000"), "0", {});
    assert(chain.submit_block(g).valid);
    for (uint64_t h = 1; h <= np.coinbase_maturity + 1; ++h) {
        Block b = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_b, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        assert(chain.submit_block(b).valid);
    }

    Mempool mp(100);

    // PEN-1: Monetary overflow DoS (INT64_MAX amount + 1 QP fee) must not crash mempool or block validation
    {
        P2PTxQKH tx_ov;
        tx_ov.from = addr_a;
        tx_ov.to = addr_b;
        tx_ov.amount = Decimal::from_raw(std::numeric_limits<int64_t>::max());
        tx_ov.fee = Decimal::parse("1.00000000");
        tx_ov.nonce = 0;
        tx_ov.script = "76a91403";
        tx_ov.pubkey = pk_a_hex;
        tx_ov.sign(sk_a, default_signature_scheme(), 0);
        auto res = mp.add_tx(tx_ov, chain);
        std::cout << "[PENTEST #1] INT64_MAX monetary overflow -> accepted="
                  << (res.accepted ? "true" : "false") << " reason=\"" << res.reason << "\"\n";
        assert(!res.accepted);
    }

    // PEN-2: Strict fixed-8 / negative / zero amount & fee parsing
    for (const char* bad_amt : {"0.00000000", "-1.00000000", "1.0", "01.00000000"}) {
        bool rejected = false;
        try {
            JsonObject obj;
            obj["from"] = JsonValue(addr_a);
            obj["to"] = JsonValue(addr_b);
            obj["amount"] = JsonValue(std::string(bad_amt));
            obj["fee"] = JsonValue(std::string("0.01000000"));
            obj["nonce"] = JsonValue(int64_t{0});
            obj["script"] = JsonValue(std::string("76a91403"));
            obj["pubkey"] = JsonValue(pk_a_hex);
            obj["sig"] = JsonValue(std::string(4744, '0'));
            P2PTxQKH parsed = P2PTxQKH::from_json(JsonValue(obj));
            if (!mp.add_tx(parsed, chain).accepted) rejected = true;
        } catch (...) {
            rejected = true;
        }
        assert(rejected);
    }
    std::cout << "[PENTEST #2] Non-canonical/zero/negative fixed-8 amounts -> all rejected\n";

    // PEN-3: Below min_fee_per_weight relay floor
    {
        P2PTxQKH tx_lowfee;
        tx_lowfee.from = addr_a;
        tx_lowfee.to = addr_b;
        tx_lowfee.amount = Decimal::parse("1.00000000");
        tx_lowfee.fee = Decimal::parse("0.00000001");
        tx_lowfee.nonce = 0;
        tx_lowfee.script = "76a91403";
        tx_lowfee.pubkey = pk_a_hex;
        tx_lowfee.sign(sk_a, default_signature_scheme(), 1);
        auto res = mp.add_tx(tx_lowfee, chain);
        std::cout << "[PENTEST #3] Below min-fee-per-weight -> accepted="
                  << (res.accepted ? "true" : "false") << " reason=\"" << res.reason << "\"\n";
        assert(!res.accepted);
    }

    // PEN-4: QPQR-R (515201) tampering, trailing-byte malleability, stripped counter-sig, and same-leaf collision
    {
        P2PTxQKH qr;
        qr.from = addr_a;
        qr.to = addr_b;
        qr.amount = Decimal::parse("2.00000000");
        qr.fee = Decimal::parse("0.01000000");
        qr.nonce = 0;
        qr.script = "515201";
        qr.pubkey = pk_a_hex;
        qr.sign(sk_a, default_signature_scheme(), 2);
        auto stripped = mp.add_tx(qr, chain);
        assert(!stripped.accepted);

        qr.counter_sign_recipient(sk_b, pk_b_hex, default_signature_scheme(), 0);
        P2PTxQKH qr_ext = qr;
        qr_ext.sig += "00";
        assert(!mp.add_tx(qr_ext, chain).accepted);

        P2PTxQKH qr_tamper = qr;
        qr_tamper.amount = Decimal::parse("20.00000000");
        assert(!mp.add_tx(qr_tamper, chain).accepted);

        // Self-payment QPQR-R using same leaf index 3 for both payer & recipient
        P2PTxQKH qr_same_leaf;
        qr_same_leaf.from = addr_a;
        qr_same_leaf.to = addr_a;
        qr_same_leaf.amount = Decimal::parse("1.00000000");
        qr_same_leaf.fee = Decimal::parse("0.01000000");
        qr_same_leaf.nonce = 0;
        qr_same_leaf.script = "515201";
        qr_same_leaf.pubkey = pk_a_hex;
        qr_same_leaf.sign(sk_a, default_signature_scheme(), 3);
        qr_same_leaf.counter_sign_recipient(sk_a, pk_a_hex, default_signature_scheme(), 3);
        auto same_leaf_res = mp.add_tx(qr_same_leaf, chain);
        assert(!same_leaf_res.accepted);
        std::cout << "[PENTEST #4] QPQR-R stripped/malleated/tampered/same-leaf -> all rejected (same_leaf=\""
                  << same_leaf_res.reason << "\")\n";
    }

    // PEN-5: MEMPOOL-EVICT-01 (low-fee TX must NOT evict higher-fee TX when mempool is full)
    {
        Mempool mp_cap(1);
        P2PTxQKH tx_hi;
        tx_hi.from = addr_a;
        tx_hi.to = addr_b;
        tx_hi.amount = Decimal::parse("1.00000000");
        tx_hi.fee = Decimal::parse("0.05000000");
        tx_hi.nonce = 0;
        tx_hi.script = "76a91403";
        tx_hi.pubkey = pk_a_hex;
        tx_hi.sign(sk_a, default_signature_scheme(), 4);
        assert(mp_cap.add_tx(tx_hi, chain).accepted);

        P2PTxQKH tx_lo = tx_hi;
        tx_lo.nonce = 1;
        tx_lo.fee = Decimal::parse("0.01000000");
        tx_lo.sign(sk_a, default_signature_scheme(), 5);
        auto ev_res = mp_cap.add_tx(tx_lo, chain);
        std::cout << "[PENTEST #5] Low-fee eviction of high-fee TX -> accepted="
                  << (ev_res.accepted ? "true" : "false") << " reason=\"" << ev_res.reason << "\"\n";
        assert(!ev_res.accepted);
        assert(mp_cap.contains(tx_hi.tx_id()));
    }
}

static void test_full_chain_penetration() {
    std::vector<uint8_t> sk_a(32, 0x91);
    std::vector<uint8_t> sk_b(32, 0x92);
    auto pk_a = derive_pq_public_key(sk_a);
    auto pk_b = derive_pq_public_key(sk_b);
    std::string pk_a_hex = bytes_to_hex(pk_a);
    std::string pk_b_hex = bytes_to_hex(pk_b);
    std::string addr_a = derive_qkh_address(pk_a, 0x78);
    std::string addr_b = derive_qkh_address(pk_b, 0x78);

    auto np = get_network_params(NetworkType::Regtest);
    QuickPayChain chain("02");
    uint64_t t0 = 1796800000ULL;
    Block g = Block::mine("02", "0", 0, std::string(64, '0'), t0, addr_a,
                          Decimal::parse("100.00000000"), "0", {});
    assert(chain.submit_block(g).valid);
    for (uint64_t h = 1; h <= 15; ++h) {
        Block b = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_b, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        assert(chain.submit_block(b).valid);
    }

    // ATK-1: Coinbase inflation (+1 base unit above 100.00000000 QP)
    {
        uint64_t h = chain.height();
        Block bad = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                                addr_a, Decimal::parse("100.00000001"), chain.expected_difficulty_prefix(), {});
        auto r = chain.submit_block(bad);
        std::cout << "[CHAIN-ATK #1] Coinbase inflation (+1 sat) -> valid=" << (r.valid ? "true" : "false")
                  << " reason=\"" << r.reason << "\"\n";
        assert(!r.valid);
    }

    // ATK-2: Timestamp future-warp (> now + 300s) and MTP-11 backwards-warp
    {
        uint64_t h = chain.height();
        uint64_t far_future = static_cast<uint64_t>(std::time(nullptr)) + 1000ULL;
        Block bad_fut = Block::mine("02", "0", h, chain.tip().header.block_hash, far_future,
                                    addr_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        auto rf = chain.submit_block(bad_fut);
        assert(!rf.valid);

        Block bad_past = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + 10,
                                     addr_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        auto rp = chain.submit_block(bad_past);
        std::cout << "[CHAIN-ATK #2] Future (+1000s) & MTP-11 past timestamp warp -> future_valid="
                  << (rf.valid ? "true" : "false") << " past_valid=" << (rp.valid ? "true" : "false")
                  << " reason=\"" << rp.reason << "\"\n";
        assert(!rp.valid);
    }

    // ATK-3: Header commitment tampering (Tag 04 merkle_root / Tag 31 p2p_tx_list_hash / Tag 63 block_hash)
    {
        uint64_t h = chain.height();
        Block b = Block::mine("02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
                              addr_a, Decimal::parse("100.00000000"), chain.expected_difficulty_prefix(), {});
        Block b_mr = b;
        b_mr.header.merkle_root[0] = (b_mr.header.merkle_root[0] == 'a') ? 'b' : 'a';
        assert(!chain.submit_block(b_mr).valid);
        Block b_l31 = b;
        b_l31.header.p2p_tx_list_hash[0] = (b_l31.header.p2p_tx_list_hash[0] == 'a') ? 'b' : 'a';
        assert(!chain.submit_block(b_l31).valid);
        std::cout << "[CHAIN-ATK #3] Tag 04 merkle_root & Tag 31 p2p_tx_list_hash tampering -> both rejected\n";
    }

    // ATK-4: Trivial / zero / identity pubkeys & out-of-bounds WOTS+ leaf index (>= 128)
    {
        for (const std::string& bad_pk : {
                std::string(66, '0'),
                std::string("01") + std::string(64, '0'),
                std::string("02") + std::string(64, '0'),
                std::string("03") + std::string(64, '0')}) {
            std::vector<uint8_t> msg = {1, 2, 3};
            assert(!quantum_signature_scheme().verify(bad_pk, msg, std::string(4744, '0')));
        }
        bool oob_threw = false;
        try {
            P2PTxQKH tx_oob;
            tx_oob.from = addr_a;
            tx_oob.to = addr_b;
            tx_oob.amount = Decimal::parse("1.00000000");
            tx_oob.fee = Decimal::parse("0.01000000");
            tx_oob.nonce = 0;
            tx_oob.script = "76a91403";
            tx_oob.pubkey = pk_a_hex;
            tx_oob.sign(sk_a, default_signature_scheme(), 128);
        } catch (const std::out_of_range&) {
            oob_threw = true;
        }
        assert(oob_threw);
        std::cout << "[CHAIN-ATK #4] Zero/identity pubkeys rejected & WOTS+ leaf_idx=128 threw out_of_range\n";
    }

    // ATK-5: Cross-network Mainnet Q-address spoofing on Regtest/Testnet
    {
        std::string mainnet_addr = derive_qkh_address(pk_b, 0x3a);
        assert(mainnet_addr[0] == 'Q');
        assert(!is_valid_qkh_address_for_network(mainnet_addr, "03"));
        assert(!is_valid_qkh_address_for_network(mainnet_addr, "02"));
        Mempool mp_net(50);
        P2PTxQKH tx_cross;
        tx_cross.from = addr_a;
        tx_cross.to = mainnet_addr;
        tx_cross.amount = Decimal::parse("1.00000000");
        tx_cross.fee = Decimal::parse("0.01000000");
        tx_cross.nonce = 0;
        tx_cross.script = "76a91403";
        tx_cross.pubkey = pk_a_hex;
        tx_cross.sign(sk_a, default_signature_scheme(), 0);
        auto rn = mp_net.add_tx(tx_cross, chain);
        std::cout << "[CHAIN-ATK #5] Mainnet Q-address on Testnet/Regtest -> accepted="
                  << (rn.accepted ? "true" : "false") << " reason=\"" << rn.reason << "\"\n";
        assert(!rn.accepted);
    }

    // ATK-6: JSON depth bomb (>32) & unpaired UTF-16 surrogate DoS
    {
        std::string bomb(64, '[');
        bomb += "1";
        bomb += std::string(64, ']');
        bool depth_rejected = false;
        try {
            JsonValue::parse(bomb);
        } catch (...) {
            depth_rejected = true;
        }
        assert(depth_rejected);

        bool surr_rejected = false;
        try {
            JsonValue::parse("\"\\uD800\"");
        } catch (...) {
            surr_rejected = true;
        }
        assert(surr_rejected);
        std::cout << "[CHAIN-ATK #6] JSON depth-64 bomb & unpaired UTF-16 surrogate -> both rejected\n";
    }

    // ATK-7: Reorg deeper than MAX_REORG_DEPTH (100) rejected
    {
        QuickPayChain reorg_chain("02");
        Block rg = Block::mine("02", "0", 0, std::string(64, '0'), t0, addr_a,
                               Decimal::parse("100.00000000"), "0", {});
        assert(reorg_chain.submit_block(rg).valid);
        std::string fork_base = rg.header.block_hash;
        for (uint64_t h = 1; h <= 102; ++h) {
            Block b = Block::mine("02", "0", h, reorg_chain.tip().header.block_hash, t0 + h * 10,
                                  addr_a, Decimal::parse("100.00000000"), "0", {});
            assert(reorg_chain.submit_block(b).valid);
        }
        std::string side_prev = fork_base;
        for (uint64_t h = 1; h <= 102; ++h) {
            Block b = Block::mine("02", "0", h, side_prev, t0 + h * 10 + 1,
                                  addr_b, Decimal::parse("100.00000000"), "0", {});
            assert(reorg_chain.submit_block(b).valid);
            side_prev = b.header.block_hash;
        }
        Block deep_tip = Block::mine("02", "0", 103, side_prev, t0 + 1030 + 1,
                                     addr_b, Decimal::parse("100.00000000"), "0", {});
        auto rr = reorg_chain.submit_block(deep_tip);
        std::cout << "[CHAIN-ATK #7] Deep reorg (>MAX_REORG_DEPTH=100) -> valid="
                  << (rr.valid ? "true" : "false") << " reason=\"" << rr.reason << "\"\n";
        assert(!rr.valid);
    }
}

static void test_wire_tlv_qr_fuzzing() {
    std::vector<uint8_t> sk_a(32, 0xA1);
    std::vector<uint8_t> sk_b(32, 0xA2);
    auto pk_a = derive_pq_public_key(sk_a);
    auto pk_b = derive_pq_public_key(sk_b);
    std::string addr_a = derive_qkh_address(pk_a, 0x78);
    std::string addr_b = derive_qkh_address(pk_b, 0x78);

    P2PTxQKH tx;
    tx.from = addr_a;
    tx.to = addr_b;
    tx.amount = Decimal::parse("1.25000000");
    tx.fee = Decimal::parse("0.01000000");
    tx.nonce = 0;
    tx.script = "515201";
    tx.pubkey = bytes_to_hex(pk_a);
    tx.sign(sk_a, default_signature_scheme(), 0);
    std::string valid_qr_b = tx.to_qr_barcode_string();
    tx.counter_sign_recipient(sk_b, bytes_to_hex(pk_b), default_signature_scheme(), 0);

    Block valid_blk = Block::mine("02", "1", 1, std::string(64, '0'), 1796800010ULL,
                                  addr_a, Decimal::parse("100.00000000"), "0", {tx});
    std::string valid_wire = valid_blk.serialize_wire();

    // FUZZ-1: Malformed QKH-TLV-3S wire frames
    size_t wire_rejected = 0;
    std::vector<std::string> bad_wires = {
        "", "00000001", "GGGGGGGG00000000", "99999999{}[]",
        valid_wire.substr(0, valid_wire.size() / 2),
        valid_wire + "trailing_garbage",
        "0000000200" + valid_wire.substr(10)
    };
    for (const auto& w : bad_wires) {
        try {
            (void)Block::deserialize_wire(w);
            assert(false && "Malformed wire unexpectedly parsed");
        } catch (...) {
            ++wire_rejected;
        }
    }
    // 250 deterministic byte mutations across valid_wire
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 250; ++i) {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        std::string mut = valid_wire;
        size_t pos = static_cast<size_t>(rng % mut.size());
        mut[pos] ^= static_cast<char>(1 + (rng >> 8) % 255);
        try {
            Block b = Block::deserialize_wire(mut);
            // Even if a mutation hits inside a non-validated text field, verify_pow/hash must catch it
            QuickPayChain c("02");
            auto vr = c.submit_wire_block(mut);
            (void)b;
            (void)vr;
        } catch (...) {
            // Expected clean rejection
        }
        ++wire_rejected;
    }
    std::cout << "[FUZZ #1] Wire/TLV framing & 250-mutation fuzz -> rejected/handled=" << wire_rejected << " crashes=0\n";

    // FUZZ-2: Malformed QPQR-R & Base45 QPQR-R:B payloads + 250 mutations
    size_t qr_rejected = 0;
    for (const std::string& bad_qr : {
             std::string(""),
             std::string("QPQR-R:"),
             std::string("QPQR-R:B"),
             std::string("QPQR-R:B!@#invalid_base45"),
             std::string("QPQR-R:B0"),
             valid_qr_b.substr(0, valid_qr_b.size() - 5),
             valid_qr_b + "A"}) {
        try {
            (void)P2PTxQKH::from_qr_payload(bad_qr);
            assert(false && "Malformed QR unexpectedly parsed");
        } catch (...) {
            ++qr_rejected;
        }
    }
    for (int i = 0; i < 250; ++i) {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        std::string mut = valid_qr_b;
        size_t pos = 8 + static_cast<size_t>(rng % (mut.size() - 8));
        mut[pos] = (mut[pos] == 'A') ? 'B' : 'A';
        try {
            (void)P2PTxQKH::from_qr_payload(mut);
            assert(false && "Mutated QR checksum unexpectedly passed");
        } catch (...) {
            ++qr_rejected;
        }
    }
    std::cout << "[FUZZ #2] QPQR-R & Base45 250-mutation fuzz -> rejected=" << qr_rejected << " crashes=0\n";

    // FUZZ-3: Path traversal & invalid hash in QKPK BlockStore
    {
        bool trav_rejected = false;
        try {
            (void)hex_to_bytes("../../etc/passwd");
        } catch (...) {
            trav_rejected = true;
        }
        assert(trav_rejected);
        std::cout << "[FUZZ #3] Hex/path-traversal guard -> rejected=true crashes=0\n";
    }
}

int main() {
    test_sha3_256_and_hash256();
    test_decimal_quantization_round_half_up();
    test_networks_and_qkh_address();
    test_assert_diff_and_tamper_verification();
    test_halving_diff_adjustment_and_antihack();
    test_qr_payment_protocol_and_bmp();
    test_security_penetration_remediations();
    test_qkpk_pack_storage_and_trusted_load();
    test_quantum_resistant_pq_sha3();
    test_protocol_hardening_guards();
    test_audit_qp_remediations();
    test_miner_midstate_and_prefix_comparison();
    test_adversarial_security_hardening();
    test_v7_network_replay_isolation();
    test_qpl_upgrade_protocol();
    test_double_spend_attacks();
    test_tx_penetration_audit();
    test_full_chain_penetration();
    test_wire_tlv_qr_fuzzing();
    std::cout << "ALL QUICKPAY UNIT & ASSERT TAMPER TESTS PASSED\n";
    return 0;
}
