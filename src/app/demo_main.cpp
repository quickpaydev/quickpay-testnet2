#include "quickpay/core/address.hpp"
#include "quickpay/chain/block.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/chain/state.hpp"
#include "quickpay/chain/transaction.hpp"

#include <iostream>
#include <vector>

using namespace quickpay;

int main() {
    std::cout << "========================================================================\n";
    std::cout << " QuickPay Chain (QKH-TLV-3S v1.1.0) - Pure C++ From-Scratch Demo\n";
    std::cout << "========================================================================\n\n";

    std::vector<uint8_t> pk_alice(33, 0x02);
    std::vector<uint8_t> pk_bob(33, 0x03);
    std::string alice_qkh = derive_qkh_address(pk_alice);
    std::string bob_qkh = derive_qkh_address(pk_bob);

    std::cout << "[1] Derived QKH Addresses:\n";
    std::cout << "    Alice (Miner): " << alice_qkh << "\n";
    std::cout << "    Bob          : " << bob_qkh << "\n\n";

    QuickPayChain chain("00", DEFAULT_MAX_BLOCK_WEIGHT);

    std::cout << "[2] Mining Genesis Block (Method '0' CB-Only, difficulty='00')...\n";
    Block genesis = chain.create_genesis(alice_qkh, Decimal::parse("50.10000000"), "00", 1764835200ULL);
    std::string genesis_wire = genesis.serialize_wire();
    std::cout << "    Height       : " << genesis.header.index << "\n";
    std::cout << "    Nonce        : " << genesis.header.nonce << "\n";
    std::cout << "    Merkle Root  : " << genesis.header.merkle_root << "\n";
    std::cout << "    Block Hash   : " << genesis.header.block_hash << "\n";
    std::cout << "    Wire Size    : " << genesis_wire.size() << " bytes\n";
    std::cout << "    Block Weight : " << genesis.compute_weight() << " / " << chain.max_block_weight() << "\n\n";

    std::cout << "[3] Creating & Signing P2P Transaction (Alice -> Bob: 12.50000000, fee: 0.10000000)...\n";
    P2PTxQKH tx;
    tx.from = alice_qkh;
    tx.to = bob_qkh;
    tx.amount = Decimal::parse("12.50000000");
    tx.fee = Decimal::parse("0.10000000");
    tx.nonce = chain.nonce_of(alice_qkh);
    tx.script = "76a91400";
    tx.pubkey = bytes_to_hex(pk_alice);
    tx.sign({0x01, 0x02, 0x03, 0x04});

    std::cout << "    TX ID        : " << tx.tx_id() << "\n";
    std::cout << "    Signature OK : " << (tx.verify_signature() ? "true" : "false") << "\n\n";

    std::cout << "[4] Mining Block #1 (Method '1' CB-P2P, difficulty='00')...\n";
    Block blk1 = Block::mine(
        "00", "1", 1, chain.tip().header.block_hash, 1764835260ULL,
        alice_qkh, Decimal::parse("50.00000000"), "00", {tx});
    std::string blk1_wire = blk1.serialize_wire();

    ValidationResult res = chain.submit_wire_block(blk1_wire);
    std::cout << "    Wire Submit  : " << (res.valid ? "ACCEPTED" : "REJECTED") << "\n";
    std::cout << "    Block Hash   : " << blk1.header.block_hash << "\n";
    std::cout << "    Wire Size    : " << blk1_wire.size() << " bytes\n";
    std::cout << "    Block Weight : " << blk1.compute_weight() << " / " << chain.max_block_weight() << "\n\n";

    std::cout << "[5] Testing Tampered Wire Block Rejection...\n";
    std::string tampered = blk1_wire;
    tampered.back() = (tampered.back() == '}') ? '!' : '}';
    ValidationResult bad = chain.validate_wire_block(tampered);
    std::cout << "    Tampered Block -> valid=" << (bad.valid ? "true" : "false")
              << " (stage=" << bad.failed_stage << ", reason=" << bad.reason << ")\n\n";

    std::cout << "[6] Final Ledger State:\n";
    std::cout << "    Chain Height : " << chain.height() << "\n";
    std::cout << "    Alice Bal    : " << chain.balance_of(alice_qkh).to_string()
              << " (nonce=" << chain.nonce_of(alice_qkh) << ")\n";
    std::cout << "    Bob Bal      : " << chain.balance_of(bob_qkh).to_string()
              << " (nonce=" << chain.nonce_of(bob_qkh) << ")\n";
    std::cout << "========================================================================\n";
    return 0;
}
