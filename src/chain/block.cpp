#include "quickpay/chain/block.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/chain/merkle.hpp"

#include <cctype>
#include <cstring>
#include <stdexcept>

namespace quickpay {

namespace {

bool is_valid_diff_prefix(const std::string& p) {
    if (p.empty() || p.size() > 64) return false;
    for (char c : p) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

uint64_t parse_strict_u64(const std::string& s, const char* field_name) {
    if (s.empty()) {
        throw std::invalid_argument(std::string("Empty integer field: ") + field_name);
    }
    if (s.size() > 1 && s[0] == '0') {
        throw std::invalid_argument(std::string("Leading zero in integer field: ") + field_name);
    }
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            throw std::invalid_argument(std::string("Non-digit in integer field: ") + field_name);
        }
    }
    try {
        return std::stoull(s);
    } catch (...) {
        throw std::invalid_argument(std::string("Integer out of range: ") + field_name);
    }
}

}

std::string BlockHeader::canonical_header_json() const {
    JsonObject obj;
    obj["coinbase_amount"] = JsonValue(coinbase_amount.to_string());
    obj["difficulty_prefix"] = JsonValue(difficulty_prefix);
    obj["index"] = JsonValue(std::to_string(index));
    obj["merkle_root"] = JsonValue(merkle_root);
    obj["method"] = JsonValue(method);
    obj["miner"] = JsonValue(miner);
    obj["nonce"] = JsonValue(std::to_string(nonce));
    obj["prev_block_hash"] = JsonValue(prev_block_hash);
    obj["timestamp"] = JsonValue(std::to_string(timestamp));
    obj["version"] = JsonValue(version);
    return JsonValue(std::move(obj)).dump_canonical();
}

std::string BlockHeader::compute_block_hash() const {
    return hash256_hex(canonical_header_json());
}

TlvMap BlockHeader::to_tlv_map() const {
    TlvMap m;
    m["00"] = version;
    m["01"] = method;
    m["02"] = std::to_string(index);
    m["03"] = prev_block_hash;
    m["04"] = merkle_root;
    m["10"] = std::to_string(timestamp);
    m["11"] = miner;
    m["12"] = coinbase_amount.to_string();
    m["20"] = difficulty_prefix;
    m["21"] = std::to_string(nonce);
    m["30"] = std::to_string(p2p_tx_count);
    m["31"] = p2p_tx_list_hash;
    m["63"] = block_hash;
    return m;
}

BlockHeader BlockHeader::from_tlv_map(const TlvMap& tlv) {
    auto get_req = [&](const char* tag) -> const std::string& {
        auto it = tlv.find(tag);
        if (it == tlv.end()) {
            throw std::invalid_argument(std::string("Missing TLV tag: ") + tag);
        }
        return it->second;
    };

    const std::string& cb_str = get_req("12");
    if (!Decimal::is_strict_fixed8(cb_str)) {
        throw std::invalid_argument("Tag 12 coinbase_amount must be strict 8-decimal string");
    }

    BlockHeader h;
    h.version = get_req("00");
    h.method = get_req("01");
    h.index = parse_strict_u64(get_req("02"), "Tag 02 index");
    h.prev_block_hash = get_req("03");
    h.merkle_root = get_req("04");
    h.timestamp = parse_strict_u64(get_req("10"), "Tag 10 timestamp");
    h.miner = get_req("11");
    h.coinbase_amount = Decimal::parse(cb_str);
    h.difficulty_prefix = get_req("20");
    h.nonce = parse_strict_u64(get_req("21"), "Tag 21 nonce");
    h.p2p_tx_count = parse_strict_u64(get_req("30"), "Tag 30 p2p_tx_count");
    h.p2p_tx_list_hash = get_req("31");
    h.block_hash = get_req("63");
    return h;
}

std::string Block::serialize_wire() const {
    std::string seg1 = encode_tlv_header(header.to_tlv_map(), true);
    std::string seg2 = serialize_p2p_txs_canonical(p2p_txs);
    return encode_wire_frame(seg1, seg2);
}

Block Block::deserialize_wire(const std::string& wire_bytes) {
    auto [seg1, seg2] = decode_wire_frame(wire_bytes);
    TlvMap tlv = decode_tlv_header(seg1, true);
    Block b;
    b.header = BlockHeader::from_tlv_map(tlv);
    b.p2p_txs = parse_p2p_txs_json(seg2);
    return b;
}

size_t Block::compute_weight() const {
    std::string seg1 = encode_tlv_header(header.to_tlv_map(), true);
    size_t total = seg1.size() + 16;
    for (const auto& tx : p2p_txs) {
        total += tx.weight();
    }
    return total;
}

std::string Block::coinbase_tx_id() const {
    return hash256_hex(
        "QKH_COINBASE:" + header.version + ":" + std::to_string(header.index) + ":" +
        header.prev_block_hash + ":" + header.miner + ":" + header.coinbase_amount.to_string());
}

Block Block::mine(const std::string& version,
                  const std::string& method,
                  uint64_t index,
                  const std::string& prev_block_hash,
                  uint64_t timestamp,
                  const std::string& miner,
                  const Decimal& coinbase_amount,
                  const std::string& difficulty_prefix,
                  const std::vector<P2PTxQKH>& p2p_txs,
                  const ISignatureScheme& scheme,
                  size_t max_block_weight) {
    if (!is_valid_network_version_tag(version)) {
        throw std::invalid_argument("Version must be '00' (Mainnet), '01' (Testnet), or '02' (Regtest)");
    }
    if (method == "0") {
        if (!p2p_txs.empty()) {
            throw std::invalid_argument("Method '0' (CB-Only) requires empty p2p_txs");
        }
    } else if (method == "1") {
        if (p2p_txs.empty()) {
            throw std::invalid_argument("Method '1' (CB-P2P) requires >= 1 P2P transaction");
        }
    } else {
        throw std::invalid_argument("Method must be '0' or '1'");
    }

    if (!is_valid_qkh_address_for_network(miner, version)) {
        throw std::invalid_argument("Invalid miner QKH address");
    }
    if (!is_valid_hex64_lower(prev_block_hash)) {
        throw std::invalid_argument("Invalid prev_block_hash (must be 64-char lowercase hex)");
    }
    if (!is_valid_diff_prefix(difficulty_prefix)) {
        throw std::invalid_argument("Invalid difficulty_prefix (must be 1..64 lowercase hex chars)");
    }
    if (coinbase_amount.is_negative()) {
        throw std::invalid_argument("Coinbase amount cannot be negative");
    }

    Decimal total_fees;
    for (const auto& tx : p2p_txs) {
        if (!is_valid_qkh_address_for_network(tx.from, version)) {
            throw std::invalid_argument("Invalid sender QKH address in P2P transaction");
        }
        if (tx.is_qpl_upgrade()) {
            QplUpgradePayload qpl;
            std::string qerr;
            if (!P2PTxQKH::parse_and_verify_qpl_upgrade(tx.to, version, tx.from, tx.pubkey, qpl, qerr)) {
                throw std::invalid_argument("Invalid QPL-Upgrade payload: " + qerr);
            }
            if (tx.amount.raw() != P2PTxQKH::QPL_UPGRADE_COST_RAW) {
                throw std::invalid_argument("QPL-Upgrade amount must equal 256.00000000 QP");
            }
        } else if (!is_valid_qkh_address_for_network(tx.to, version)) {
            throw std::invalid_argument("Invalid recipient QKH address in P2P transaction");
        }
        if (!tx.amount.is_positive() || tx.fee.is_negative()) {
            throw std::invalid_argument("Invalid monetary amount or fee in P2P transaction");
        }
        const std::string rec_pk_opt = tx.is_qr_mutual() ? "*" : "";
        const bool v7_sig_ok = tx.verify_signature_for_network(version, true, scheme, rec_pk_opt);
        const bool v6_sig_ok = !is_protocol_active(version, index, 7) &&
            tx.verify_signature_for_network("", false, scheme, rec_pk_opt);
        if (!v7_sig_ok && !v6_sig_ok) {
            throw std::invalid_argument("P2P transaction failed signature verification before mining");
        }
        total_fees += tx.fee;
    }

    std::string seg2 = serialize_p2p_txs_canonical(p2p_txs);

    Block b;
    b.p2p_txs = p2p_txs;
    b.header.version = version;
    b.header.method = method;
    b.header.index = index;
    b.header.prev_block_hash = prev_block_hash;
    b.header.merkle_root = compute_commitment_merkle_root(
        index, miner, coinbase_amount, total_fees, p2p_txs);
    b.header.timestamp = timestamp;
    b.header.miner = miner;
    b.header.coinbase_amount = coinbase_amount;
    b.header.difficulty_prefix = difficulty_prefix;
    b.header.p2p_tx_count = p2p_txs.size();
    b.header.p2p_tx_list_hash = hash256_hex(seg2);

    b.header.nonce = 0;
    const std::string base_json = b.header.canonical_header_json();
    const size_t nonce_pos = base_json.find("\"nonce\":\"0\"");
    if (nonce_pos == std::string::npos) {
        for (uint64_t n = 0;; ++n) {
            b.header.nonce = n;
            std::string candidate = b.header.compute_block_hash();
            if (candidate.compare(0, difficulty_prefix.size(), difficulty_prefix) <= 0) {
                b.header.block_hash = std::move(candidate);
                break;
            }
        }
    } else {
        const std::string header_prefix = base_json.substr(0, nonce_pos + 9);
        const std::string header_suffix = base_json.substr(nonce_pos + 10);
        const Sha3Midstate mid = sha3_256_init_prefix(
            reinterpret_cast<const uint8_t*>(header_prefix.data()),
            header_prefix.size());

        std::vector<uint8_t> tail_buf(20 + header_suffix.size());
        std::memcpy(tail_buf.data() + 20, header_suffix.data(), header_suffix.size());

        for (uint64_t n = 0;; ++n) {
            size_t start = 20;
            uint64_t v = n;
            do {
                tail_buf[--start] = static_cast<uint8_t>('0' + (v % 10));
                v /= 10;
            } while (v > 0);
            const Digest32 d = hash256_from_midstate(
                mid, tail_buf.data() + start, (20 - start) + header_suffix.size());
            if (digest32_meets_diff_prefix(d, difficulty_prefix)) {
                b.header.nonce = n;
                b.header.block_hash = bytes_to_hex(d);
                break;
            }
        }
    }

    if (b.compute_weight() > max_block_weight) {
        throw std::runtime_error("Mined block exceeds max_block_weight");
    }
    return b;
}

}
