#pragma once

#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace quickpay {

struct QplUpgradePayload {
    uint64_t epoch = 0;
    std::string new_pubkey_hex;
    std::string ref_txid;
    std::string chk8;
    std::string binding_hash;
};

struct P2PTxQKH {
    static constexpr const char* QR_MUTUAL_SCRIPT = "515201";
    static constexpr const char* QPL_UPGRADE_SCRIPT = "76a91451";
    static constexpr const char* QPL_UPGRADE_TO_PREFIX = "QPL-UPGRADE:";
    static constexpr int64_t QPL_UPGRADE_COST_RAW = 25600000000LL;
    static constexpr size_t QPL_MIN_USED_LEAVES = 13;
    static constexpr const char* QPL_TAG_UPGRADE = "f676076dc59417166c164a3a012d586708cdbfdfe0b7c4dae21c8dd17ef8a239";
    static constexpr const char* QPL_TAG_256 = "c24dc3ffca42b79432e7cb27adaead3510c4713db557d98da298f54109b4686a";

    std::string from;
    std::string to;
    Decimal amount;
    Decimal fee;
    uint64_t nonce = 0;
    std::string script;
    std::string pubkey;
    std::string sig;

    bool is_qr_mutual() const { return script == QR_MUTUAL_SCRIPT; }
    bool is_qpl_upgrade() const {
        return script == QPL_UPGRADE_SCRIPT && to.rfind(QPL_UPGRADE_TO_PREFIX, 0) == 0;
    }

    static std::string build_qpl_upgrade_to_field(const std::string& network_version,
                                                  const std::string& from_addr,
                                                  const std::string& current_pubkey_hex,
                                                  uint64_t epoch,
                                                  const std::string& new_pubkey_hex,
                                                  const std::string& ref_txid);
    static bool parse_and_verify_qpl_upgrade(const std::string& to_field,
                                             const std::string& network_version,
                                             const std::string& from_addr,
                                             const std::string& current_pubkey_hex,
                                             QplUpgradePayload& out,
                                             std::string& err);

    JsonObject to_signing_json_object() const;
    JsonObject to_signing_json_object(const std::string& network_version) const;
    std::string signing_payload_json() const;
    std::string signing_payload_json(const std::string& network_version) const;
    std::vector<uint8_t> signing_payload_bytes() const;
    std::vector<uint8_t> signing_payload_bytes(const std::string& network_version) const;

    JsonObject to_json_object() const;
    JsonObject to_rpc_json_object() const;
    std::string canonical_json() const;
    std::string tx_id() const;

    std::string to_qr_payload() const;
    std::string to_qr_barcode_string() const;
    static P2PTxQKH from_qr_payload(const std::string& qr_payload);

    void sign(const std::vector<uint8_t>& private_key,
              const ISignatureScheme& scheme = default_signature_scheme(),
              int64_t sender_leaf_idx = -1);

    void sign_for_network(const std::vector<uint8_t>& private_key,
                          const std::string& network_version,
                          const ISignatureScheme& scheme = default_signature_scheme(),
                          int64_t sender_leaf_idx = -1);

    void counter_sign_recipient(const std::vector<uint8_t>& recipient_privkey,
                                const std::string& recipient_pubkey_hex,
                                const ISignatureScheme& scheme = default_signature_scheme(),
                                int64_t recipient_leaf_idx = -1,
                                bool allow_upgraded_recipient = false);

    void counter_sign_recipient_for_network(const std::vector<uint8_t>& recipient_privkey,
                                            const std::string& recipient_pubkey_hex,
                                            const std::string& network_version,
                                            const ISignatureScheme& scheme = default_signature_scheme(),
                                            int64_t recipient_leaf_idx = -1,
                                            bool allow_upgraded_recipient = false);

    bool verify_signature(const ISignatureScheme& scheme = default_signature_scheme()) const;

    bool verify_signature_for_network(const std::string& network_version,
                                      bool require_network_binding,
                                      const ISignatureScheme& scheme = default_signature_scheme(),
                                      const std::string& expected_recipient_pk = "") const;

    bool is_full_pq_signed() const;

    size_t weight() const;

    static P2PTxQKH from_json(const JsonValue& val);
};

std::string serialize_p2p_txs_canonical(const std::vector<P2PTxQKH>& txs);
std::vector<P2PTxQKH> parse_p2p_txs_json(const std::string& segment2_json);

std::string coinbase_canonical_json(uint64_t height,
                                    const std::string& miner,
                                    const Decimal& coinbase_amount,
                                    const Decimal& total_fees);

}
