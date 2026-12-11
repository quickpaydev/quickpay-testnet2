#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace quickpay {

extern const char* const BASE58_ALPHABET;
inline constexpr uint8_t MAINNET_ADDRESS_PREFIX_BYTE = 0x3a;
inline constexpr uint8_t TESTNET_ADDRESS_PREFIX_BYTE = 0x78;

std::array<uint8_t, 32> blake2s_256(const std::vector<uint8_t>& data);
std::array<uint8_t, 20> ripemd160(const std::vector<uint8_t>& data);

std::string base58_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> base58_decode(const std::string& encoded);

bool is_valid_qkh_address(const std::string& addr);
bool is_valid_qkh_address_for_network(const std::string& addr, const std::string& version_tag);

std::string derive_qkh_address(const std::vector<uint8_t>& pubkey_bytes,
                               uint8_t prefix_byte = TESTNET_ADDRESS_PREFIX_BYTE);
std::string derive_qkh_address_for_network(const std::vector<uint8_t>& pubkey_bytes,
                                           const std::string& version_tag);
std::string derive_legacy_qh_address(const std::vector<uint8_t>& pubkey_bytes);
bool pubkey_matches_qkh_address(const std::vector<uint8_t>& pubkey_bytes,
                                const std::string& addr,
                                const std::string& version_tag = "");

}
