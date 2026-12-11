#pragma once

#include <array>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace quickpay {

inline constexpr std::array<const char*, 13> MANDATORY_TLV_TAGS = {
    "00",
    "01",
    "02",
    "03",
    "04",
    "10",
    "11",
    "12",
    "20",
    "21",
    "30",
    "31",
    "63",
};

using TlvMap = std::map<std::string, std::string>;

std::string encode_tlv_header(const TlvMap& tags, bool strict = true);

TlvMap decode_tlv_header(const std::string& tlv_str, bool strict = true);

std::string encode_wire_frame(const std::string& segment1_tlv, const std::string& segment2_json);

std::pair<std::string, std::string> decode_wire_frame(const std::string& wire_bytes);

}
