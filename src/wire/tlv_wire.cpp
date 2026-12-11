#include "quickpay/wire/tlv_wire.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace quickpay {

namespace {

bool is_known_tlv_tag(const std::string& tag) {
    return std::find(MANDATORY_TLV_TAGS.begin(), MANDATORY_TLV_TAGS.end(), tag) !=
           MANDATORY_TLV_TAGS.end();
}

std::string format_len2(size_t len) {
    if (len > 99) {
        throw std::invalid_argument("TLV value exceeds 99-byte 2-digit length limit");
    }
    std::ostringstream oss;
    oss << std::setw(2) << std::setfill('0') << len;
    return oss.str();
}

std::string format_len8(size_t len) {
    if (len > 99999999ULL) {
        throw std::invalid_argument("Segment exceeds 8-digit wire length limit");
    }
    std::ostringstream oss;
    oss << std::setw(8) << std::setfill('0') << len;
    return oss.str();
}

size_t parse_fixed_digits(const std::string& s, size_t pos, size_t width, const char* label) {
    if (pos + width > s.size()) {
        throw std::invalid_argument(std::string("Truncated ") + label);
    }
    size_t val = 0;
    for (size_t i = 0; i < width; ++i) {
        char c = s[pos + i];
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            throw std::invalid_argument(std::string("Non-digit in ") + label);
        }
        val = val * 10 + static_cast<size_t>(c - '0');
    }
    return val;
}

}

std::string encode_tlv_header(const TlvMap& tags, bool strict) {
    if (strict) {
        for (const char* req : MANDATORY_TLV_TAGS) {
            if (tags.find(req) == tags.end()) {
                throw std::invalid_argument(std::string("Missing mandatory TLV tag: ") + req);
            }
        }
        for (const auto& kv : tags) {
            if (!is_known_tlv_tag(kv.first)) {
                throw std::invalid_argument("Unknown TLV tag in strict encode: " + kv.first);
            }
        }
    }

    std::string out;
    for (const auto& kv : tags) {
        if (kv.first.size() != 2) {
            throw std::invalid_argument("TLV tag must be exactly 2 characters: " + kv.first);
        }
        out += kv.first;
        out += format_len2(kv.second.size());
        out += kv.second;
    }
    return out;
}

TlvMap decode_tlv_header(const std::string& tlv_str, bool strict) {
    TlvMap result;
    size_t pos = 0;
    while (pos < tlv_str.size()) {
        if (pos + 4 > tlv_str.size()) {
            throw std::invalid_argument("Truncated TLV record header");
        }
        std::string tag = tlv_str.substr(pos, 2);
        pos += 2;
        size_t len = parse_fixed_digits(tlv_str, pos, 2, "TLV length");
        pos += 2;

        if (pos + len > tlv_str.size()) {
            throw std::invalid_argument("Truncated TLV value for tag " + tag);
        }
        std::string value = tlv_str.substr(pos, len);
        pos += len;

        if (strict && !is_known_tlv_tag(tag)) {
            throw std::invalid_argument("Unknown TLV tag in strict mode: " + tag);
        }
        if (!result.emplace(std::move(tag), std::move(value)).second) {
            throw std::invalid_argument("Duplicate TLV tag detected");
        }
    }

    if (strict) {
        for (const char* req : MANDATORY_TLV_TAGS) {
            if (result.find(req) == result.end()) {
                throw std::invalid_argument(std::string("Missing mandatory TLV tag: ") + req);
            }
        }
    }
    return result;
}

std::string encode_wire_frame(const std::string& segment1_tlv, const std::string& segment2_json) {
    std::string out;
    out.reserve(16 + segment1_tlv.size() + segment2_json.size());
    out += format_len8(segment1_tlv.size());
    out += segment1_tlv;
    out += format_len8(segment2_json.size());
    out += segment2_json;
    return out;
}

std::pair<std::string, std::string> decode_wire_frame(const std::string& wire_bytes) {
    if (wire_bytes.size() < 16) {
        throw std::invalid_argument("Wire frame shorter than 16-byte framing overhead");
    }

    size_t pos = 0;
    size_t len1 = parse_fixed_digits(wire_bytes, pos, 8, "LEN1");
    pos += 8;
    if (pos + len1 > wire_bytes.size()) {
        throw std::invalid_argument("Wire frame truncated inside Segment 1");
    }
    std::string seg1 = wire_bytes.substr(pos, len1);
    pos += len1;

    size_t len2 = parse_fixed_digits(wire_bytes, pos, 8, "LEN2");
    pos += 8;
    if (pos + len2 > wire_bytes.size()) {
        throw std::invalid_argument("Wire frame truncated inside Segment 2");
    }
    std::string seg2 = wire_bytes.substr(pos, len2);
    pos += len2;

    if (pos != wire_bytes.size()) {
        throw std::invalid_argument("Trailing bytes after Segment 2 in wire frame");
    }

    return {std::move(seg1), std::move(seg2)};
}

}
