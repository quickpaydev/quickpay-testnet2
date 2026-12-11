#include "quickpay/core/address.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace quickpay {

const char* const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

namespace {

int base58_index(char c) {
    const char* p = std::strchr(BASE58_ALPHABET, c);
    if (!p) return -1;
    return static_cast<int>(p - BASE58_ALPHABET);
}

inline uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffU);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffU);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffU);
}

void blake2s_compress(uint32_t h[8], const uint8_t block[64], uint64_t t, bool last) {
    static constexpr uint32_t IV[8] = {
        0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
        0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
    };
    static constexpr uint8_t SIGMA[10][16] = {
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
        {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
        {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
        {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
        {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
        {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
        {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
        {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
        {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
        {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}
    };
    uint32_t m[16];
    for (int i = 0; i < 16; ++i) m[i] = load_le32(block + i * 4);
    uint32_t v[16];
    for (int i = 0; i < 8; ++i) {
        v[i] = h[i];
        v[i + 8] = IV[i];
    }
    v[12] ^= static_cast<uint32_t>(t & 0xffffffffULL);
    v[13] ^= static_cast<uint32_t>(t >> 32);
    if (last) v[14] = ~v[14];

    auto G = [&](int a, int b, int c, int d, uint32_t x, uint32_t y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr32(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr32(v[b] ^ v[c], 12);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr32(v[d] ^ v[a], 8);
        v[c] = v[c] + v[d];
        v[b] = rotr32(v[b] ^ v[c], 7);
    };
    for (int r = 0; r < 10; ++r) {
        const auto* s = SIGMA[r];
        G(0, 4, 8, 12, m[s[0]], m[s[1]]);
        G(1, 5, 9, 13, m[s[2]], m[s[3]]);
        G(2, 6, 10, 14, m[s[4]], m[s[5]]);
        G(3, 7, 11, 15, m[s[6]], m[s[7]]);
        G(0, 5, 10, 15, m[s[8]], m[s[9]]);
        G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        G(2, 7, 8, 13, m[s[12]], m[s[13]]);
        G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; ++i) h[i] ^= v[i] ^ v[i + 8];
}

void ripemd160_compress(uint32_t state[5], const uint8_t block[64]) {
    static constexpr uint8_t RL[80] = {
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
        7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
        3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
        1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
        4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13
    };
    static constexpr uint8_t RR[80] = {
        5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
        6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
        15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
        8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
        12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11
    };
    static constexpr uint8_t SL[80] = {
        11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
        7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
        11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
        11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
        9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6
    };
    static constexpr uint8_t SR[80] = {
        8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
        9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
        9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
        15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
        8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11
    };
    static constexpr uint32_t KL[5] = {0x00000000U, 0x5A827999U, 0x6ED9EBA1U, 0x8F1BBCDCU, 0xA953FD4EU};
    static constexpr uint32_t KR[5] = {0x50A28BE6U, 0x5C4DD124U, 0x6D703EF3U, 0x7A6D76E9U, 0x00000000U};

    uint32_t x[16];
    for (int i = 0; i < 16; ++i) x[i] = load_le32(block + i * 4);
    uint32_t al = state[0], bl = state[1], cl = state[2], dl = state[3], el = state[4];
    uint32_t ar = state[0], br = state[1], cr = state[2], dr = state[3], er = state[4];

    auto f = [](int r, uint32_t a, uint32_t b, uint32_t c) -> uint32_t {
        if (r == 0) return a ^ b ^ c;
        if (r == 1) return (a & b) | ((~a) & c);
        if (r == 2) return (a | (~b)) ^ c;
        if (r == 3) return (a & c) | (b & (~c));
        return a ^ (b | (~c));
    };

    for (int j = 0; j < 80; ++j) {
        int r = j / 16;
        uint32_t tl = rotl32(al + f(r, bl, cl, dl) + x[RL[j]] + KL[r], SL[j]) + el;
        al = el; el = dl; dl = rotl32(cl, 10); cl = bl; bl = tl;

        uint32_t tr = rotl32(ar + f(4 - r, br, cr, dr) + x[RR[j]] + KR[r], SR[j]) + er;
        ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = tr;
    }
    uint32_t t = state[1] + cl + dr;
    state[1] = state[2] + dl + er;
    state[2] = state[3] + el + ar;
    state[3] = state[4] + al + br;
    state[4] = state[0] + bl + cr;
    state[0] = t;
}

bool is_legacy_qh_format(const std::string& addr) {
    if (addr.size() < 26 || addr.size() > 64) return false;
    if (addr[0] != 'Q' || addr[1] != 'h') return false;
    try {
        std::vector<uint8_t> raw = base58_decode(addr.substr(2));
        if (raw.size() != 24) return false;
        std::vector<uint8_t> p20(raw.begin(), raw.begin() + 20);
        Digest32 csum = hash256(p20);
        for (size_t i = 0; i < 4; ++i) {
            if (raw[20 + i] != csum[i]) return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace

std::array<uint8_t, 32> blake2s_256(const std::vector<uint8_t>& data) {
    uint32_t h[8] = {
        0x6A09E667U ^ 0x01010020U,
        0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
        0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
    };
    uint64_t t = 0;
    size_t offset = 0;
    while (data.size() - offset > 64) {
        t += 64;
        blake2s_compress(h, data.data() + offset, t, false);
        offset += 64;
    }
    uint8_t last_block[64] = {};
    size_t rem = data.size() - offset;
    if (rem > 0) std::memcpy(last_block, data.data() + offset, rem);
    t += rem;
    blake2s_compress(h, last_block, t, true);

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) store_le32(out.data() + i * 4, h[i]);
    return out;
}

std::array<uint8_t, 20> ripemd160(const std::vector<uint8_t>& data) {
    uint32_t state[5] = {0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U};
    std::vector<uint8_t> buf = data;
    uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
    buf.push_back(0x80);
    while ((buf.size() % 64) != 56) buf.push_back(0x00);
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<uint8_t>((bit_len >> (8 * i)) & 0xffU));
    }
    for (size_t i = 0; i < buf.size(); i += 64) {
        ripemd160_compress(state, buf.data() + i);
    }
    std::array<uint8_t, 20> out{};
    for (int i = 0; i < 5; ++i) store_le32(out.data() + i * 4, state[i]);
    return out;
}

std::string base58_encode(const std::vector<uint8_t>& data) {
    size_t leading_zeros = 0;
    while (leading_zeros < data.size() && data[leading_zeros] == 0) {
        ++leading_zeros;
    }

    size_t size = (data.size() - leading_zeros) * 138 / 100 + 1;
    std::vector<uint8_t> b58(size, 0);

    for (size_t i = leading_zeros; i < data.size(); ++i) {
        int carry = data[i];
        for (size_t j = b58.size(); j > 0; --j) {
            carry += 256 * b58[j - 1];
            b58[j - 1] = static_cast<uint8_t>(carry % 58);
            carry /= 58;
        }
    }

    auto it = std::find_if(b58.begin(), b58.end(), [](uint8_t v) { return v != 0; });
    std::string out(leading_zeros, '1');
    for (; it != b58.end(); ++it) {
        out.push_back(BASE58_ALPHABET[*it]);
    }
    return out;
}

std::vector<uint8_t> base58_decode(const std::string& encoded) {
    if (encoded.empty()) {
        throw std::invalid_argument("Empty Base58 string");
    }
    size_t leading_ones = 0;
    while (leading_ones < encoded.size() && encoded[leading_ones] == '1') {
        ++leading_ones;
    }

    size_t size = (encoded.size() - leading_ones) * 733 / 1000 + 1;
    std::vector<uint8_t> b256(size, 0);

    for (size_t i = leading_ones; i < encoded.size(); ++i) {
        int val = base58_index(encoded[i]);
        if (val < 0) {
            throw std::invalid_argument("Invalid Base58 character");
        }
        int carry = val;
        for (size_t j = b256.size(); j > 0; --j) {
            carry += 58 * b256[j - 1];
            b256[j - 1] = static_cast<uint8_t>(carry % 256);
            carry /= 256;
        }
    }

    auto it = std::find_if(b256.begin(), b256.end(), [](uint8_t v) { return v != 0; });
    std::vector<uint8_t> out(leading_ones, 0);
    out.insert(out.end(), it, b256.end());
    return out;
}

bool is_valid_qkh_address(const std::string& addr) {
    if (is_legacy_qh_format(addr)) {
        return true;
    }
    if (addr.size() < 26 || addr.size() > 64) {
        return false;
    }
    try {
        std::vector<uint8_t> raw = base58_decode(addr);
        if (raw.size() != 25) return false;
        return raw[0] == MAINNET_ADDRESS_PREFIX_BYTE || raw[0] == TESTNET_ADDRESS_PREFIX_BYTE || raw[0] == 0x02;
    } catch (...) {
        return false;
    }
}

bool is_valid_qkh_address_for_network(const std::string& addr, const std::string& version_tag) {
    if (version_tag == "00") {
        if (addr.size() < 26 || addr.size() > 64) return false;
        try {
            std::vector<uint8_t> raw = base58_decode(addr);
            return raw.size() == 25 && raw[0] == MAINNET_ADDRESS_PREFIX_BYTE;
        } catch (...) {
            return false;
        }
    }
    if (is_legacy_qh_format(addr)) {
        return true;
    }
    try {
        std::vector<uint8_t> raw = base58_decode(addr);
        return raw.size() == 25 && (raw[0] == TESTNET_ADDRESS_PREFIX_BYTE || raw[0] == 0x02);
    } catch (...) {
        return false;
    }
}

std::string derive_qkh_address(const std::vector<uint8_t>& pubkey_bytes, uint8_t prefix_byte) {
    if (pubkey_bytes.empty()) {
        throw std::invalid_argument("Public key bytes cannot be empty");
    }
    if (prefix_byte != MAINNET_ADDRESS_PREFIX_BYTE && prefix_byte != TESTNET_ADDRESS_PREFIX_BYTE && prefix_byte != 0x02) {
        throw std::invalid_argument("QKH address prefix byte must be 0x3a (Mainnet) or 0x78/0x02 (Testnet)");
    }
    auto d1 = blake2s_256(pubkey_bytes);
    auto d2 = blake2s_256(std::vector<uint8_t>(d1.begin(), d1.end()));
    auto r160 = ripemd160(std::vector<uint8_t>(d2.begin(), d2.end()));

    std::vector<uint8_t> raw_25b;
    raw_25b.reserve(25);
    raw_25b.push_back(prefix_byte);
    raw_25b.insert(raw_25b.end(), r160.begin(), r160.end());
    raw_25b.insert(raw_25b.end(), d2.begin(), d2.begin() + 4);
    return base58_encode(raw_25b);
}

std::string derive_qkh_address_for_network(const std::vector<uint8_t>& pubkey_bytes,
                                           const std::string& version_tag) {
    uint8_t pfx = (version_tag == "00") ? MAINNET_ADDRESS_PREFIX_BYTE : TESTNET_ADDRESS_PREFIX_BYTE;
    return derive_qkh_address(pubkey_bytes, pfx);
}

std::string derive_legacy_qh_address(const std::vector<uint8_t>& pubkey_bytes) {
    if (pubkey_bytes.empty()) {
        throw std::invalid_argument("Public key bytes cannot be empty");
    }
    Digest32 h = hash256(pubkey_bytes);
    std::vector<uint8_t> payload(h.begin(), h.begin() + 20);
    Digest32 csum = hash256(payload);
    payload.insert(payload.end(), csum.begin(), csum.begin() + 4);
    return "Qh" + base58_encode(payload);
}

bool pubkey_matches_qkh_address(const std::vector<uint8_t>& pubkey_bytes,
                                const std::string& addr,
                                const std::string& version_tag) {
    if (!version_tag.empty()) {
        if (!is_valid_qkh_address_for_network(addr, version_tag)) return false;
    } else {
        if (!is_valid_qkh_address(addr)) return false;
    }
    if (is_legacy_qh_format(addr)) {
        return derive_legacy_qh_address(pubkey_bytes) == addr;
    }
    std::vector<uint8_t> raw = base58_decode(addr);
    if (raw.size() != 25) return false;
    return derive_qkh_address(pubkey_bytes, raw[0]) == addr;
}

}
