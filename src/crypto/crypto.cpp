#include "quickpay/crypto/crypto.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace quickpay {

namespace {

inline uint64_t rotl64(uint64_t x, unsigned int n) {
    return (n == 0) ? x : ((x << n) | (x >> (64 - n)));
}

const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

const unsigned int KECCAK_RHO[25] = {
    0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

const unsigned int KECCAK_PI[25] = {
    0, 10, 20,  5, 15,
    16,  1, 11, 21,  6,
    7, 17,  2, 12, 22,
    23,  8, 18,  3, 13,
    14, 24,  9, 19,  4,
};

void keccak_f1600(uint64_t state[25]) {
    for (int round = 0; round < 24; ++round) {
        uint64_t c[5];
        for (int x = 0; x < 5; ++x) {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        uint64_t d[5];
        for (int x = 0; x < 5; ++x) {
            d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        }
        for (int i = 0; i < 25; ++i) {
            state[i] ^= d[i % 5];
        }

        uint64_t b[25];
        for (int i = 0; i < 25; ++i) {
            b[KECCAK_PI[i]] = rotl64(state[i], KECCAK_RHO[i]);
        }

        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                int idx = y * 5 + x;
                state[idx] = b[idx] ^ ((~b[y * 5 + (x + 1) % 5]) & b[y * 5 + (x + 2) % 5]);
            }
        }

        state[0] ^= KECCAK_RC[round];
    }
}

uint64_t load_le64(const uint8_t* p) {
    return static_cast<uint64_t>(p[0]) |
           (static_cast<uint64_t>(p[1]) << 8) |
           (static_cast<uint64_t>(p[2]) << 16) |
           (static_cast<uint64_t>(p[3]) << 24) |
           (static_cast<uint64_t>(p[4]) << 32) |
           (static_cast<uint64_t>(p[5]) << 40) |
           (static_cast<uint64_t>(p[6]) << 48) |
           (static_cast<uint64_t>(p[7]) << 56);
}

void store_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFU);
    }
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}

Digest32 sha3_256(const uint8_t* data, size_t len) {
    constexpr size_t rate_bytes = 136;
    uint64_t state[25] = {0};

    size_t offset = 0;
    while (offset + rate_bytes <= len) {
        for (size_t i = 0; i < rate_bytes / 8; ++i) {
            state[i] ^= load_le64(data + offset + i * 8);
        }
        keccak_f1600(state);
        offset += rate_bytes;
    }

    uint8_t block[rate_bytes];
    std::memset(block, 0, sizeof(block));
    const size_t rem = len - offset;
    if (rem > 0) {
        std::memcpy(block, data + offset, rem);
    }

    block[rem] ^= 0x06;
    block[rate_bytes - 1] ^= 0x80;

    for (size_t i = 0; i < rate_bytes / 8; ++i) {
        state[i] ^= load_le64(block + i * 8);
    }
    keccak_f1600(state);

    Digest32 out{};
    for (size_t i = 0; i < 4; ++i) {
        store_le64(out.data() + i * 8, state[i]);
    }
    return out;
}

Digest32 sha3_256(const std::vector<uint8_t>& data) {
    return sha3_256(data.data(), data.size());
}

Digest32 sha3_256(const std::string& utf8) {
    return sha3_256(reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size());
}

Digest64 sha3_512(const uint8_t* data, size_t len) {
    constexpr size_t rate_bytes = 72;
    uint64_t state[25] = {0};

    size_t offset = 0;
    while (offset + rate_bytes <= len) {
        for (size_t i = 0; i < rate_bytes / 8; ++i) {
            state[i] ^= load_le64(data + offset + i * 8);
        }
        keccak_f1600(state);
        offset += rate_bytes;
    }

    uint8_t block[rate_bytes];
    std::memset(block, 0, sizeof(block));
    const size_t rem = len - offset;
    if (rem > 0) {
        std::memcpy(block, data + offset, rem);
    }

    block[rem] ^= 0x06;
    block[rate_bytes - 1] ^= 0x80;

    for (size_t i = 0; i < rate_bytes / 8; ++i) {
        state[i] ^= load_le64(block + i * 8);
    }
    keccak_f1600(state);

    Digest64 out{};
    for (size_t i = 0; i < 8; ++i) {
        store_le64(out.data() + i * 8, state[i]);
    }
    return out;
}

Digest64 sha3_512(const std::vector<uint8_t>& data) {
    return sha3_512(data.data(), data.size());
}

Digest32 hash256(const uint8_t* data, size_t len) {
    Digest32 first = sha3_256(data, len);
    return sha3_256(first.data(), first.size());
}

Digest32 hash256(const std::vector<uint8_t>& data) {
    return hash256(data.data(), data.size());
}

Digest32 hash256(const std::string& utf8) {
    return hash256(reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size());
}

std::string hash256_hex(const uint8_t* data, size_t len) {
    return bytes_to_hex(hash256(data, len));
}

std::string hash256_hex(const std::vector<uint8_t>& data) {
    return bytes_to_hex(hash256(data));
}

std::string hash256_hex(const std::string& utf8) {
    return bytes_to_hex(hash256(utf8));
}

Sha3Midstate sha3_256_init_prefix(const uint8_t* prefix, size_t len) {
    constexpr size_t rate_bytes = 136;
    Sha3Midstate mid{};
    size_t offset = 0;
    while (offset + rate_bytes <= len) {
        for (size_t i = 0; i < rate_bytes / 8; ++i) {
            mid.state[i] ^= load_le64(prefix + offset + i * 8);
        }
        keccak_f1600(mid.state);
        offset += rate_bytes;
    }
    mid.tail_len = len - offset;
    if (mid.tail_len > 0) {
        std::memcpy(mid.tail, prefix + offset, mid.tail_len);
    }
    return mid;
}

Digest32 hash256_from_midstate(const Sha3Midstate& mid, const uint8_t* suffix, size_t suffix_len) {
    constexpr size_t rate_bytes = 136;
    uint64_t state[25];
    std::memcpy(state, mid.state, sizeof(state));

    uint8_t block[rate_bytes];
    if (mid.tail_len > 0) {
        std::memcpy(block, mid.tail, mid.tail_len);
    }

    size_t block_fill = mid.tail_len;
    size_t off = 0;
    if (block_fill + suffix_len >= rate_bytes) {
        const size_t first_copy = rate_bytes - block_fill;
        if (first_copy > 0) {
            std::memcpy(block + block_fill, suffix, first_copy);
        }
        for (size_t i = 0; i < rate_bytes / 8; ++i) {
            state[i] ^= load_le64(block + i * 8);
        }
        keccak_f1600(state);
        off = first_copy;
        block_fill = 0;

        while (off + rate_bytes <= suffix_len) {
            for (size_t i = 0; i < rate_bytes / 8; ++i) {
                state[i] ^= load_le64(suffix + off + i * 8);
            }
            keccak_f1600(state);
            off += rate_bytes;
        }
    }

    const size_t tail_suffix = suffix_len - off;
    if (tail_suffix > 0) {
        std::memcpy(block + block_fill, suffix + off, tail_suffix);
    }
    const size_t rem = block_fill + tail_suffix;
    if (rem < rate_bytes) {
        std::memset(block + rem, 0, rate_bytes - rem);
    }
    block[rem] ^= 0x06;
    block[rate_bytes - 1] ^= 0x80;

    for (size_t i = 0; i < rate_bytes / 8; ++i) {
        state[i] ^= load_le64(block + i * 8);
    }
    keccak_f1600(state);

    Digest32 first{};
    for (size_t i = 0; i < 4; ++i) {
        store_le64(first.data() + i * 8, state[i]);
    }
    return sha3_256(first.data(), first.size());
}

bool digest32_meets_diff_prefix(const Digest32& digest, const std::string& diff_prefix) {
    const size_t limit = diff_prefix.size() < 64 ? diff_prefix.size() : 64;
    for (size_t i = 0; i < limit; ++i) {
        const char tc = diff_prefix[i];
        int tgt_nib = -1;
        if (tc >= '0' && tc <= '9') {
            tgt_nib = tc - '0';
        } else if (tc >= 'a' && tc <= 'f') {
            tgt_nib = tc - 'a' + 10;
        } else {
            return bytes_to_hex(digest).compare(0, diff_prefix.size(), diff_prefix) <= 0;
        }
        const uint8_t byte_val = digest[i >> 1];
        const int cand_nib = (i & 1) == 0 ? (byte_val >> 4) : (byte_val & 0x0F);
        if (cand_nib < tgt_nib) return true;
        if (cand_nib > tgt_nib) return false;
    }
    return true;
}

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static constexpr char HEX_CHARS[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(HEX_CHARS[(data[i] >> 4) & 0x0F]);
        out.push_back(HEX_CHARS[data[i] & 0x0F]);
    }
    return out;
}

std::string bytes_to_hex(const std::vector<uint8_t>& data) {
    return bytes_to_hex(data.data(), data.size());
}

std::string bytes_to_hex(const Digest32& digest) {
    return bytes_to_hex(digest.data(), digest.size());
}

std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("Hex string must have even length");
    }
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            throw std::invalid_argument("Invalid hex character");
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::vector<uint8_t> crypto_random_bytes(size_t count) {
    std::vector<uint8_t> out(count);
    if (count == 0) return out;
#ifdef _WIN32
    NTSTATUS st = BCryptGenRandom(
        nullptr,
        out.data(),
        static_cast<ULONG>(out.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != 0) {
        throw std::runtime_error("OS CSPRNG (BCryptGenRandom) failed");
    }
#else
    int fd = ::open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        throw std::runtime_error("Failed to open /dev/urandom for CSPRNG");
    }
    size_t got = 0;
    while (got < count) {
        ssize_t n = ::read(fd, out.data() + got, count - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            throw std::runtime_error("Failed reading from /dev/urandom");
        }
        if (n == 0) {
            ::close(fd);
            throw std::runtime_error("Unexpected EOF reading from /dev/urandom");
        }
        got += static_cast<size_t>(n);
    }
    ::close(fd);
#endif
    return out;
}

bool is_valid_hex64_lower(const std::string& s) {
    if (s.size() != 64) {
        return false;
    }
    return std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool is_valid_hex(const std::string& s) {
    if (s.empty() || s.size() % 2 != 0) {
        return false;
    }
    return std::all_of(s.begin(), s.end(), [](char c) {
        return hex_nibble(c) >= 0;
    });
}

std::string PrototypeHashSignatureScheme::sign(const std::vector<uint8_t>& private_key,
                                               const std::vector<uint8_t>& message) const {
    if (private_key.empty()) {
        throw std::invalid_argument("Private key cannot be empty");
    }
    std::vector<uint8_t> buf;
    buf.reserve(private_key.size() + message.size());
    buf.insert(buf.end(), private_key.begin(), private_key.end());
    buf.insert(buf.end(), message.begin(), message.end());
    return hash256_hex(buf);
}

bool PrototypeHashSignatureScheme::verify(const std::string& pubkey_hex,
                                          const std::vector<uint8_t>& message,
                                          const std::string& sig_hex) const {
    if (message.empty()) {
        return false;
    }

    if ((pubkey_hex.size() != 66 && pubkey_hex.size() != 130) || !is_valid_hex(pubkey_hex)) {
        return false;
    }

    return is_valid_hex64_lower(sig_hex);
}

std::string Secp256k1SignatureHook::sign(const std::vector<uint8_t>&,
                                         const std::vector<uint8_t>&) const {
    throw std::runtime_error("secp256k1 backend not linked; plug in libsecp256k1 implementation");
}

bool Secp256k1SignatureHook::verify(const std::string&,
                                    const std::vector<uint8_t>&,
                                    const std::string&) const {
    throw std::runtime_error("secp256k1 backend not linked; plug in libsecp256k1 implementation");
}

namespace {

using gf = int64_t[16];

const gf GF_0 = {0};
const gf GF_1 = {1};
const gf ED_D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                 0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
const gf ED_D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                  0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
const gf ED_X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                 0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
const gf ED_Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
const gf ED_I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                 0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

const uint8_t ED_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
};

void fe_set25519(gf r, const gf a) {
    for (int i = 0; i < 16; ++i) r[i] = a[i];
}

void fe_car25519(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

void fe_sel25519(gf p, gf q, int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void fe_pack25519(uint8_t* o, const gf n) {
    gf m, t;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    fe_car25519(t);
    fe_car25519(t);
    fe_car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        fe_sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>(t[i] >> 8);
    }
}

void fe_unpack25519(gf o, const uint8_t* n) {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

void fe_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

void fe_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

void fe_mul(gf o, const gf a, const gf b) {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    fe_car25519(o);
    fe_car25519(o);
}

void fe_sq(gf o, const gf a) {
    fe_mul(o, a, a);
}

void fe_inv(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 253; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

void fe_pow2523(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 250; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 1) fe_mul(c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

int fe_neq(const gf a, const gf b) {
    uint8_t c[32], d[32];
    fe_pack25519(c, a);
    fe_pack25519(d, b);
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= c[i] ^ d[i];
    return diff != 0;
}

int fe_par(const gf a) {
    uint8_t d[32];
    fe_pack25519(d, a);
    return d[0] & 1;
}

void ge_cswap(gf p[4], gf q[4], uint8_t b) {
    for (int i = 0; i < 4; ++i) fe_sel25519(p[i], q[i], b);
}

void ge_add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    fe_sub(a, p[1], p[0]);
    fe_sub(t, q[1], q[0]);
    fe_mul(a, a, t);
    fe_add(b, p[0], p[1]);
    fe_add(t, q[0], q[1]);
    fe_mul(b, b, t);
    fe_mul(c, p[3], q[3]);
    fe_mul(c, c, ED_D2);
    fe_mul(d, p[2], q[2]);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(p[0], e, f);
    fe_mul(p[1], h, g);
    fe_mul(p[2], g, f);
    fe_mul(p[3], e, h);
}

void ge_pack(uint8_t* r, gf p[4]) {
    gf tx, ty, zi;
    fe_inv(zi, p[2]);
    fe_mul(tx, p[0], zi);
    fe_mul(ty, p[1], zi);
    fe_pack25519(r, ty);
    r[31] ^= static_cast<uint8_t>(fe_par(tx) << 7);
}

void ge_scalarmult(gf p[4], gf q[4], const uint8_t* s) {
    fe_set25519(p[0], GF_0);
    fe_set25519(p[1], GF_1);
    fe_set25519(p[2], GF_1);
    fe_set25519(p[3], GF_0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = static_cast<uint8_t>((s[i / 8] >> (i & 7)) & 1);
        ge_cswap(p, q, b);
        ge_add(q, p);
        ge_add(p, p);
        ge_cswap(p, q, b);
    }
}

void ge_scalarbase(gf p[4], const uint8_t* s) {
    gf q[4];
    fe_set25519(q[0], ED_X);
    fe_set25519(q[1], ED_Y);
    fe_set25519(q[2], GF_1);
    fe_mul(q[3], ED_X, ED_Y);
    ge_scalarmult(p, q, s);
}

int ge_unpackneg(gf r[4], const uint8_t p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    fe_set25519(r[2], GF_1);
    fe_unpack25519(r[1], p);
    fe_sq(num, r[1]);
    fe_mul(den, num, ED_D);
    fe_sub(num, num, r[2]);
    fe_add(den, r[2], den);
    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, den);
    fe_mul(t, t, num);
    fe_pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den);
    fe_mul(t, t, den);
    fe_mul(r[0], t, den);
    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (fe_neq(chk, num)) fe_mul(r[0], r[0], ED_I);
    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (fe_neq(chk, num)) return -1;
    if (fe_par(r[0]) == (p[31] >> 7)) fe_sub(r[0], GF_0, r[0]);
    fe_mul(r[3], r[0], r[1]);
    return 0;
}

void sc_mod_L(uint8_t* r, int64_t x[64]) {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * static_cast<int64_t>(ED_L[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * static_cast<int64_t>(ED_L[j]);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * static_cast<int64_t>(ED_L[j]);
    }
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = static_cast<uint8_t>(x[i] & 255);
    }
}

void sc_reduce(uint8_t* r) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = static_cast<int64_t>(r[i]);
    for (int i = 0; i < 64; ++i) r[i] = 0;
    sc_mod_L(r, x);
}

bool sc_is_canonical(const uint8_t* s) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] < ED_L[i]) return true;
        if (s[i] > ED_L[i]) return false;
    }
    return false;
}

}

std::vector<uint8_t> derive_ed25519_public_key(const std::vector<uint8_t>& private_key) {
    if (private_key.size() != 32) {
        throw std::invalid_argument("Private key must be 32 bytes");
    }
    Digest64 d = sha3_512(private_key);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
    gf p[4];
    ge_scalarbase(p, d.data());
    uint8_t pk[32];
    ge_pack(pk, p);
    std::vector<uint8_t> out;
    out.reserve(33);
    out.push_back(0x02);
    out.insert(out.end(), pk, pk + 32);
    return out;
}

std::string Ed25519SignatureScheme::sign(const std::vector<uint8_t>& private_key,
                                         const std::vector<uint8_t>& message) const {
    if (private_key.size() != 32) {
        throw std::invalid_argument("Ed25519 private key must be 32 bytes");
    }
    Digest64 d = sha3_512(private_key);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    gf a_pt[4];
    ge_scalarbase(a_pt, d.data());
    uint8_t a_bytes[32];
    ge_pack(a_bytes, a_pt);

    std::vector<uint8_t> r_in;
    r_in.reserve(32 + message.size());
    r_in.insert(r_in.end(), d.begin() + 32, d.end());
    r_in.insert(r_in.end(), message.begin(), message.end());
    Digest64 r_hash = sha3_512(r_in);
    sc_reduce(r_hash.data());

    gf r_pt[4];
    ge_scalarbase(r_pt, r_hash.data());
    uint8_t sig[64];
    ge_pack(sig, r_pt);

    std::vector<uint8_t> k_in;
    k_in.reserve(64 + message.size());
    k_in.insert(k_in.end(), sig, sig + 32);
    k_in.insert(k_in.end(), a_bytes, a_bytes + 32);
    k_in.insert(k_in.end(), message.begin(), message.end());
    Digest64 k_hash = sha3_512(k_in);
    sc_reduce(k_hash.data());

    int64_t x[64] = {0};
    for (int i = 0; i < 32; ++i) x[i] = static_cast<int64_t>(r_hash[i]);
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += static_cast<int64_t>(k_hash[i]) * static_cast<int64_t>(d[j]);
        }
    }
    sc_mod_L(sig + 32, x);
    return bytes_to_hex(sig, 64);
}

bool Ed25519SignatureScheme::verify(const std::string& pubkey_hex,
                                    const std::vector<uint8_t>& message,
                                    const std::string& sig_hex) const {
    if (message.empty() || sig_hex.size() != 128 || !is_valid_hex(sig_hex) || !is_valid_hex(pubkey_hex)) {
        return false;
    }
    try {
        std::vector<uint8_t> pk_raw = hex_to_bytes(pubkey_hex);
        const uint8_t* a_bytes = nullptr;
        if (pk_raw.size() == 33 && pk_raw[0] == 0x02) {
            a_bytes = pk_raw.data() + 1;
        } else if (pk_raw.size() == 32) {
            a_bytes = pk_raw.data();
        } else {
            return false;
        }

        // Reject trivial small-order encodings (identity point 01 00..00 and all-zero 00..00)
        bool rest_zero = true;
        for (int i = 1; i < 32; ++i) {
            if (a_bytes[i] != 0) {
                rest_zero = false;
                break;
            }
        }
        if (rest_zero && (a_bytes[0] == 0x00 || a_bytes[0] == 0x01)) {
            return false;
        }

        std::vector<uint8_t> sig = hex_to_bytes(sig_hex);
        if (sig.size() != 64 || !sc_is_canonical(sig.data() + 32)) {
            return false;
        }

        gf p[4], q[4];
        if (ge_unpackneg(p, a_bytes) != 0) {
            return false;
        }

        std::vector<uint8_t> k_in;
        k_in.reserve(64 + message.size());
        k_in.insert(k_in.end(), sig.begin(), sig.begin() + 32);
        k_in.insert(k_in.end(), a_bytes, a_bytes + 32);
        k_in.insert(k_in.end(), message.begin(), message.end());
        Digest64 k_hash = sha3_512(k_in);
        sc_reduce(k_hash.data());

        gf kp[4];
        ge_scalarmult(kp, p, k_hash.data());
        ge_scalarbase(q, sig.data() + 32);
        ge_add(kp, q);

        uint8_t t[32];
        ge_pack(t, kp);
        uint8_t diff = 0;
        for (int i = 0; i < 32; ++i) {
            diff |= t[i] ^ sig[i];
        }
        return diff == 0;
    } catch (...) {
        return false;
    }
}

namespace {

void pq_write_le32(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

uint32_t pq_read_le32(const uint8_t* src) {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) |
           (static_cast<uint32_t>(src[3]) << 24);
}

std::array<uint8_t, QuantumHashSignatureScheme::WOTS_CHAINS> pq_message_nibbles(const std::vector<uint8_t>& message) {
    Digest32 msg_hash = sha3_256(message);
    std::array<uint8_t, QuantumHashSignatureScheme::WOTS_CHAINS> nibs{};
    uint32_t checksum = 0;
    for (size_t i = 0; i < 32; ++i) {
        uint8_t hi = (msg_hash[i] >> 4) & 0x0F;
        uint8_t lo = msg_hash[i] & 0x0F;
        nibs[i * 2] = hi;
        nibs[i * 2 + 1] = lo;
        checksum += (15U - hi) + (15U - lo);
    }
    nibs[64] = static_cast<uint8_t>((checksum >> 8) & 0x0F);
    nibs[65] = static_cast<uint8_t>((checksum >> 4) & 0x0F);
    nibs[66] = static_cast<uint8_t>(checksum & 0x0F);
    return nibs;
}

Digest32 pq_chain_step(const Digest32& cur, uint32_t leaf_idx, uint8_t chain_idx, uint8_t step) {
    uint8_t buf[10 + 4 + 2 + 32];
    std::memcpy(buf, "QP-PQ-STEP", 10);
    pq_write_le32(buf + 10, leaf_idx);
    buf[14] = chain_idx;
    buf[15] = step;
    std::memcpy(buf + 16, cur.data(), 32);
    return sha3_256(buf, sizeof(buf));
}

Digest32 pq_ots_secret(const std::vector<uint8_t>& private_key, uint32_t leaf_idx, uint8_t chain_idx) {
    uint8_t buf[9 + 32 + 4 + 1];
    std::memcpy(buf, "QP-PQ-OTS", 9);
    std::memcpy(buf + 9, private_key.data(), 32);
    pq_write_le32(buf + 41, leaf_idx);
    buf[45] = chain_idx;
    return sha3_256(buf, sizeof(buf));
}

Digest32 pq_merkle_node(const Digest32& left, const Digest32& right) {
    uint8_t buf[10 + 64];
    std::memcpy(buf, "QP-PQ-NODE", 10);
    std::memcpy(buf + 10, left.data(), 32);
    std::memcpy(buf + 42, right.data(), 32);
    return sha3_256(buf, sizeof(buf));
}

Digest32 pq_leaf_hash(const std::vector<uint8_t>& private_key, uint32_t leaf_idx) {
    std::vector<uint8_t> buf;
    buf.reserve(10 + 4 + QuantumHashSignatureScheme::WOTS_CHAINS * 32);
    const char tag[10] = {'Q', 'P', '-', 'P', 'Q', '-', 'L', 'E', 'A', 'F'};
    buf.insert(buf.end(), tag, tag + 10);
    uint8_t le[4];
    pq_write_le32(le, leaf_idx);
    buf.insert(buf.end(), le, le + 4);
    for (uint8_t c = 0; c < QuantumHashSignatureScheme::WOTS_CHAINS; ++c) {
        Digest32 cur = pq_ots_secret(private_key, leaf_idx, c);
        for (uint8_t s = 0; s < QuantumHashSignatureScheme::WOTS_MAX_STEPS; ++s) {
            cur = pq_chain_step(cur, leaf_idx, c, s);
        }
        buf.insert(buf.end(), cur.begin(), cur.end());
    }
    return sha3_256(buf);
}

std::vector<Digest32> pq_build_merkle_tree_n(const std::vector<uint8_t>& private_key, size_t leaf_count) {
    std::vector<Digest32> nodes(2 * leaf_count);
    for (size_t i = 0; i < leaf_count; ++i) {
        nodes[leaf_count + i] = pq_leaf_hash(private_key, static_cast<uint32_t>(i));
    }
    for (size_t i = leaf_count - 1; i >= 1; --i) {
        nodes[i] = pq_merkle_node(nodes[2 * i], nodes[2 * i + 1]);
    }
    return nodes;
}

std::string pq_sign_with_leaf_depth(const std::vector<uint8_t>& private_key,
                                    const std::vector<uint8_t>& message,
                                    uint32_t leaf_idx,
                                    size_t tree_depth) {
    const size_t leaf_count = (1ULL << tree_depth);
    if (private_key.size() != 32) {
        throw std::invalid_argument("QuickPay PQ private key must be 32 bytes");
    }
    if (leaf_idx >= static_cast<uint32_t>(leaf_count)) {
        throw std::out_of_range("WOTS+ leaf index out of bounds; create a new quantum address");
    }
    auto nibs = pq_message_nibbles(message);
    std::vector<Digest32> tree = pq_build_merkle_tree_n(private_key, leaf_count);

    std::vector<uint8_t> out;
    out.reserve(4 + QuantumHashSignatureScheme::WOTS_CHAINS * 32 + tree_depth * 32);
    uint8_t le[4];
    pq_write_le32(le, leaf_idx);
    out.insert(out.end(), le, le + 4);

    for (uint8_t c = 0; c < QuantumHashSignatureScheme::WOTS_CHAINS; ++c) {
        Digest32 cur = pq_ots_secret(private_key, leaf_idx, c);
        uint8_t steps = nibs[c];
        for (uint8_t s = 0; s < steps; ++s) {
            cur = pq_chain_step(cur, leaf_idx, c, s);
        }
        out.insert(out.end(), cur.begin(), cur.end());
    }

    size_t idx = leaf_count + leaf_idx;
    for (size_t level = 0; level < tree_depth; ++level) {
        size_t sibling = (idx ^ 1ULL);
        out.insert(out.end(), tree[sibling].begin(), tree[sibling].end());
        idx >>= 1;
    }
    return bytes_to_hex(out);
}

bool pq_verify_depth(const std::string& pubkey_hex,
                     const std::vector<uint8_t>& message,
                     const std::string& sig_hex,
                     uint8_t expected_pk_tag,
                     size_t tree_depth) {
    const size_t leaf_count = (1ULL << tree_depth);
    const size_t sig_hex_len = 8 + (QuantumHashSignatureScheme::WOTS_CHAINS * 64) + (tree_depth * 64);
    if (message.empty() || pubkey_hex.size() != 66 || !is_valid_hex(pubkey_hex) || sig_hex.size() != sig_hex_len) {
        return false;
    }
    try {
        std::vector<uint8_t> pk = hex_to_bytes(pubkey_hex);
        std::vector<uint8_t> sig = hex_to_bytes(sig_hex);
        if (pk.size() != 33 || pk[0] != expected_pk_tag || sig.size() != sig_hex_len / 2) {
            return false;
        }
        uint32_t leaf_idx = pq_read_le32(sig.data());
        if (leaf_idx >= leaf_count) return false;

        auto nibs = pq_message_nibbles(message);
        std::vector<uint8_t> leaf_buf;
        leaf_buf.reserve(10 + 4 + QuantumHashSignatureScheme::WOTS_CHAINS * 32);
        const char tag[10] = {'Q', 'P', '-', 'P', 'Q', '-', 'L', 'E', 'A', 'F'};
        leaf_buf.insert(leaf_buf.end(), tag, tag + 10);
        leaf_buf.insert(leaf_buf.end(), sig.data(), sig.data() + 4);

        const uint8_t* ptr = sig.data() + 4;
        for (uint8_t c = 0; c < QuantumHashSignatureScheme::WOTS_CHAINS; ++c) {
            Digest32 cur{};
            std::memcpy(cur.data(), ptr, 32);
            ptr += 32;
            for (uint8_t s = nibs[c]; s < QuantumHashSignatureScheme::WOTS_MAX_STEPS; ++s) {
                cur = pq_chain_step(cur, leaf_idx, c, s);
            }
            leaf_buf.insert(leaf_buf.end(), cur.begin(), cur.end());
        }

        Digest32 cur_node = sha3_256(leaf_buf);
        uint32_t pos = leaf_idx;
        for (size_t level = 0; level < tree_depth; ++level) {
            Digest32 sib{};
            std::memcpy(sib.data(), ptr, 32);
            ptr += 32;
            if ((pos & 1U) == 0U) {
                cur_node = pq_merkle_node(cur_node, sib);
            } else {
                cur_node = pq_merkle_node(sib, cur_node);
            }
            pos >>= 1;
        }

        uint8_t diff = 0;
        for (size_t i = 0; i < 32; ++i) {
            diff |= (cur_node[i] ^ pk[1 + i]);
        }
        return diff == 0;
    } catch (...) {
        return false;
    }
}

} // namespace

Digest32 sha256(const uint8_t* data, size_t len) {
    static const uint32_t K[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    auto rotr32 = [](uint32_t x, unsigned n) -> uint32_t {
        return (n == 0) ? x : ((x >> n) | (x << (32 - n)));
    };
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    std::vector<uint8_t> msg(data, data + len);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    msg.push_back(0x80U);
    while ((msg.size() % 64U) != 56U) msg.push_back(0x00U);
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFU));
    }
    for (size_t off = 0; off < msg.size(); off += 64U) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            size_t j = off + static_cast<size_t>(i) * 4U;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24) |
                   (static_cast<uint32_t>(msg[j + 1]) << 16) |
                   (static_cast<uint32_t>(msg[j + 2]) << 8) |
                   static_cast<uint32_t>(msg[j + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }
    Digest32 out{};
    for (int i = 0; i < 8; ++i) {
        out[static_cast<size_t>(i) * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xFFU);
        out[static_cast<size_t>(i) * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFU);
        out[static_cast<size_t>(i) * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFU);
        out[static_cast<size_t>(i) * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFU);
    }
    return out;
}

Digest32 sha256(const std::vector<uint8_t>& data) {
    return sha256(data.data(), data.size());
}

Digest32 sha256(const std::string& utf8) {
    return sha256(reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size());
}

std::vector<uint8_t> derive_pq_public_key(const std::vector<uint8_t>& private_key) {
    if (private_key.size() != 32) {
        throw std::invalid_argument("QuickPay PQ private key must be 32 bytes");
    }
    std::vector<Digest32> tree = pq_build_merkle_tree_n(private_key, QuantumHashSignatureScheme::LEAF_COUNT);
    std::vector<uint8_t> out(33);
    out[0] = 0x03;
    std::memcpy(out.data() + 1, tree[1].data(), 32);
    return out;
}

bool is_pq_pubkey_hex(const std::string& pubkey_hex) {
    return pubkey_hex.size() == 66 && pubkey_hex[0] == '0' && pubkey_hex[1] == '3' && is_valid_hex(pubkey_hex);
}

std::optional<uint32_t> extract_pq_leaf_index(const std::string& sig_hex) {
    if (sig_hex.size() < QuantumHashSignatureScheme::SIG_HEX_LEN) {
        return std::nullopt;
    }
    try {
        std::vector<uint8_t> raw = hex_to_bytes(sig_hex.substr(0, 8));
        if (raw.size() != 4) return std::nullopt;
        uint32_t leaf = pq_read_le32(raw.data());
        if (leaf >= QuantumHashSignatureScheme::LEAF_COUNT) {
            return std::nullopt;
        }
        return leaf;
    } catch (...) {
        return std::nullopt;
    }
}

std::string QuantumHashSignatureScheme::sign(const std::vector<uint8_t>& private_key,
                                             const std::vector<uint8_t>& message) const {
    Digest32 h = sha3_256(message);
    uint32_t leaf_idx = pq_read_le32(h.data()) % static_cast<uint32_t>(LEAF_COUNT);
    return sign_with_leaf(private_key, message, leaf_idx);
}

std::string QuantumHashSignatureScheme::sign_with_leaf(const std::vector<uint8_t>& private_key,
                                                       const std::vector<uint8_t>& message,
                                                       uint32_t leaf_idx) const {
    return pq_sign_with_leaf_depth(private_key, message, leaf_idx, TREE_DEPTH);
}

bool QuantumHashSignatureScheme::verify(const std::string& pubkey_hex,
                                        const std::vector<uint8_t>& message,
                                        const std::string& sig_hex) const {
    return is_pq_pubkey_hex(pubkey_hex) && pq_verify_depth(pubkey_hex, message, sig_hex, 0x03, TREE_DEPTH);
}

const ISignatureScheme& default_signature_scheme() {
    static const Ed25519SignatureScheme instance;
    return instance;
}

const QuantumHashSignatureScheme& quantum_signature_scheme() {
    static const QuantumHashSignatureScheme instance;
    return instance;
}

}
