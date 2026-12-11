#include <cuda_runtime.h>
#include <stdint.h>
#include <string.h>

#include <mutex>

namespace {

__constant__ uint64_t D_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

__constant__ uint32_t D_RHO[25] = {
    0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

__constant__ uint32_t D_PI[25] = {
    0, 10, 20,  5, 15,
    16,  1, 11, 21,  6,
    7, 17,  2, 12, 22,
    23,  8, 18,  3, 13,
    14, 24,  9, 19,  4,
};

static const uint64_t H_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const uint32_t H_RHO[25] = {
    0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

static const uint32_t H_PI[25] = {
    0, 10, 20,  5, 15,
    16,  1, 11, 21,  6,
    7, 17,  2, 12, 22,
    23,  8, 18,  3, 13,
    14, 24,  9, 19,  4,
};

static inline uint64_t h_rotl64(uint64_t x, uint32_t n) {
    return (n == 0) ? x : ((x << n) | (x >> (64 - n)));
}

static inline uint64_t h_load_le64(const uint8_t* p) {
    return static_cast<uint64_t>(p[0]) |
           (static_cast<uint64_t>(p[1]) << 8) |
           (static_cast<uint64_t>(p[2]) << 16) |
           (static_cast<uint64_t>(p[3]) << 24) |
           (static_cast<uint64_t>(p[4]) << 32) |
           (static_cast<uint64_t>(p[5]) << 40) |
           (static_cast<uint64_t>(p[6]) << 48) |
           (static_cast<uint64_t>(p[7]) << 56);
}

static void h_keccak_f1600(uint64_t state[25]) {
    for (int round = 0; round < 24; ++round) {
        uint64_t c[5];
        for (int x = 0; x < 5; ++x) {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        uint64_t d[5];
        for (int x = 0; x < 5; ++x) {
            d[x] = c[(x + 4) % 5] ^ h_rotl64(c[(x + 1) % 5], 1);
        }
        for (int i = 0; i < 25; ++i) {
            state[i] ^= d[i % 5];
        }
        uint64_t b[25];
        for (int i = 0; i < 25; ++i) {
            b[H_PI[i]] = h_rotl64(state[i], H_RHO[i]);
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                int idx = y * 5 + x;
                state[idx] = b[idx] ^ ((~b[y * 5 + (x + 1) % 5]) & b[y * 5 + (x + 2) % 5]);
            }
        }
        state[0] ^= H_RC[round];
    }
}

static void h_sha3_prefix_midstate(const uint8_t* prefix,
                                   uint32_t prefix_len,
                                   uint64_t out_state[25],
                                   uint32_t* out_tail_off,
                                   uint32_t* out_tail_len) {
    constexpr uint32_t rate_bytes = 136;
    for (int i = 0; i < 25; ++i) out_state[i] = 0ULL;
    uint32_t offset = 0;
    while (offset + rate_bytes <= prefix_len) {
        for (uint32_t w = 0; w < 17; ++w) {
            out_state[w] ^= h_load_le64(prefix + offset + w * 8);
        }
        h_keccak_f1600(out_state);
        offset += rate_bytes;
    }
    *out_tail_off = offset;
    *out_tail_len = prefix_len - offset;
}

__device__ __forceinline__ uint64_t d_rotl64(uint64_t x, uint32_t n) {
    return (n == 0) ? x : ((x << n) | (x >> (64 - n)));
}

__device__ void d_keccak_f1600(uint64_t state[25]) {
    for (int round = 0; round < 24; ++round) {
        uint64_t c[5];
        for (int x = 0; x < 5; ++x) {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        uint64_t d[5];
        for (int x = 0; x < 5; ++x) {
            d[x] = c[(x + 4) % 5] ^ d_rotl64(c[(x + 1) % 5], 1);
        }
        for (int i = 0; i < 25; ++i) {
            state[i] ^= d[i % 5];
        }
        uint64_t b[25];
        for (int i = 0; i < 25; ++i) {
            b[D_PI[i]] = d_rotl64(state[i], D_RHO[i]);
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                int idx = y * 5 + x;
                state[idx] = b[idx] ^ ((~b[y * 5 + (x + 1) % 5]) & b[y * 5 + (x + 2) % 5]);
            }
        }
        state[0] ^= D_RC[round];
    }
}

__device__ __forceinline__ uint64_t d_load_le64(const uint8_t* p) {
    return static_cast<uint64_t>(p[0]) |
           (static_cast<uint64_t>(p[1]) << 8) |
           (static_cast<uint64_t>(p[2]) << 16) |
           (static_cast<uint64_t>(p[3]) << 24) |
           (static_cast<uint64_t>(p[4]) << 32) |
           (static_cast<uint64_t>(p[5]) << 40) |
           (static_cast<uint64_t>(p[6]) << 48) |
           (static_cast<uint64_t>(p[7]) << 56);
}

__device__ __forceinline__ void d_store_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFU);
    }
}

__device__ __forceinline__ uint32_t d_u64_to_ascii(uint64_t val, uint8_t* out) {
    if (val == 0) {
        out[0] = '0';
        return 1;
    }
    uint8_t tmp[24];
    uint32_t n = 0;
    while (val > 0) {
        tmp[n++] = static_cast<uint8_t>('0' + (val % 10));
        val /= 10;
    }
    for (uint32_t i = 0; i < n; ++i) {
        out[i] = tmp[n - 1 - i];
    }
    return n;
}

__global__ void qp_hash256_mine_kernel(const uint64_t* __restrict__ d_midstate,
                                         const uint8_t* __restrict__ d_prefix_tail,
                                         uint32_t tail_len,
                                         const uint8_t* __restrict__ d_suffix,
                                         uint32_t suffix_len,
                                         const uint8_t* __restrict__ d_target_nibbles,
                                         uint32_t diff_len,
                                         uint64_t start_nonce,
                                         uint64_t batch_size,
                                         int* __restrict__ d_found_flag,
                                         uint64_t* __restrict__ d_found_nonce,
                                         uint8_t* __restrict__ d_found_hash) {
    uint64_t idx = static_cast<uint64_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (idx >= batch_size) return;
    if (*d_found_flag != 0) return;

    uint64_t state[25];
    for (int w = 0; w < 25; ++w) {
        state[w] = d_midstate[w];
    }

    uint8_t block[136];
    uint32_t fill = tail_len;
    for (uint32_t i = 0; i < tail_len; ++i) {
        block[i] = d_prefix_tail[i];
    }

    const uint64_t nonce = start_nonce + idx;
    uint8_t digits[24];
    const uint32_t nlen = d_u64_to_ascii(nonce, digits);
    for (uint32_t i = 0; i < nlen; ++i) {
        block[fill++] = digits[i];
        if (fill == 136) {
            for (uint32_t w = 0; w < 17; ++w) {
                state[w] ^= d_load_le64(block + w * 8);
            }
            d_keccak_f1600(state);
            fill = 0;
        }
    }
    for (uint32_t i = 0; i < suffix_len; ++i) {
        block[fill++] = d_suffix[i];
        if (fill == 136) {
            for (uint32_t w = 0; w < 17; ++w) {
                state[w] ^= d_load_le64(block + w * 8);
            }
            d_keccak_f1600(state);
            fill = 0;
        }
    }

    for (uint32_t i = fill; i < 136; ++i) {
        block[i] = 0;
    }
    block[fill] ^= 0x06U;
    block[135] ^= 0x80U;
    for (uint32_t w = 0; w < 17; ++w) {
        state[w] ^= d_load_le64(block + w * 8);
    }
    d_keccak_f1600(state);

    uint64_t state2[25];
    state2[0] = state[0];
    state2[1] = state[1];
    state2[2] = state[2];
    state2[3] = state[3];
    for (int w = 4; w < 25; ++w) state2[w] = 0ULL;
    state2[4] = 0x06ULL;
    state2[16] = 0x8000000000000000ULL;
    d_keccak_f1600(state2);

    uint8_t d2[32];
    for (int w = 0; w < 4; ++w) {
        d_store_le64(d2 + w * 8, state2[w]);
    }

    for (uint32_t i = 0; i < diff_len; ++i) {
        uint8_t nib = (i & 1U) == 0 ? ((d2[i >> 1] >> 4) & 0x0FU) : (d2[i >> 1] & 0x0FU);
        if (nib < d_target_nibbles[i]) break;
        if (nib > d_target_nibbles[i]) return;
    }

    if (atomicCAS(d_found_flag, 0, 1) == 0) {
        *d_found_nonce = nonce;
        for (int i = 0; i < 32; ++i) d_found_hash[i] = d2[i];
    }
}

uint8_t hex_char_to_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    return 0xFF;
}

struct CudaScratchPool {
    std::mutex mu;
    bool initialized = false;
    uint64_t* d_midstate = nullptr;
    uint8_t* d_tail = nullptr;
    uint8_t* d_suffix = nullptr;
    uint8_t* d_target = nullptr;
    int* d_found_flag = nullptr;
    uint64_t* d_found_nonce = nullptr;
    uint8_t* d_found_hash = nullptr;
    size_t suffix_cap = 0;

    ~CudaScratchPool() {
        release();
    }

    void release() {
        if (d_midstate) cudaFree(d_midstate);
        if (d_tail) cudaFree(d_tail);
        if (d_suffix) cudaFree(d_suffix);
        if (d_target) cudaFree(d_target);
        if (d_found_flag) cudaFree(d_found_flag);
        if (d_found_nonce) cudaFree(d_found_nonce);
        if (d_found_hash) cudaFree(d_found_hash);
        d_midstate = nullptr;
        d_tail = nullptr;
        d_suffix = nullptr;
        d_target = nullptr;
        d_found_flag = nullptr;
        d_found_nonce = nullptr;
        d_found_hash = nullptr;
        suffix_cap = 0;
        initialized = false;
    }

    bool ensure_capacity(size_t need_suffix) {
        if (!initialized) {
            if (cudaMalloc(&d_midstate, 25 * sizeof(uint64_t)) != cudaSuccess) { release(); return false; }
            if (cudaMalloc(&d_tail, 136) != cudaSuccess) { release(); return false; }
            if (cudaMalloc(&d_target, 64) != cudaSuccess) { release(); return false; }
            if (cudaMalloc(&d_found_flag, sizeof(int)) != cudaSuccess) { release(); return false; }
            if (cudaMalloc(&d_found_nonce, sizeof(uint64_t)) != cudaSuccess) { release(); return false; }
            if (cudaMalloc(&d_found_hash, 32) != cudaSuccess) { release(); return false; }
            initialized = true;
        }
        const size_t min_cap = need_suffix > 0 ? need_suffix : 1;
        if (min_cap > suffix_cap) {
            if (d_suffix) {
                cudaFree(d_suffix);
                d_suffix = nullptr;
            }
            const size_t alloc_sz = (min_cap + 255) & ~static_cast<size_t>(255);
            if (cudaMalloc(&d_suffix, alloc_sz) != cudaSuccess) {
                suffix_cap = 0;
                return false;
            }
            suffix_cap = alloc_sz;
        }
        return true;
    }
};

static CudaScratchPool g_scratch;

} // namespace

extern "C" __declspec(dllexport) int qp_cuda_device_info(char* name_out, int cap) {
    int count = 0;
    if (cudaGetDeviceCount(&count) != cudaSuccess || count <= 0) return -1;
    cudaDeviceProp prop{};
    if (cudaGetDeviceProperties(&prop, 0) != cudaSuccess) return -1;
    int i = 0;
    while (i < cap - 1 && prop.name[i]) {
        name_out[i] = prop.name[i];
        ++i;
    }
    name_out[i] = '\0';
    return prop.major * 10 + prop.minor;
}

extern "C" __declspec(dllexport) int qp_cuda_mine_batch(const char* prefix,
                                                        uint32_t prefix_len,
                                                        const char* suffix,
                                                        uint32_t suffix_len,
                                                        const char* diff_prefix,
                                                        uint32_t diff_len,
                                                        uint64_t start_nonce,
                                                        uint64_t batch_size,
                                                        uint64_t* out_nonce,
                                                        char* out_hash_hex64) {
    if (diff_len == 0 || diff_len > 64 || !prefix || !diff_prefix || !out_nonce || !out_hash_hex64) {
        return -1;
    }
    if (batch_size == 0) {
        return 0;
    }

    uint8_t target_nibbles[64];
    for (uint32_t i = 0; i < diff_len; ++i) {
        uint8_t n = hex_char_to_nibble(diff_prefix[i]);
        if (n == 0xFF) return -1;
        target_nibbles[i] = n;
    }

    uint64_t h_midstate[25];
    uint32_t tail_off = 0;
    uint32_t tail_len = 0;
    h_sha3_prefix_midstate(reinterpret_cast<const uint8_t*>(prefix), prefix_len, h_midstate, &tail_off, &tail_len);

    std::lock_guard<std::mutex> lk(g_scratch.mu);
    if (!g_scratch.ensure_capacity(suffix_len)) {
        return -1;
    }

    if (cudaMemcpy(g_scratch.d_midstate, h_midstate, sizeof(h_midstate), cudaMemcpyHostToDevice) != cudaSuccess) return -1;
    if (tail_len > 0) {
        if (cudaMemcpy(g_scratch.d_tail, prefix + tail_off, tail_len, cudaMemcpyHostToDevice) != cudaSuccess) return -1;
    }
    if (suffix_len > 0 && suffix) {
        if (cudaMemcpy(g_scratch.d_suffix, suffix, suffix_len, cudaMemcpyHostToDevice) != cudaSuccess) return -1;
    }
    if (cudaMemcpy(g_scratch.d_target, target_nibbles, diff_len, cudaMemcpyHostToDevice) != cudaSuccess) return -1;

    int zero = 0;
    if (cudaMemcpy(g_scratch.d_found_flag, &zero, sizeof(int), cudaMemcpyHostToDevice) != cudaSuccess) return -1;

    // Chunk launches to avoid Windows WDDM TDR (>2s freeze) on large batches.
    constexpr uint64_t MAX_LAUNCH_NONCES = 1ULL << 20;
    constexpr uint32_t threads = 256;
    uint64_t remaining = batch_size;
    uint64_t cursor = start_nonce;
    int found = 0;

    while (remaining > 0) {
        const uint64_t chunk = remaining > MAX_LAUNCH_NONCES ? MAX_LAUNCH_NONCES : remaining;
        const uint32_t blocks = static_cast<uint32_t>((chunk + threads - 1) / threads);
        qp_hash256_mine_kernel<<<blocks, threads>>>(
            g_scratch.d_midstate,
            g_scratch.d_tail,
            tail_len,
            g_scratch.d_suffix,
            suffix_len,
            g_scratch.d_target,
            diff_len,
            cursor,
            chunk,
            g_scratch.d_found_flag,
            g_scratch.d_found_nonce,
            g_scratch.d_found_hash);

        cudaError_t err = cudaDeviceSynchronize();
        if (err != cudaSuccess) return -1;

        if (cudaMemcpy(&found, g_scratch.d_found_flag, sizeof(int), cudaMemcpyDeviceToHost) != cudaSuccess) {
            return -1;
        }
        if (found) break;

        cursor += chunk;
        remaining -= chunk;
    }

    if (!found) return 0;

    uint64_t h_nonce = 0;
    uint8_t h_hash[32] = {0};
    if (cudaMemcpy(&h_nonce, g_scratch.d_found_nonce, sizeof(uint64_t), cudaMemcpyDeviceToHost) != cudaSuccess) return -1;
    if (cudaMemcpy(h_hash, g_scratch.d_found_hash, 32, cudaMemcpyDeviceToHost) != cudaSuccess) return -1;

    *out_nonce = h_nonce;
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hash_hex64[i * 2] = HEX[(h_hash[i] >> 4) & 0x0F];
        out_hash_hex64[i * 2 + 1] = HEX[h_hash[i] & 0x0F];
    }
    out_hash_hex64[64] = '\0';
    return 1;
}
