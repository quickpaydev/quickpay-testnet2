#pragma once

#include "quickpay/chain/block.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace quickpay {

struct MineAttemptResult {
    bool found = false;
    uint64_t nonce = 0;
    std::string block_hash;
    uint64_t hashes_computed = 0;
};

class IMinerBackend {
public:
    virtual ~IMinerBackend() = default;
    virtual std::string name() const = 0;
    virtual bool is_available() const = 0;
    virtual std::string device_info() const = 0;
    virtual MineAttemptResult mine_batch(const std::string& header_prefix,
                                         const std::string& header_suffix,
                                         const std::string& diff_prefix,
                                         uint64_t start_nonce,
                                         uint64_t batch_size) = 0;
};

class CpuMinerBackend final : public IMinerBackend {
public:
    explicit CpuMinerBackend(size_t threads = 1);

    void set_threads(size_t threads);
    size_t threads() const { return threads_; }

    std::string name() const override { return "CPU-SHA3-256"; }
    bool is_available() const override { return true; }
    std::string device_info() const override;
    MineAttemptResult mine_batch(const std::string& header_prefix,
                                 const std::string& header_suffix,
                                 const std::string& diff_prefix,
                                 uint64_t start_nonce,
                                 uint64_t batch_size) override;

private:
    size_t threads_ = 1;
};

class CudaMinerBackend final : public IMinerBackend {
public:
    explicit CudaMinerBackend(const std::string& dll_path = "quickpay_cuda_miner.dll");
    ~CudaMinerBackend() override;

    CudaMinerBackend(const CudaMinerBackend&) = delete;
    CudaMinerBackend& operator=(const CudaMinerBackend&) = delete;

    std::string name() const override { return "CUDA-QP-Hash256"; }
    bool is_available() const override { return available_; }
    std::string device_info() const override { return device_info_; }
    MineAttemptResult mine_batch(const std::string& header_prefix,
                                 const std::string& header_suffix,
                                 const std::string& diff_prefix,
                                 uint64_t start_nonce,
                                 uint64_t batch_size) override;

private:
    void* lib_handle_ = nullptr;
    bool available_ = false;
    std::string device_info_;
    int (*fn_device_info_)(char*, int) = nullptr;
    int (*fn_mine_batch_)(const char*, uint32_t,
                          const char*, uint32_t,
                          const char*, uint32_t,
                          uint64_t, uint64_t,
                          uint64_t*, char*) = nullptr;
};

void split_header_for_mining(const BlockHeader& header,
                             std::string& out_prefix,
                             std::string& out_suffix);

Block mine_block_with_backend(IMinerBackend& backend,
                              const Block& template_block,
                              uint64_t batch_size,
                              double* out_hashrate_hs = nullptr);

std::optional<Block> mine_block_with_backend_interruptible(
    IMinerBackend& backend,
    const Block& template_block,
    uint64_t batch_size,
    const std::function<bool()>& should_abort,
    double* out_hashrate_hs = nullptr);

std::string format_hashrate(double hashes_per_sec);

}
