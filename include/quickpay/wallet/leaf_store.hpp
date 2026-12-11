#pragma once

#include "quickpay/core/json_canonical.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_set>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace quickpay::wallet {

namespace detail {

inline std::mutex& leaf_store_mutex() {
    static std::mutex mu;
    return mu;
}

class CrossProcessFileLock {
public:
    explicit CrossProcessFileLock(const std::string& wallet_path)
        : lock_path_(wallet_path + ".leaves.lock") {
#ifdef _WIN32
        handle_ = CreateFileA(lock_path_.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            throw std::runtime_error("Cannot open cross-process WOTS+ leaf lock file");
        }
        OVERLAPPED ov{};
        if (!LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov)) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
            throw std::runtime_error("Cannot acquire cross-process WOTS+ leaf lock");
        }
#else
        fd_ = ::open(lock_path_.c_str(), O_CREAT | O_RDWR, 0600);
        if (fd_ < 0) {
            throw std::runtime_error("Cannot open cross-process WOTS+ leaf lock file");
        }
        if (::flock(fd_, LOCK_EX) != 0) {
            ::close(fd_);
            fd_ = -1;
            throw std::runtime_error("Cannot acquire cross-process WOTS+ leaf lock");
        }
#endif
    }

    ~CrossProcessFileLock() {
#ifdef _WIN32
        if (handle_ != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov{};
            UnlockFileEx(handle_, 0, 1, 0, &ov);
            CloseHandle(handle_);
        }
#else
        if (fd_ >= 0) {
            ::flock(fd_, LOCK_UN);
            ::close(fd_);
        }
#endif
    }

    CrossProcessFileLock(const CrossProcessFileLock&) = delete;
    CrossProcessFileLock& operator=(const CrossProcessFileLock&) = delete;

private:
    std::string lock_path_;
#ifdef _WIN32
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
};

inline bool is_valid_pubkey_hex_key(const std::string& s) {
    if (s.size() < 64 || (s.size() % 2) != 0) return false;
    for (unsigned char c : s) {
        if (!std::isxdigit(c)) return false;
    }
    return true;
}

inline void durable_sync_file(const std::string& path) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("Cannot open temp WOTS+ leaf file for durable flush");
    }
    BOOL ok = FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) {
        throw std::runtime_error("FlushFileBuffers failed for WOTS+ leaf database");
    }
#else
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        throw std::runtime_error("Cannot open temp WOTS+ leaf file for fsync");
    }
    int rc = ::fsync(fd);
    ::close(fd);
    if (rc != 0) {
        throw std::runtime_error("fsync failed for WOTS+ leaf database");
    }
#endif
}

inline void atomic_replace_file(const std::string& tmp_path, const std::string& target_path) {
#ifdef _WIN32
    if (!MoveFileExA(tmp_path.c_str(), target_path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        throw std::runtime_error("Atomic file replacement failed for WOTS+ leaf database (err=" +
                                 std::to_string(GetLastError()) + ")");
    }
#else
    std::error_code ec;
    std::filesystem::rename(tmp_path, target_path, ec);
    if (ec) {
        throw std::runtime_error("Atomic file replacement failed for WOTS+ leaf database: " + ec.message());
    }
#endif
}

} // namespace detail

struct LeafStoreTestHooks {
    std::function<void(const std::string& tmp_path)> after_write_before_flush;
    std::function<void(const std::string& tmp_path)> before_atomic_replace;
    bool simulate_write_failure = false;
    bool simulate_replace_failure = false;
};

using WalletLeafDb = std::map<std::string, std::set<uint32_t>>;

inline WalletLeafDb load_wallet_leaf_db_unlocked(const std::string& wallet_path) {
    const std::string path = wallet_path + ".leaves.json";
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        throw std::runtime_error("Failed to stat WOTS+ leaf database: " + ec.message());
    }
    WalletLeafDb db;
    if (!exists) {
        return db;
    }

    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Cannot open existing WOTS+ leaf database (refusing fail-open)");
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    if (ifs.bad()) {
        throw std::runtime_error("I/O error reading WOTS+ leaf database");
    }
    const std::string content = oss.str();
    if (content.empty()) {
        throw std::runtime_error("WOTS+ leaf database is empty/truncated (0 bytes); recover before signing");
    }

    JsonValue v = JsonValue::parse(content);
    if (!v.is_object()) {
        throw std::runtime_error("WOTS+ leaf database root must be a JSON object");
    }
    for (const auto& kv : v.as_object()) {
        if (!detail::is_valid_pubkey_hex_key(kv.first)) {
            throw std::runtime_error("Invalid pubkey key in WOTS+ leaf database");
        }
        if (!kv.second.is_array()) {
            throw std::runtime_error("Invalid leaf array in WOTS+ leaf database");
        }
        std::set<uint32_t>& leaves = db[kv.first];
        for (const auto& elem : kv.second.as_array()) {
            if (!elem.is_int()) {
                throw std::runtime_error("Non-integer leaf index in WOTS+ leaf database");
            }
            int64_t raw_idx = elem.as_int();
            if (raw_idx < 0 || static_cast<uint64_t>(raw_idx) >= QuantumHashSignatureScheme::LEAF_COUNT) {
                throw std::runtime_error("Out-of-range leaf index in WOTS+ leaf database");
            }
            uint32_t idx = static_cast<uint32_t>(raw_idx);
            if (!leaves.insert(idx).second) {
                throw std::runtime_error("Duplicate leaf index in WOTS+ leaf database");
            }
        }
    }
    return db;
}

inline void save_wallet_leaf_db_unlocked(const std::string& wallet_path,
                                         const WalletLeafDb& db,
                                         const LeafStoreTestHooks* hooks = nullptr) {
    const std::string path = wallet_path + ".leaves.json";
    const std::string tmp = path + ".tmp";

    JsonObject root;
    for (const auto& kv : db) {
        JsonArray arr;
        for (uint32_t l : kv.second) {
            arr.emplace_back(static_cast<uint64_t>(l));
        }
        root[kv.first] = JsonValue(std::move(arr));
    }
    const std::string serialized = JsonValue(std::move(root)).dump_canonical() + "\n";

    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs || (hooks && hooks->simulate_write_failure)) {
            throw std::runtime_error("Failed to open/write temporary WOTS+ leaf database");
        }
        ofs.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
        if (!ofs) {
            throw std::runtime_error("Write error while persisting WOTS+ leaf database");
        }
        if (hooks && hooks->after_write_before_flush) {
            hooks->after_write_before_flush(tmp);
        }
        ofs.flush();
        if (!ofs) {
            throw std::runtime_error("Flush error while persisting WOTS+ leaf database");
        }
        ofs.close();
        if (!ofs) {
            throw std::runtime_error("Close error while persisting WOTS+ leaf database");
        }
    }

    detail::durable_sync_file(tmp);

    if (hooks && hooks->before_atomic_replace) {
        hooks->before_atomic_replace(tmp);
    }
    if (hooks && hooks->simulate_replace_failure) {
        throw std::runtime_error("Simulated atomic replacement failure for WOTS+ leaf database");
    }

    detail::atomic_replace_file(tmp, path);
}

inline std::set<uint32_t> load_wallet_used_leaves(const std::string& wallet_path,
                                                  const std::string& pubkey_hex) {
    std::lock_guard<std::mutex> lk(detail::leaf_store_mutex());
    detail::CrossProcessFileLock flock_guard(wallet_path);
    WalletLeafDb db = load_wallet_leaf_db_unlocked(wallet_path);
    auto it = db.find(pubkey_hex);
    return (it != db.end()) ? it->second : std::set<uint32_t>{};
}

inline void merge_wallet_used_leaves(const std::string& wallet_path,
                                     const std::string& pubkey_hex,
                                     const std::vector<uint32_t>& extra,
                                     const LeafStoreTestHooks* hooks = nullptr) {
    if (extra.empty()) return;
    if (!detail::is_valid_pubkey_hex_key(pubkey_hex)) {
        throw std::invalid_argument("Invalid pubkey hex for WOTS+ leaf merge");
    }
    std::lock_guard<std::mutex> lk(detail::leaf_store_mutex());
    detail::CrossProcessFileLock flock_guard(wallet_path);
    WalletLeafDb db = load_wallet_leaf_db_unlocked(wallet_path);
    std::set<uint32_t>& leaves = db[pubkey_hex];
    const size_t before = leaves.size();
    for (uint32_t l : extra) {
        if (l >= QuantumHashSignatureScheme::LEAF_COUNT) {
            throw std::out_of_range("WOTS+ leaf index out of bounds during merge");
        }
        leaves.insert(l);
    }
    if (leaves.size() == before) return;
    save_wallet_leaf_db_unlocked(wallet_path, db, hooks);
}

inline void record_wallet_used_leaf(const std::string& wallet_path,
                                    const std::string& pubkey_hex,
                                    uint32_t leaf_idx,
                                    const LeafStoreTestHooks* hooks = nullptr) {
    if (leaf_idx >= QuantumHashSignatureScheme::LEAF_COUNT) {
        throw std::out_of_range("WOTS+ leaf index out of bounds [0..127]");
    }
    if (!detail::is_valid_pubkey_hex_key(pubkey_hex)) {
        throw std::invalid_argument("Invalid pubkey hex for WOTS+ leaf persistence");
    }
    std::lock_guard<std::mutex> lk(detail::leaf_store_mutex());
    detail::CrossProcessFileLock flock_guard(wallet_path);
    WalletLeafDb db = load_wallet_leaf_db_unlocked(wallet_path);
    db[pubkey_hex].insert(leaf_idx);
    save_wallet_leaf_db_unlocked(wallet_path, db, hooks);

    WalletLeafDb verify_db = load_wallet_leaf_db_unlocked(wallet_path);
    auto vit = verify_db.find(pubkey_hex);
    if (vit == verify_db.end() || vit->second.count(leaf_idx) == 0) {
        throw std::runtime_error("Post-write verification failed for WOTS+ leaf database");
    }
}

inline int64_t reserve_next_wallet_leaf(const std::string& wallet_path,
                                        const std::string& pubkey_hex,
                                        const std::set<uint32_t>& extra_used = {},
                                        bool reserve_last_for_sweep = true,
                                        const LeafStoreTestHooks* hooks = nullptr) {
    if (!detail::is_valid_pubkey_hex_key(pubkey_hex)) {
        throw std::invalid_argument("Invalid pubkey hex for WOTS+ leaf reservation");
    }
    std::lock_guard<std::mutex> lk(detail::leaf_store_mutex());
    detail::CrossProcessFileLock flock_guard(wallet_path);
    WalletLeafDb db = load_wallet_leaf_db_unlocked(wallet_path);
    std::set<uint32_t> merged = db[pubkey_hex];
    for (uint32_t u : extra_used) {
        if (u < QuantumHashSignatureScheme::LEAF_COUNT) merged.insert(u);
    }

    const uint32_t total = static_cast<uint32_t>(QuantumHashSignatureScheme::LEAF_COUNT);
    const uint32_t limit = (reserve_last_for_sweep && total > 1) ? (total - 1) : total;
    int64_t chosen = -1;
    for (uint32_t i = 0; i < limit; ++i) {
        if (merged.count(i) == 0) {
            chosen = static_cast<int64_t>(i);
            break;
        }
    }
    if (chosen < 0) return -1;

    db[pubkey_hex].insert(static_cast<uint32_t>(chosen));
    save_wallet_leaf_db_unlocked(wallet_path, db, hooks);

    WalletLeafDb verify_db = load_wallet_leaf_db_unlocked(wallet_path);
    auto vit = verify_db.find(pubkey_hex);
    if (vit == verify_db.end() || vit->second.count(static_cast<uint32_t>(chosen)) == 0) {
        throw std::runtime_error("Post-reservation verification failed for WOTS+ leaf database");
    }
    return chosen;
}

inline int64_t next_wallet_unused_leaf(const std::string& wallet_path,
                                       const std::string& pubkey_hex,
                                       const std::set<uint32_t>& extra_used = {},
                                       bool reserve_last_for_sweep = true) {
    std::set<uint32_t> used = load_wallet_used_leaves(wallet_path, pubkey_hex);
    used.insert(extra_used.begin(), extra_used.end());
    const uint32_t total = static_cast<uint32_t>(QuantumHashSignatureScheme::LEAF_COUNT);
    const uint32_t limit = (reserve_last_for_sweep && total > 1) ? (total - 1) : total;
    for (uint32_t i = 0; i < limit; ++i) {
        if (used.count(i) == 0) return static_cast<int64_t>(i);
    }
    return -1;
}

inline size_t wallet_remaining_leaves(const std::string& wallet_path,
                                      const std::string& pubkey_hex,
                                      const std::set<uint32_t>& extra_used = {}) {
    std::set<uint32_t> used = load_wallet_used_leaves(wallet_path, pubkey_hex);
    used.insert(extra_used.begin(), extra_used.end());
    const size_t total = QuantumHashSignatureScheme::LEAF_COUNT;
    return (used.size() >= total) ? 0 : (total - used.size());
}

} // namespace quickpay::wallet
