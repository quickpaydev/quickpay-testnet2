#pragma once

#include "quickpay/chain/block.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace quickpay {

class BlockStore {
public:
    struct PackLocation {
        uint32_t pack_id = 0;
        uint64_t offset = 0;
        uint32_t length = 0;
    };

    explicit BlockStore(std::string data_dir);

    void init();

    void save_block_wire(const std::string& block_hash, const std::string& wire_bytes);

    std::string load_block_wire(const std::string& block_hash) const;

    bool has_block(const std::string& block_hash) const;

    void save_active_chain(const std::vector<std::string>& block_hashes);

    void append_active_block(const std::string& block_hash);

    std::vector<std::string> load_active_chain() const;

    size_t migrate_legacy_blocks(const std::vector<std::string>& block_hashes);

    const std::string& data_dir() const { return data_dir_; }

private:
    static constexpr uint64_t MAX_PACK_FILE_BYTES = 64ULL * 1024ULL * 1024ULL;

    std::string data_dir_;
    bool initialized_ = false;
    uint32_t active_pack_id_ = 0;
    uint64_t active_pack_size_ = 0;
    std::unordered_map<std::string, PackLocation> pack_index_;

    std::string blocks_dir() const;
    std::string pack_dir() const;
    std::string pack_file_path(uint32_t pack_id) const;
    std::string pack_index_path() const;
    std::string index_path() const;
    std::string block_path(const std::string& block_hash) const;

    void load_pack_index();
    void append_pack_record(const std::string& block_hash, const std::string& wire_bytes);
    std::string load_from_pack(const PackLocation& loc) const;
};

}
