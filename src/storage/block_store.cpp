#include "quickpay/storage/block_store.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;

namespace quickpay {

namespace {

constexpr char PACK_MAGIC[4] = {'Q', 'K', 'P', 'K'};
constexpr size_t PACK_RECORD_HDR_SIZE = 12; // 4B magic + 4B len + 4B sha3_256 prefix

void write_le32(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

uint32_t read_le32(const uint8_t* src) {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) |
           (static_cast<uint32_t>(src[3]) << 24);
}

uint32_t quickpay_wire_tag(const std::string& wire_bytes) {
    Digest32 d = sha3_256(wire_bytes);
    return read_le32(d.data());
}

} // namespace

BlockStore::BlockStore(std::string data_dir) : data_dir_(std::move(data_dir)) {}

std::string BlockStore::blocks_dir() const {
    return (fs::path(data_dir_) / "blocks").string();
}

std::string BlockStore::pack_dir() const {
    return (fs::path(data_dir_) / "pack").string();
}

std::string BlockStore::pack_file_path(uint32_t pack_id) const {
    std::ostringstream oss;
    oss << "qkh_pack_" << std::setw(4) << std::setfill('0') << pack_id << ".dat";
    return (fs::path(pack_dir()) / oss.str()).string();
}

std::string BlockStore::pack_index_path() const {
    return (fs::path(pack_dir()) / "pack.idx").string();
}

std::string BlockStore::index_path() const {
    return (fs::path(data_dir_) / "chain.idx").string();
}

std::string BlockStore::block_path(const std::string& block_hash) const {
    if (!is_valid_hex64_lower(block_hash)) {
        throw std::invalid_argument("Invalid block_hash for BlockStore path");
    }
    return (fs::path(blocks_dir()) / (block_hash + ".qkh")).string();
}

void BlockStore::init() {
    if (data_dir_.empty() || initialized_) return;
    fs::create_directories(blocks_dir());
    fs::create_directories(pack_dir());
    load_pack_index();
    initialized_ = true;
}

void BlockStore::load_pack_index() {
    pack_index_.clear();
    active_pack_id_ = 0;
    active_pack_size_ = 0;
    std::string pidx = pack_index_path();
    if (!fs::exists(pidx)) return;

    std::ifstream ifs(pidx);
    std::string hash;
    uint32_t pid = 0;
    uint64_t off = 0;
    uint32_t len = 0;
    while (ifs >> hash >> pid >> off >> len) {
        if (!is_valid_hex64_lower(hash)) continue;
        pack_index_[hash] = PackLocation{pid, off, len};
        if (pid > active_pack_id_) {
            active_pack_id_ = pid;
        }
    }
    std::string pfile = pack_file_path(active_pack_id_);
    if (fs::exists(pfile)) {
        active_pack_size_ = fs::file_size(pfile);
    }
}

void BlockStore::append_pack_record(const std::string& block_hash, const std::string& wire_bytes) {
    if (wire_bytes.size() > 0xFFFFFFFFULL) {
        throw std::runtime_error("Block wire size exceeds 32-bit pack record limit");
    }
    uint32_t rec_payload_len = static_cast<uint32_t>(wire_bytes.size());
    uint64_t rec_total_len = PACK_RECORD_HDR_SIZE + rec_payload_len;
    if (active_pack_size_ > 0 && active_pack_size_ + rec_total_len > MAX_PACK_FILE_BYTES) {
        ++active_pack_id_;
        active_pack_size_ = 0;
    }

    std::string pfile = pack_file_path(active_pack_id_);
    uint64_t offset = (active_pack_size_ > 0)
        ? active_pack_size_
        : (fs::exists(pfile) ? fs::file_size(pfile) : 0ULL);

    uint8_t hdr[PACK_RECORD_HDR_SIZE];
    std::memcpy(hdr, PACK_MAGIC, 4);
    write_le32(hdr + 4, rec_payload_len);
    write_le32(hdr + 8, quickpay_wire_tag(wire_bytes));

    {
        std::ofstream ofs(pfile, std::ios::binary | std::ios::app);
        if (!ofs) {
            throw std::runtime_error("Failed to open pack file for writing: " + pfile);
        }
        ofs.write(reinterpret_cast<const char*>(hdr), PACK_RECORD_HDR_SIZE);
        ofs.write(wire_bytes.data(), static_cast<std::streamsize>(wire_bytes.size()));
        ofs.flush();
        if (!ofs.good()) {
            throw std::runtime_error("Failed while writing pack record: " + block_hash);
        }
    }

    {
        std::ofstream idx_ofs(pack_index_path(), std::ios::app);
        if (!idx_ofs) {
            throw std::runtime_error("Failed to open pack index for writing");
        }
        idx_ofs << block_hash << " " << active_pack_id_ << " " << offset << " " << rec_payload_len << "\n";
        idx_ofs.flush();
        if (!idx_ofs.good()) {
            throw std::runtime_error("Failed while appending pack index: " + block_hash);
        }
    }

    pack_index_[block_hash] = PackLocation{active_pack_id_, offset, rec_payload_len};
    active_pack_size_ = offset + rec_total_len;
}

std::string BlockStore::load_from_pack(const PackLocation& loc) const {
    std::string pfile = pack_file_path(loc.pack_id);
    std::ifstream ifs(pfile, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Pack file missing: " + pfile);
    }
    ifs.seekg(static_cast<std::streamoff>(loc.offset));
    uint8_t hdr[PACK_RECORD_HDR_SIZE];
    ifs.read(reinterpret_cast<char*>(hdr), PACK_RECORD_HDR_SIZE);
    if (!ifs || std::memcmp(hdr, PACK_MAGIC, 4) != 0) {
        throw std::runtime_error("Corrupt QKPK record header in pack file");
    }
    uint32_t len = read_le32(hdr + 4);
    uint32_t expected_tag = read_le32(hdr + 8);
    if (len != loc.length) {
        throw std::runtime_error("Pack record length mismatch");
    }
    std::string wire(len, '\0');
    if (len > 0) {
        ifs.read(&wire[0], static_cast<std::streamsize>(len));
        if (!ifs) {
            throw std::runtime_error("Truncated QKPK record payload in pack file");
        }
    }
    if (quickpay_wire_tag(wire) != expected_tag) {
        throw std::runtime_error("Pack record SHA3-256 integrity tag mismatch");
    }
    return wire;
}

void BlockStore::save_block_wire(const std::string& block_hash, const std::string& wire_bytes) {
    if (data_dir_.empty()) return;
    if (!is_valid_hex64_lower(block_hash)) {
        throw std::invalid_argument("Invalid block_hash for BlockStore");
    }
    init();
    if (pack_index_.find(block_hash) != pack_index_.end()) {
        return;
    }
    append_pack_record(block_hash, wire_bytes);
}

std::string BlockStore::load_block_wire(const std::string& block_hash) const {
    if (!is_valid_hex64_lower(block_hash)) {
        throw std::invalid_argument("Invalid block_hash for BlockStore");
    }
    auto it = pack_index_.find(block_hash);
    if (it != pack_index_.end()) {
        return load_from_pack(it->second);
    }
    std::ifstream ifs(block_path(block_hash), std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Block file not found: " + block_hash);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool BlockStore::has_block(const std::string& block_hash) const {
    if (data_dir_.empty() || !is_valid_hex64_lower(block_hash)) return false;
    if (pack_index_.find(block_hash) != pack_index_.end()) return true;
    return fs::exists(block_path(block_hash));
}

size_t BlockStore::migrate_legacy_blocks(const std::vector<std::string>& block_hashes) {
    if (data_dir_.empty()) return 0;
    init();
    size_t migrated = 0;
    for (const auto& h : block_hashes) {
        if (!is_valid_hex64_lower(h)) continue;
        if (pack_index_.find(h) != pack_index_.end()) continue;
        std::string legacy = block_path(h);
        if (!fs::exists(legacy)) continue;
        std::ifstream ifs(legacy, std::ios::binary);
        if (!ifs) continue;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        std::string wire = oss.str();
        if (!wire.empty()) {
            append_pack_record(h, wire);
            ++migrated;
        }
    }
    return migrated;
}

void BlockStore::save_active_chain(const std::vector<std::string>& block_hashes) {
    if (data_dir_.empty()) return;
    init();
    std::string tmp = index_path() + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::trunc);
        if (!ofs) {
            throw std::runtime_error("Failed to write chain index");
        }
        for (const auto& h : block_hashes) {
            ofs << h << "\n";
        }
        ofs.flush();
    }
    fs::rename(tmp, index_path());
}

void BlockStore::append_active_block(const std::string& block_hash) {
    if (data_dir_.empty()) return;
    init();
    std::ofstream ofs(index_path(), std::ios::app);
    if (!ofs) {
        throw std::runtime_error("Failed to append chain index");
    }
    ofs << block_hash << "\n";
    ofs.flush();
    if (!ofs.good()) {
        throw std::runtime_error("Failed while appending chain index");
    }
}

std::vector<std::string> BlockStore::load_active_chain() const {
    std::vector<std::string> hashes;
    if (data_dir_.empty() || !fs::exists(index_path())) {
        return hashes;
    }
    std::ifstream ifs(index_path());
    std::string line;
    while (std::getline(ifs, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (is_valid_hex64_lower(line)) {
            hashes.push_back(line);
        }
    }
    return hashes;
}

}
