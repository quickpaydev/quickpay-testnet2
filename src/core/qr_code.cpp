#include "quickpay/core/qr_code.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace quickpay {

namespace {

struct QrVersionSpec {
    int version;
    int size;
    int total_data_cw;
    int ec_cw_per_block;
    int num_blocks_g1;
    int data_cw_g1;
    int num_blocks_g2;
    int data_cw_g2;
};

const QrVersionSpec QR_SPECS[] = {
    { 1, 21,  19,  7, 1, 19, 0,  0},
    { 2, 25,  34, 10, 1, 34, 0,  0},
    { 3, 29,  55, 15, 1, 55, 0,  0},
    { 4, 33,  80, 20, 1, 80, 0,  0},
    { 5, 37, 108, 26, 1,108, 0,  0},
    { 6, 41, 136, 18, 2, 68, 0,  0},
    { 7, 45, 156, 20, 2, 78, 0,  0},
    { 8, 49, 194, 24, 2, 97, 0,  0},
    { 9, 53, 232, 30, 2,116, 0,  0},
    {10, 57, 274, 18, 2, 68, 2, 69},
    {11, 61, 324, 20, 4, 81, 0,  0},
    {12, 65, 370, 24, 2, 92, 2, 93},
    {13, 69, 428, 26, 4,107, 0,  0},
    {14, 73, 461, 30, 3,115, 1,116},
    {40, 177, 2956, 30, 19, 118, 6, 119},
};

const QrVersionSpec* spec_for_version(int version) {
    for (const auto& s : QR_SPECS) {
        if (s.version == version) return &s;
    }
    return nullptr;
}

std::vector<int> align_centers_for_version(int version) {
    if (version == 40) {
        return {6, 30, 58, 86, 114, 142, 170};
    }
    static const int ALIGN_CENTERS[15][5] = {
        {0},
        {0},
        {6, 18, 0},
        {6, 22, 0},
        {6, 26, 0},
        {6, 30, 0},
        {6, 34, 0},
        {6, 22, 38, 0},
        {6, 24, 42, 0},
        {6, 26, 46, 0},
        {6, 28, 50, 0},
        {6, 30, 54, 0},
        {6, 32, 58, 0},
        {6, 34, 62, 0},
        {6, 26, 46, 66, 0},
    };
    std::vector<int> out;
    if (version >= 1 && version <= 14) {
        for (int k = 0; k < 5 && ALIGN_CENTERS[version][k] != 0; ++k) {
            out.push_back(ALIGN_CENTERS[version][k]);
        }
    }
    return out;
}

int alnum_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return 10 + (c - 'A');
    switch (c) {
        case ' ': return 36;
        case '$': return 37;
        case '%': return 38;
        case '*': return 39;
        case '+': return 40;
        case '-': return 41;
        case '.': return 42;
        case '/': return 43;
        case ':': return 44;
        default: return -1;
    }
}

char alnum_char(int v) {
    static const char* kAlnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    return (v >= 0 && v < 45) ? kAlnum[v] : '?';
}

uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) r ^= a;
        bool hi = (a & 0x80) != 0;
        a <<= 1;
        if (hi) a ^= 0x1D;
        b >>= 1;
    }
    return r;
}

std::vector<uint8_t> rs_generator(int degree) {
    std::vector<uint8_t> gen(static_cast<size_t>(degree), 0);
    gen[degree - 1] = 1;
    uint8_t root = 1;
    for (int i = 0; i < degree; ++i) {
        for (int j = 0; j < degree; ++j) {
            gen[j] = gf_mul(gen[j], root);
            if (j + 1 < degree) gen[j] ^= gen[j + 1];
        }
        root = gf_mul(root, 0x02);
    }
    return gen;
}

std::vector<uint8_t> rs_remainder(const std::vector<uint8_t>& data, int ec_len) {
    std::vector<uint8_t> gen = rs_generator(ec_len);
    std::vector<uint8_t> rem(static_cast<size_t>(ec_len), 0);
    for (uint8_t b : data) {
        uint8_t factor = b ^ rem[0];
        std::move(rem.begin() + 1, rem.end(), rem.begin());
        rem.back() = 0;
        for (int j = 0; j < ec_len; ++j) {
            rem[j] ^= gf_mul(gen[j], factor);
        }
    }
    return rem;
}

void draw_finder(QrMatrix& qr, std::vector<uint8_t>& is_func, int r0, int c0) {
    for (int dr = -1; dr <= 7; ++dr) {
        for (int dc = -1; dc <= 7; ++dc) {
            int r = r0 + dr;
            int c = c0 + dc;
            if (r < 0 || r >= qr.size || c < 0 || c >= qr.size) continue;
            bool dark = (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6) &&
                        (dr == 0 || dr == 6 || dc == 0 || dc == 6 ||
                         (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
            qr.set(r, c, dark);
            is_func[static_cast<size_t>(r) * qr.size + c] = 1;
        }
    }
}

void draw_alignment(QrMatrix& qr, std::vector<uint8_t>& is_func, int r0, int c0) {
    for (int dr = -2; dr <= 2; ++dr) {
        for (int dc = -2; dc <= 2; ++dc) {
            int r = r0 + dr;
            int c = c0 + dc;
            bool dark = (std::max(std::abs(dr), std::abs(dc)) != 1);
            qr.set(r, c, dark);
            is_func[static_cast<size_t>(r) * qr.size + c] = 1;
        }
    }
}

void setup_function_patterns(QrMatrix& qr, std::vector<uint8_t>& is_func, int version) {
    int n = qr.size;
    draw_finder(qr, is_func, 0, 0);
    draw_finder(qr, is_func, 0, n - 7);
    draw_finder(qr, is_func, n - 7, 0);

    for (int i = 8; i < n - 8; ++i) {
        bool dark = (i % 2 == 0);
        qr.set(6, i, dark);
        qr.set(i, 6, dark);
        is_func[static_cast<size_t>(6) * n + i] = 1;
        is_func[static_cast<size_t>(i) * n + 6] = 1;
    }

    qr.set(n - 8, 8, true);
    is_func[static_cast<size_t>(n - 8) * n + 8] = 1;

    std::vector<int> centers = align_centers_for_version(version);
    for (int r : centers) {
        for (int c : centers) {
            if ((r <= 8 && c <= 8) || (r <= 8 && c >= n - 9) || (r >= n - 9 && c <= 8)) continue;
            draw_alignment(qr, is_func, r, c);
        }
    }

    for (int i = 0; i < 9; ++i) {
        if (i != 6) {
            is_func[static_cast<size_t>(8) * n + i] = 1;
            is_func[static_cast<size_t>(i) * n + 8] = 1;
        }
    }
    for (int i = 0; i < 8; ++i) {
        is_func[static_cast<size_t>(8) * n + (n - 1 - i)] = 1;
        is_func[static_cast<size_t>(n - 1 - i) * n + 8] = 1;
    }

    if (version >= 7) {
        uint32_t rem = static_cast<uint32_t>(version);
        for (int i = 0; i < 12; ++i) {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        uint32_t bits = (static_cast<uint32_t>(version) << 12) | rem;
        for (int i = 0; i < 18; ++i) {
            bool dark = ((bits >> i) & 1U) != 0;
            int a = n - 11 + (i % 3);
            int b = i / 3;
            qr.set(a, b, dark);
            qr.set(b, a, dark);
            is_func[static_cast<size_t>(a) * n + b] = 1;
            is_func[static_cast<size_t>(b) * n + a] = 1;
        }
    }
}

void write_format_bits_ecc_l_mask0(QrMatrix& qr) {
    int n = qr.size;
    uint32_t data = (1U << 3) | 0U;
    uint32_t rem = data;
    for (int i = 0; i < 10; ++i) {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    uint32_t bits = ((data << 10) | rem) ^ 0x5412;

    for (int i = 0; i < 6; ++i) qr.set(8, i, ((bits >> i) & 1U) != 0);
    qr.set(8, 7, ((bits >> 6) & 1U) != 0);
    qr.set(8, 8, ((bits >> 7) & 1U) != 0);
    qr.set(7, 8, ((bits >> 8) & 1U) != 0);
    for (int i = 9; i < 15; ++i) qr.set(14 - i, 8, ((bits >> i) & 1U) != 0);

    for (int i = 0; i < 8; ++i) qr.set(n - 1 - i, 8, ((bits >> i) & 1U) != 0);
    for (int i = 8; i < 15; ++i) qr.set(8, n - 15 + i, ((bits >> i) & 1U) != 0);
}

void append_bits(std::vector<uint8_t>& bits, uint32_t val, int nbits) {
    for (int i = nbits - 1; i >= 0; --i) {
        bits.push_back(static_cast<uint8_t>((val >> i) & 1U));
    }
}

int version_from_size(int n) {
    if (n < 21 || (n - 21) % 4 != 0) return -1;
    int v = (n - 21) / 4 + 1;
    if (!spec_for_version(v)) return -1;
    return v;
}

}

QrMatrix encode_qr_byte_mode(const std::string& payload) {
    bool is_alnum = !payload.empty();
    for (char c : payload) {
        if (alnum_value(c) < 0) {
            is_alnum = false;
            break;
        }
    }

    const QrVersionSpec* spec = nullptr;
    bool use_alnum = false;
    for (const auto& s : QR_SPECS) {
        int byte_len_bits = (s.version <= 9) ? 8 : 16;
        size_t byte_bits = 4 + static_cast<size_t>(byte_len_bits) + payload.size() * 8;
        if (byte_bits <= static_cast<size_t>(s.total_data_cw) * 8) {
            spec = &s;
            use_alnum = false;
            break;
        }
        if (is_alnum) {
            int al_len_bits = (s.version <= 9) ? 9 : ((s.version <= 26) ? 11 : 13);
            size_t al_bits = 4 + static_cast<size_t>(al_len_bits) + (payload.size() / 2) * 11 + (payload.size() % 2) * 6;
            if (al_bits <= static_cast<size_t>(s.total_data_cw) * 8) {
                spec = &s;
                use_alnum = true;
                break;
            }
        }
    }
    if (!spec) {
        throw std::invalid_argument("QR payload exceeds Version 40-L capacity");
    }

    std::vector<uint8_t> bits;
    bits.reserve(static_cast<size_t>(spec->total_data_cw) * 8);
    if (use_alnum) {
        append_bits(bits, 0x2, 4);
        int al_len_bits = (spec->version <= 9) ? 9 : ((spec->version <= 26) ? 11 : 13);
        append_bits(bits, static_cast<uint32_t>(payload.size()), al_len_bits);
        for (size_t i = 0; i + 1 < payload.size(); i += 2) {
            uint32_t pair_val = static_cast<uint32_t>(alnum_value(payload[i]) * 45 + alnum_value(payload[i + 1]));
            append_bits(bits, pair_val, 11);
        }
        if (payload.size() % 2 == 1) {
            append_bits(bits, static_cast<uint32_t>(alnum_value(payload.back())), 6);
        }
    } else {
        append_bits(bits, 0x4, 4);
        int len_bits = (spec->version <= 9) ? 8 : 16;
        append_bits(bits, static_cast<uint32_t>(payload.size()), len_bits);
        for (unsigned char c : payload) {
            append_bits(bits, c, 8);
        }
    }

    size_t cap_bits = static_cast<size_t>(spec->total_data_cw) * 8;
    size_t term = std::min<size_t>(4, cap_bits - bits.size());
    for (size_t i = 0; i < term; ++i) bits.push_back(0);
    while (bits.size() % 8 != 0) bits.push_back(0);

    std::vector<uint8_t> data_cw;
    for (size_t i = 0; i < bits.size(); i += 8) {
        uint8_t b = 0;
        for (int j = 0; j < 8; ++j) b = static_cast<uint8_t>((b << 1) | bits[i + j]);
        data_cw.push_back(b);
    }
    uint8_t pad[2] = {0xEC, 0x11};
    int pi = 0;
    while (static_cast<int>(data_cw.size()) < spec->total_data_cw) {
        data_cw.push_back(pad[pi]);
        pi ^= 1;
    }

    std::vector<std::vector<uint8_t>> data_blocks;
    std::vector<std::vector<uint8_t>> ec_blocks;
    size_t off = 0;
    for (int b = 0; b < spec->num_blocks_g1; ++b) {
        std::vector<uint8_t> blk(data_cw.begin() + off, data_cw.begin() + off + spec->data_cw_g1);
        off += spec->data_cw_g1;
        ec_blocks.push_back(rs_remainder(blk, spec->ec_cw_per_block));
        data_blocks.push_back(std::move(blk));
    }
    for (int b = 0; b < spec->num_blocks_g2; ++b) {
        std::vector<uint8_t> blk(data_cw.begin() + off, data_cw.begin() + off + spec->data_cw_g2);
        off += spec->data_cw_g2;
        ec_blocks.push_back(rs_remainder(blk, spec->ec_cw_per_block));
        data_blocks.push_back(std::move(blk));
    }

    std::vector<uint8_t> final_cw;
    int max_d = std::max(spec->data_cw_g1, spec->data_cw_g2);
    for (int i = 0; i < max_d; ++i) {
        for (const auto& blk : data_blocks) {
            if (i < static_cast<int>(blk.size())) final_cw.push_back(blk[i]);
        }
    }
    for (int i = 0; i < spec->ec_cw_per_block; ++i) {
        for (const auto& ec : ec_blocks) {
            final_cw.push_back(ec[i]);
        }
    }

    QrMatrix qr;
    qr.size = spec->size;
    qr.modules.assign(static_cast<size_t>(qr.size) * qr.size, 0);
    std::vector<uint8_t> is_func(static_cast<size_t>(qr.size) * qr.size, 0);
    setup_function_patterns(qr, is_func, spec->version);

    size_t bit_idx = 0;
    size_t total_cw_bits = final_cw.size() * 8;
    for (int right = qr.size - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < qr.size; ++vert) {
            for (int j = 0; j < 2; ++j) {
                int c = right - j;
                bool upward = (((right + 1) & 2) == 0);
                int r = upward ? (qr.size - 1 - vert) : vert;
                if (is_func[static_cast<size_t>(r) * qr.size + c]) continue;
                bool bit = false;
                if (bit_idx < total_cw_bits) {
                    bit = ((final_cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1U) != 0;
                    ++bit_idx;
                }
                bool masked = bit ^ (((r + c) % 2) == 0);
                qr.set(r, c, masked);
            }
        }
    }

    write_format_bits_ecc_l_mask0(qr);
    return qr;
}

std::string render_qr_ascii(const QrMatrix& qr) {
    std::ostringstream oss;
    for (int r = -1; r <= qr.size; ++r) {
        for (int c = -1; c <= qr.size; ++c) {
            bool dark = (r >= 0 && r < qr.size && c >= 0 && c < qr.size) ? qr.get(r, c) : false;
            oss << (dark ? "##" : "  ");
        }
        oss << "\n";
    }
    return oss.str();
}

void save_qr_bmp(const QrMatrix& qr, const std::string& filepath, int module_px, int quiet_modules) {
    if (module_px < 1 || quiet_modules < 1) {
        throw std::invalid_argument("Invalid BMP scale or quiet zone");
    }
    int total_mod = qr.size + 2 * quiet_modules;
    int img_w = total_mod * module_px;
    int img_h = total_mod * module_px;
    int row_stride = ((img_w * 3 + 3) / 4) * 4;
    uint32_t pixel_bytes = static_cast<uint32_t>(row_stride) * static_cast<uint32_t>(img_h);
    uint32_t file_size = 54 + pixel_bytes;

    uint8_t hdr[54] = {0};
    hdr[0] = 'B'; hdr[1] = 'M';
    std::memcpy(hdr + 2, &file_size, 4);
    uint32_t data_off = 54;
    std::memcpy(hdr + 10, &data_off, 4);
    uint32_t dib_size = 40;
    std::memcpy(hdr + 14, &dib_size, 4);
    int32_t w32 = img_w;
    int32_t h32 = img_h;
    std::memcpy(hdr + 18, &w32, 4);
    std::memcpy(hdr + 22, &h32, 4);
    uint16_t planes = 1;
    uint16_t bpp = 24;
    std::memcpy(hdr + 26, &planes, 2);
    std::memcpy(hdr + 28, &bpp, 2);
    std::memcpy(hdr + 34, &pixel_bytes, 4);

    std::ofstream ofs(filepath, std::ios::binary | std::ios::trunc);
    if (!ofs) throw std::runtime_error("Cannot open BMP for writing: " + filepath);
    ofs.write(reinterpret_cast<const char*>(hdr), 54);

    std::vector<uint8_t> row_buf(static_cast<size_t>(row_stride), 255);
    for (int py = img_h - 1; py >= 0; --py) {
        std::fill(row_buf.begin(), row_buf.end(), 255);
        int mr = py / module_px - quiet_modules;
        for (int px = 0; px < img_w; ++px) {
            int mc = px / module_px - quiet_modules;
            bool dark = (mr >= 0 && mr < qr.size && mc >= 0 && mc < qr.size) ? qr.get(mr, mc) : false;
            if (dark) {
                row_buf[static_cast<size_t>(px) * 3 + 0] = 0;
                row_buf[static_cast<size_t>(px) * 3 + 1] = 0;
                row_buf[static_cast<size_t>(px) * 3 + 2] = 0;
            }
        }
        ofs.write(reinterpret_cast<const char*>(row_buf.data()), row_stride);
    }
}

std::string decode_qr_from_bmp(const std::string& filepath) {
    std::ifstream ifs(filepath, std::ios::binary);
    if (!ifs) throw std::runtime_error("Cannot open BMP file: " + filepath);

    uint8_t hdr[54];
    ifs.read(reinterpret_cast<char*>(hdr), 54);
    if (ifs.gcount() != 54 || hdr[0] != 'B' || hdr[1] != 'M') {
        throw std::runtime_error("Invalid BMP header");
    }

    uint32_t data_off = 0;
    int32_t img_w = 0;
    int32_t raw_h = 0;
    uint16_t bpp = 0;
    std::memcpy(&data_off, hdr + 10, 4);
    std::memcpy(&img_w, hdr + 18, 4);
    std::memcpy(&raw_h, hdr + 22, 4);
    std::memcpy(&bpp, hdr + 28, 2);

    if (img_w <= 0 || raw_h == 0 || (bpp != 24 && bpp != 32)) {
        throw std::runtime_error("Unsupported BMP dimensions or color depth");
    }

    bool top_down = (raw_h < 0);
    int img_h = top_down ? -raw_h : raw_h;
    int bytes_per_px = bpp / 8;
    int row_stride = ((img_w * bytes_per_px + 3) / 4) * 4;

    ifs.seekg(data_off, std::ios::beg);
    std::vector<uint8_t> bin(static_cast<size_t>(img_w) * img_h, 0);
    std::vector<uint8_t> row_buf(static_cast<size_t>(row_stride));
    for (int y = 0; y < img_h; ++y) {
        ifs.read(reinterpret_cast<char*>(row_buf.data()), row_stride);
        if (ifs.gcount() != row_stride) throw std::runtime_error("Truncated BMP pixel data");
        int dst_y = top_down ? y : (img_h - 1 - y);
        for (int x = 0; x < img_w; ++x) {
            uint8_t b = row_buf[static_cast<size_t>(x) * bytes_per_px + 0];
            uint8_t g = row_buf[static_cast<size_t>(x) * bytes_per_px + 1];
            uint8_t r = row_buf[static_cast<size_t>(x) * bytes_per_px + 2];
            int lum = (static_cast<int>(r) + static_cast<int>(g) + static_cast<int>(b)) / 3;
            bin[static_cast<size_t>(dst_y) * img_w + x] = (lum < 128) ? 1 : 0;
        }
    }

    int min_x = img_w, min_y = img_h, max_x = -1, max_y = -1;
    for (int y = 0; y < img_h; ++y) {
        for (int x = 0; x < img_w; ++x) {
            if (bin[static_cast<size_t>(y) * img_w + x]) {
                min_x = std::min(min_x, x);
                min_y = std::min(min_y, y);
                max_x = std::max(max_x, x);
                max_y = std::max(max_y, y);
            }
        }
    }
    if (max_x <= min_x || max_y <= min_y) {
        throw std::runtime_error("No dark QR modules found in BMP");
    }

    int run = 0;
    while (min_x + run <= max_x && bin[static_cast<size_t>(min_y) * img_w + (min_x + run)]) {
        ++run;
    }
    if (run < 7 || run % 7 != 0) {
        throw std::runtime_error("Cannot align QR top-left finder pattern");
    }
    int mod_px = run / 7;
    int box_w = max_x - min_x + 1;
    int box_h = max_y - min_y + 1;
    if (box_w != box_h || box_w % mod_px != 0) {
        throw std::runtime_error("QR bounding box is not square/aligned");
    }

    int n = box_w / mod_px;
    int version = version_from_size(n);
    if (version < 1) throw std::runtime_error("Unsupported QR matrix size");
    const QrVersionSpec* spec_ptr = spec_for_version(version);
    if (!spec_ptr) throw std::runtime_error("Unsupported QR version");
    const QrVersionSpec& spec = *spec_ptr;

    QrMatrix qr;
    qr.size = n;
    qr.modules.assign(static_cast<size_t>(n) * n, 0);
    for (int r = 0; r < n; ++r) {
        int sy = min_y + r * mod_px + mod_px / 2;
        for (int c = 0; c < n; ++c) {
            int sx = min_x + c * mod_px + mod_px / 2;
            qr.set(r, c, bin[static_cast<size_t>(sy) * img_w + sx] != 0);
        }
    }

    QrMatrix dummy;
    dummy.size = n;
    dummy.modules.assign(static_cast<size_t>(n) * n, 0);
    std::vector<uint8_t> is_func(static_cast<size_t>(n) * n, 0);
    setup_function_patterns(dummy, is_func, version);

    std::vector<uint8_t> codewords;
    uint8_t cur_byte = 0;
    int bit_cnt = 0;
    for (int right = n - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < n; ++vert) {
            for (int j = 0; j < 2; ++j) {
                int c = right - j;
                bool upward = (((right + 1) & 2) == 0);
                int r = upward ? (n - 1 - vert) : vert;
                if (is_func[static_cast<size_t>(r) * n + c]) continue;
                bool bit = qr.get(r, c) ^ (((r + c) % 2) == 0);
                cur_byte = static_cast<uint8_t>((cur_byte << 1) | (bit ? 1 : 0));
                if (++bit_cnt == 8) {
                    codewords.push_back(cur_byte);
                    cur_byte = 0;
                    bit_cnt = 0;
                }
            }
        }
    }

    std::vector<std::vector<uint8_t>> data_blocks(
        static_cast<size_t>(spec.num_blocks_g1 + spec.num_blocks_g2));
    for (int b = 0; b < spec.num_blocks_g1; ++b) {
        data_blocks[b].resize(spec.data_cw_g1);
    }
    for (int b = 0; b < spec.num_blocks_g2; ++b) {
        data_blocks[spec.num_blocks_g1 + b].resize(spec.data_cw_g2);
    }

    size_t cw_idx = 0;
    int max_d = std::max(spec.data_cw_g1, spec.data_cw_g2);
    for (int i = 0; i < max_d; ++i) {
        for (auto& blk : data_blocks) {
            if (i < static_cast<int>(blk.size()) && cw_idx < codewords.size()) {
                blk[i] = codewords[cw_idx++];
            }
        }
    }

    std::vector<uint8_t> data_cw;
    for (const auto& blk : data_blocks) {
        data_cw.insert(data_cw.end(), blk.begin(), blk.end());
    }

    auto read_bits = [&](size_t& bp, int k) -> uint32_t {
        uint32_t v = 0;
        for (int i = 0; i < k; ++i) {
            size_t bi = bp >> 3;
            int sh = 7 - static_cast<int>(bp & 7);
            uint32_t bit = (bi < data_cw.size()) ? ((data_cw[bi] >> sh) & 1U) : 0U;
            v = (v << 1) | bit;
            ++bp;
        }
        return v;
    };

    size_t bp = 0;
    uint32_t mode = read_bits(bp, 4);
    std::string out;
    if (mode == 0x4) {
        int len_bits = (version <= 9) ? 8 : 16;
        uint32_t len = read_bits(bp, len_bits);
        out.reserve(len);
        for (uint32_t i = 0; i < len; ++i) {
            out.push_back(static_cast<char>(read_bits(bp, 8)));
        }
    } else if (mode == 0x2) {
        int len_bits = (version <= 9) ? 9 : ((version <= 26) ? 11 : 13);
        uint32_t len = read_bits(bp, len_bits);
        out.reserve(len);
        uint32_t pairs = len / 2;
        for (uint32_t i = 0; i < pairs; ++i) {
            uint32_t v = read_bits(bp, 11);
            out.push_back(alnum_char(static_cast<int>(v / 45)));
            out.push_back(alnum_char(static_cast<int>(v % 45)));
        }
        if (len % 2 == 1) {
            uint32_t v = read_bits(bp, 6);
            out.push_back(alnum_char(static_cast<int>(v)));
        }
    } else {
        throw std::runtime_error("Decoded QR mode is not Byte or Alphanumeric");
    }
    return out;
}

}
