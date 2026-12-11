#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace quickpay {

struct QrMatrix {
    int size = 0;
    std::vector<uint8_t> modules;
    bool get(int r, int c) const { return modules[static_cast<size_t>(r) * size + c] != 0; }
    void set(int r, int c, bool dark) { modules[static_cast<size_t>(r) * size + c] = dark ? 1 : 0; }
};

QrMatrix encode_qr_byte_mode(const std::string& payload);
std::string render_qr_ascii(const QrMatrix& qr);
void save_qr_bmp(const QrMatrix& qr, const std::string& filepath, int module_px = 6, int quiet_modules = 4);
std::string decode_qr_from_bmp(const std::string& filepath);

}
