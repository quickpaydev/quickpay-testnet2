#include "quickpay/core/decimal.hpp"

#include <cctype>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace quickpay {

namespace {

bool checked_add_i64(int64_t a, int64_t b, int64_t& out) {
    if ((b > 0 && a > std::numeric_limits<int64_t>::max() - b) ||
        (b < 0 && a < std::numeric_limits<int64_t>::min() - b)) {
        return false;
    }
    out = a + b;
    return true;
}

bool checked_sub_i64(int64_t a, int64_t b, int64_t& out) {
    if ((b < 0 && a > std::numeric_limits<int64_t>::max() + b) ||
        (b > 0 && a < std::numeric_limits<int64_t>::min() + b)) {
        return false;
    }
    out = a - b;
    return true;
}

}

bool Decimal::is_strict_fixed8(const std::string& text) {
    if (text.empty()) {
        return false;
    }
    size_t pos = 0;
    if (text[0] == '-') {
        pos = 1;
        if (text.size() <= 1) return false;
    }
    size_t dot = text.find('.', pos);
    if (dot == std::string::npos || dot == pos) {
        return false;
    }
    for (size_t i = pos; i < dot; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(text[i]))) {
            return false;
        }
    }
    if (text.size() - dot - 1 != DECIMALS) {
        return false;
    }
    for (size_t i = dot + 1; i < text.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(text[i]))) {
            return false;
        }
    }
    return true;
}

Decimal Decimal::parse(const std::string& text) {
    if (text.empty()) {
        throw std::invalid_argument("Empty decimal string");
    }

    size_t pos = 0;
    bool negative = false;
    if (text[pos] == '-') {
        negative = true;
        ++pos;
    } else if (text[pos] == '+') {
        ++pos;
    }
    if (pos >= text.size()) {
        throw std::invalid_argument("Invalid decimal string: " + text);
    }

    size_t dot = text.find('.', pos);
    std::string int_part = (dot == std::string::npos) ? text.substr(pos) : text.substr(pos, dot - pos);
    std::string frac_part = (dot == std::string::npos) ? "" : text.substr(dot + 1);

    if (int_part.empty() && frac_part.empty()) {
        throw std::invalid_argument("Invalid decimal string: " + text);
    }
    if (dot != std::string::npos && frac_part.find('.') != std::string::npos) {
        throw std::invalid_argument("Multiple decimal points in: " + text);
    }

    for (char c : int_part) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            throw std::invalid_argument("Invalid digit in integer part: " + text);
        }
    }
    for (char c : frac_part) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            throw std::invalid_argument("Invalid digit in fractional part: " + text);
        }
    }

    int64_t whole = 0;
    for (char c : int_part) {
        int d = c - '0';
        if (whole > (std::numeric_limits<int64_t>::max() - d) / 10) {
            throw std::overflow_error("Decimal integer part overflow");
        }
        whole = whole * 10 + d;
    }

    if (whole > std::numeric_limits<int64_t>::max() / SCALE) {
        throw std::overflow_error("Decimal scale overflow");
    }
    int64_t total_units = whole * SCALE;

    int64_t frac_units = 0;
    int64_t weight = SCALE / 10;
    for (size_t i = 0; i < frac_part.size() && i < static_cast<size_t>(DECIMALS); ++i) {
        frac_units += (frac_part[i] - '0') * weight;
        weight /= 10;
    }

    if (frac_part.size() > static_cast<size_t>(DECIMALS) && frac_part[DECIMALS] >= '5') {
        if (!checked_add_i64(frac_units, 1, frac_units)) {
            throw std::overflow_error("Decimal rounding overflow");
        }
    }

    if (!checked_add_i64(total_units, frac_units, total_units)) {
        throw std::overflow_error("Decimal total overflow");
    }

    if (negative && total_units != 0) {
        total_units = -total_units;
    }
    return Decimal(total_units);
}

std::string Decimal::to_string() const {
    bool neg = units_ < 0;
    uint64_t abs_units = neg ? static_cast<uint64_t>(-(units_ + 1)) + 1ULL
                             : static_cast<uint64_t>(units_);
    uint64_t whole = abs_units / static_cast<uint64_t>(SCALE);
    uint64_t frac = abs_units % static_cast<uint64_t>(SCALE);

    std::ostringstream oss;
    if (neg) {
        oss << '-';
    }
    oss << whole << '.' << std::setw(DECIMALS) << std::setfill('0') << frac;
    return oss.str();
}

Decimal Decimal::operator+(const Decimal& other) const {
    int64_t out = 0;
    if (!checked_add_i64(units_, other.units_, out)) {
        throw std::overflow_error("Decimal addition overflow");
    }
    return Decimal(out);
}

Decimal Decimal::operator-(const Decimal& other) const {
    int64_t out = 0;
    if (!checked_sub_i64(units_, other.units_, out)) {
        throw std::overflow_error("Decimal subtraction overflow");
    }
    return Decimal(out);
}

Decimal& Decimal::operator+=(const Decimal& other) {
    *this = *this + other;
    return *this;
}

Decimal& Decimal::operator-=(const Decimal& other) {
    *this = *this - other;
    return *this;
}

}
