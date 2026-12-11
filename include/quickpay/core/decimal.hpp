#pragma once

#include <cstdint>
#include <string>

namespace quickpay {

class Decimal {
public:
    static constexpr int64_t SCALE = 100000000LL;
    static constexpr int DECIMALS = 8;

    Decimal() = default;
    static Decimal from_raw(int64_t raw_units) { return Decimal(raw_units); }

    static Decimal parse(const std::string& text);

    static bool is_strict_fixed8(const std::string& text);

    int64_t raw() const { return units_; }
    bool is_zero() const { return units_ == 0; }
    bool is_positive() const { return units_ > 0; }
    bool is_negative() const { return units_ < 0; }

    std::string to_string() const;

    Decimal operator+(const Decimal& other) const;
    Decimal operator-(const Decimal& other) const;
    Decimal& operator+=(const Decimal& other);
    Decimal& operator-=(const Decimal& other);

    bool operator==(const Decimal& other) const { return units_ == other.units_; }
    bool operator!=(const Decimal& other) const { return units_ != other.units_; }
    bool operator<(const Decimal& other) const { return units_ < other.units_; }
    bool operator<=(const Decimal& other) const { return units_ <= other.units_; }
    bool operator>(const Decimal& other) const { return units_ > other.units_; }
    bool operator>=(const Decimal& other) const { return units_ >= other.units_; }

private:
    explicit Decimal(int64_t units) : units_(units) {}
    int64_t units_ = 0;
};

}
