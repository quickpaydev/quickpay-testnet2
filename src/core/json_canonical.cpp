#include "quickpay/core/json_canonical.hpp"

#include <cctype>
#include <cstdio>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace quickpay {

JsonValue::JsonValue(uint64_t i) {
    if (i > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        throw std::overflow_error("uint64_t exceeds int64_t JSON integer range");
    }
    data_ = static_cast<int64_t>(i);
}

JsonValue::Type JsonValue::type() const {
    return static_cast<Type>(data_.index());
}

bool JsonValue::as_bool() const {
    if (!is_bool()) throw std::runtime_error("JsonValue is not bool");
    return std::get<bool>(data_);
}

int64_t JsonValue::as_int() const {
    if (!is_int()) throw std::runtime_error("JsonValue is not int");
    return std::get<int64_t>(data_);
}

const std::string& JsonValue::as_string() const {
    if (!is_string()) throw std::runtime_error("JsonValue is not string");
    return std::get<std::string>(data_);
}

const JsonArray& JsonValue::as_array() const {
    if (!is_array()) throw std::runtime_error("JsonValue is not array");
    return std::get<JsonArray>(data_);
}

const JsonObject& JsonValue::as_object() const {
    if (!is_object()) throw std::runtime_error("JsonValue is not object");
    return std::get<JsonObject>(data_);
}

namespace {

void write_escaped_string(std::ostringstream& oss, const std::string& s) {
    oss << '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    oss << buf;
                } else {
                    oss << static_cast<char>(c);
                }
                break;
        }
    }
    oss << '"';
}

void dump_value(std::ostringstream& oss, const JsonValue& v) {
    switch (v.type()) {
        case JsonValue::Type::Null:
            oss << "null";
            break;
        case JsonValue::Type::Bool:
            oss << (v.as_bool() ? "true" : "false");
            break;
        case JsonValue::Type::Int:
            oss << v.as_int();
            break;
        case JsonValue::Type::String:
            write_escaped_string(oss, v.as_string());
            break;
        case JsonValue::Type::Array: {
            oss << '[';
            const auto& arr = v.as_array();
            for (size_t i = 0; i < arr.size(); ++i) {
                if (i > 0) oss << ',';
                dump_value(oss, arr[i]);
            }
            oss << ']';
            break;
        }
        case JsonValue::Type::Object: {
            oss << '{';
            const auto& obj = v.as_object();
            bool first = true;
            for (const auto& kv : obj) {
                if (!first) oss << ',';
                first = false;
                write_escaped_string(oss, kv.first);
                oss << ':';
                dump_value(oss, kv.second);
            }
            oss << '}';
            break;
        }
    }
}

class Parser {
public:
    explicit Parser(const std::string& s) : s_(s) {}

    static constexpr int MAX_JSON_DEPTH = 32;

    JsonValue parse_root() {
        skip_ws();
        JsonValue val = parse_value(0);
        skip_ws();
        if (pos_ != s_.size()) {
            throw std::invalid_argument("Trailing characters after JSON root");
        }
        return val;
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\n' || s_[pos_] == '\r')) {
            ++pos_;
        }
    }

    char peek() const {
        if (pos_ >= s_.size()) throw std::invalid_argument("Unexpected end of JSON");
        return s_[pos_];
    }

    char get() {
        char c = peek();
        ++pos_;
        return c;
    }

    JsonValue parse_value(int depth) {
        if (depth >= MAX_JSON_DEPTH) {
            throw std::invalid_argument("JSON nesting exceeds maximum depth (32)");
        }
        skip_ws();
        char c = peek();
        if (c == '{') return parse_object(depth + 1);
        if (c == '[') return parse_array(depth + 1);
        if (c == '"') return JsonValue(parse_string());
        if (c == 't') { expect("true"); return JsonValue(true); }
        if (c == 'f') { expect("false"); return JsonValue(false); }
        if (c == 'n') { expect("null"); return JsonValue(nullptr); }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parse_int();
        throw std::invalid_argument("Unexpected JSON token");
    }

    void expect(const char* lit) {
        for (size_t i = 0; lit[i] != '\0'; ++i) {
            if (get() != lit[i]) {
                throw std::invalid_argument(std::string("Expected ") + lit);
            }
        }
    }

    std::string parse_string() {
        if (get() != '"') throw std::invalid_argument("Expected '\"'");
        std::string out;
        while (true) {
            char c = get();
            if (c == '"') break;
            if (static_cast<unsigned char>(c) < 0x20) {
                throw std::invalid_argument("Unescaped control character in JSON string");
            }
            if (c == '\\') {
                char esc = get();
                switch (esc) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        unsigned int cp = parse_hex4();
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (get() != '\\' || get() != 'u') {
                                throw std::invalid_argument("Unpaired high UTF-16 surrogate in JSON string");
                            }
                            unsigned int low = parse_hex4();
                            if (low < 0xDC00 || low > 0xDFFF) {
                                throw std::invalid_argument("Invalid low UTF-16 surrogate in JSON string");
                            }
                            cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            throw std::invalid_argument("Unexpected low UTF-16 surrogate in JSON string");
                        }
                        if (cp < 0x80) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800) {
                            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else if (cp <= 0xFFFF) {
                            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        }
                        break;
                    }
                    default:
                        throw std::invalid_argument("Invalid JSON escape sequence");
                }
            } else {
                out.push_back(c);
            }
        }
        return out;
    }

    unsigned int parse_hex4() {
        unsigned int val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = get();
            val <<= 4;
            if (c >= '0' && c <= '9') val |= (c - '0');
            else if (c >= 'a' && c <= 'f') val |= (c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= (c - 'A' + 10);
            else throw std::invalid_argument("Invalid \\uXXXX hex digit");
        }
        return val;
    }

    JsonValue parse_int() {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            throw std::invalid_argument("Invalid JSON integer");
        }
        if (s_[pos_] == '0' && pos_ + 1 < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_ + 1]))) {
            throw std::invalid_argument("Leading zero in JSON integer");
        }
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            throw std::invalid_argument("Floating-point numbers are forbidden in canonical QuickPay JSON");
        }
        try {
            long long val = std::stoll(s_.substr(start, pos_ - start));
            return JsonValue(static_cast<int64_t>(val));
        } catch (...) {
            throw std::invalid_argument("JSON integer out of range");
        }
    }

    JsonValue parse_array(int depth) {
        get();
        JsonArray arr;
        skip_ws();
        if (peek() == ']') {
            get();
            return JsonValue(std::move(arr));
        }
        while (true) {
            arr.push_back(parse_value(depth));
            skip_ws();
            char c = get();
            if (c == ']') break;
            if (c != ',') throw std::invalid_argument("Expected ',' or ']' in JSON array");
        }
        return JsonValue(std::move(arr));
    }

    JsonValue parse_object(int depth) {
        get();
        JsonObject obj;
        skip_ws();
        if (peek() == '}') {
            get();
            return JsonValue(std::move(obj));
        }
        while (true) {
            skip_ws();
            std::string key = parse_string();
            skip_ws();
            if (get() != ':') throw std::invalid_argument("Expected ':' after JSON key");
            JsonValue val = parse_value(depth);
            if (!obj.emplace(std::move(key), std::move(val)).second) {
                throw std::invalid_argument("Duplicate key in JSON object");
            }
            skip_ws();
            char c = get();
            if (c == '}') break;
            if (c != ',') throw std::invalid_argument("Expected ',' or '}' in JSON object");
        }
        return JsonValue(std::move(obj));
    }
};

}

std::string JsonValue::dump_canonical() const {
    std::ostringstream oss;
    dump_value(oss, *this);
    return oss.str();
}

JsonValue JsonValue::parse(const std::string& input) {
    Parser parser(input);
    return parser.parse_root();
}

}
