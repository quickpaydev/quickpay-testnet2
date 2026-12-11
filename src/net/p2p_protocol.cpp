#include "quickpay/net/p2p_protocol.hpp"

#include <cctype>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace quickpay {

namespace {

std::string pad_cmd8(const std::string& cmd) {
    if (cmd.empty() || cmd.size() > 8) {
        throw std::invalid_argument("P2P command must be 1..8 chars: " + cmd);
    }
    std::string out = cmd;
    out.resize(8, ' ');
    return out;
}

std::string trim_cmd8(const std::string& raw) {
    size_t end = raw.size();
    while (end > 0 && raw[end - 1] == ' ') {
        --end;
    }
    return raw.substr(0, end);
}

size_t parse_len8(const std::string& s) {
    if (s.size() != 8) throw std::invalid_argument("Invalid 8-digit length");
    size_t v = 0;
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            throw std::invalid_argument("Non-digit in P2P length field");
        }
        v = v * 10 + static_cast<size_t>(c - '0');
    }
    return v;
}

}

std::string P2PMessage::encode() const {
    if (payload.size() > 99999999ULL) {
        throw std::invalid_argument("P2P payload too large");
    }
    std::ostringstream oss;
    oss << MAGIC << pad_cmd8(command)
        << std::setw(8) << std::setfill('0') << payload.size()
        << payload;
    return oss.str();
}

P2PMessage P2PMessage::decode(const std::string& frame, size_t max_payload) {
    if (frame.size() < HEADER_SIZE) {
        throw std::invalid_argument("P2P frame shorter than 20-byte header");
    }
    if (frame.compare(0, 4, MAGIC) != 0) {
        throw std::invalid_argument("Invalid P2P magic bytes");
    }
    std::string cmd = trim_cmd8(frame.substr(4, 8));
    size_t len = parse_len8(frame.substr(12, 8));
    if (len > max_payload) {
        throw std::invalid_argument("P2P payload exceeds max_payload limit");
    }
    if (frame.size() != HEADER_SIZE + len) {
        throw std::invalid_argument("P2P frame length mismatch / trailing bytes");
    }
    return P2PMessage{cmd, frame.substr(HEADER_SIZE, len)};
}

bool P2PMessage::send_message(TcpStream& stream, const P2PMessage& msg) {
    return stream.send_all(msg.encode());
}

bool P2PMessage::recv_message(TcpStream& stream, P2PMessage& out, size_t max_payload) {
    std::string hdr;
    if (!stream.recv_exact(HEADER_SIZE, hdr)) {
        return false;
    }
    if (hdr.compare(0, 4, MAGIC) != 0) {
        return false;
    }
    std::string cmd = trim_cmd8(hdr.substr(4, 8));
    size_t len = 0;
    try {
        len = parse_len8(hdr.substr(12, 8));
    } catch (...) {
        return false;
    }
    if (len > max_payload) {
        return false;
    }
    std::string body;
    if (len > 0 && !stream.recv_exact(len, body)) {
        return false;
    }
    out.command = std::move(cmd);
    out.payload = std::move(body);
    return true;
}

}
