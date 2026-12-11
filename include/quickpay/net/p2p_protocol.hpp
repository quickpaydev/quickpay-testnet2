#pragma once

#include "quickpay/net/tcp_socket.hpp"

#include <cstdint>
#include <string>

namespace quickpay {

struct P2PMessage {
    static constexpr const char* MAGIC = "QKP2";
    static constexpr size_t HEADER_SIZE = 20;
    static constexpr size_t DEFAULT_MAX_PAYLOAD = 256 * 1024;

    std::string command;
    std::string payload;

    std::string encode() const;
    static P2PMessage decode(const std::string& frame, size_t max_payload = DEFAULT_MAX_PAYLOAD);

    static bool send_message(TcpStream& stream, const P2PMessage& msg);
    static bool recv_message(TcpStream& stream, P2PMessage& out, size_t max_payload = DEFAULT_MAX_PAYLOAD);
};

}
