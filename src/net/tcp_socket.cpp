#include "quickpay/net/tcp_socket.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
#define closesocket ::close
#endif

#include <atomic>
#include <cstring>
#include <stdexcept>
#include <utility>

namespace quickpay {

namespace {

#ifdef _WIN32
struct WsaProcessLifetime {
    WsaProcessLifetime() {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            throw std::runtime_error("WSAStartup failed");
        }
    }
    ~WsaProcessLifetime() {
        WSACleanup();
    }
};
#endif

void ensure_wsa_initialized() {
#ifdef _WIN32
    static WsaProcessLifetime instance;
    (void)instance;
#endif
}

bool is_public_ipv4_addr(const struct in_addr& addr) {
    uint32_t ip = ntohl(addr.s_addr);
    uint8_t b0 = static_cast<uint8_t>((ip >> 24) & 0xFF);
    uint8_t b1 = static_cast<uint8_t>((ip >> 16) & 0xFF);
    if (b0 == 0) return false;                          // 0.0.0.0/8
    if (b0 == 10) return false;                         // 10.0.0.0/8 (RFC1918)
    if (b0 == 127) return false;                        // 127.0.0.0/8 (loopback)
    if (b0 == 169 && b1 == 254) return false;           // 169.254.0.0/16 (link-local)
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;// 172.16.0.0/12 (RFC1918)
    if (b0 == 192 && b1 == 168) return false;           // 192.168.0.0/16 (RFC1918)
    if (b0 == 100 && b1 >= 64 && b1 <= 127) return false;// 100.64.0.0/10 (CGNAT)
    if (b0 >= 224) return false;                        // multicast / reserved
    return true;
}

bool is_public_sockaddr(const struct sockaddr* sa) {
    if (!sa) return false;
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(sa);
        return is_public_ipv4_addr(sin->sin_addr);
    }
    if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        const uint8_t* b = sin6->sin6_addr.s6_addr;
        bool all_zero = true;
        for (int i = 0; i < 15; ++i) {
            if (b[i] != 0) { all_zero = false; break; }
        }
        if (all_zero && (b[15] == 0 || b[15] == 1)) return false; // :: or ::1
        if ((b[0] & 0xFE) == 0xFC) return false;                  // fc00::/7 ULA
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return false;  // fe80::/10 link-local
        if (b[0] == 0xFF) return false;                           // ff00::/8 multicast
        // ::ffff:0:0/96 IPv4-mapped IPv6
        bool is_v4_mapped = true;
        for (int i = 0; i < 10; ++i) if (b[i] != 0) { is_v4_mapped = false; break; }
        if (is_v4_mapped && b[10] == 0xFF && b[11] == 0xFF) {
            struct in_addr v4{};
            std::memcpy(&v4, b + 12, 4);
            return is_public_ipv4_addr(v4);
        }
        return true;
    }
    return false;
}

}

WsaGuard::WsaGuard() {
    ensure_wsa_initialized();
}

WsaGuard::~WsaGuard() = default;

TcpStream::~TcpStream() {
    close();
}

TcpStream::TcpStream(TcpStream&& other) noexcept
    : sock_(other.sock_), abort_handle_(std::move(other.abort_handle_)) {
    other.sock_ = INVALID_HANDLE_VAL;
}

TcpStream& TcpStream::operator=(TcpStream&& other) noexcept {
    if (this != &other) {
        close();
        sock_ = other.sock_;
        abort_handle_ = std::move(other.abort_handle_);
        other.sock_ = INVALID_HANDLE_VAL;
    }
    return *this;
}

std::shared_ptr<std::atomic<uintptr_t>> TcpStream::share_abort_handle() {
    if (!abort_handle_) {
        abort_handle_ = std::make_shared<std::atomic<uintptr_t>>(sock_);
    }
    return abort_handle_;
}

void TcpStream::abort_shared_handle(const std::shared_ptr<std::atomic<uintptr_t>>& handle) {
    if (!handle) return;
#ifdef _WIN32
    uintptr_t h = handle->exchange(INVALID_HANDLE_VAL);
    if (h != INVALID_HANDLE_VAL) {
        ::shutdown(static_cast<SOCKET>(h), SD_BOTH);
        closesocket(static_cast<SOCKET>(h));
    }
#else
    // Keep the descriptor owned by TcpStream until close() runs on the worker so another
    // thread cannot reuse the fd number while recv()/send() is tearing down; shutdown()
    // immediately unblocks blocking socket calls on POSIX.
    uintptr_t h = handle->load();
    if (h != INVALID_HANDLE_VAL) {
        ::shutdown(static_cast<SOCKET>(h), SHUT_RDWR);
    }
#endif
}

void TcpStream::close_handle(uintptr_t handle) {
    if (handle != INVALID_HANDLE_VAL) {
#ifdef _WIN32
        ::shutdown(static_cast<SOCKET>(handle), SD_BOTH);
        closesocket(static_cast<SOCKET>(handle));
#else
        ::shutdown(static_cast<SOCKET>(handle), SHUT_RDWR);
#endif
    }
}

void TcpStream::close() {
    uintptr_t h = sock_;
    sock_ = INVALID_HANDLE_VAL;
    if (abort_handle_) {
        h = abort_handle_->exchange(INVALID_HANDLE_VAL);
        abort_handle_.reset();
    }
    if (h != INVALID_HANDLE_VAL) {
#ifdef _WIN32
        ::shutdown(static_cast<SOCKET>(h), SD_BOTH);
#else
        ::shutdown(static_cast<SOCKET>(h), SHUT_RDWR);
#endif
        closesocket(static_cast<SOCKET>(h));
    }
}

void TcpStream::set_timeout_ms(int ms) {
    if (!is_open()) return;
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(ms);
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
    int nodelay = 1;
    setsockopt(static_cast<SOCKET>(sock_), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
}

bool TcpStream::send_all(const std::string& data) {
    if (!is_open()) return false;
    size_t sent = 0;
    while (sent < data.size()) {
        int n = static_cast<int>(send(static_cast<SOCKET>(sock_), data.data() + sent,
                                      static_cast<int>(data.size() - sent), 0));
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool TcpStream::recv_exact(size_t n, std::string& out) {
    out.clear();
    if (!is_open()) return false;
    out.resize(n);
    size_t got = 0;
    while (got < n) {
        int r = static_cast<int>(recv(static_cast<SOCKET>(sock_), &out[got], static_cast<int>(n - got), 0));
        if (r <= 0) {
            out.clear();
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

bool TcpStream::recv_some(size_t max_bytes, std::string& out) {
    out.clear();
    if (!is_open()) return false;
    out.resize(max_bytes);
    int r = static_cast<int>(recv(static_cast<SOCKET>(sock_), &out[0], static_cast<int>(max_bytes), 0));
    if (r <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(r));
    return true;
}

TcpStream TcpStream::connect(const std::string& host, uint16_t port, int timeout_ms, bool require_public_ip) {
    WsaGuard wsa;
    (void)wsa;
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        throw std::runtime_error("DNS/address resolution failed for " + host + ":" + port_str);
    }

    bool saw_candidate = false;
    bool rejected_non_public = false;
    for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        saw_candidate = true;
        if (require_public_ip && !is_public_sockaddr(rp->ai_addr)) {
            rejected_non_public = true;
            continue;
        }
        SOCKET s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == INVALID_SOCKET) {
            continue;
        }
        TcpStream stream(static_cast<uintptr_t>(s));
        stream.set_timeout_ms(timeout_ms);
        if (::connect(s, rp->ai_addr, static_cast<int>(rp->ai_addrlen)) == 0) {
            freeaddrinfo(res);
            return stream;
        }
    }
    freeaddrinfo(res);
    if (saw_candidate && rejected_non_public) {
        throw std::runtime_error("Refusing outbound peer connection to non-public/loopback resolved IP for " + host);
    }
    throw std::runtime_error("TCP connect failed to " + host + ":" + port_str);
}

std::string TcpStream::remote_ip() const {
    if (!is_open()) return "";
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (getpeername(static_cast<SOCKET>(sock_), reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
        return "";
    }
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(&ss);
        if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    } else if (ss.ss_family == AF_INET6) {
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (inet_ntop(AF_INET6, &sa6->sin6_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    }
    return "";
}

TcpListener::~TcpListener() {
    close();
}

void TcpListener::bind_and_listen(const std::string& host, uint16_t port, int backlog) {
    WsaGuard wsa;
    (void)wsa;
    close();

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        throw std::runtime_error("Failed to create listener socket");
    }

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (host.empty() || host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
            closesocket(s);
            throw std::invalid_argument("Invalid listen IPv4 address: " + host);
        }
    }

    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        throw std::runtime_error("TCP bind failed on port " + std::to_string(port));
    }

    if (listen(s, backlog) != 0) {
        closesocket(s);
        throw std::runtime_error("TCP listen failed");
    }

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
        port_ = ntohs(bound.sin_port);
    } else {
        port_ = port;
    }
    sock_ = static_cast<uintptr_t>(s);
}

void TcpListener::close() {
    if (sock_ != INVALID_HANDLE_VAL) {
        closesocket(static_cast<SOCKET>(sock_));
        sock_ = INVALID_HANDLE_VAL;
    }
}

TcpStream TcpListener::accept_one(int poll_timeout_ms) {
    if (!is_open()) return TcpStream();

    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(static_cast<SOCKET>(sock_), &readfds);

    timeval tv{};
    tv.tv_sec = poll_timeout_ms / 1000;
    tv.tv_usec = (poll_timeout_ms % 1000) * 1000;

    int sel = select(static_cast<int>(sock_) + 1, &readfds, nullptr, nullptr, &tv);
    if (sel <= 0) return TcpStream();

    SOCKET client = accept(static_cast<SOCKET>(sock_), nullptr, nullptr);
    if (client == INVALID_SOCKET) return TcpStream();
    return TcpStream(static_cast<uintptr_t>(client));
}

}
