#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

namespace quickpay {

class WsaGuard {
public:
    WsaGuard();
    ~WsaGuard();
    WsaGuard(const WsaGuard&) = delete;
    WsaGuard& operator=(const WsaGuard&) = delete;
};

class TcpStream {
public:
    TcpStream() = default;
    explicit TcpStream(uintptr_t handle) : sock_(handle) {}
    ~TcpStream();

    TcpStream(const TcpStream&) = delete;
    TcpStream& operator=(const TcpStream&) = delete;
    TcpStream(TcpStream&& other) noexcept;
    TcpStream& operator=(TcpStream&& other) noexcept;

    bool is_open() const { return sock_ != INVALID_HANDLE_VAL; }
    uintptr_t native_handle() const { return sock_; }
    std::shared_ptr<std::atomic<uintptr_t>> share_abort_handle();
    static void abort_shared_handle(const std::shared_ptr<std::atomic<uintptr_t>>& handle);
    static void close_handle(uintptr_t handle);
    void close();

    std::string remote_ip() const;

    void set_timeout_ms(int ms);

    bool send_all(const std::string& data);
    bool recv_exact(size_t n, std::string& out);
    bool recv_some(size_t max_bytes, std::string& out);

    static TcpStream connect(const std::string& host,
                             uint16_t port,
                             int timeout_ms = 5000,
                             bool require_public_ip = false);

private:
    static constexpr uintptr_t INVALID_HANDLE_VAL = static_cast<uintptr_t>(-1);
    uintptr_t sock_ = INVALID_HANDLE_VAL;
    std::shared_ptr<std::atomic<uintptr_t>> abort_handle_;
};

class TcpListener {
public:
    TcpListener() = default;
    ~TcpListener();

    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;

    void bind_and_listen(const std::string& host, uint16_t port, int backlog = 32);
    void close();
    bool is_open() const { return sock_ != INVALID_HANDLE_VAL; }
    uint16_t bound_port() const { return port_; }

    TcpStream accept_one(int poll_timeout_ms = 200);

private:
    static constexpr uintptr_t INVALID_HANDLE_VAL = static_cast<uintptr_t>(-1);
    uintptr_t sock_ = INVALID_HANDLE_VAL;
    uint16_t port_ = 0;
};

}
