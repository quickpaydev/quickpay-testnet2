#pragma once

#include "quickpay/core/json_canonical.hpp"
#include "quickpay/net/tcp_socket.hpp"
#include "quickpay/node/node.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace quickpay {

class RpcServer {
public:
    RpcServer(QuickPayNode& node,
              std::string bind_addr = "127.0.0.1",
              uint16_t port = 0,
              std::string auth_token = "",
              bool mining_only = false);
    ~RpcServer();

    RpcServer(const RpcServer&) = delete;
    RpcServer& operator=(const RpcServer&) = delete;

    void start();
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t port() const { return bound_port_.load(); }

    JsonValue handle_request(const JsonValue& req);

private:
    QuickPayNode& node_;
    std::string bind_addr_;
    uint16_t requested_port_ = 0;
    std::string auth_token_;
    bool mining_only_ = false;

    struct Worker {
        std::atomic<bool> done{false};
        std::shared_ptr<std::atomic<uintptr_t>> abort_handle;
        std::thread thread;
    };

    TcpListener listener_;
    std::atomic<uint16_t> bound_port_{0};
    std::atomic<bool> running_{false};
    std::atomic<size_t> active_clients_{0};
    std::thread accept_thread_;
    mutable std::mutex workers_mu_;
    std::vector<std::shared_ptr<Worker>> workers_;

    void reap_finished_workers_unlocked();
    void accept_loop();
    void handle_http_client(TcpStream client);
};

class RpcClient {
public:
    static JsonValue call(const std::string& host,
                          uint16_t port,
                          const std::string& method,
                          const JsonObject& params = {},
                          const std::string& auth_token = "");
};

}
