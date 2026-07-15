#include "network/socket_utils.h"

#include <cstring>
#include <stdexcept>
#include <string>
#include <chrono>
#include <thread>

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

namespace ppaveq {

int ConnectTcp(std::string_view host, std::uint16_t port)
{
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *results = nullptr;
    const auto port_string = std::to_string(port);
    const std::string host_string(host);
    if (getaddrinfo(host_string.c_str(), port_string.c_str(), &hints, &results) != 0) {
        throw std::runtime_error("unable to resolve server address");
    }
    int fd = -1;
    for (auto *entry = results; entry != nullptr; entry = entry->ai_next) {
        fd = socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
        if (fd >= 0 && connect(fd, entry->ai_addr, entry->ai_addrlen) == 0) break;
        if (fd >= 0) close(fd);
        fd = -1;
    }
    freeaddrinfo(results);
    if (fd < 0) throw std::runtime_error("unable to connect to server");
    return fd;
}

int ConnectTcpRetry(std::string_view host, std::uint16_t port, std::uint32_t attempts)
{
    for (std::uint32_t attempt = 0; attempt < attempts; ++attempt) {
        try {
            return ConnectTcp(host, port);
        } catch (const std::runtime_error &) {
            if (attempt + 1 == attempts) throw;
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    }
    throw std::runtime_error("unable to connect after retries");
}

int ListenAndAcceptTcp(std::uint16_t port)
{
    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) throw std::runtime_error("unable to create listening socket");
    int enable = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(port);
    if (bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0
        || listen(listener, 1) != 0) {
        close(listener);
        throw std::runtime_error("unable to listen on requested TCP port");
    }
    const int peer = accept(listener, nullptr, nullptr);
    close(listener);
    if (peer < 0) throw std::runtime_error("unable to accept client connection");
    return peer;
}

}
