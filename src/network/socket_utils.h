#pragma once

#include <cstdint>
#include <string_view>

namespace ppaveq {

int ConnectTcp(std::string_view host, std::uint16_t port);
int ConnectTcpRetry(std::string_view host, std::uint16_t port, std::uint32_t attempts = 200);
int ListenAndAcceptTcp(std::uint16_t port);

}
