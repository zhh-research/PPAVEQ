#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace ppaveq {

struct Step11ClientInput {
    std::array<std::uint8_t, 16> kappa{};
    std::array<std::uint8_t, 16> candidate_tag{};
    std::array<std::uint8_t, 8> candidate_eta{};
};

struct Step11ServerInput {
    std::array<std::uint8_t, 16> aes_key{};
    std::uint64_t beta = 0;
};

struct Step11Result {
    std::uint64_t alpha = 0;
    std::uint64_t communication_bytes = 0;
    std::uint64_t base_ot_communication_bytes = 0;
    double base_ot_ms = 0;
};

Step11Result RunStep11Client(const Step11ClientInput &input, std::string_view address, std::uint16_t port);
Step11Result RunStep11Server(const Step11ServerInput &input, std::uint16_t port);

}
