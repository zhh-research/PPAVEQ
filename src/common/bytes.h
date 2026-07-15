#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace ppaveq {

using EventKey = std::array<std::uint8_t, 16>;
using Kappa = std::array<std::uint8_t, 16>;

EventKey EncodeEventKey(std::uint32_t event_type, std::uint64_t timestamp, std::uint32_t user_id);
Kappa DeriveKappa(std::span<const std::uint8_t> domain, const EventKey &event_key);
std::uint64_t LoadU64BE(std::span<const std::uint8_t, 8> input);
void StoreU64BE(std::uint64_t value, std::span<std::uint8_t, 8> output);

}
