#include "common/bytes.h"

#include <openssl/sha.h>

#include <stdexcept>

namespace ppaveq {
namespace {

void StoreU32BE(std::uint32_t value, std::span<std::uint8_t, 4> output)
{
    for (std::size_t i = 0; i < output.size(); ++i) {
        output[i] = static_cast<std::uint8_t>(value >> ((3U - i) * 8U));
    }
}

}

EventKey EncodeEventKey(std::uint32_t event_type, std::uint64_t timestamp, std::uint32_t user_id)
{
    EventKey output{};
    StoreU32BE(event_type, std::span<std::uint8_t, 4>(output.data(), 4));
    StoreU64BE(timestamp, std::span<std::uint8_t, 8>(output.data() + 4, 8));
    StoreU32BE(user_id, std::span<std::uint8_t, 4>(output.data() + 12, 4));
    return output;
}

Kappa DeriveKappa(std::span<const std::uint8_t> domain, const EventKey &event_key)
{
    SHA256_CTX context;
    if (SHA256_Init(&context) != 1
        || SHA256_Update(&context, domain.data(), domain.size()) != 1
        || SHA256_Update(&context, event_key.data(), event_key.size()) != 1) {
        throw std::runtime_error("SHA-256 context initialization failed");
    }
    std::array<std::uint8_t, SHA256_DIGEST_LENGTH> digest{};
    if (SHA256_Final(digest.data(), &context) != 1) {
        throw std::runtime_error("SHA-256 finalization failed");
    }
    Kappa output{};
    std::copy_n(digest.begin(), output.size(), output.begin());
    return output;
}

std::uint64_t LoadU64BE(std::span<const std::uint8_t, 8> input)
{
    std::uint64_t value = 0;
    for (const auto byte : input) {
        value = (value << 8U) | byte;
    }
    return value;
}

void StoreU64BE(std::uint64_t value, std::span<std::uint8_t, 8> output)
{
    for (std::size_t i = 0; i < output.size(); ++i) {
        output[i] = static_cast<std::uint8_t>(value >> ((7U - i) * 8U));
    }
}

}
