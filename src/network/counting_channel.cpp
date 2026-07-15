#include "network/counting_channel.h"

#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <utility>

#include <sys/socket.h>
#include <unistd.h>

namespace ppaveq {
namespace {

void StoreU32(std::uint32_t value, std::span<std::uint8_t, 4> out)
{
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(value >> ((3U - i) * 8U));
}

std::uint32_t LoadU32(std::span<const std::uint8_t, 4> input)
{
    std::uint32_t value = 0;
    for (const auto byte : input) value = (value << 8U) | byte;
    return value;
}

}

CountingChannel::CountingChannel(CountingChannel &&other) noexcept
    : fd_(std::exchange(other.fd_, -1)), sent_bytes_(other.sent_bytes_), received_bytes_(other.received_bytes_)
{}

CountingChannel &CountingChannel::operator=(CountingChannel &&other) noexcept
{
    if (this != &other) {
        if (fd_ >= 0) close(fd_);
        fd_ = std::exchange(other.fd_, -1);
        sent_bytes_ = other.sent_bytes_;
        received_bytes_ = other.received_bytes_;
    }
    return *this;
}

CountingChannel::~CountingChannel()
{
    if (fd_ >= 0) close(fd_);
}

void CountingChannel::WriteAll(std::span<const std::uint8_t> bytes)
{
    while (!bytes.empty()) {
        const auto count = send(fd_, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error(std::string("socket send failed: ") + std::strerror(errno));
        bytes = bytes.subspan(static_cast<std::size_t>(count));
        sent_bytes_ += static_cast<std::uint64_t>(count);
    }
}

void CountingChannel::ReadAll(std::span<std::uint8_t> bytes)
{
    while (!bytes.empty()) {
        const auto count = recv(fd_, bytes.data(), bytes.size(), 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("socket receive failed or peer closed");
        bytes = bytes.subspan(static_cast<std::size_t>(count));
        received_bytes_ += static_cast<std::uint64_t>(count);
    }
}

void CountingChannel::Send(std::uint32_t type, std::span<const std::uint8_t> payload)
{
    if (payload.size() > UINT32_MAX) throw std::invalid_argument("frame payload exceeds uint32 length");
    std::array<std::uint8_t, 8> header{};
    StoreU32(type, std::span<std::uint8_t, 4>(header.data(), 4));
    StoreU32(static_cast<std::uint32_t>(payload.size()), std::span<std::uint8_t, 4>(header.data() + 4, 4));
    WriteAll(header);
    WriteAll(payload);
}

std::uint32_t CountingChannel::Receive(std::span<std::uint8_t> payload)
{
    std::array<std::uint8_t, 8> header{};
    ReadAll(header);
    const auto length = LoadU32(std::span<const std::uint8_t, 4>(header.data() + 4, 4));
    if (length != payload.size()) throw std::runtime_error("unexpected frame length");
    ReadAll(payload);
    return LoadU32(std::span<const std::uint8_t, 4>(header.data(), 4));
}

std::pair<std::uint32_t, std::vector<std::uint8_t>> CountingChannel::ReceiveFrame(
    std::size_t max_payload_bytes)
{
    std::array<std::uint8_t, 8> header{};
    ReadAll(header);
    const auto type = LoadU32(std::span<const std::uint8_t, 4>(header.data(), 4));
    const auto length = LoadU32(std::span<const std::uint8_t, 4>(header.data() + 4, 4));
    if (length > max_payload_bytes) throw std::runtime_error("frame exceeds configured payload limit");
    std::vector<std::uint8_t> payload(length);
    ReadAll(payload);
    return {type, std::move(payload)};
}

}
