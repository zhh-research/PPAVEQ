#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace ppaveq {

class CountingChannel {
public:
    explicit CountingChannel(int fd) noexcept : fd_(fd) {}
    CountingChannel(const CountingChannel &) = delete;
    CountingChannel &operator=(const CountingChannel &) = delete;
    CountingChannel(CountingChannel &&other) noexcept;
    CountingChannel &operator=(CountingChannel &&other) noexcept;
    ~CountingChannel();

    void Send(std::uint32_t type, std::span<const std::uint8_t> payload);
    std::uint32_t Receive(std::span<std::uint8_t> payload);
    std::pair<std::uint32_t, std::vector<std::uint8_t>> ReceiveFrame(std::size_t max_payload_bytes);
    std::uint64_t SentBytes() const noexcept { return sent_bytes_; }
    std::uint64_t ReceivedBytes() const noexcept { return received_bytes_; }
    void ResetCounters() noexcept { sent_bytes_ = 0; received_bytes_ = 0; }

private:
    int fd_ = -1;
    std::uint64_t sent_bytes_ = 0;
    std::uint64_t received_bytes_ = 0;
    void WriteAll(std::span<const std::uint8_t> bytes);
    void ReadAll(std::span<std::uint8_t> bytes);
};

}
