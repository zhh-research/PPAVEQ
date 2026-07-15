#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "apsi/oprf/oprf_receiver.h"
#include "apsi/oprf/oprf_sender.h"

namespace ppaveq {

using OprfOutput = std::array<std::uint8_t, 32>;

class ApsiOprfServer {
public:
    ApsiOprfServer();
    std::vector<std::uint8_t> EvaluateQueries(std::span<const std::uint8_t> query) const;
    OprfOutput EvaluateLocal(const std::array<std::uint8_t, 16> &item) const;

private:
    apsi::oprf::OPRFKey key_;
};

class ApsiOprfClient {
public:
    explicit ApsiOprfClient(std::span<const std::array<std::uint8_t, 16>> items);
    std::vector<std::uint8_t> Query() const;
    std::vector<OprfOutput> ProcessResponse(std::span<const std::uint8_t> response) const;

private:
    std::unique_ptr<apsi::oprf::OPRFReceiver> receiver_;
    std::size_t item_count_ = 0;
};

}
