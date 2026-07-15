#include "oprf/apsi_oprf_adapter.h"

#include <cstring>
#include <stdexcept>

namespace ppaveq {
namespace {

OprfOutput Join(const apsi::HashedItem &hash, const apsi::LabelKey &label_key)
{
    OprfOutput output{};
    const auto hash_bytes = hash.value();
    std::memcpy(output.data(), hash_bytes.data(), hash_bytes.size());
    std::memcpy(output.data() + hash_bytes.size(), label_key.data(), label_key.size());
    return output;
}

}

ApsiOprfServer::ApsiOprfServer() = default;

std::vector<std::uint8_t> ApsiOprfServer::EvaluateQueries(std::span<const std::uint8_t> query) const
{
    return apsi::oprf::OPRFSender::ProcessQueries(
        gsl::span<const unsigned char>(query.data(), query.size()), key_);
}

OprfOutput ApsiOprfServer::EvaluateLocal(const std::array<std::uint8_t, 16> &item) const
{
    const auto output = apsi::oprf::OPRFSender::GetItemHash(apsi::Item(item), key_);
    return Join(output.first, output.second);
}

ApsiOprfClient::ApsiOprfClient(std::span<const std::array<std::uint8_t, 16>> items)
    : item_count_(items.size())
{
    if (items.empty()) throw std::invalid_argument("OPRF query requires at least one item");
    std::vector<apsi::Item> input;
    input.reserve(items.size());
    for (const auto &item : items) input.emplace_back(item);
    receiver_ = std::make_unique<apsi::oprf::OPRFReceiver>(
        gsl::span<const apsi::Item>(input.data(), input.size()));
}

std::vector<std::uint8_t> ApsiOprfClient::Query() const
{
    return receiver_->query_data();
}

std::vector<OprfOutput> ApsiOprfClient::ProcessResponse(std::span<const std::uint8_t> response) const
{
    std::vector<apsi::HashedItem> hashes(item_count_);
    std::vector<apsi::LabelKey> label_keys(item_count_);
    receiver_->process_responses(
        gsl::span<const unsigned char>(response.data(), response.size()),
        gsl::span<apsi::HashedItem>(hashes.data(), hashes.size()),
        gsl::span<apsi::LabelKey>(label_keys.data(), label_keys.size()));
    std::vector<OprfOutput> output;
    output.reserve(item_count_);
    for (std::size_t i = 0; i < item_count_; ++i) output.push_back(Join(hashes[i], label_keys[i]));
    return output;
}

}
