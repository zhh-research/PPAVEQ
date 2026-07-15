#include "okvs/paxos_adapter.h"

#include <cstring>
#include <stdexcept>

#include "cryptoTools/Common/Matrix.h"

namespace ppaveq {
namespace {

osuCrypto::block ToBlock(const std::uint8_t *input)
{
    osuCrypto::block output;
    std::memcpy(&output, input, sizeof(output));
    return output;
}

void StoreBlock(const osuCrypto::block &input, std::uint8_t *output)
{
    std::memcpy(output, &input, sizeof(input));
}

PhysicalCell ToPhysicalCell(const osuCrypto::block &left, const osuCrypto::block &right)
{
    PhysicalCell output{};
    StoreBlock(left, output.data());
    StoreBlock(right, output.data() + sizeof(left));
    return output;
}

}

PaxosAdapter::PaxosAdapter(std::span<const osuCrypto::block> keys,
                           std::span<const PhysicalCell> values,
                           osuCrypto::block seed)
    : params_(keys.size(), 3, 40, volePSI::PaxosParam::GF128)
{
    if (keys.empty() || keys.size() != values.size()) {
        throw std::invalid_argument("PaxosAdapter requires equal non-empty key and value arrays");
    }
    paxos_.init(keys.size(), params_, seed);
    osuCrypto::Matrix<osuCrypto::block> input_values(keys.size(), 2);
    osuCrypto::Matrix<osuCrypto::block> encoded(params_.size(), 2);
    for (std::size_t row = 0; row < values.size(); ++row) {
        input_values(row, 0) = ToBlock(values[row].data());
        input_values(row, 1) = ToBlock(values[row].data() + 16);
    }
    paxos_.setInput(keys);
    paxos_.encode<osuCrypto::block>(input_values, encoded);

    sparse_cells_.reserve(params_.mSparseSize);
    dense_cells_.reserve(params_.mDenseSize);
    for (std::uint64_t row = 0; row < params_.size(); ++row) {
        auto cell = ToPhysicalCell(encoded(row, 0), encoded(row, 1));
        if (row < params_.mSparseSize) sparse_cells_.push_back(cell);
        else dense_cells_.push_back(cell);
    }
}

PaxosDecodePlan PaxosAdapter::PlanFor(const osuCrypto::block &key) const
{
    PaxosDecodePlan plan;
    plan.sparse_positions.resize(params_.mWeight);
    paxos_.mHasher.hashBuildRow1(&key, plan.sparse_positions.data(), &plan.dense_hash);
    return plan;
}

PhysicalCell PaxosAdapter::DecodeFromCells(const PaxosDecodePlan &plan,
                                           std::span<const PhysicalCell> sparse_cells) const
{
    if (plan.sparse_positions.size() != params_.mWeight || sparse_cells.size() != params_.mWeight) {
        throw std::invalid_argument("Paxos sparse response shape is invalid");
    }
    osuCrypto::block left = ToBlock(sparse_cells[0].data());
    osuCrypto::block right = ToBlock(sparse_cells[0].data() + 16);
    for (std::size_t i = 1; i < sparse_cells.size(); ++i) {
        left ^= ToBlock(sparse_cells[i].data());
        right ^= ToBlock(sparse_cells[i].data() + 16);
    }
    osuCrypto::block coefficient = plan.dense_hash;
    for (std::uint64_t i = 0; i < params_.mDenseSize; ++i) {
        const auto dense_left = ToBlock(dense_cells_[i].data());
        const auto dense_right = ToBlock(dense_cells_[i].data() + 16);
        left ^= dense_left.gf128Mul(coefficient);
        right ^= dense_right.gf128Mul(coefficient);
        coefficient = coefficient.gf128Mul(plan.dense_hash);
    }
    return ToPhysicalCell(left, right);
}

PaxosClientDecoder::PaxosClientDecoder(
    std::uint64_t item_count, osuCrypto::block seed,
    std::span<const PhysicalCell> dense_cells)
    : params_(item_count, 3, 40, volePSI::PaxosParam::GF128),
      dense_cells_(dense_cells.begin(), dense_cells.end())
{
    if (item_count == 0 || dense_cells_.size() != params_.mDenseSize) {
        throw std::invalid_argument("Paxos client dense state has invalid dimensions");
    }
    paxos_.init(item_count, params_, seed);
}

PaxosDecodePlan PaxosClientDecoder::PlanFor(const osuCrypto::block &key) const
{
    PaxosDecodePlan plan;
    plan.sparse_positions.resize(params_.mWeight);
    paxos_.mHasher.hashBuildRow1(&key, plan.sparse_positions.data(), &plan.dense_hash);
    return plan;
}

PhysicalCell PaxosClientDecoder::DecodeFromCells(
    const PaxosDecodePlan &plan, std::span<const PhysicalCell> sparse_cells) const
{
    if (plan.sparse_positions.size() != params_.mWeight || sparse_cells.size() != params_.mWeight) {
        throw std::invalid_argument("Paxos sparse response shape is invalid");
    }
    osuCrypto::block left = ToBlock(sparse_cells[0].data());
    osuCrypto::block right = ToBlock(sparse_cells[0].data() + 16);
    for (std::size_t i = 1; i < sparse_cells.size(); ++i) {
        left ^= ToBlock(sparse_cells[i].data());
        right ^= ToBlock(sparse_cells[i].data() + 16);
    }
    osuCrypto::block coefficient = plan.dense_hash;
    for (std::uint64_t i = 0; i < params_.mDenseSize; ++i) {
        left ^= ToBlock(dense_cells_[i].data()).gf128Mul(coefficient);
        right ^= ToBlock(dense_cells_[i].data() + 16).gf128Mul(coefficient);
        coefficient = coefficient.gf128Mul(plan.dense_hash);
    }
    return ToPhysicalCell(left, right);
}

}
