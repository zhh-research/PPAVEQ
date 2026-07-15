#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "cryptoTools/Common/block.h"
#include "volePSI/Paxos.h"

namespace ppaveq {

using PhysicalCell = std::array<std::uint8_t, 32>;

struct PaxosDecodePlan {
    std::vector<osuCrypto::u32> sparse_positions;
    osuCrypto::block dense_hash{};
};

class PaxosAdapter {
public:
    PaxosAdapter(std::span<const osuCrypto::block> keys,
                 std::span<const PhysicalCell> values,
                 osuCrypto::block seed);

    PaxosDecodePlan PlanFor(const osuCrypto::block &key) const;
    PhysicalCell DecodeFromCells(const PaxosDecodePlan &plan,
                                 std::span<const PhysicalCell> sparse_cells) const;
    const std::vector<PhysicalCell> &SparseCells() const noexcept { return sparse_cells_; }
    const std::vector<PhysicalCell> &DenseCells() const noexcept { return dense_cells_; }
    std::uint64_t SparseSize() const noexcept { return params_.mSparseSize; }
    std::uint64_t DenseSize() const noexcept { return params_.mDenseSize; }

private:
    volePSI::PaxosParam params_;
    volePSI::Paxos<osuCrypto::u32> paxos_;
    std::vector<PhysicalCell> sparse_cells_;
    std::vector<PhysicalCell> dense_cells_;
};

class PaxosClientDecoder {
public:
    PaxosClientDecoder(std::uint64_t item_count, osuCrypto::block seed,
                       std::span<const PhysicalCell> dense_cells);
    PaxosDecodePlan PlanFor(const osuCrypto::block &key) const;
    PhysicalCell DecodeFromCells(const PaxosDecodePlan &plan,
                                 std::span<const PhysicalCell> sparse_cells) const;

private:
    volePSI::PaxosParam params_;
    volePSI::Paxos<osuCrypto::u32> paxos_;
    std::vector<PhysicalCell> dense_cells_;
};

}
