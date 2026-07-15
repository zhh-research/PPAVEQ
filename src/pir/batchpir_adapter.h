#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include <seal/seal.h>

#include "okvs/paxos_adapter.h"

class BatchPirParams;
class BatchPIRServer;
class BatchPIRClient;
namespace ppaveq {

class BatchPirAdapter {
public:
    BatchPirAdapter(std::span<const PhysicalCell> sparse_cells, std::uint32_t batch_size);
    BatchPirAdapter(std::size_t entry_count, std::uint32_t batch_size, std::size_t max_bucket_size);
    ~BatchPirAdapter();
    std::vector<std::vector<seal::Ciphertext>> CreateQueries(std::span<const std::uint64_t> positions);
    std::vector<seal::Ciphertext> Respond(const std::vector<std::vector<seal::Ciphertext>> &queries);
    std::vector<std::vector<std::vector<unsigned char>>> Decode(const std::vector<seal::Ciphertext> &responses);
    bool Validate(const std::vector<std::vector<std::vector<unsigned char>>> &decoded);
    std::vector<PhysicalCell> ExtractRequested(
        const std::vector<std::vector<std::vector<unsigned char>>> &decoded,
        std::span<const std::uint64_t> requested_positions) const;
    std::vector<std::uint8_t> SerializePublicKeys();
    void InstallPublicKeys(std::span<const std::uint8_t> bytes);
    std::vector<std::uint8_t> SerializeMap() const;
    void InstallMap(std::span<const std::uint8_t> bytes);
    std::size_t MaxBucketSize() const;
    std::vector<std::uint8_t> SerializeQueries(const std::vector<std::vector<seal::Ciphertext>> &queries) const;
    std::vector<std::vector<seal::Ciphertext>> DeserializeQueries(std::span<const std::uint8_t> bytes) const;
    std::vector<std::uint8_t> SerializeResponses(const std::vector<seal::Ciphertext> &responses) const;
    std::vector<seal::Ciphertext> DeserializeResponses(std::span<const std::uint8_t> bytes) const;

private:
    std::unique_ptr<BatchPirParams> params_;
    std::unique_ptr<BatchPIRServer> server_;
    std::unique_ptr<BatchPIRClient> client_;
};

}
