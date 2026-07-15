#include "pir/batchpir_adapter.h"

#include <algorithm>
#include <stdexcept>
#include <sstream>
#include <string>
#include <unordered_map>

#include "batchpirclient.h"
#include "batchpirparams.h"
#include "batchpirserver.h"
#include "src/utils.h"

namespace ppaveq {
namespace {

void AppendU32(std::vector<std::uint8_t> &out, std::uint32_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

void AppendU64(std::vector<std::uint8_t> &out, std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

std::uint32_t ReadU32(std::span<const std::uint8_t> bytes, std::size_t &offset)
{
    if (offset + 4 > bytes.size()) throw std::runtime_error("truncated PIR serialization");
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) value = (value << 8U) | bytes[offset++];
    return value;
}

std::uint64_t ReadU64(std::span<const std::uint8_t> bytes, std::size_t &offset)
{
    if (offset + 8 > bytes.size()) throw std::runtime_error("truncated PIR serialization");
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8U) | bytes[offset++];
    return value;
}

template <typename T>
void AppendSealObject(std::vector<std::uint8_t> &out, const T &object)
{
    std::ostringstream stream(std::ios::binary);
    object.save(stream);
    const auto data = stream.str();
    if (data.size() > UINT32_MAX) throw std::runtime_error("SEAL object exceeds frame format");
    AppendU32(out, static_cast<std::uint32_t>(data.size()));
    out.insert(out.end(), data.begin(), data.end());
}

template <typename T>
T ReadSealObject(std::span<const std::uint8_t> bytes, std::size_t &offset, const seal::SEALContext &context)
{
    const auto size = ReadU32(bytes, offset);
    if (offset + size > bytes.size()) throw std::runtime_error("truncated SEAL object");
    const std::string data(reinterpret_cast<const char *>(bytes.data() + offset), size);
    offset += size;
    std::istringstream stream(data, std::ios::binary);
    T object;
    object.load(context, stream);
    return object;
}

seal::SEALContext MakeContext(const BatchPirParams &params)
{
    return seal::SEALContext(params.get_seal_parameters());
}

}

BatchPirAdapter::BatchPirAdapter(std::span<const PhysicalCell> sparse_cells, std::uint32_t batch_size)
{
    if (sparse_cells.empty() || batch_size == 0 || batch_size > sparse_cells.size()) {
        throw std::invalid_argument("BatchPirAdapter received invalid sparse database or batch size");
    }
    RawDB rawdb;
    rawdb.reserve(sparse_cells.size());
    for (const auto &cell : sparse_cells) rawdb.emplace_back(cell.begin(), cell.end());

    params_ = std::make_unique<BatchPirParams>(
        static_cast<int>(batch_size), rawdb.size(), PhysicalCell{}.size(),
        utils::create_encryption_parameters());
    server_ = std::make_unique<BatchPIRServer>(*params_, std::move(rawdb));
    client_ = std::make_unique<BatchPIRClient>(*params_);
    client_->set_map(server_->get_hash_map());
    server_->set_client_keys(0, client_->get_public_keys());
}

BatchPirAdapter::BatchPirAdapter(
    std::size_t entry_count, std::uint32_t batch_size, std::size_t max_bucket_size)
{
    if (entry_count == 0 || batch_size == 0 || batch_size > entry_count || max_bucket_size == 0) {
        throw std::invalid_argument("BatchPirAdapter client parameters are invalid");
    }
    params_ = std::make_unique<BatchPirParams>(
        static_cast<int>(batch_size), entry_count, PhysicalCell{}.size(),
        utils::create_encryption_parameters());
    params_->set_max_bucket_size(max_bucket_size);
    client_ = std::make_unique<BatchPIRClient>(*params_);
}

BatchPirAdapter::~BatchPirAdapter() = default;

std::vector<std::vector<seal::Ciphertext>> BatchPirAdapter::CreateQueries(
    std::span<const std::uint64_t> positions)
{
    if (!client_) throw std::runtime_error("PIR client state is unavailable");
    if (positions.size() != static_cast<std::size_t>(params_->get_batch_size())) {
        throw std::invalid_argument("BatchPirAdapter query count does not match its fixed batch size");
    }
    return client_->create_queries({positions.begin(), positions.end()});
}

std::vector<seal::Ciphertext> BatchPirAdapter::Respond(
    const std::vector<std::vector<seal::Ciphertext>> &queries)
{
    if (!server_) throw std::runtime_error("PIR server state is unavailable");
    return server_->generate_response(0, queries);
}

std::vector<std::vector<std::vector<unsigned char>>> BatchPirAdapter::Decode(
    const std::vector<seal::Ciphertext> &responses)
{
    if (!client_) throw std::runtime_error("PIR client state is unavailable");
    return client_->decode_responses_chunks(responses);
}

bool BatchPirAdapter::Validate(const std::vector<std::vector<std::vector<unsigned char>>> &decoded)
{
    if (!server_ || !client_) throw std::runtime_error("combined PIR state is unavailable");
    return server_->check_decoded_entries(decoded, client_->get_cuckoo_table());
}

std::vector<PhysicalCell> BatchPirAdapter::ExtractRequested(
    const std::vector<std::vector<std::vector<unsigned char>>> &decoded,
    std::span<const std::uint64_t> requested_positions) const
{
    std::vector<std::vector<unsigned char>> flattened;
    for (const auto &group : decoded) flattened.insert(flattened.end(), group.begin(), group.end());
    const auto placement = client_->get_original_cuckoo_table();
    if (flattened.size() < placement.size()) throw std::runtime_error("BatchPIR decoded placement is truncated");

    std::vector<PhysicalCell> output;
    output.reserve(requested_positions.size());
    for (const auto requested : requested_positions) {
        const auto iterator = std::find(placement.begin(), placement.end(), requested);
        if (iterator == placement.end()) throw std::runtime_error("requested PIR index is absent from Cuckoo placement");
        const auto slot = static_cast<std::size_t>(std::distance(placement.begin(), iterator));
        if (flattened[slot].size() != PhysicalCell{}.size()) throw std::runtime_error("decoded PIR cell has invalid size");
        PhysicalCell cell{};
        std::copy(flattened[slot].begin(), flattened[slot].end(), cell.begin());
        output.push_back(cell);
    }
    return output;
}

std::vector<std::uint8_t> BatchPirAdapter::SerializePublicKeys()
{
    if (!client_) throw std::runtime_error("PIR client state is unavailable");
    const auto keys = client_->get_public_keys();
    std::vector<std::uint8_t> output;
    AppendSealObject(output, keys.first);
    AppendSealObject(output, keys.second);
    return output;
}

void BatchPirAdapter::InstallPublicKeys(std::span<const std::uint8_t> bytes)
{
    if (!server_) throw std::runtime_error("PIR server state is unavailable");
    const auto context = MakeContext(*params_);
    std::size_t offset = 0;
    auto galois = ReadSealObject<seal::GaloisKeys>(bytes, offset, context);
    auto relin = ReadSealObject<seal::RelinKeys>(bytes, offset, context);
    if (offset != bytes.size()) throw std::runtime_error("trailing bytes after PIR public keys");
    server_->set_client_keys(0, {std::move(galois), std::move(relin)});
}

std::vector<std::uint8_t> BatchPirAdapter::SerializeMap() const
{
    if (!server_) throw std::runtime_error("PIR server state is unavailable");
    const auto map = server_->get_hash_map();
    std::vector<std::pair<std::string, std::uint64_t>> ordered(map.begin(), map.end());
    std::sort(ordered.begin(), ordered.end(), [](const auto &left, const auto &right) {
        return left.first < right.first;
    });
    std::vector<std::uint8_t> output;
    AppendU32(output, static_cast<std::uint32_t>(ordered.size()));
    for (const auto &[key, value] : ordered) {
        AppendU32(output, static_cast<std::uint32_t>(key.size()));
        output.insert(output.end(), key.begin(), key.end());
        AppendU64(output, value);
    }
    return output;
}

void BatchPirAdapter::InstallMap(std::span<const std::uint8_t> bytes)
{
    if (!client_) throw std::runtime_error("PIR client state is unavailable");
    std::size_t offset = 0;
    const auto count = ReadU32(bytes, offset);
    if (count > 100000000U) throw std::runtime_error("PIR map is unreasonably large");
    std::unordered_map<std::string, std::uint64_t> map;
    map.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto key_size = ReadU32(bytes, offset);
        if (key_size > 128 || offset + key_size > bytes.size()) throw std::runtime_error("invalid PIR map key");
        std::string key(reinterpret_cast<const char *>(bytes.data() + offset), key_size);
        offset += key_size;
        map.emplace(std::move(key), ReadU64(bytes, offset));
    }
    if (offset != bytes.size()) throw std::runtime_error("trailing bytes after PIR map");
    client_->set_map(std::move(map));
}

std::size_t BatchPirAdapter::MaxBucketSize() const
{
    return params_->get_max_bucket_size();
}

std::vector<std::uint8_t> BatchPirAdapter::SerializeQueries(
    const std::vector<std::vector<seal::Ciphertext>> &queries) const
{
    const auto &seeded = client_->get_seeded_query_serialization();
    if (seeded.size() != queries.size()) throw std::runtime_error("seeded PIR query state is unavailable");
    std::vector<std::uint8_t> output;
    AppendU32(output, static_cast<std::uint32_t>(seeded.size()));
    for (std::size_t i = 0; i < seeded.size(); ++i) {
        if (seeded[i].size() != queries[i].size()) throw std::runtime_error("seeded PIR query count mismatch");
        AppendU32(output, static_cast<std::uint32_t>(seeded[i].size()));
        for (const auto &ciphertext : seeded[i]) {
            if (ciphertext.size() > UINT32_MAX) throw std::runtime_error("seeded PIR ciphertext is too large");
            AppendU32(output, static_cast<std::uint32_t>(ciphertext.size()));
            output.insert(output.end(), ciphertext.begin(), ciphertext.end());
        }
    }
    return output;
}

std::vector<std::vector<seal::Ciphertext>> BatchPirAdapter::DeserializeQueries(
    std::span<const std::uint8_t> bytes) const
{
    const auto context = MakeContext(*params_);
    std::size_t offset = 0;
    const auto outer = ReadU32(bytes, offset);
    if (outer > 4096) throw std::runtime_error("PIR query list is unreasonably large");
    std::vector<std::vector<seal::Ciphertext>> queries(outer);
    for (auto &query : queries) {
        const auto count = ReadU32(bytes, offset);
        if (count > 4096) throw std::runtime_error("PIR query is unreasonably large");
        query.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            query.push_back(ReadSealObject<seal::Ciphertext>(bytes, offset, context));
        }
    }
    if (offset != bytes.size()) throw std::runtime_error("trailing bytes after PIR queries");
    return queries;
}

std::vector<std::uint8_t> BatchPirAdapter::SerializeResponses(
    const std::vector<seal::Ciphertext> &responses) const
{
    std::vector<std::uint8_t> output;
    AppendU32(output, static_cast<std::uint32_t>(responses.size()));
    for (const auto &ciphertext : responses) AppendSealObject(output, ciphertext);
    return output;
}

std::vector<seal::Ciphertext> BatchPirAdapter::DeserializeResponses(
    std::span<const std::uint8_t> bytes) const
{
    const auto context = MakeContext(*params_);
    std::size_t offset = 0;
    const auto count = ReadU32(bytes, offset);
    if (count > 16384) throw std::runtime_error("PIR response list is unreasonably large");
    std::vector<seal::Ciphertext> responses;
    responses.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        responses.push_back(ReadSealObject<seal::Ciphertext>(bytes, offset, context));
    }
    if (offset != bytes.size()) throw std::runtime_error("trailing bytes after PIR responses");
    return responses;
}

}
