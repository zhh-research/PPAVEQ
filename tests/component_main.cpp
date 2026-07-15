#include <algorithm>
#include <array>
#include <cstring>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

#include "pir/batchpir_adapter.h"
#include "apsi/oprf/oprf_receiver.h"
#include "apsi/oprf/oprf_sender.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "okvs/paxos_adapter.h"
#include "seal/randomgen.h"
#include "volePSI/Paxos.h"

namespace {

void TestOprf()
{
    constexpr std::size_t kCount = 1000;
    std::vector<apsi::Item> items;
    items.reserve(kCount);
    auto rng_factory = std::make_shared<seal::Blake2xbPRNGFactory>();
    auto rng = rng_factory->create();
    for (std::size_t i = 0; i < kCount; ++i) {
        apsi::Item item;
        rng->generate(sizeof(apsi::Item), item.get_as<seal::seal_byte>().data());
        items.emplace_back(std::move(item));
    }

    apsi::oprf::OPRFKey sender_key;
    apsi::oprf::OPRFReceiver receiver(
        gsl::span<const apsi::Item>(items.data(), items.size()));
    const auto query = receiver.query_data();
    const auto response = apsi::oprf::OPRFSender::ProcessQueries(
        gsl::span<const unsigned char>(query.data(), query.size()), sender_key);

    std::vector<apsi::HashedItem> online_hashes(kCount);
    std::vector<apsi::LabelKey> online_keys(kCount);
    receiver.process_responses(
        gsl::span<const unsigned char>(response.data(), response.size()),
        gsl::span<apsi::HashedItem>(online_hashes.data(), online_hashes.size()),
        gsl::span<apsi::LabelKey>(online_keys.data(), online_keys.size()));

    const auto sender_hashes = apsi::oprf::OPRFSender::ComputeHashes(
        gsl::span<const apsi::Item>(items.data(), items.size()), sender_key);
    for (const auto &online_hash : online_hashes) {
        const auto found = std::find_if(sender_hashes.begin(), sender_hashes.end(),
            [&](const apsi::HashedItem &sender_hash) { return sender_hash == online_hash; });
        if (found == sender_hashes.end()) {
            throw std::runtime_error("APSI online OPRF hash is absent from sender evaluation");
        }
    }

    std::cout << "OPRF_COMPONENT_PASS count=" << kCount
              << " query_bytes=" << query.size()
              << " response_bytes=" << response.size() << '\n';
}

void TestOkvs()
{
    constexpr oc::u64 kCount = 4096;
    constexpr oc::u64 kLanes = 2;
    const volePSI::PaxosParam params(kCount, 3, 40, volePSI::PaxosParam::GF128);

    oc::PRNG prng(oc::toBlock(0x13579bdfULL, 0x2468ace0ULL));
    std::vector<oc::block> keys(kCount);
    oc::Matrix<oc::block> values(kCount, kLanes);
    oc::Matrix<oc::block> cells(params.size(), kLanes);
    prng.get<oc::block>(keys);
    prng.get<oc::block>(values);

    std::vector<ppaveq::PhysicalCell> physical_values(kCount);
    for (oc::u64 row = 0; row < kCount; ++row) {
        std::memcpy(physical_values[row].data(), &values(row, 0), sizeof(oc::block));
        std::memcpy(physical_values[row].data() + sizeof(oc::block), &values(row, 1), sizeof(oc::block));
    }

    volePSI::Paxos<oc::u32> paxos;
    paxos.init(kCount, params, oc::toBlock(0x11223344ULL, 0x55667788ULL));
    paxos.setInput(keys);
    paxos.encode<oc::block>(values, cells);

    oc::Matrix<oc::block> decoded(kCount, kLanes);
    paxos.decode<oc::block>(keys, decoded, cells);
    for (oc::u64 row = 0; row < kCount; ++row) {
        for (oc::u64 lane = 0; lane < kLanes; ++lane) {
            if (decoded(row, lane) != values(row, lane)) {
                throw std::runtime_error("Paxos hit decode mismatch");
            }
        }
    }

    ppaveq::PaxosAdapter adapter(keys, physical_values, oc::toBlock(0x11223344ULL, 0x55667788ULL));
    for (oc::u64 row = 0; row < kCount; ++row) {
        const auto plan = adapter.PlanFor(keys[row]);
        std::vector<ppaveq::PhysicalCell> sparse_reply;
        sparse_reply.reserve(plan.sparse_positions.size());
        for (const auto position : plan.sparse_positions) {
            sparse_reply.push_back(adapter.SparseCells().at(position));
        }
        if (adapter.DecodeFromCells(plan, sparse_reply) != physical_values[row]) {
            throw std::runtime_error("Paxos sparse/dense adapter decode mismatch");
        }
    }

    oc::block miss{};
    do {
        miss = prng.get<oc::block>();
    } while (std::find(keys.begin(), keys.end(), miss) != keys.end());
    oc::Matrix<oc::block> miss_value(1, kLanes);
    paxos.decode<oc::block>(oc::span<const oc::block>(&miss, 1), miss_value, cells);
    bool equals_known_value = false;
    for (oc::u64 row = 0; row < kCount && !equals_known_value; ++row) {
        equals_known_value = miss_value(row % 1, 0) == values(row, 0)
            && miss_value(row % 1, 1) == values(row, 1);
    }
    if (equals_known_value) {
        throw std::runtime_error("Paxos miss unexpectedly decoded to a stored value");
    }

    std::cout << "OKVS_COMPONENT_PASS count=" << kCount
              << " cells=" << params.size()
              << " sparse=" << params.mSparseSize
              << " dense=" << params.mDenseSize << '\n';
}

void TestBatchPir()
{
    constexpr std::size_t kEntries = 1024;
    std::vector<ppaveq::PhysicalCell> cells(kEntries);
    for (std::size_t row = 0; row < cells.size(); ++row) {
        for (std::size_t byte = 0; byte < cells[row].size(); ++byte) {
            cells[row][byte] = static_cast<std::uint8_t>((row * 29U + byte * 17U) & 0xffU);
        }
    }
    ppaveq::BatchPirAdapter server(cells, 3);
    ppaveq::BatchPirAdapter client(cells.size(), 3, server.MaxBucketSize());
    client.InstallMap(server.SerializeMap());
    const auto public_keys = client.SerializePublicKeys();
    server.InstallPublicKeys(public_keys);
    const std::array<std::uint64_t, 3> positions{7, 77, 777};
    const auto queries = client.CreateQueries(positions);
    const auto query_bytes = client.SerializeQueries(queries);
    const auto server_queries = server.DeserializeQueries(query_bytes);
    const auto responses = server.Respond(server_queries);
    const auto response_bytes = server.SerializeResponses(responses);
    const auto client_responses = client.DeserializeResponses(response_bytes);
    const auto decoded = client.Decode(client_responses);
    const auto extracted = client.ExtractRequested(decoded, positions);
    for (std::size_t i = 0; i < positions.size(); ++i) {
        if (extracted[i] != cells[positions[i]]) {
            std::cerr << "extract mismatch requested=" << positions[i]
                      << " expected0=" << static_cast<unsigned>(cells[positions[i]][0])
                      << " actual0=" << static_cast<unsigned>(extracted[i][0]) << '\n';
            throw std::runtime_error("BatchPIR requested-cell extraction mismatch");
        }
    }
    std::cout << "BATCHPIR_COMPONENT_PASS entries=" << kEntries
              << " query_count=" << positions.size()
              << " query_bytes=" << query_bytes.size()
              << " response_bytes=" << response_bytes.size() << '\n';
}

}

int main(int argc, char** argv)
{
    try {
        if (argc != 2) {
            std::cerr << "usage: ppaveq_component_test <oprf|okvs|batchpir>\n";
            return 2;
        }
        const std::string_view component(argv[1]);
        if (component == "oprf") {
            TestOprf();
        } else if (component == "okvs") {
            TestOkvs();
        } else if (component == "batchpir") {
            TestBatchPir();
        } else {
            std::cerr << "usage: ppaveq_component_test <oprf|okvs|batchpir>\n";
            return 2;
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "COMPONENT_FAIL " << error.what() << '\n';
        return 1;
    }
}
