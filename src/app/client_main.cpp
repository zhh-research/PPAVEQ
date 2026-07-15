#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <cstring>
#include <stdexcept>
#include <vector>
#include <future>
#include <latch>

#include "network/counting_channel.h"
#include "network/socket_utils.h"
#include "oprf/apsi_oprf_adapter.h"
#include "pir/batchpir_adapter.h"
#include "common/bytes.h"
#include "step11/step11_runner.h"

namespace {
const auto kPaxosSeed = osuCrypto::toBlock(0x11223344ULL, 0x55667788ULL);
osuCrypto::block MakeKey(std::size_t row)
{
    return osuCrypto::toBlock(0x9e3779b97f4a7c15ULL + row, 0xd1b54a32d192ed03ULL ^ row);
}

}

struct PairResult {
    std::uint64_t alpha;
    std::uint64_t bytes;
    std::uint64_t base_ot_bytes;
    double wall_ms;
    double adjusted_ms;
    double oprf_ms;
    double pir_ms;
    double decode_ms;
    double step11_ms;
};

PairResult RunPair(
    const char *host, std::uint16_t port, std::latch &ready, std::latch &start_gate,
    std::size_t query_row)
{
        std::array<std::uint8_t, 16> item{};
        const auto query_key = MakeKey(query_row);
        std::memcpy(item.data(), &query_key, item.size());
        ppaveq::ApsiOprfClient oprf(std::span<const std::array<std::uint8_t, 16>>(&item, 1));
        ppaveq::CountingChannel channel(ppaveq::ConnectTcpRetry(host, port, 24000));
        const auto [config_type, config_payload] = channel.ReceiveFrame(24);
        if (config_type != 8 || config_payload.size() != 24) throw std::runtime_error("expected PIR config frame");
        const auto item_count = ppaveq::LoadU64BE(std::span<const std::uint8_t, 8>(config_payload.data(), 8));
        const auto sparse_size = ppaveq::LoadU64BE(std::span<const std::uint8_t, 8>(config_payload.data() + 8, 8));
        const auto max_bucket_size = ppaveq::LoadU64BE(std::span<const std::uint8_t, 8>(config_payload.data() + 16, 8));
        const auto [dense_type, dense_payload] = channel.ReceiveFrame(4096);
        if (dense_type != 7 || dense_payload.empty() || dense_payload.size() % ppaveq::PhysicalCell{}.size() != 0) throw std::runtime_error("expected Paxos dense-state frame");
        std::vector<ppaveq::PhysicalCell> dense_cells(dense_payload.size() / ppaveq::PhysicalCell{}.size());
        for (std::size_t i = 0; i < dense_cells.size(); ++i) std::copy_n(dense_payload.data() + i * 32, 32, dense_cells[i].begin());
        ppaveq::PaxosClientDecoder okvs(item_count, kPaxosSeed, dense_cells);
        const auto [map_type, map_payload] = channel.ReceiveFrame(256U * 1024U * 1024U);
        if (map_type != 9) throw std::runtime_error("expected PIR map frame");
        ppaveq::BatchPirAdapter pir(sparse_size, 3, max_bucket_size);
        pir.InstallMap(map_payload);
        channel.Send(10, pir.SerializePublicKeys());
        const auto [ready_type, ready_payload] = channel.ReceiveFrame(0);
        if (ready_type != 11 || !ready_payload.empty()) throw std::runtime_error("expected READY frame");
        channel.ResetCounters();
        ready.count_down();
        start_gate.wait();
        const auto pair_start = std::chrono::steady_clock::now();
        channel.Send(1, oprf.Query());
        std::array<std::uint8_t, 32> response{};
        if (channel.Receive(response) != 2) throw std::runtime_error("expected OPRF response frame");
        const auto outputs = oprf.ProcessResponse(response);
        const auto oprf_done = std::chrono::steady_clock::now();
        const auto plan = okvs.PlanFor(query_key);
        std::array<std::uint64_t, 3> positions{};
        std::copy(plan.sparse_positions.begin(), plan.sparse_positions.end(), positions.begin());
        channel.Send(3, pir.SerializeQueries(pir.CreateQueries(positions)));
        const auto [pir_type, pir_payload] = channel.ReceiveFrame(256U * 1024U * 1024U);
        if (pir_type != 4) throw std::runtime_error("expected PIR response frame");
        const auto decoded = pir.Decode(pir.DeserializeResponses(pir_payload));
        const auto requested = pir.ExtractRequested(decoded, positions);
        const auto pir_done = std::chrono::steady_clock::now();
        auto candidate = okvs.DecodeFromCells(plan, requested);
        for (std::size_t i = 0; i < candidate.size(); ++i) candidate[i] ^= outputs.front()[i];
        const auto decode_done = std::chrono::steady_clock::now();
        ppaveq::Step11ClientInput step11_input{};
        step11_input.kappa = item;
        std::copy_n(candidate.begin(), 16, step11_input.candidate_tag.begin());
        std::copy_n(candidate.begin() + 16, 8, step11_input.candidate_eta.begin());
        const auto step11 = ppaveq::RunStep11Client(
            step11_input, host, static_cast<std::uint16_t>(port + 1));
        const auto pair_done = std::chrono::steady_clock::now();
        const auto pair_wall_ms = std::chrono::duration<double, std::milli>(pair_done - pair_start).count();
        const auto oprf_ms = std::chrono::duration<double, std::milli>(oprf_done - pair_start).count();
        const auto pir_ms = std::chrono::duration<double, std::milli>(pir_done - oprf_done).count();
        const auto decode_ms = std::chrono::duration<double, std::milli>(decode_done - pir_done).count();
        const auto step11_ms = std::max(0.0,
            std::chrono::duration<double, std::milli>(pair_done - decode_done).count() - step11.base_ot_ms);
        return {step11.alpha,
                channel.SentBytes() + channel.ReceivedBytes() + step11.communication_bytes,
                step11.base_ot_communication_bytes,
                pair_wall_ms,
                std::max(0.0, pair_wall_ms - step11.base_ot_ms),
                oprf_ms, pir_ms, decode_ms, step11_ms};
}

int main(int argc, char **argv)
{
    try {
        if (argc == 5 || argc == 6) {
            const auto base_port = static_cast<std::uint16_t>(std::stoul(argv[2]));
            const auto server_count = std::stoull(argv[3]);
            const auto leader_result_port = static_cast<std::uint16_t>(std::stoul(argv[4]));
            const auto expected_hits = argc == 6 ? std::stoull(argv[5]) : server_count;
            if (server_count == 0 || server_count > 64) throw std::invalid_argument("invalid server count");
            std::latch ready(server_count);
            std::latch start_gate(1);
            std::vector<std::future<PairResult>> workers;
            workers.reserve(server_count);
            for (std::uint64_t i = 0; i < server_count; ++i) {
                workers.emplace_back(std::async(std::launch::async, [&, i] {
                    return RunPair(argv[1], static_cast<std::uint16_t>(base_port + 2 * i), ready, start_gate, 7);
                }));
            }
            ready.wait();
            const auto online_start = std::chrono::steady_clock::now();
            start_gate.count_down();
            std::uint64_t alpha_sum = 0;
            std::uint64_t total_bytes = 0;
            std::uint64_t base_ot_bytes = 0;
            double max_pair_adjusted_ms = 0;
            PairResult critical{};
            for (auto &worker : workers) {
                const auto result = worker.get();
                alpha_sum += result.alpha;
                total_bytes += result.bytes;
                base_ot_bytes += result.base_ot_bytes;
                if (result.adjusted_ms > max_pair_adjusted_ms) {
                    max_pair_adjusted_ms = result.adjusted_ms;
                    critical = result;
                }
            }
            const auto leader_start = std::chrono::steady_clock::now();
            ppaveq::CountingChannel leader(ppaveq::ConnectTcpRetry(argv[1], leader_result_port));
            std::array<std::uint8_t, 8> encoded_beta{};
            if (leader.Receive(encoded_beta) != 21) throw std::runtime_error("expected Leader aggregate share");
            const auto final_value = alpha_sum + ppaveq::LoadU64BE(encoded_beta);
            total_bytes += leader.ReceivedBytes();
            const auto done = std::chrono::steady_clock::now();
            const auto wall_ms = std::chrono::duration<double, std::milli>(done - online_start).count();
            const auto leader_ms = std::chrono::duration<double, std::milli>(done - leader_start).count();
            const auto adjusted_ms = max_pair_adjusted_ms + leader_ms;
            std::cout << "MULTI_CLIENT_PASS SERVERS=" << server_count << " RESULT=" << final_value
                      << " EXPECTED=" << expected_hits * (7ULL * 17ULL + 9ULL)
                      << " CLIENT_ONLINE_MS=" << adjusted_ms
                      << " CLIENT_WALL_MS=" << wall_ms
                      << " BASE_OT_CRITICAL_MS=" << std::max(0.0, wall_ms - adjusted_ms)
                      << " TOTAL_CLIENT_BYTES=" << total_bytes
                      << " BASE_OT_BYTES=" << base_ot_bytes
                      << " CRITICAL_OPRF_MS=" << critical.oprf_ms
                      << " CRITICAL_PIR_MS=" << critical.pir_ms
                      << " CRITICAL_DECODE_MS=" << critical.decode_ms
                      << " CRITICAL_STEP11_MS=" << critical.step11_ms
                      << " LEADER_MS=" << leader_ms << '\n';
            if (final_value != expected_hits * (7ULL * 17ULL + 9ULL)) throw std::runtime_error("aggregate mismatch");
            return 0;
        }
        if (argc != 3) throw std::invalid_argument("usage: ppaveq_client <host> <port> | <host> <base-port> <server-count> <leader-result-port>");
        const auto port = static_cast<std::uint16_t>(std::stoul(argv[2]));
        constexpr std::size_t kQueryRow = 7;
        std::array<std::uint8_t, 16> item{};
        const auto query_key = MakeKey(kQueryRow);
        std::memcpy(item.data(), &query_key, item.size());
        ppaveq::ApsiOprfClient oprf(std::span<const std::array<std::uint8_t, 16>>(&item, 1));
        ppaveq::CountingChannel channel(ppaveq::ConnectTcp(argv[1], port));
        const auto [config_type, config_payload] = channel.ReceiveFrame(24);
        if (config_type != 8 || config_payload.size() != 24) throw std::runtime_error("expected PIR config frame");
        const auto item_count = ppaveq::LoadU64BE(std::span<const std::uint8_t, 8>(config_payload.data(), 8));
        const auto sparse_size = ppaveq::LoadU64BE(std::span<const std::uint8_t, 8>(config_payload.data() + 8, 8));
        const auto max_bucket_size = ppaveq::LoadU64BE(std::span<const std::uint8_t, 8>(config_payload.data() + 16, 8));
        const auto [dense_type, dense_payload] = channel.ReceiveFrame(1024);
        if (dense_type != 7 || dense_payload.empty() || dense_payload.size() % ppaveq::PhysicalCell{}.size() != 0) {
            throw std::runtime_error("expected Paxos dense-state frame");
        }
        std::vector<ppaveq::PhysicalCell> dense_cells(dense_payload.size() / ppaveq::PhysicalCell{}.size());
        for (std::size_t i = 0; i < dense_cells.size(); ++i) {
            std::copy_n(dense_payload.data() + i * dense_cells[i].size(), dense_cells[i].size(), dense_cells[i].begin());
        }
        ppaveq::PaxosClientDecoder okvs(item_count, kPaxosSeed, dense_cells);
        const auto [map_type, map_payload] = channel.ReceiveFrame(64U * 1024U * 1024U);
        if (map_type != 9) throw std::runtime_error("expected PIR map frame");
        ppaveq::BatchPirAdapter pir(sparse_size, 3, max_bucket_size);
        pir.InstallMap(map_payload);
        const auto public_keys = pir.SerializePublicKeys();
        channel.Send(10, public_keys);
        const auto [ready_type, ready_payload] = channel.ReceiveFrame(0);
        if (ready_type != 11 || !ready_payload.empty()) throw std::runtime_error("expected READY frame");
        channel.ResetCounters();
        const auto start = std::chrono::steady_clock::now();
        const auto query = oprf.Query();
        channel.Send(1, query);
        std::array<std::uint8_t, 32> response{};
        if (channel.Receive(response) != 2) throw std::runtime_error("expected OPRF response frame");
        const auto outputs = oprf.ProcessResponse(response);
        const auto oprf_done = std::chrono::steady_clock::now();
        const auto plan = okvs.PlanFor(query_key);
        std::array<std::uint64_t, 3> positions{};
        std::copy(plan.sparse_positions.begin(), plan.sparse_positions.end(), positions.begin());
        const auto pir_queries = pir.CreateQueries(positions);
        const auto serialized_queries = pir.SerializeQueries(pir_queries);
        const auto query_done = std::chrono::steady_clock::now();
        channel.Send(3, serialized_queries);
        const auto [pir_type, pir_payload] = channel.ReceiveFrame(64U * 1024U * 1024U);
        if (pir_type != 4) throw std::runtime_error("expected PIR response frame");
        const auto pir_responses = pir.DeserializeResponses(pir_payload);
        const auto decoded = pir.Decode(pir_responses);
        const auto extracted = pir.ExtractRequested(decoded, positions);
        const auto decode_done = std::chrono::steady_clock::now();
        auto candidate = okvs.DecodeFromCells(plan, extracted);
        for (std::size_t byte = 0; byte < candidate.size(); ++byte) candidate[byte] ^= outputs.front()[byte];
        ppaveq::Step11ClientInput step11_input{};
        step11_input.kappa = item;
        std::copy_n(candidate.begin(), 16, step11_input.candidate_tag.begin());
        std::copy_n(candidate.begin() + 16, 8, step11_input.candidate_eta.begin());
        const auto step11 = ppaveq::RunStep11Client(
            step11_input, argv[1], static_cast<std::uint16_t>(port + 1));
        if (step11.alpha == 0) throw std::runtime_error("Step11 rejected a valid candidate");
        const auto elapsed = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
        std::cout << "CLIENT_ONLINE_MS=" << std::max(0.0, elapsed - step11.base_ot_ms)
                  << " CLIENT_WALL_MS=" << elapsed
                  << " BASE_OT_MS=" << step11.base_ot_ms
                  << " BASE_OT_BYTES=" << step11.base_ot_communication_bytes
                  << " ONLINE_BYTES=" << channel.SentBytes() + channel.ReceivedBytes() + step11.communication_bytes
                  << " MAIN_BYTES=" << channel.SentBytes() + channel.ReceivedBytes()
                  << " STEP11_BYTES=" << step11.communication_bytes
                  << " PIR_QUERY_PAYLOAD=" << serialized_queries.size()
                  << " PIR_RESPONSE_PAYLOAD=" << pir_payload.size()
                  << " ALPHA=" << step11.alpha
                  << " OPRF_MS=" << std::chrono::duration<double, std::milli>(oprf_done - start).count()
                  << " QUERY_MS=" << std::chrono::duration<double, std::milli>(query_done - oprf_done).count()
                  << " WAIT_DECODE_MS=" << std::chrono::duration<double, std::milli>(decode_done - query_done).count() << '\n';
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "PPAVEQ_CLIENT_FAIL " << error.what() << '\n';
        return 1;
    }
}
