#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <cstring>
#include <stdexcept>
#include <vector>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "network/counting_channel.h"
#include "network/socket_utils.h"
#include "oprf/apsi_oprf_adapter.h"
#include "pir/batchpir_adapter.h"
#include "common/bytes.h"
#include "step11/step11_runner.h"

namespace {
constexpr std::size_t kDefaultItemCount = 1024;
const auto kPaxosSeed = osuCrypto::toBlock(0x11223344ULL, 0x55667788ULL);
constexpr std::array<std::uint8_t, 16> kAesKey = {0x70, 0x70, 0x61, 0x76, 0x65, 0x71, 0x32, 0x2d, 0x61, 0x65, 0x73, 0x2d, 0x6b, 0x65, 0x79, 0x01};
constexpr std::array<std::uint8_t, 16> kDeltaTag = {0x11, 0x92, 0x43, 0xa4, 0x55, 0xb6, 0x67, 0xc8, 0x79, 0xda, 0x8b, 0xec, 0x9d, 0xfe, 0xaf, 0x10};
constexpr std::array<std::uint8_t, 16> kDeltaValue = {0xa1, 0x22, 0xb3, 0x34, 0xc5, 0x46, 0xd7, 0x58, 0xe9, 0x6a, 0xfb, 0x7c, 0x0d, 0x8e, 0x1f, 0x90};
constexpr std::array<std::uint8_t, 16> kDeltaFill = {0x37, 0xb8, 0x49, 0xca, 0x5b, 0xdc, 0x6d, 0xee, 0x7f, 0x10, 0x81, 0x22, 0x93, 0x44, 0xa5, 0x66};

std::uint64_t StatisticalValue(std::size_t row)
{
    return static_cast<std::uint64_t>(row) * 17ULL + 9ULL;
}

std::array<std::uint8_t, 16> EncryptBlock(const std::array<std::uint8_t, 16> &plaintext)
{
    std::array<std::uint8_t, 16> output{};
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    int written = 0;
    int final_written = 0;
    const bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, kAesKey.data(), nullptr) == 1 &&
                    EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
                    EVP_EncryptUpdate(ctx, output.data(), &written, plaintext.data(), plaintext.size()) == 1 &&
                    EVP_EncryptFinal_ex(ctx, output.data() + written, &final_written) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok || written + final_written != 16) throw std::runtime_error("AES-128 encryption failed");
    return output;
}

std::vector<osuCrypto::block> MakeKeys(std::size_t item_count, bool query_hit)
{
    std::vector<osuCrypto::block> keys(item_count);
    for (std::size_t row = 0; row < keys.size(); ++row) {
        keys[row] = osuCrypto::toBlock(0x9e3779b97f4a7c15ULL + row, 0xd1b54a32d192ed03ULL ^ row);
    }
    if (!query_hit && item_count > 7) {
        keys[7] = osuCrypto::toBlock(0x9e3779b97f4a7c15ULL + item_count + 7, 0xd1b54a32d192ed03ULL ^ (item_count + 7));
    }
    return keys;
}

std::vector<ppaveq::PhysicalCell> MakeValues(std::span<const osuCrypto::block> keys)
{
    std::vector<ppaveq::PhysicalCell> cells(keys.size());
    for (std::size_t row = 0; row < cells.size(); ++row) {
        std::array<std::uint8_t, 16> raw{};
        std::memcpy(raw.data(), &keys[row], raw.size());
        auto tag_input = raw;
        auto value_input = raw;
        auto fill_input = raw;
        for (std::size_t i = 0; i < raw.size(); ++i) {
            tag_input[i] ^= kDeltaTag[i];
            value_input[i] ^= kDeltaValue[i];
            fill_input[i] ^= kDeltaFill[i];
        }
        const auto tag = EncryptBlock(tag_input);
        const auto omega = EncryptBlock(value_input);
        const auto filler = EncryptBlock(fill_input);
        std::copy(tag.begin(), tag.end(), cells[row].begin());
        auto value = StatisticalValue(row);
        for (std::size_t i = 0; i < 8; ++i) {
            cells[row][16 + i] = static_cast<std::uint8_t>(value >> (8U * i)) ^ omega[i];
            cells[row][24 + i] = filler[i];
        }
    }
    return cells;
}

std::vector<ppaveq::PhysicalCell> MaskValues(
    std::span<const osuCrypto::block> keys,
    std::vector<ppaveq::PhysicalCell> values,
    const ppaveq::ApsiOprfServer &oprf)
{
    for (std::size_t row = 0; row < values.size(); ++row) {
        std::array<std::uint8_t, 16> item{};
        std::memcpy(item.data(), &keys[row], item.size());
        const auto mask = oprf.EvaluateLocal(item);
        for (std::size_t byte = 0; byte < values[row].size(); ++byte) values[row][byte] ^= mask[byte];
    }
    return values;
}
}

int main(int argc, char **argv)
{
    try {
        if (argc < 2 || argc > 9) throw std::invalid_argument(
            "usage: ppaveq_server <port> [rounds] [item-count] [server-id] [server-count] [share-base-port] [leader-result-port] [hit]");
        const auto port = static_cast<std::uint16_t>(std::stoul(argv[1]));
        const auto rounds = argc >= 3 ? std::stoull(argv[2]) : 1ULL;
        const auto item_count = argc >= 4 ? std::stoull(argv[3]) : kDefaultItemCount;
        const auto server_id = argc >= 5 ? std::stoull(argv[4]) : 1ULL;
        const auto server_count = argc >= 6 ? std::stoull(argv[5]) : 1ULL;
        const auto share_base_port = static_cast<std::uint16_t>(argc >= 7 ? std::stoul(argv[6]) : 0U);
        const auto leader_result_port = static_cast<std::uint16_t>(argc >= 8 ? std::stoul(argv[7]) : 0U);
        const bool query_hit = argc < 9 || std::stoul(argv[8]) != 0;
        if (rounds == 0) throw std::invalid_argument("rounds must be positive");
        if (item_count < 4 || item_count > (1ULL << 30)) throw std::invalid_argument("invalid item-count");
        if (server_id == 0 || server_id > server_count) throw std::invalid_argument("invalid server identity");
        if (server_count > 1 && (share_base_port == 0 || leader_result_port == 0)) {
            throw std::invalid_argument("multi-server ports are required");
        }
        ppaveq::ApsiOprfServer oprf;
        const auto keys = MakeKeys(item_count, query_hit);
        const auto values = MaskValues(keys, MakeValues(keys), oprf);
        ppaveq::PaxosAdapter okvs(keys, values, kPaxosSeed);
        ppaveq::BatchPirAdapter pir(okvs.SparseCells(), 3);
        std::cout << "SERVER_PREPROCESS_READY entries=" << item_count << " rounds=" << rounds << '\n';
        for (std::uint64_t round = 0; round < rounds; ++round) {
        ppaveq::CountingChannel channel(ppaveq::ListenAndAcceptTcp(port));
        std::array<std::uint8_t, 24> metadata{};
        ppaveq::StoreU64BE(item_count, std::span<std::uint8_t, 8>(metadata.data(), 8));
        ppaveq::StoreU64BE(okvs.SparseSize(), std::span<std::uint8_t, 8>(metadata.data() + 8, 8));
        ppaveq::StoreU64BE(pir.MaxBucketSize(), std::span<std::uint8_t, 8>(metadata.data() + 16, 8));
        channel.Send(8, metadata);
        std::vector<std::uint8_t> dense_bytes;
        dense_bytes.reserve(okvs.DenseCells().size() * ppaveq::PhysicalCell{}.size());
        for (const auto &cell : okvs.DenseCells()) dense_bytes.insert(dense_bytes.end(), cell.begin(), cell.end());
        channel.Send(7, dense_bytes);
        const auto map_bytes = pir.SerializeMap();
        channel.Send(9, map_bytes);
        const auto [key_type, key_bytes] = channel.ReceiveFrame(64U * 1024U * 1024U);
        if (key_type != 10) throw std::runtime_error("expected offline PIR key frame");
        pir.InstallPublicKeys(key_bytes);
        channel.Send(11, {});
        channel.ResetCounters();
        const auto online_start = std::chrono::steady_clock::now();

        std::array<std::uint8_t, 32> query{};
        if (channel.Receive(query) != 1) throw std::runtime_error("expected OPRF query frame");
        const auto response = oprf.EvaluateQueries(query);
        channel.Send(2, response);
        const auto oprf_done = std::chrono::steady_clock::now();
        const auto [pir_type, pir_bytes] = channel.ReceiveFrame(64U * 1024U * 1024U);
        if (pir_type != 3) throw std::runtime_error("expected PIR query frame");
        const auto pir_queries = pir.DeserializeQueries(pir_bytes);
        const auto pir_responses = pir.Respond(pir_queries);
        const auto pir_done = std::chrono::steady_clock::now();
        const auto serialized_responses = pir.SerializeResponses(pir_responses);
        channel.Send(4, serialized_responses);
        ppaveq::Step11ServerInput step11_input{};
        step11_input.aes_key = kAesKey;
        do {
            if (RAND_bytes(reinterpret_cast<unsigned char *>(&step11_input.beta), sizeof(step11_input.beta)) != 1) {
                throw std::runtime_error("RAND_bytes failed");
            }
        } while (step11_input.beta == 0);
        std::uint64_t aggregate_beta = step11_input.beta;
        std::uint64_t leader_share_bytes = 0;
        if (server_count > 1 && server_id != 1) {
            ppaveq::CountingChannel share_channel(ppaveq::ConnectTcpRetry(
                "127.0.0.1", static_cast<std::uint16_t>(share_base_port + server_id)));
            std::array<std::uint8_t, 8> encoded_beta{};
            ppaveq::StoreU64BE(step11_input.beta, encoded_beta);
            share_channel.Send(20, encoded_beta);
            leader_share_bytes += share_channel.SentBytes();
        }
        const auto step11 = ppaveq::RunStep11Server(
            step11_input, static_cast<std::uint16_t>(port + 1));
        if (server_count > 1 && server_id == 1) {
            for (std::uint64_t peer = 2; peer <= server_count; ++peer) {
                ppaveq::CountingChannel share_channel(ppaveq::ListenAndAcceptTcp(
                    static_cast<std::uint16_t>(share_base_port + peer)));
                std::array<std::uint8_t, 8> encoded_beta{};
                if (share_channel.Receive(encoded_beta) != 20) throw std::runtime_error("expected beta share");
                aggregate_beta += ppaveq::LoadU64BE(encoded_beta);
                leader_share_bytes += share_channel.ReceivedBytes();
            }
            ppaveq::CountingChannel result_channel(ppaveq::ListenAndAcceptTcp(leader_result_port));
            std::array<std::uint8_t, 8> encoded_sum{};
            ppaveq::StoreU64BE(aggregate_beta, encoded_sum);
            result_channel.Send(21, encoded_sum);
            leader_share_bytes += result_channel.SentBytes();
        }
        const auto step11_done = std::chrono::steady_clock::now();
        std::cout << "SERVER_ONLINE_BYTES="
                  << channel.SentBytes() + channel.ReceivedBytes() + step11.communication_bytes
                  << " ROUND=" << round
                  << " SERVER_ID=" << server_id
                  << " LEADER_SHARE_BYTES=" << leader_share_bytes
                  << " MAIN_BYTES=" << channel.SentBytes() + channel.ReceivedBytes()
                  << " STEP11_BYTES=" << step11.communication_bytes
                  << " BASE_OT_BYTES=" << step11.base_ot_communication_bytes
                  << " OPRF_MS=" << std::chrono::duration<double, std::milli>(oprf_done - online_start).count()
                  << " PIR_MS=" << std::chrono::duration<double, std::milli>(pir_done - oprf_done).count()
                  << " STEP11_MS=" << std::max(0.0,
                         std::chrono::duration<double, std::milli>(step11_done - pir_done).count() - step11.base_ot_ms)
                  << " STEP11_WALL_MS=" << std::chrono::duration<double, std::milli>(step11_done - pir_done).count()
                  << " BASE_OT_MS=" << step11.base_ot_ms << '\n';
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "PPAVEQ_SERVER_FAIL " << error.what() << '\n';
        return 1;
    }
}
