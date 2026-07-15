#include "step11/step11_runner.h"

#include <array>
#include <chrono>
#include <cstring>
#include <string>

#include "abycore/aby/abyparty.h"
#include "abycore/circuit/booleancircuits.h"
#include "abycore/sharing/sharing.h"
#include "aescircuit.h"

namespace ppaveq {
namespace {

constexpr std::array<std::uint8_t, 16> kDeltaTag = {0x11, 0x92, 0x43, 0xa4, 0x55, 0xb6, 0x67, 0xc8, 0x79, 0xda, 0x8b, 0xec, 0x9d, 0xfe, 0xaf, 0x10};
constexpr std::array<std::uint8_t, 16> kDeltaValue = {0xa1, 0x22, 0xb3, 0x34, 0xc5, 0x46, 0xd7, 0x58, 0xe9, 0x6a, 0xfb, 0x7c, 0x0d, 0x8e, 0x1f, 0x90};

Step11Result Run(
    e_role role, const Step11ClientInput &client_input,
    const Step11ServerInput &server_input, std::string_view address, std::uint16_t port)
{
    ABYParty party(role, std::string(address), port, get_sec_lvl(128), 64, 3, MT_OT, 4000000);
    auto &sharings = party.GetSharings();
    auto *circuit = static_cast<BooleanCircuit *>(sharings[S_YAO]->GetCircuitBuildRoutine());

    std::array<std::uint8_t, 32> plaintexts{};
    auto candidate_tag = client_input.candidate_tag;
    auto candidate_eta = client_input.candidate_eta;
    for (std::size_t i = 0; i < 16; ++i) {
        plaintexts[i] = client_input.kappa[i] ^ kDeltaTag[i];
        plaintexts[16 + i] = client_input.kappa[i] ^ kDeltaValue[i];
    }

    std::array<std::uint8_t, AES_EXP_KEY_BYTES> expanded_key{};
    ExpandKey(expanded_key.data(), server_input.aes_key.data());
    auto *plain_share = circuit->PutSIMDINGate(2, plaintexts.data(), 128, CLIENT);
    auto *expected_tag = circuit->PutINGate(candidate_tag.data(), 128, CLIENT);
    auto *eta_share = circuit->PutINGate(candidate_eta.data(), 64, CLIENT);
    auto *key_share = circuit->PutINGate(expanded_key.data(), AES_EXP_KEY_BITS, SERVER);
    auto *simd_key = circuit->PutRepeaterGate(2, key_share);
    auto *cipher_share = BuildAESCircuit(plain_share, simd_key, circuit, false);
    std::uint32_t tag_lane = 0;
    std::uint32_t value_lane = 1;
    auto *computed_tag = circuit->PutSubsetGate(cipher_share, &tag_lane, 1);
    auto *computed_value = circuit->PutSubsetGate(cipher_share, &value_lane, 1);
    auto value_wires = computed_value->get_wires();
    value_wires.resize(64);
    auto *omega = new boolshare(value_wires, circuit);
    auto *matches = circuit->PutEQGate(computed_tag, expected_tag);
    auto *decoded_value = circuit->PutXORGate(eta_share, omega);
    auto *beta = circuit->PutINGate(server_input.beta, 64, SERVER);
    auto *zero = circuit->PutCONSGate(static_cast<std::uint64_t>(0), 64);
    auto *selected_value = circuit->PutMUXGate(decoded_value, zero, matches);
    auto *alpha = circuit->PutSUBGate(selected_value, beta);
    alpha = circuit->PutOUTGate(alpha, CLIENT);

    const auto base_ot_start = std::chrono::steady_clock::now();
    party.ConnectAndBaseOTs();
    const auto base_ot_done = std::chrono::steady_clock::now();
    party.ExecCircuit();

    Step11Result result;
    if (role == CLIENT) result.alpha = alpha->get_clear_value<std::uint64_t>();
    result.communication_bytes =
        GetThreadSentDataForPhase(P_TOTAL) + GetThreadReceivedDataForPhase(P_TOTAL);
    result.base_ot_communication_bytes =
        GetThreadSentDataForPhase(P_BASE_OT) + GetThreadReceivedDataForPhase(P_BASE_OT);
    result.base_ot_ms = std::chrono::duration<double, std::milli>(base_ot_done - base_ot_start).count();
    return result;
}

}

Step11Result RunStep11Client(const Step11ClientInput &input, std::string_view address, std::uint16_t port)
{
    return Run(CLIENT, input, {}, address, port);
}

Step11Result RunStep11Server(const Step11ServerInput &input, std::uint16_t port)
{
    return Run(SERVER, {}, input, "127.0.0.1", port);
}

}
