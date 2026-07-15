#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>

#include "abycore/aby/abyparty.h"
#include "abycore/circuit/booleancircuits.h"
#include "abycore/sharing/sharing.h"
#include "aescircuit.h"

namespace {

constexpr std::array<std::uint8_t, 16> kKey{
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
constexpr std::array<std::uint8_t, 16> kPlaintext{
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
constexpr std::array<std::uint8_t, 16> kCiphertext{
    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
    0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
constexpr std::uint64_t kBeta = 0x0123456789abcdefULL;

e_role ParseRole(const char *value)
{
    if (std::string(value) == "client") return CLIENT;
    if (std::string(value) == "server") return SERVER;
    throw std::invalid_argument("role must be client or server");
}

}

int main(int argc, char **argv)
{
    try {
        if (argc != 3 && argc != 4) {
            std::cerr << "usage: ppaveq_step11_component <client|server> <port> [mismatch]\n";
            return 2;
        }
        const auto role = ParseRole(argv[1]);
        const auto port = static_cast<std::uint16_t>(std::stoul(argv[2]));
        const bool mismatch = argc == 4 && std::string(argv[3]) == "mismatch";
        ABYParty party(role, "127.0.0.1", port, get_sec_lvl(128), 64, 1, MT_OT, 4000000);
        auto &sharings = party.GetSharings();
        auto *circ = static_cast<BooleanCircuit *>(sharings[S_YAO]->GetCircuitBuildRoutine());

        std::array<std::uint8_t, 32> client_plaintexts{};
        std::array<std::uint8_t, 32> client_expected{};
        std::memcpy(client_plaintexts.data(), kPlaintext.data(), kPlaintext.size());
        std::memcpy(client_plaintexts.data() + 16, kPlaintext.data(), kPlaintext.size());
        std::memcpy(client_expected.data(), kCiphertext.data(), kCiphertext.size());
        std::memcpy(client_expected.data() + 16, kCiphertext.data(), kCiphertext.size());
        if (mismatch) {
            client_expected[0] ^= 0x01U;
        }

        std::array<std::uint8_t, AES_EXP_KEY_BYTES> expanded_key{};
        ExpandKey(expanded_key.data(), kKey.data());
        auto *plain = circ->PutSIMDINGate(2, client_plaintexts.data(), 128, CLIENT);
        auto *expected = circ->PutSIMDINGate(2, client_expected.data(), 128, CLIENT);
        auto *key = circ->PutINGate(expanded_key.data(), AES_EXP_KEY_BITS, SERVER);
        key = circ->PutRepeaterGate(2, key);
        auto *cipher = BuildAESCircuit(plain, key, circ, false);
        auto *matches = circ->PutEQGate(cipher, expected);
        auto *beta = circ->PutINGate(kBeta, 64, SERVER);
        auto *zero = circ->PutCONSGate(static_cast<std::uint64_t>(0), 64);
        auto *alpha = circ->PutMUXGate(beta, zero, matches);
        alpha = circ->PutOUTGate(alpha, CLIENT);

        party.ExecCircuit();
        if (role == CLIENT) {
            const auto result = alpha->get_clear_value<std::uint64_t>();
            const auto expected_alpha = mismatch ? 0ULL : kBeta;
            if (result != expected_alpha) {
                throw std::runtime_error("Step11 alpha selection does not match the AES comparison");
            }
            std::cout << "STEP11_COMPONENT_PASS alpha=" << result
                      << " mismatch=" << mismatch << '\n';
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "STEP11_COMPONENT_FAIL " << error.what() << '\n';
        return 1;
    }
}
