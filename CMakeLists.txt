cmake_minimum_required(VERSION 3.24)
project(ppaveq_cpp LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(PPAVEQ_LOCAL_PREFIX "${CMAKE_CURRENT_SOURCE_DIR}/local"
    CACHE PATH "Project-local dependency installation prefix")
list(PREPEND CMAKE_PREFIX_PATH "${PPAVEQ_LOCAL_PREFIX}")
list(PREPEND CMAKE_MODULE_PATH
  "${PPAVEQ_LOCAL_PREFIX}/lib/cmake/ENCRYPTO_utils"
)

find_package(Threads REQUIRED)
find_package(Boost REQUIRED COMPONENTS system thread)
find_package(OpenSSL REQUIRED)
if(NOT TARGET RELIC::relic)
  add_library(RELIC::relic INTERFACE IMPORTED)
endif()
find_package(SEAL 4.1 CONFIG REQUIRED)
find_package(OTExtension CONFIG REQUIRED)
find_package(ENCRYPTO_utils CONFIG REQUIRED)
find_package(GMP REQUIRED)
set(VOLEPSI_THIRDPARTY_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/volepsi/out/install/linux"
    CACHE PATH "Pinned Vole-PSI dependency prefix" FORCE)
find_package(volePSI CONFIG REQUIRED)

set(APSI_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/APSI")
set(APSI_COMMON "${APSI_ROOT}/common")

add_library(ppaveq_apsi_oprf STATIC
  ${APSI_COMMON}/apsi/item.cpp
  ${APSI_COMMON}/apsi/log.cpp
  ${APSI_COMMON}/apsi/thread_pool_mgr.cpp
  ${APSI_COMMON}/apsi/util/label_encryptor.cpp
  ${APSI_COMMON}/apsi/util/stopwatch.cpp
  ${APSI_COMMON}/apsi/util/utils.cpp
  ${APSI_COMMON}/apsi/oprf/ecpoint.cpp
  ${APSI_COMMON}/apsi/oprf/oprf_sender.cpp
  ${APSI_COMMON}/apsi/oprf/oprf_receiver.cpp
  ${APSI_COMMON}/apsi/fourq/crypto_util.c
  ${APSI_COMMON}/apsi/fourq/eccp2_core.c
  ${APSI_COMMON}/apsi/fourq/eccp2_no_endo.c
  ${APSI_COMMON}/apsi/fourq/eccp2.c
  ${APSI_COMMON}/apsi/fourq/hash_to_curve.c
  ${APSI_COMMON}/apsi/fourq/random.c
  ${APSI_COMMON}/apsi/fourq/amd64/consts.c
  ${APSI_COMMON}/apsi/fourq/amd64/fp2_1271_AVX2.S
)

target_include_directories(ppaveq_apsi_oprf
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src/third_party_compat
    ${CMAKE_CURRENT_BINARY_DIR}/generated
    ${APSI_COMMON}
)
target_compile_definitions(ppaveq_apsi_oprf PUBLIC
  HAVE_CONFIG
  USE_SECURE_SEED
  USE_ENDO=true
  __LINUX__
  _AMD64_
  _AVX2_
  _ASM_
)
target_compile_options(ppaveq_apsi_oprf PRIVATE -O3 -DNDEBUG -fno-strict-aliasing -march=native)
target_link_libraries(ppaveq_apsi_oprf PUBLIC SEAL::seal Threads::Threads)

add_executable(ppaveq_component_test tests/component_main.cpp)
target_link_libraries(ppaveq_component_test PRIVATE ppaveq_apsi_oprf ppaveq_common visa::volePSI)
target_compile_options(ppaveq_component_test PRIVATE -O3 -DNDEBUG -march=native)

add_executable(ppaveq_step11_component
  src/step11/step11_component.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ABY/src/examples/aes/common/aescircuit.cpp
)
target_include_directories(ppaveq_step11_component PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ABY/src
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ABY/src/examples/aes/common
  ${PPAVEQ_LOCAL_PREFIX}/include
)
target_link_libraries(ppaveq_step11_component PRIVATE
  ${PPAVEQ_LOCAL_PREFIX}/lib/libaby.a
  OTExtension::otextension
  ENCRYPTO_utils::encrypto_utils
  ${PPAVEQ_LOCAL_PREFIX}/lib/librelic_s.a
  GMP::GMPXX
  GMP::GMP
  Threads::Threads
)
target_compile_options(ppaveq_step11_component PRIVATE -O3 -DNDEBUG -march=native)

add_library(ppaveq_step11 STATIC
  src/step11/step11_runner.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ABY/src/examples/aes/common/aescircuit.cpp
)
target_include_directories(ppaveq_step11 PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ABY/src
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ABY/src/examples/aes/common
  ${PPAVEQ_LOCAL_PREFIX}/include
)
target_link_libraries(ppaveq_step11 PRIVATE
  ${PPAVEQ_LOCAL_PREFIX}/lib/libaby.a
  OTExtension::otextension
  ENCRYPTO_utils::encrypto_utils
  ${PPAVEQ_LOCAL_PREFIX}/lib/librelic_s.a
  GMP::GMPXX
  GMP::GMP
  Threads::Threads
)
target_compile_options(ppaveq_step11 PRIVATE -O3 -DNDEBUG -march=native)

add_library(ppaveq_common STATIC
  src/common/bytes.cpp
  src/okvs/paxos_adapter.cpp
  src/oprf/apsi_oprf_adapter.cpp
  src/pir/batchpir_adapter.cpp
  src/network/counting_channel.cpp
  src/network/socket_utils.cpp
)
target_include_directories(ppaveq_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(ppaveq_common PUBLIC OpenSSL::Crypto Threads::Threads visa::volePSI ppaveq_batchpir ppaveq_apsi_oprf)
target_compile_options(ppaveq_common PRIVATE -O3 -DNDEBUG -march=native)

set(BATCHPIR_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/third_party/vectorized_batchpir)
add_library(ppaveq_batchpir STATIC
  ${BATCHPIR_ROOT}/src/batchpirclient.cpp
  ${BATCHPIR_ROOT}/src/batchpirparams.cpp
  ${BATCHPIR_ROOT}/src/batchpirserver.cpp
  ${BATCHPIR_ROOT}/src/client.cpp
  ${BATCHPIR_ROOT}/src/pirparams.cpp
  ${BATCHPIR_ROOT}/src/server.cpp
)
target_include_directories(ppaveq_batchpir PUBLIC ${BATCHPIR_ROOT} ${BATCHPIR_ROOT}/header)
target_link_libraries(ppaveq_batchpir PUBLIC SEAL::seal)
target_compile_options(ppaveq_batchpir PRIVATE -O3 -DNDEBUG -march=native)

add_executable(ppaveq_server src/app/server_main.cpp)
target_link_libraries(ppaveq_server PRIVATE ppaveq_common ppaveq_step11)
target_compile_options(ppaveq_server PRIVATE -O3 -DNDEBUG -march=native)

add_executable(ppaveq_client src/app/client_main.cpp)
target_link_libraries(ppaveq_client PRIVATE ppaveq_common ppaveq_step11)
target_compile_options(ppaveq_client PRIVATE -O3 -DNDEBUG -march=native)
