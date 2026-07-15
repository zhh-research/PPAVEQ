# PPAVEQ

## Dependencies

PPAVEQ requires Linux on x86-64 with AVX2, a C++20 compiler, CMake 3.24 or
newer, Ninja, Boost.System, Boost.Thread, and OpenSSL.

Build the revisions listed in `THIRD_PARTY.lock`. Install GMP, Microsoft SEAL,
ABY, ENCRYPTO_utils, OTExtension, and RELIC under `local/`. Keep the source
trees of APSI, vectorized_batchpir, ABY, and volepsi under `third_party/`:

```text
local/
third_party/APSI/
third_party/ABY/
third_party/vectorized_batchpir/
third_party/volepsi/
```

Before compiling the dependencies, apply the replacements in `patches/`.
Files in `patches/vectorized_batchpir/` replace the same files under the
dependency's `src/` and `header/` directories (`utils.h` belongs in `src/`).
The two files in `patches/encrypto_utils/` replace `timer.cpp` and `timer.h` in
ABY's `extern/ENCRYPTO_utils/src/ENCRYPTO_utils/` directory.

## Build

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$PWD/local;$PWD/third_party/volepsi/out/install/linux" \
  -DCMAKE_MODULE_PATH="$PWD/local/lib/cmake/ENCRYPTO_utils"
cmake --build build --target ppaveq_server ppaveq_client --parallel
```

## Run

For one server with 16,384 records, start the server and then the client in
separate terminals:

```bash
./build/ppaveq_server 30000 1 16384
```

```bash
./build/ppaveq_client 127.0.0.1 30000
```

For two servers, start both servers before the client:

```bash
./build/ppaveq_server 30000 1 16384 1 2 31000 32000 1
./build/ppaveq_server 30002 1 16384 2 2 31000 32000 1
./build/ppaveq_client 127.0.0.1 30000 2 32000 2
```

The server arguments are `port`, `rounds`, `item-count`, `server-id`,
`server-count`, `share-base-port`, `leader-result-port`, and `hit`. Server
ports are spaced by two because Step 11 uses the following port. The client
arguments are `host`, `base-port`, `server-count`, `leader-result-port`, and
the optional expected number of hits.
