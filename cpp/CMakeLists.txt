cmake_minimum_required(VERSION 3.25)
project(vantage_cpp LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(VANTAGE_ENABLE_SANITIZERS "Enable ASan + UBSan on Clang/GCC" OFF)
option(VANTAGE_BUILD_BENCH "Build Google Benchmark targets" OFF)

if(VANTAGE_ENABLE_SANITIZERS AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# 1. libsecp256k1 (pinned submodule)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/secp256k1 EXCLUDE_FROM_ALL)

# 2. evmone + intx (pinned submodules)
set(HUNTER_ENABLED OFF CACHE BOOL "" FORCE)
set(EVMONE_TOOLS OFF CACHE BOOL "" FORCE)
set(EVMONE_TESTING OFF CACHE BOOL "" FORCE)
set(EVMONE_INTX_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/intx" CACHE PATH "" FORCE)
set(EVMONE_X86_64_ARCH_LEVEL 1 CACHE STRING "" FORCE)
add_subdirectory(third_party/evmone EXCLUDE_FROM_ALL)
if(TARGET evmone-standalone)
    set_target_properties(evmone-standalone PROPERTIES EXCLUDE_FROM_ALL TRUE LINKER_LANGUAGE CXX)
endif()

# 3. libvdecode
add_library(vdecode STATIC
    decode/src/decode.cpp
)
target_include_directories(vdecode PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/decode/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/secp256k1/include
)
target_compile_features(vdecode PUBLIC cxx_std_23)
target_link_libraries(vdecode PUBLIC secp256k1)
if(MSVC)
    target_compile_options(vdecode PRIVATE /O2 /W3 /EHsc)
else()
    target_compile_options(vdecode PRIVATE -O3 -Wall -Wextra)
endif()

# 4. libvreplay
add_library(vreplay STATIC
    replay/src/replay.cpp
)
target_include_directories(vreplay PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/replay/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/evmone/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/evmone/evmc/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/intx/include
)
target_compile_features(vreplay PUBLIC cxx_std_23)
target_link_libraries(vreplay PUBLIC evmone evmone_precompiles evmc intx)
if(MSVC)
    target_compile_options(vreplay PRIVATE /O2 /W3 /EHsc)
else()
    target_compile_options(vreplay PRIVATE -O3 -Wall -Wextra)
endif()

# 5. Google Benchmark (optional)
if(VANTAGE_BUILD_BENCH)
    set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
    add_subdirectory(third_party/benchmark EXCLUDE_FROM_ALL)
    add_executable(vantage_cpp_bench bench/bench_decode.cpp)
    target_link_libraries(vantage_cpp_bench PRIVATE vdecode benchmark::benchmark)
endif()
