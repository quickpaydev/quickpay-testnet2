cmake_minimum_required(VERSION 3.20)
project(QuickPayChain VERSION 1.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

add_library(quickpay_core STATIC
    src/crypto/crypto.cpp
    src/core/decimal.cpp
    src/core/address.cpp
    src/core/json_canonical.cpp
    src/core/network.cpp
    src/core/qr_code.cpp
    src/wire/tlv_wire.cpp
    src/chain/transaction.cpp
    src/chain/merkle.cpp
    src/chain/block.cpp
    src/chain/state.cpp
    src/storage/block_store.cpp
    src/node/mempool.cpp
    src/node/mining_pool.cpp
    src/miner/miner_engine.cpp
    src/net/tcp_socket.cpp
    src/net/p2p_protocol.cpp
    src/node/node.cpp
    src/rpc/rpc_server.cpp
)

target_include_directories(quickpay_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(WIN32)
    target_link_libraries(quickpay_core PUBLIC ws2_32 bcrypt)
endif()

add_executable(quickpay_demo src/app/demo_main.cpp)
target_link_libraries(quickpay_demo PRIVATE quickpay_core)

add_executable(quickpay_node src/app/node_main.cpp)
target_link_libraries(quickpay_node PRIVATE quickpay_core)

add_executable(quickpay_miner src/app/miner_main.cpp)
target_link_libraries(quickpay_miner PRIVATE quickpay_core)

add_executable(quickpay_wallet src/app/wallet_main.cpp)
target_link_libraries(quickpay_wallet PRIVATE quickpay_core)

add_executable(quickpay_cli src/app/cli_main.cpp)
target_link_libraries(quickpay_cli PRIVATE quickpay_core)

add_executable(quickpay_tests tests/unit/test_quickpay.cpp)
target_link_libraries(quickpay_tests PRIVATE quickpay_core)

add_executable(quickpay_node_tests tests/integration/test_node_network.cpp)
target_link_libraries(quickpay_node_tests PRIVATE quickpay_core)

find_package(Qt6 COMPONENTS Widgets QUIET)
if(Qt6Widgets_FOUND)
    add_executable(quickpay_qt WIN32 src/app/qt_main.cpp)
    target_link_libraries(quickpay_qt PRIVATE quickpay_core Qt6::Widgets)
    set_target_properties(quickpay_qt PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/qt")
endif()

enable_testing()
add_test(NAME QuickPayTests COMMAND quickpay_tests)
add_test(NAME QuickPayNodeTests COMMAND quickpay_node_tests)
