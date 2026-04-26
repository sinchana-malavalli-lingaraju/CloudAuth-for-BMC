cmake_minimum_required(VERSION 3.16)
project(CloudAuth_for_BMC VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Dependencies ──────────────────────────────────────────────────────────────
find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)

# nlohmann/json — use FetchContent if not found via package manager
find_package(nlohmann_json 3.10 QUIET)
if(NOT nlohmann_json_FOUND)
    include(FetchContent)
    FetchContent_Declare(nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    )
    FetchContent_MakeAvailable(nlohmann_json)
endif()

# ── Library target ────────────────────────────────────────────────────────────
add_library(cloudauth_lib
    src/config.cpp
    src/token_cache.cpp
    src/azure_ad_client.cpp
    src/redfish_client.cpp
    src/auth_proxy.cpp
)

target_include_directories(cloudauth_lib PUBLIC include)

target_link_libraries(cloudauth_lib
    PUBLIC
        CURL::libcurl
        OpenSSL::SSL
        OpenSSL::Crypto
        nlohmann_json::nlohmann_json
)

target_compile_options(cloudauth_lib PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Wpedantic>
    $<$<CXX_COMPILER_ID:MSVC>:/W4>
)

# ── Main executable ───────────────────────────────────────────────────────────
add_executable(cloudauth src/main.cpp)
target_link_libraries(cloudauth PRIVATE cloudauth_lib)

# ── Tests ─────────────────────────────────────────────────────────────────────
enable_testing()

add_executable(test_token_cache tests/test_token_cache.cpp)
target_link_libraries(test_token_cache PRIVATE cloudauth_lib)
add_test(NAME TokenCache COMMAND test_token_cache)

add_executable(test_azure_ad_client tests/test_azure_ad_client.cpp)
target_link_libraries(test_azure_ad_client PRIVATE cloudauth_lib)
add_test(NAME AzureAdClient COMMAND test_azure_ad_client)

# ── Install ───────────────────────────────────────────────────────────────────
install(TARGETS cloudauth RUNTIME DESTINATION bin)
install(DIRECTORY include/ DESTINATION include/cloudauth)
