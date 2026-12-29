cmake_minimum_required(VERSION 3.13)
project(sockets_app C)

if(WIN32)
  message(FATAL_ERROR "Windows is not supported yet; see 'Portability' in README.md")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Debug or Release" FORCE)
endif()
option(ENABLE_SANITIZERS "Build with AddressSanitizer and UBSan" OFF)

find_package(OpenSSL 1.1.1 REQUIRED)

add_executable(sockets_app
  main.c
  client/client.c client/transfer.c
  server/server.c server/relay.c server/users.c server/ratelimit.c
  common/protocol.c common/conn.c common/tls.c common/util.c common/config.c)

target_include_directories(sockets_app PRIVATE include common client server)
target_compile_definitions(sockets_app PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE
                           _FILE_OFFSET_BITS=64)
target_compile_options(sockets_app PRIVATE -Wall -Wextra -Wpedantic -Wshadow
                       -Wconversion -Wno-sign-conversion)
target_link_libraries(sockets_app PRIVATE OpenSSL::SSL OpenSSL::Crypto)
set_target_properties(sockets_app PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

if(ENABLE_SANITIZERS)
  target_compile_options(sockets_app PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -g)
  target_link_options(sockets_app PRIVATE -fsanitize=address,undefined)
endif()
