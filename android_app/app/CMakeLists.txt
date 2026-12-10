cmake_minimum_required(VERSION 3.10.2)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src/main/cpp)
set(EXECUTABLE_OUTPUT_PATH "${CMAKE_CURRENT_SOURCE_DIR}/src/main/assets/${ANDROID_ABI}")

# 16KB page size support (Android 15+ devices and emulator images with 16KB pages).
# 64-bit ABIs (arm64-v8a / x86_64) must align ELF LOAD segments to 16KB.
if(ANDROID_ABI STREQUAL "arm64-v8a" OR ANDROID_ABI STREQUAL "x86_64")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,max-page-size=16384")
endif()

add_library( # Sets the name of the library.
        tun2http

        # Sets the library as a shared library.
        SHARED

        src/main/cpp/auth.c
        src/main/cpp/dhcp.c
        src/main/cpp/dns.c
        src/main/cpp/icmp.c
        src/main/cpp/ip.c
        src/main/cpp/http.c
        src/main/cpp/tun2http.c
        src/main/cpp/session.c
        src/main/cpp/tcp.c
        src/main/cpp/tls.c
        src/main/cpp/udp.c
        src/main/cpp/util.c
        )

find_library( # Sets the name of the path variable.
        log-lib

        # Specifies the name of the NDK library that
        # you want CMake to locate.
        log)

target_link_libraries( # Specifies the target library.
        tun2http
        ${log-lib}
        )