cmake_minimum_required(VERSION 3.10.2)
project(tunproxy C)

add_library(tun2http SHARED
        src/main/cpp/auth.c
        src/main/cpp/bytebuf.c
        src/main/cpp/dhcp.c
        src/main/cpp/engine.c
        src/main/cpp/fake_dns.c
        src/main/cpp/http_request.c
        src/main/cpp/icmp.c
        src/main/cpp/jni_bridge.c
        src/main/cpp/packet.c
        src/main/cpp/proxy_handshake.c
        src/main/cpp/sni.c
        src/main/cpp/tcp.c
        src/main/cpp/udp.c)

set_target_properties(tun2http PROPERTIES C_STANDARD 11 C_EXTENSIONS ON)
target_compile_options(tun2http PRIVATE -Wall -Wextra -fvisibility=hidden)
target_link_libraries(tun2http log)

# 16KB page size support (Android 15+ devices and emulator images with 16KB pages).
# 64-bit ABIs (arm64-v8a / x86_64) must align ELF LOAD segments to 16KB.
if(ANDROID_ABI STREQUAL "arm64-v8a" OR ANDROID_ABI STREQUAL "x86_64")
    target_link_options(tun2http PRIVATE -Wl,-z,max-page-size=16384)
endif()
