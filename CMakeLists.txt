cmake_minimum_required(VERSION 3.16)
project(DeepTraceAI VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)

if(WIN32)
    option(ENABLE_LIVE_CAPTURE "Enable Npcap/libpcap live packet capture" ON)
else()
    option(ENABLE_LIVE_CAPTURE "Enable Npcap/libpcap live packet capture" OFF)
endif()

# Configurable Npcap SDK path on Windows (defaults to ENV{NPCAP_SDK_DIR} or E:/npcap-sdk)
if(DEFINED ENV{NPCAP_SDK_DIR} AND NOT "$ENV{NPCAP_SDK_DIR}" STREQUAL "")
    set(DEFAULT_NPCAP_SDK_DIR "$ENV{NPCAP_SDK_DIR}")
else()
    set(DEFAULT_NPCAP_SDK_DIR "E:/npcap-sdk")
endif()

set(NPCAP_SDK_DIR "${DEFAULT_NPCAP_SDK_DIR}" CACHE PATH "Path to the Npcap SDK directory")

include_directories(${CMAKE_SOURCE_DIR}/include)

# Existing offline packet analyzer CLI
add_executable(packet_analyzer
    src/main.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

# Modular multi-threaded DPI engine (offline PCAP + optional Npcap/libpcap live capture)
add_executable(dpi_engine
    src/main_dpi.cpp
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/live_capture.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)
target_link_libraries(dpi_engine PRIVATE Threads::Threads)

if(ENABLE_LIVE_CAPTURE)
    target_compile_definitions(dpi_engine PRIVATE ENABLE_LIVE_CAPTURE=1)

    if(WIN32)
        find_path(NPCAP_INCLUDE_DIR
            NAMES pcap.h
            PATHS "${NPCAP_SDK_DIR}/Include"
            NO_DEFAULT_PATH
        )

        if(CMAKE_SIZEOF_VOID_P EQUAL 8)
            set(NPCAP_LIB_SUBDIR "Lib/x64")
        else()
            set(NPCAP_LIB_SUBDIR "Lib")
        endif()

        find_library(NPCAP_WPCAP_LIBRARY
            NAMES wpcap
            PATHS "${NPCAP_SDK_DIR}/${NPCAP_LIB_SUBDIR}"
            NO_DEFAULT_PATH
        )
        find_library(NPCAP_PACKET_LIBRARY
            NAMES Packet
            PATHS "${NPCAP_SDK_DIR}/${NPCAP_LIB_SUBDIR}"
            NO_DEFAULT_PATH
        )

        if(NOT NPCAP_INCLUDE_DIR OR NOT NPCAP_WPCAP_LIBRARY OR NOT NPCAP_PACKET_LIBRARY)
            message(FATAL_ERROR
                "Npcap SDK not found in '${NPCAP_SDK_DIR}'. "
                "Pass -DNPCAP_SDK_DIR=<path> pointing to the Npcap SDK root containing Include/ and Lib/x64/.")
        endif()

        target_include_directories(dpi_engine PRIVATE "${NPCAP_INCLUDE_DIR}")
        target_link_libraries(dpi_engine PRIVATE
            "${NPCAP_WPCAP_LIBRARY}"
            "${NPCAP_PACKET_LIBRARY}"
            ws2_32
        )
    else()
        find_path(PCAP_INCLUDE_DIR NAMES pcap.h pcap/pcap.h)
        find_library(PCAP_LIBRARY NAMES pcap)

        if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
            message(FATAL_ERROR
                "libpcap development headers/library not found. "
                "Install libpcap-dev or configure with -DENABLE_LIVE_CAPTURE=OFF.")
        endif()

        target_include_directories(dpi_engine PRIVATE "${PCAP_INCLUDE_DIR}")
        target_link_libraries(dpi_engine PRIVATE "${PCAP_LIBRARY}")
    endif()
else()
    target_compile_definitions(dpi_engine PRIVATE ENABLE_LIVE_CAPTURE=0)
endif()
