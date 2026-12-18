cmake_minimum_required(VERSION 3.24)
project(sec LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(sec
    src/main.cpp
    src/etw_ingest.cpp
    src/evtx_mmap.cpp
    src/cold_sink.cpp
)

target_include_directories(sec PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(sec PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    UNICODE
    _UNICODE
)

if(MSVC)
    target_compile_options(sec PRIVATE
        /std:c++20
        /O2
        /W4
        /permissive-
        /EHsc
    )
else()
    target_compile_options(sec PRIVATE
        -std=c++20
        -O3
        -Wall
        -Wextra
    )
endif()

target_link_libraries(sec PRIVATE
    advapi32
    tdh
    kernel32
)
