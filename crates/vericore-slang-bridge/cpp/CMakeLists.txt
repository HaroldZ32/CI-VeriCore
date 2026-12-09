cmake_minimum_required(VERSION 3.20)
project(vericore_slang_bridge_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(VERICORE_SLANG_PREFIX "" CACHE PATH "Path to installed libslang prefix")
set(VERICORE_CXXBRIDGE_INCLUDE "" CACHE PATH "Path to generated cxxbridge include directory")

add_library(vericore_slang_bridge_cpp STATIC
    bridge.cpp
)

target_include_directories(vericore_slang_bridge_cpp PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${VERICORE_SLANG_PREFIX}/include"
    "${VERICORE_CXXBRIDGE_INCLUDE}"
)
