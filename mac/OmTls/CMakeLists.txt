# OmTls and the library it uses. build.sh runs this in the Retro68 container.
cmake_minimum_required(VERSION 3.13)
project(OmTls C)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -m68000 -Os -Wall -Wno-pointer-sign -Wno-array-bounds")
include_directories(../OmLib ../Common .)
add_library(OmLib STATIC ../OmLib/OmLib.c)
add_application(OmTls OmTls.c TlsData.c ../Common/Text.c OmTls.r CREATOR "OMtl")
target_link_libraries(OmTls OmLib)
