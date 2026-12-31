# HttpsDemo and the library it uses. build.sh runs this in the Retro68 container.
cmake_minimum_required(VERSION 3.13)
project(HttpsDemo C)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -m68000 -Os -Wall -Wno-pointer-sign -Wno-array-bounds -std=gnu99")
include_directories(../OmLib ../Common .)
add_library(OmLib STATIC ../OmLib/OmLib.c)
add_application(HttpsDemo HttpsDemo.c Hs.c TlsCore.c X509.c Log.c OmSteps.c Net.c Pane.c ../Common/Text.c
    HttpsDemo.r root.r CREATOR "OMhs")
target_link_libraries(HttpsDemo OmLib)
