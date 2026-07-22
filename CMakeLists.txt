cmake_minimum_required(VERSION 3.24)

set(STATELIFT_VERSION "0.1.0" CACHE STRING "StateLift version")
project(StateLift VERSION ${STATELIFT_VERSION} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /permissive-)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

find_package(Qt6 6.10 REQUIRED COMPONENTS Core)
qt_standard_project_setup()
set(CMAKE_AUTORCC ON)

enable_testing()
add_subdirectory(src)
add_subdirectory(tests)
