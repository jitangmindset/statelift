qt_add_library(statelift_core STATIC
    Crypto.cpp
    Crypto.h
    Registry.cpp
    Registry.h
    StateLift.cpp
    StateLift.h
    StatePack.cpp
    StatePack.h
)

target_link_libraries(statelift_core PUBLIC Qt6::Core bcrypt advapi32)
target_compile_definitions(statelift_core PUBLIC
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    STATELIFT_VERSION="${STATELIFT_VERSION}"
)
target_include_directories(statelift_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

qt_add_executable(statelift
    main.cpp
    resources.qrc
)
target_link_libraries(statelift PRIVATE statelift_core Qt6::Core)
set_target_properties(statelift PROPERTIES OUTPUT_NAME "statelift")
