qt_add_executable(statelift_tests test_main.cpp)
target_link_libraries(statelift_tests PRIVATE statelift_core Qt6::Core)
add_test(NAME statelift_tests COMMAND statelift_tests)
