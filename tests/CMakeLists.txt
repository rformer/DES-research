add_executable(des_tests
    test_main.c
    test_tables.c
    test_kat.c
    test_keys.c
    test_tdes.c
    test_modes.c
    test_padding.c
    test_cavp.c)

target_link_libraries(des_tests PRIVATE des des_warnings)
target_include_directories(des_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(des_tests PRIVATE
    DES_CAVP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/vectors/cavp")

foreach(suite IN ITEMS tables kat keys tdes modes padding cavp)
    add_test(NAME des.${suite} COMMAND des_tests ${suite})
endforeach()

if(TARGET descli)
    add_test(NAME descli.cli
        COMMAND ${CMAKE_COMMAND}
            -DDESCLI=$<TARGET_FILE:descli>
            -DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_work
            -DHAS_TRACE=${DES_ENABLE_TRACE}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/run_cli_tests.cmake)
endif()
