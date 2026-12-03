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

if(TARGET desattack)
    add_test(NAME attack.bruteforce COMMAND desattack --selftest --unknown-bits 16 --threads 4)
    add_test(NAME attack.bruteforce_comp COMMAND desattack --selftest --unknown-bits 16 --complement)
endif()
if(TARGET linattack)
    add_test(NAME attack.lat COMMAND linattack --lat)
    add_test(NAME attack.linear_measure COMMAND linattack --measure --rounds 2 --trials 60)
    # Algorithm 1 must reach 100% once there are enough pairs (large S5 bias).
    add_test(NAME attack.linear_recover COMMAND linattack --recover --rounds 1 --pairs 256 --trials 200)
    set_tests_properties(attack.linear_recover PROPERTIES PASS_REGULAR_EXPRESSION "256   100.0%")
endif()
if(TARGET descli)
    add_test(NAME descli.cli
        COMMAND ${CMAKE_COMMAND}
            -DDESCLI=$<TARGET_FILE:descli>
            -DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_work
            -DHAS_TRACE=${DES_ENABLE_TRACE}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/run_cli_tests.cmake)
endif()
