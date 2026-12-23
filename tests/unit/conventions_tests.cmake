set(conventions_checks ${mdnspp_SOURCE_DIR}/cmake/checks)

foreach (guard planning_ids nodiscard using_namespace include_order)
    add_test(NAME conventions_${guard}
        COMMAND ${CMAKE_COMMAND} -DROOT=${mdnspp_SOURCE_DIR} -P ${conventions_checks}/${guard}.cmake
    )
    set_tests_properties(conventions_${guard} PROPERTIES LABELS conventions)
endforeach ()

add_test(NAME conventions_self_test
    COMMAND ${CMAKE_COMMAND}
        -DSOURCE=${mdnspp_SOURCE_DIR}
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/conventions_fixture
        -P ${conventions_checks}/self_test.cmake
)
set_tests_properties(conventions_self_test PROPERTIES LABELS conventions)
