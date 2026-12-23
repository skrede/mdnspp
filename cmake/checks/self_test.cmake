cmake_minimum_required(VERSION 3.25)

if (NOT DEFINED WORK OR NOT DEFINED SOURCE)
    message(FATAL_ERROR "pass -DWORK=<scratch dir> and -DSOURCE=<source tree>")
endif ()

function(self_test_fixture guard path text)
    file(WRITE "${WORK}/${guard}/${path}" "${text}")
endfunction()

function(self_test_expect guard path line)
    execute_process(COMMAND "${CMAKE_COMMAND}" "-DROOT=${WORK}/${guard}"
        -P "${SOURCE}/cmake/checks/${guard}.cmake"
        RESULT_VARIABLE status OUTPUT_VARIABLE out ERROR_VARIABLE err)
    set(report "${out}${err}")
    string(FIND "${report}" "${path}:${line}:" at)
    if (status EQUAL 0 OR at EQUAL -1)
        message(FATAL_ERROR "${guard} did not fail on ${path}:${line} (status ${status}):\n${report}")
    endif ()
    message(STATUS "${guard} failed on its fixture as expected (status ${status}):\n${report}")
endfunction()

file(REMOVE_RECURSE "${WORK}")

string(CONCAT attribute "[[no" "discard]]")
self_test_fixture(nodiscard lib/bad.h "int first();\nint second();\n${attribute} int third();\n")
self_test_expect(nodiscard lib/bad.h 3)

string(CONCAT directive "us" "ing name" "space std;")
self_test_fixture(using_namespace lib/bad.h "int first();\n${directive}\nint third();\n")
self_test_expect(using_namespace lib/bad.h 2)

string(CONCAT requirement "PKG" "-01")
self_test_fixture(planning_ids docs/bad.md "first line\nsecond line\nsee ${requirement} for the rationale\n")
self_test_expect(planning_ids docs/bad.md 3)

self_test_fixture(include_order examples/bad.cpp "#include \"mdnspp/aa.h\"\n\n#include \"mdnspp/b.h\"\n")
self_test_expect(include_order examples/bad.cpp 3)
