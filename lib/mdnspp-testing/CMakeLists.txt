set(INCLUDE_DIRECTORY include)

add_library(mdnspp_testing INTERFACE)
add_library(mdnspp::testing ALIAS mdnspp_testing)
set_target_properties(mdnspp_testing PROPERTIES EXPORT_NAME testing)

target_compile_features(mdnspp_testing INTERFACE cxx_std_20)

target_include_directories(mdnspp_testing INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/${INCLUDE_DIRECTORY}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(mdnspp_testing INTERFACE mdnspp mdnspp::inproc)

install(FILES
    ${INCLUDE_DIRECTORY}/mdnspp/testing/mock_policy.h
    ${INCLUDE_DIRECTORY}/mdnspp/testing/mock_executor.h
    ${INCLUDE_DIRECTORY}/mdnspp/testing/mock_socket.h
    ${INCLUDE_DIRECTORY}/mdnspp/testing/mock_receive_queue.h
    ${INCLUDE_DIRECTORY}/mdnspp/testing/mock_timer.h
    ${INCLUDE_DIRECTORY}/mdnspp/testing/test_clock.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/mdnspp/testing
)

install(FILES
    ${INCLUDE_DIRECTORY}/mdnspp/inproc/inproc_harness.h
    ${INCLUDE_DIRECTORY}/mdnspp/inproc/inproc_test_policy.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/mdnspp/inproc
)

install(TARGETS mdnspp_testing EXPORT mdnsppTargets)
