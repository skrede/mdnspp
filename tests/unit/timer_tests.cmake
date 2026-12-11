make_inproc_subdir_test(timer_contract_reschedule_test           timer_contract/reschedule.cpp)
make_inproc_subdir_test(timer_contract_cancel_test               timer_contract/cancel.cpp)
make_inproc_subdir_test(timer_contract_destruction_test          timer_contract/destruction.cpp)
make_inproc_subdir_test(timer_contract_server_delay_destroy_test timer_contract/server_delay_destroy.cpp)

if (TARGET mdnspp::asio)
    foreach (rig_test IN ITEMS timer_contract_reschedule_test timer_contract_cancel_test timer_contract_destruction_test)
        target_link_libraries(${rig_test} PRIVATE mdnspp::asio)
        target_compile_definitions(${rig_test} PRIVATE MDNSPP_HAS_ASIO=1)
    endforeach ()
endif ()

make_subdir_test(recv_loop_deferred_abort_test recv_loop/deferred_abort.cpp)
