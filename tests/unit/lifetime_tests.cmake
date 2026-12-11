make_subdir_test(lifetime_mock_executor_post_test lifetime/mock_executor_post.cpp)
make_subdir_test(lifetime_join_destroy_test       lifetime/join_destroy.cpp)

if (TARGET mdnspp::asio)
    make_asio_subdir_test(lifetime_asio_relay_test         lifetime/asio_relay.cpp)
    make_asio_subdir_test(lifetime_asio_relay_threads_test lifetime/asio_relay_threads.cpp)
endif ()
