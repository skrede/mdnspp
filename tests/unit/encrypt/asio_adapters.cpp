#include "adapter_rig.h"

TEST_CASE_METHOD(adapter_rig, "async_query finds an encrypted server's SRV record through the asio adapter",
                 "[encrypt][asio_adapters][querier]")
{
    make_server(std::byte{0x42});
    make_asker(querier, std::byte{0x42});
    start_server();

    REQUIRE(has_srv(query_srv()));
}

TEST_CASE_METHOD(adapter_rig, "async_query with a different key finds none of the server's records",
                 "[encrypt][asio_adapters][querier][wrong_key]")
{
    make_server(std::byte{0x42});
    make_asker(querier, std::byte{0x43});
    start_server();

    REQUIRE(query_srv().empty());
}

TEST_CASE_METHOD(adapter_rig, "async_discover finds an encrypted server's records",
                 "[encrypt][asio_adapters][discovery]")
{
    make_server(std::byte{0x42});
    make_asker(discovery, std::byte{0x42});
    start_server();

    std::optional<record_list> records;
    mdnspp::async_discover(*discovery, service_type,
                           [&records](std::error_code, record_list found) { records = std::move(found); });
    REQUIRE(run_until([&records] { return records.has_value(); }));
    REQUIRE_FALSE(records->empty());
}

TEST_CASE_METHOD(adapter_rig, "async_browse finds an encrypted server's instance",
                 "[encrypt][asio_adapters][discovery][browse]")
{
    make_server(std::byte{0x42});
    make_asker(discovery, std::byte{0x42});
    start_server();

    std::optional<std::vector<mdnspp::resolved_service>> services;
    mdnspp::async_browse(*discovery, service_type,
                         [&services](std::error_code, std::vector<mdnspp::resolved_service> found)
                         {
                             services = std::move(found);
                         });
    REQUIRE(run_until([&services] { return services.has_value(); }));
    REQUIRE(services->size() == 1);
    REQUIRE(services->front().port == 8090);
}

TEST_CASE_METHOD(adapter_rig, "async_observe completes with operation_canceled when its signal is emitted",
                 "[encrypt][asio_adapters][observer][cancellation]")
{
    build(observer, mdnspp::observer_options{}, make_test_opts(std::byte{0x42}, 3));
    asio::cancellation_signal signal;
    completion_probe completion;
    mdnspp::async_observe(*observer, asio::bind_cancellation_slot(signal.slot(), completion.handler()));

    REQUIRE(cancel_after_running(completion, signal) == std::errc::operation_canceled);
}

TEST_CASE_METHOD(adapter_rig, "async_start completes with operation_canceled when its signal is emitted before ready",
                 "[encrypt][asio_adapters][server][cancellation]")
{
    make_server(std::byte{0x42});
    asio::cancellation_signal signal;
    completion_probe completion;
    mdnspp::async_start(*server, asio::bind_cancellation_slot(signal.slot(), completion.handler()));

    REQUIRE(cancel_after_running(completion, signal) == std::errc::operation_canceled);
}

TEST_CASE_METHOD(adapter_rig, "async_run completes without error when its signal is emitted",
                 "[encrypt][asio_adapters][server][cancellation]")
{
    make_server(std::byte{0x42});
    asio::cancellation_signal signal;
    completion_probe completion{std::make_error_code(std::errc::io_error)};
    mdnspp::async_run(*server, asio::bind_cancellation_slot(signal.slot(), completion.handler()));

    REQUIRE(cancel_after_running(completion, signal) == std::error_code{});
}
