#include "adapter_rig.h"

namespace {

struct slot_outcome
{
    slot_outcome()
        : calls{0}
        , ec{}
    {
    }

    auto handler()
    {
        return [this](std::error_code result, auto &&...)
        {
            ++calls;
            ec = result;
        };
    }

    int32_t calls;
    std::error_code ec;
};

}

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

TEST_CASE_METHOD(adapter_rig, "cancelling a rejected second query leaves the first encrypted query running",
                 "[encrypt][asio_adapters][querier][cancellation]")
{
    make_asker(querier, std::byte{0x42});
    asio::cancellation_signal second_signal;
    slot_outcome first;
    slot_outcome second;
    mdnspp::async_query(*querier, instance_name, mdnspp::dns_type::srv, first.handler());
    mdnspp::async_query(*querier, service_type, mdnspp::dns_type::ptr,
                        asio::bind_cancellation_slot(second_signal.slot(), second.handler()));
    second_signal.emit(asio::cancellation_type::all);

    REQUIRE(run_until([&first] { return first.calls > 0; }));
    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 1);
    CHECK_FALSE(first.ec);
}

TEST_CASE_METHOD(adapter_rig, "cancelling a rejected second observe leaves the first encrypted observe running",
                 "[encrypt][asio_adapters][observer][cancellation]")
{
    build(observer, mdnspp::observer_options{}, make_test_opts(std::byte{0x42}, 3));
    asio::cancellation_signal first_signal;
    asio::cancellation_signal second_signal;
    slot_outcome first;
    slot_outcome second;
    mdnspp::async_observe(*observer, asio::bind_cancellation_slot(first_signal.slot(), first.handler()));
    mdnspp::async_observe(*observer, asio::bind_cancellation_slot(second_signal.slot(), second.handler()));
    second_signal.emit(asio::cancellation_type::all);

    REQUIRE(run_until([&second] { return second.calls > 0; }));
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 0);
    first_signal.emit(asio::cancellation_type::all);
    REQUIRE(run_until([&first] { return first.calls > 0; }));
    CHECK(first.ec == std::errc::operation_canceled);
}

TEST_CASE_METHOD(adapter_rig, "cancelling a rejected browse leaves the running encrypted discover running",
                 "[encrypt][asio_adapters][discovery][cancellation]")
{
    make_asker(discovery, std::byte{0x42});
    asio::cancellation_signal discover_signal;
    asio::cancellation_signal browse_signal;
    slot_outcome found;
    slot_outcome browsed;
    mdnspp::async_discover(*discovery, service_type,
                           asio::bind_cancellation_slot(discover_signal.slot(), found.handler()));
    mdnspp::async_browse(*discovery, service_type,
                         asio::bind_cancellation_slot(browse_signal.slot(), browsed.handler()));
    browse_signal.emit(asio::cancellation_type::all);

    REQUIRE(run_until([&browsed] { return browsed.calls > 0; }));
    CHECK(browsed.ec == std::errc::operation_in_progress);
    CHECK(found.calls == 0);
    REQUIRE(run_until([&found] { return found.calls > 0; }));
    CHECK_FALSE(found.ec);
}

TEST_CASE_METHOD(adapter_rig, "cancelling a rejected second run leaves the first encrypted run serving",
                 "[encrypt][asio_adapters][server][cancellation]")
{
    make_server(std::byte{0x42});
    asio::cancellation_signal second_signal;
    slot_outcome first;
    slot_outcome second;
    mdnspp::async_run(*server, first.handler());
    mdnspp::async_run(*server, asio::bind_cancellation_slot(second_signal.slot(), second.handler()));
    second_signal.emit(asio::cancellation_type::all);

    REQUIRE(run_until([&second] { return second.calls > 0; }));
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 0);
    server->stop();
    REQUIRE(run_until([&first] { return first.calls > 0; }));
    CHECK_FALSE(first.ec);
}
