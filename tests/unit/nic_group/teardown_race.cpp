#include "fixture.h"

#include "mdnspp/detail/sibling_records.h"
#include "mdnspp/detail/server_lifecycle.h"

#include "mdnspp/records.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <thread>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

constexpr const char *instance = "svc._test._tcp.local.";
constexpr const char *proposed = "svc-1._test._tcp.local.";

record_srv srv_of(const service_info &info)
{
    record_srv srv;
    srv.name = info.service_name;
    srv.port = info.port;
    srv.weight = info.weight;
    srv.priority = info.priority;
    srv.srv_name = info.hostname;
    return srv;
}

struct grouped_server
{
    explicit grouped_server(group_fixture &f)
        : info(make_service(instance))
        , registry(std::make_shared<detail::sibling_records>())
        , probe(registry->join(0))
        , server(std::make_unique<inproc_server>(f.executor, info, service_options{},
                                                 policy_socket_options_t<inproc_test_policy>{}, mdns_options{},
                                                 registry, 0))
    {
    }

    service_info info;
    std::shared_ptr<detail::sibling_records> registry;
    uint64_t probe;
    std::unique_ptr<inproc_server> server;
};

}

TEST_CASE("a grouped server leaves the sibling registry before its posted handlers run", "[nic_group][teardown]")
{
    group_fixture f;
    grouped_server grouped{f};
    const mdns_record_variant srv = srv_of(grouped.info);
    int32_t calls = 0;
    bool owned_in_handler = true;
    std::error_code reported;
    grouped.server->async_start({}, [&](std::error_code ec)
    {
        ++calls;
        reported = ec;
        owned_in_handler = grouped.registry->owns(grouped.probe, srv);
    });
    REQUIRE(grouped.registry->owns(grouped.probe, srv));

    grouped.server.reset();
    CHECK(calls == 0);
    f.executor.drain();

    CHECK(calls == 1);
    CHECK(reported == std::errc::operation_canceled);
    CHECK_FALSE(owned_in_handler);
}

// The sleep is deliberately not a synchronization, so ThreadSanitizer sees the two accesses unordered.
TEST_CASE("a rename settled on another thread while a grouped server is destroyed is race-free",
          "[nic_group][teardown]")
{
    group_fixture f;
    grouped_server grouped{f};
    grouped.server->async_start();
    dns_name settled;

    std::thread sibling{[&]
    {
        settled = grouped.registry->settle_rename(grouped.probe, conflict_owner::service_instance, instance,
                                                  proposed);
    }};
    std::this_thread::sleep_for(20ms);
    grouped.server.reset();
    sibling.join();

    CHECK(settled == dns_name{proposed});
    CHECK_NOTHROW(f.executor.drain());
}

TEST_CASE("a server lifecycle reports finished only after its completion handler returned", "[nic_group][teardown]")
{
    detail::server_lifecycle lifecycle;
    bool finished_in_handler = true;
    lifecycle.arm({}, [&](std::error_code) { finished_in_handler = lifecycle.finished(); });

    lifecycle.complete_done({});

    CHECK_FALSE(finished_in_handler);
    CHECK(lifecycle.finished());
}

// The poll is the only ordering between the two threads, which is what the store order must make sufficient.
TEST_CASE("a lifecycle destroyed on another thread once it reports finished is race-free", "[nic_group][teardown]")
{
    auto lifecycle = std::make_unique<detail::server_lifecycle>();
    int32_t calls = 0;
    lifecycle->arm({}, [&calls](std::error_code) { ++calls; });
    detail::server_lifecycle &running = *lifecycle;

    std::thread completer{[&running] { running.complete_done({}); }};
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while(!running.finished() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    lifecycle.reset();
    completer.join();

    CHECK(calls == 1);
}
