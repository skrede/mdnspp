#include "browse_follow_up.h"

#include "mdnspp/service_type.h"

#include <catch2/catch_test_macros.hpp>

#include <map>
#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>

namespace {

using namespace mdnspp::test_support;
using namespace browse_support;
using std::chrono::seconds;
using std::chrono::milliseconds;

std::vector<std::byte> many_ptrs(std::size_t first, std::size_t count)
{
    std::vector<mdnspp::mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
        records.push_back(ptr_record(http, "Inst" + std::to_string(i) + "._http._tcp.local", 4500));
    return response_packet(records);
}

struct send_failure
{
    send_failure() { mdnspp::testing::mock_socket::set_fail_on_send(true); }

    ~send_failure() { mdnspp::testing::mock_socket::set_fail_on_send(false); }
};

mdnspp::mdns_options one_question_per_packet()
{
    auto opts = pinned_delay();
    opts.max_query_payload = 40;
    return opts;
}

}

TEST_CASE("async_discover sends no follow-up", "[resolver_browse_bounds]")
{
    browse_rig rig;
    rig.sd.async_discover("_http._tcp.local.", [](std::error_code, std::vector<mdnspp::mdns_record_variant>) {});

    rig.inject(ptr_only());
    fire_follow_up_after(rig, milliseconds{50});

    CHECK_FALSE(rig.sd.follow_up_timer_for_test().has_pending());
    CHECK(rig.sent_queries().empty());
}

TEST_CASE("async_enumerate_types sends no follow-up", "[resolver_browse_bounds]")
{
    browse_rig rig;
    rig.sd.async_enumerate_types([](std::error_code, std::vector<mdnspp::service_type_info>) {});

    rig.inject(response_packet({ptr_record("_services._dns-sd._udp.local", "_http._tcp.local", 4500)}));
    fire_follow_up_after(rig, milliseconds{50});

    CHECK_FALSE(rig.sd.follow_up_timer_for_test().has_pending());
    CHECK(rig.sent_queries().empty());
}

TEST_CASE("stop cancels the pending follow-up", "[resolver_browse_bounds]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(ptr_only());
    REQUIRE(rig.sd.follow_up_timer_for_test().has_pending());

    rig.sd.stop();
    fire_follow_up_after(rig, milliseconds{50});

    CHECK(rig.sent_queries().empty());
    CHECK_FALSE(rig.sd.follow_up_timer_for_test().has_pending());
    CHECK(rig.ec == std::errc::operation_canceled);
}

TEST_CASE("250 PTR-only instances are all asked within the key cap and the payload cap", "[resolver_browse_bounds]")
{
    browse_rig rig;
    rig.browse();
    for(std::size_t first = 0; first < 250; first += 25)
        rig.inject_from("192.0.2." + std::to_string(first / 25 + 1), many_ptrs(first, 25));

    run_follow_ups_until(rig, seconds{60});

    std::map<std::string, std::size_t> asks;
    for(const auto &packet : rig.sd.socket().sent_packets())
    {
        CHECK(packet.data.size() <= mdnspp::mdns_options{}.max_query_payload);
        for(const auto &question : decode_query(packet.data).questions)
            ++asks[question.name.str() + std::to_string(static_cast<int>(question.type))];
    }
    CHECK(asks.size() == 500);
    for(const auto &[question, count] : asks)
        CHECK(count <= 4);
}

TEST_CASE("browse follow-up packets carry no known answers", "[resolver_browse_bounds]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(ptr_only());
    rig.inject(srv_and_txt());

    run_follow_ups_until(rig, seconds{30});

    REQUIRE_FALSE(rig.sent_queries().empty());
    for(const auto &packet : rig.sd.socket().sent_packets())
        CHECK(decode_query(packet.data).known.empty());
}

TEST_CASE("a failed follow-up send is reported as a follow-up send error", "[resolver_browse_bounds]")
{
    std::string context;
    browse_rig rig{mdnspp::query_options{.on_error = [&context](std::error_code, std::string_view where)
    {
        context = where;
    }}};
    rig.browse();
    rig.inject(ptr_only());

    send_failure failing;
    fire_follow_up_after(rig, milliseconds{50});

    CHECK(context == "follow-up send");
}

TEST_CASE("an on_error that stops a browse sends no further packet of its follow-up batch",
          "[resolver_browse_bounds]")
{
    int32_t errors = 0;
    std::function<void()> stop_browse;
    browse_rig rig{mdnspp::query_options{.on_error = [&errors, &stop_browse](std::error_code, std::string_view)
    {
        ++errors;
        stop_browse();
    }}, one_question_per_packet()};
    stop_browse = [&rig] { rig.sd.stop(); };
    rig.browse();
    rig.inject(ptr_only());

    send_failure failing;
    fire_follow_up_after(rig, milliseconds{50});

    CHECK(errors == 1);
    CHECK(rig.ec == std::errc::operation_canceled);
}
