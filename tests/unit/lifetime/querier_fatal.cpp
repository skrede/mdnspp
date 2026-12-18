#include "querier/fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstdint>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using test_querier = mdnspp::basic_querier<mdnspp::testing::mock_policy>;

struct fatal_rig
{
    fatal_rig()
        : ex{}
        , calls{0}
        , done{}
        , contexts{}
        , q{ex, options()}
    {
    }

    void query(std::vector<std::vector<std::byte>> packets = {})
    {
        for(std::vector<std::byte> &packet : packets)
            q.socket().enqueue(std::move(packet));
        auto complete = [this](std::error_code ec, std::vector<mdns_record_variant> results)
        {
            ++calls;
            record_into(done)(ec, std::move(results));
        };
        REQUIRE(q.async_query("myhost.local.", dns_type::a, std::move(complete)));
    }

    void fail(std::errc code) { q.socket().inject_error(std::make_error_code(code)); }

    mdnspp::testing::mock_executor ex;
    int32_t calls;
    query_outcome done;
    std::vector<std::string> contexts;
    test_querier q;

private:
    mdnspp::query_options options()
    {
        return {.on_error = [this](std::error_code, std::string_view where) { contexts.emplace_back(where); },
                .silence_timeout = 500ms};
    }
};

std::string_view address_of(const mdns_record_variant &record)
{
    return std::get<record_a>(record).address_string;
}

}

TEST_CASE("a fatal receive error completes the query with the error and the records in arrival order",
          "[lifetime][querier][fatal]")
{
    fatal_rig rig;
    rig.query({make_a_response("myhost.local.", 192, 168, 1, 1), make_a_response("myhost.local.", 192, 168, 1, 2)});
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    CHECK(rig.calls == 1);
    CHECK(rig.done.ec == std::errc::bad_file_descriptor);
    REQUIRE(rig.done.results.size() == 2);
    CHECK(address_of(rig.done.results[0]) == "192.168.1.1");
    CHECK(address_of(rig.done.results[1]) == "192.168.1.2");
    CHECK(rig.contexts.empty());
}

TEST_CASE("a fatal receive error before any record completes with the error and no records",
          "[lifetime][querier][fatal]")
{
    fatal_rig rig;
    rig.query();
    rig.fail(std::errc::operation_canceled);
    rig.ex.drain_posted();

    CHECK(rig.calls == 1);
    CHECK(rig.done.ec == std::errc::operation_canceled);
    CHECK(rig.done.results.empty());
    CHECK(rig.contexts.empty());
}

TEST_CASE("stop and a fatal receive error complete the query once, first one wins", "[lifetime][querier][fatal]")
{
    fatal_rig rig;
    rig.query();
    SECTION("stop first")
    {
        rig.q.stop();
        rig.fail(std::errc::bad_file_descriptor);
        rig.ex.drain_posted();
        CHECK(rig.done.ec == std::errc::operation_canceled);
    }
    SECTION("fatal error first")
    {
        rig.fail(std::errc::bad_file_descriptor);
        rig.q.stop();
        rig.ex.drain_posted();
        CHECK(rig.done.ec == std::errc::bad_file_descriptor);
    }
    CHECK(rig.calls == 1);
}

TEST_CASE("a fatal receive error ends the silence, delay and deadline waits", "[lifetime][querier][fatal]")
{
    fatal_rig rig;
    rig.query();
    auto queued_silence = rig.q.timer().expire();
    REQUIRE(queued_silence);
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    CHECK_FALSE(rig.q.timer().has_pending());
    CHECK_FALSE(rig.q.delay_timer().has_pending());
    CHECK_FALSE(rig.q.deadline_timer_for_test().has_pending());
    queued_silence();
    rig.q.deadline_timer_for_test().fire();
    rig.ex.drain_posted();
    CHECK(rig.calls == 1);
    CHECK(rig.done.ec == std::errc::bad_file_descriptor);
}

TEST_CASE("a fatal receive error without a handler stops the querier", "[lifetime][querier][fatal]")
{
    mdnspp::testing::mock_executor ex;
    test_querier q{ex, mdnspp::query_options{.silence_timeout = 500ms}};
    REQUIRE(q.async_query("myhost.local.", dns_type::a, nullptr));
    q.socket().inject_error(std::make_error_code(std::errc::bad_file_descriptor));
    ex.drain_posted();
    CHECK_FALSE(q.timer().has_pending());

    query_outcome late;
    CHECK_FALSE(q.async_query("other.local.", dns_type::a, record_into(late)));
    ex.drain_posted();
    CHECK(late.fired);
    CHECK(late.ec == std::errc::invalid_argument);
}
