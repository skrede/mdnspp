#include "browse_follow_up.h"

#include "mdnspp/service_type.h"
#include "mdnspp/callback_types.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <system_error>

namespace {

using namespace mdnspp::test_support;
using namespace browse_support;
using std::chrono::milliseconds;

struct completions
{
    completions()
        : calls{0}
        , ec{}
    {
    }

    template <typename Result>
    mdnspp::move_only_function<void(std::error_code, std::vector<Result>)> counting()
    {
        return [this](std::error_code code, std::vector<Result>)
        {
            ++calls;
            ec = code;
        };
    }

    int calls;
    std::error_code ec;
};

mdnspp::query_options zero_duration()
{
    return mdnspp::query_options{.max_duration = milliseconds{0}};
}

void fire_deadline(browse_rig &rig)
{
    rig.sd.deadline_timer_for_test().fire();
    rig.ex.drain_posted();
}

void keep_relevant_packets_coming(browse_rig &rig, std::size_t count)
{
    for(std::size_t i = 0; i < count; ++i)
        rig.inject(response_packet({ptr_record(http, "Inst" + std::to_string(i) + "._http._tcp.local", 4500)}));
}

}

TEST_CASE("a browse that keeps receiving relevant packets completes at its deadline", "[resolver_query_deadline]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(ptr_only());
    rig.inject(srv_and_txt());
    rig.inject(address());
    REQUIRE_FALSE(rig.done);

    fire_deadline(rig);

    check_complete(rig);
}

TEST_CASE("async_discover completes at the deadline", "[resolver_query_deadline]")
{
    browse_rig rig;
    completions found;
    rig.sd.async_discover(http, found.counting<mdnspp::mdns_record_variant>());
    keep_relevant_packets_coming(rig, 5);
    REQUIRE(found.calls == 0);

    fire_deadline(rig);

    CHECK(found.calls == 1);
    CHECK_FALSE(found.ec);
    CHECK(rig.sd.results().size() == 5);
}

TEST_CASE("async_discover_subtype completes at the deadline", "[resolver_query_deadline]")
{
    browse_rig rig;
    completions found;
    rig.sd.async_discover_subtype(http, "_printer", found.counting<mdnspp::mdns_record_variant>());
    rig.inject(response_packet({ptr_record("_printer._sub._http._tcp.local", instance, 4500)}));
    REQUIRE(found.calls == 0);

    fire_deadline(rig);

    CHECK(found.calls == 1);
    CHECK(rig.sd.results().size() == 1);
}

TEST_CASE("async_enumerate_types completes at the deadline", "[resolver_query_deadline]")
{
    browse_rig rig;
    completions found;
    rig.sd.async_enumerate_types(found.counting<mdnspp::service_type_info>());
    rig.inject(response_packet({ptr_record("_services._dns-sd._udp.local", "_http._tcp.local", 4500)}));
    REQUIRE(found.calls == 0);

    fire_deadline(rig);

    CHECK(found.calls == 1);
    CHECK_FALSE(found.ec);
}

TEST_CASE("a deadline after the silence completion completes nothing more", "[resolver_query_deadline]")
{
    browse_rig rig;
    completions found;
    rig.sd.async_browse(http, found.counting<mdnspp::resolved_service>());
    rig.inject(ptr_only());

    rig.fire_silence();
    REQUIRE(found.calls == 1);

    CHECK_FALSE(rig.sd.deadline_timer_for_test().has_pending());
    fire_deadline(rig);
    CHECK(found.calls == 1);
}

TEST_CASE("a silence after the deadline completion completes nothing more", "[resolver_query_deadline]")
{
    browse_rig rig;
    completions found;
    rig.sd.async_browse(http, found.counting<mdnspp::resolved_service>());
    rig.inject(ptr_only());

    fire_deadline(rig);
    REQUIRE(found.calls == 1);

    rig.fire_silence();
    CHECK(found.calls == 1);
}

TEST_CASE("stop cancels the deadline", "[resolver_query_deadline]")
{
    browse_rig rig;
    completions found;
    rig.sd.async_browse(http, found.counting<mdnspp::resolved_service>());
    rig.inject(ptr_only());

    rig.sd.stop();
    rig.ex.drain_posted();
    REQUIRE(found.calls == 1);

    CHECK_FALSE(rig.sd.deadline_timer_for_test().has_pending());
    fire_deadline(rig);
    CHECK(found.calls == 1);
    CHECK(found.ec == std::errc::operation_canceled);
}

TEST_CASE("a non-positive max_duration is rejected by both constructor forms", "[resolver_query_deadline]")
{
    mdnspp::testing::mock_executor ex;
    std::error_code ec;

    test_discovery rejected{ex, zero_duration(), mdnspp::socket_options{}, pinned_delay(), ec};

    CHECK(ec == std::errc::invalid_argument);
    CHECK_THROWS_AS((test_discovery{ex, zero_duration(), mdnspp::socket_options{}, pinned_delay()}),
                    std::system_error);
}
