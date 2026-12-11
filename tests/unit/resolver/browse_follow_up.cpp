#include "browse_follow_up.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

namespace {

using namespace mdnspp::test_support;
using namespace browse_support;
using mdnspp::dns_type;
using std::chrono::milliseconds;

}



TEST_CASE("answers that carry no record named by the type still complete a browsed instance",
          "[resolver_browse_follow_up]")
{
    browse_rig rig;
    rig.browse();

    rig.inject(ptr_only());
    rig.inject(srv_and_txt());
    rig.inject(address());
    rig.fire_silence();

    check_complete(rig);
}

TEST_CASE("a browse resolves a PTR-only responder through SRV, TXT and address follow-ups",
          "[resolver_browse_follow_up]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(ptr_only());
    fire_follow_up_after(rig, milliseconds{50});

    auto first = rig.sent_queries();
    REQUIRE(first.size() == 1);
    CHECK(first[0].questions.size() == 2);
    CHECK(asks(first[0], instance, dns_type::srv));
    CHECK(asks(first[0], instance, dns_type::txt));

    rig.inject(srv_and_txt());
    fire_follow_up_after(rig, milliseconds{50});

    auto second = rig.sent_queries();
    REQUIRE(second.size() == 2);
    CHECK(second[1].questions.size() == 2);
    CHECK(asks(second[1], host, dns_type::a));
    CHECK(asks(second[1], host, dns_type::aaaa));

    rig.inject(address());
    fire_silence_after(rig, mdnspp::query_options{}.silence_timeout);
    check_complete(rig);
}

TEST_CASE("an answer restarts the silence wait and a follow-up send does not", "[resolver_browse_follow_up]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(ptr_only());
    auto restarts = rig.sd.timer().cancel_count();

    fire_follow_up_after(rig, milliseconds{50});
    CHECK(rig.sd.timer().cancel_count() == restarts);

    rig.inject(response_packet({srv_record("Other._ipp._tcp.local", "other.local", 631, 4500)}));
    CHECK(rig.sd.timer().cancel_count() == restarts);

    SECTION("without the answer the silence wait ends at its first deadline")
    {
        rig.fire_silence();
        CHECK(rig.done);
    }
    SECTION("the answer moves the deadline a full silence period past its arrival")
    {
        rig.inject(srv_and_txt());
        rig.fire_silence();
        CHECK_FALSE(rig.done);
        CHECK(rig.sd.timer().last_duration() == mdnspp::query_options{}.silence_timeout);
    }
}

TEST_CASE("an unresponsive responder ends the browse at the silence timeout with its partial",
          "[resolver_browse_follow_up]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(ptr_only());

    run_follow_ups_until(rig, rig.sd.timer().last_duration());
    rig.fire_silence();

    CHECK(rig.sent_queries().size() == 2);
    REQUIRE(rig.services.size() == 1);
    CHECK(rig.services[0].hostname.empty());
    CHECK(rig.services[0].port == 0);
}
