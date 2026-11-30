#include "browse.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>

namespace {

using namespace mdnspp::test_support;
using namespace browse_support;

const std::vector<mdnspp::dns_name> only_svc{instance};

}

TEST_CASE("a packet mixing service types lists only the browsed type's instance", "[resolver_browse_scope]")
{
    browse_rig rig;
    rig.browse();

    rig.inject(response_packet({ptr_record(http, instance, 4500),
                                ptr_record("_ipp._tcp.local", "Other._ipp._tcp.local", 4500),
                                srv_record("Third._printer._tcp.local", "third.local", 631, 4500)}));
    rig.fire_silence();

    CHECK(instance_names(rig) == only_svc);
}

TEST_CASE("an SRV of an instance of the browsed type lists it without a PTR", "[resolver_browse_scope]")
{
    browse_rig rig;
    rig.browse();

    rig.inject(response_packet({srv_record(instance, host, 8080, 4500), a_record(host, "192.0.2.5", 4500)}));
    rig.fire_silence();

    REQUIRE(instance_names(rig) == only_svc);
    CHECK(rig.services[0].hostname == host);
    CHECK(rig.services[0].ipv4_addresses.size() == 1);
}

TEST_CASE("an SRV of another type without a PTR is not listed", "[resolver_browse_scope]")
{
    browse_rig rig;
    rig.browse();

    rig.inject(response_packet({srv_record("Other._ipp._tcp.local", "other.local", 631, 4500)}));
    rig.fire_silence();

    CHECK(instance_names(rig).empty());
}

TEST_CASE("a PTR goodbye seen during the browse removes its instance", "[resolver_browse_scope]")
{
    browse_rig rig;
    rig.browse();

    rig.inject(response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 4500)}));
    rig.inject(response_packet({ptr_record(http, instance, 0)}));
    rig.fire_silence();

    CHECK(instance_names(rig).empty());
}

TEST_CASE("a browse of a subtype lists the instance its PTR names", "[resolver_browse_scope]")
{
    browse_rig rig;
    rig.browse("_printer._sub._http._tcp.local.");

    rig.inject(response_packet({ptr_record("_printer._sub._http._tcp.local", instance, 4500),
                                ptr_record(http, "Other._http._tcp.local", 4500)}));
    rig.fire_silence();

    CHECK(instance_names(rig) == only_svc);
}
