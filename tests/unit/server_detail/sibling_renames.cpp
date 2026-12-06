#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/sibling_records.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <cstdint>
#include <utility>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr conflict_owner instance = conflict_owner::service_instance;

dns_name name_of(const std::string &label)
{
    return dns_name{label + "._test._tcp.local."};
}

service_info info_named(const std::string &label)
{
    service_info info;
    info.service_name = name_of(label);
    info.service_type = "_test._tcp.local.";
    info.hostname = "host.local.";
    info.port = 8080;
    return info;
}

struct pair_of_members
{
    pair_of_members()
        : registry()
        , first(registry.join(0))
        , second(registry.join(0))
    {
        publish_both("svc");
    }

    void publish_both(const std::string &label)
    {
        registry.publish(first, info_named(label));
        registry.publish(second, info_named(label));
    }

    std::string joined_name()
    {
        service_info late = info_named("svc");
        registry.apply_renames(registry.join(0), late);
        return late.service_name.str();
    }

    sibling_records registry;
    uint64_t first;
    uint64_t second;
};

}

TEST_CASE("a rename back to an earlier name drops the earlier rename", "[sibling_renames]")
{
    pair_of_members members;

    members.registry.settle_rename(members.first, instance, name_of("svc"), name_of("svc-1"));
    members.publish_both("svc-1");
    members.registry.settle_rename(members.first, instance, name_of("svc-1"), name_of("svc"));
    members.publish_both("svc");

    CHECK_FALSE(members.registry.adopted(members.second, instance, name_of("svc")).has_value());
}

TEST_CASE("an answer equal to the contested name is not recorded", "[sibling_renames]")
{
    pair_of_members members;
    int32_t calls = 0;
    members.registry.set_handler(members.second, [&](conflict_owner, const dns_name &, const dns_name &) { ++calls; });

    const dns_name settled = members.registry.settle_rename(members.first, instance, name_of("svc"), name_of("svc"));

    CHECK(settled == name_of("svc"));
    CHECK_FALSE(members.registry.adopted(members.second, instance, name_of("svc")).has_value());
    CHECK(calls == 0);
}

TEST_CASE("a rename no member holds any more is forgotten", "[sibling_renames]")
{
    pair_of_members members;

    members.registry.settle_rename(members.first, instance, name_of("svc"), name_of("svc-1"));
    members.publish_both("svc-1");
    members.registry.leave(members.first);
    members.registry.leave(members.second);

    CHECK(members.joined_name() == name_of("svc").str());
}

TEST_CASE("an intermediate rename is forgotten once no member holds its old name", "[sibling_renames]")
{
    pair_of_members members;

    members.registry.settle_rename(members.first, instance, name_of("svc"), name_of("svc-1"));
    members.publish_both("svc-1");
    members.registry.settle_rename(members.first, instance, name_of("svc-1"), name_of("svc-2"));
    members.publish_both("svc-2");

    CHECK_FALSE(members.registry.adopted(members.second, instance, name_of("svc-1")).has_value());
    CHECK(members.joined_name() == name_of("svc-2").str());
}

TEST_CASE("a rename stays while a member holds the new name", "[sibling_renames]")
{
    pair_of_members members;

    members.registry.settle_rename(members.first, instance, name_of("svc"), name_of("svc-1"));
    members.publish_both("svc-1");
    members.registry.leave(members.first);

    CHECK(members.joined_name() == name_of("svc-1").str());
}

TEST_CASE("a member that joins later follows the first rename to the current name", "[sibling_renames]")
{
    pair_of_members members;

    members.registry.settle_rename(members.first, instance, name_of("svc"), name_of("svc-1"));
    members.publish_both("svc-1");
    members.registry.settle_rename(members.first, instance, name_of("svc-1"), name_of("svc-2"));
    members.registry.publish(members.first, info_named("svc-2"));

    CHECK(members.joined_name() == name_of("svc-2").str());
}
