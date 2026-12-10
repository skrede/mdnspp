#include "support/response_packets.h"

#include "mdnspp/detail/type_collector.h"

#include "mdnspp/records.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <cstddef>

namespace {

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::test_support;

const char *const meta_query = "_services._dns-sd._udp.local.";
const char *const sender = "192.0.2.1";

mdns_record_variant meta_ptr(const std::string &type)
{
    return ptr_record(meta_query, type, 4500);
}

std::string numbered(std::size_t i)
{
    return "_t" + std::to_string(i) + "._tcp.local.";
}

void list_types(type_collector &types, const std::string &origin, std::size_t first, std::size_t count)
{
    for(std::size_t i = first; i < first + count; ++i)
        types.add(meta_ptr(numbered(i)), origin);
}

std::size_t reads_to_add_one_more(std::size_t listed)
{
    type_collector types;
    list_types(types, sender, 0, listed);
    auto before = types.reads();
    types.add(meta_ptr(numbered(listed)), sender);
    return types.reads() - before;
}

}

TEST_CASE("adding a type reads as few stored types with 1000 listed as with 100", "[resolver_enumerate_types]")
{
    CHECK(reads_to_add_one_more(100) <= 2);
    CHECK(reads_to_add_one_more(1000) <= 2);
}

TEST_CASE("service types that differ only in ASCII case are listed once with the first spelling",
          "[resolver_enumerate_types]")
{
    type_collector types;

    types.add(meta_ptr("_HTTP._tcp.local."), sender);
    types.add(meta_ptr("_http._tcp.local."), sender);

    REQUIRE(types.types().size() == 1);
    CHECK(types.types()[0].service_type == "_HTTP._tcp.local");
}

TEST_CASE("a repeated service type is listed once", "[resolver_enumerate_types]")
{
    type_collector types;

    types.add(meta_ptr("_http._tcp.local."), sender);
    types.add(meta_ptr("_ipp._tcp.local."), sender);
    types.add(meta_ptr("_http._tcp.local."), "192.0.2.2");

    CHECK(types.types().size() == 2);
}

TEST_CASE("an enumeration lists at most 1024 types from one sender", "[resolver_enumerate_types]")
{
    type_collector types;

    list_types(types, sender, 0, 1500);

    CHECK(types.types().size() == 1024);
}

TEST_CASE("an enumeration lists at most 4096 types in total", "[resolver_enumerate_types]")
{
    type_collector types;
    for(std::size_t origin = 1; origin <= 5; ++origin)
        list_types(types, "192.0.2." + std::to_string(origin), origin * 1000, 1000);
    CHECK(types.types().size() == 4096);

    list_types(types, "192.0.2.6", 9000, 10);

    CHECK(types.types().size() == 4096);
}

TEST_CASE("another sender is still listed after one sender reached its share", "[resolver_enumerate_types]")
{
    type_collector types;
    list_types(types, sender, 0, 1500);

    list_types(types, "192.0.2.2", 5000, 10);

    CHECK(types.types().size() == 1034);
}

TEST_CASE("add answers for meta-query pointers and nothing else", "[resolver_enumerate_types]")
{
    type_collector types;

    CHECK(types.add(meta_ptr("_http._tcp.local."), sender));
    CHECK(types.add(meta_ptr("_http._tcp.local."), sender));
    CHECK_FALSE(types.add(ptr_record("_http._tcp.local.", "I._http._tcp.local.", 4500), sender));
    CHECK_FALSE(types.add(a_record("host.local.", "192.0.2.9", 120), sender));
    CHECK(types.types().size() == 1);
}

TEST_CASE("a type dropped by a bound is not an answer", "[resolver_enumerate_types]")
{
    type_collector types;
    list_types(types, sender, 0, 1024);

    CHECK_FALSE(types.add(meta_ptr("_extra._tcp.local."), sender));
    CHECK(types.add(meta_ptr(numbered(3)), sender));
}

TEST_CASE("a subtype name in a meta-query answer is not listed", "[resolver_enumerate_types]")
{
    type_collector types;

    CHECK_FALSE(types.add(meta_ptr("_printer._sub._http._tcp.local."), sender));
    CHECK(types.types().empty());
}
