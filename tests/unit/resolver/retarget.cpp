#include "monitor_detail/reconcile_rig.h"

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using lines = std::vector<std::string>;

const std::string old_host{"host-a.local."};
const std::string new_host{"host-b.local."};

std::string found_line() { return "found " + instance_name; }

record_srv flushing_srv(const std::string &target)
{
    auto srv = make_srv(instance_name, target, 8080);
    srv.cache_flush = true;
    return srv;
}

void establish_on_old_host(reconcile_rig &rig, uint32_t address_ttl = 120)
{
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name), make_srv(instance_name, old_host, 8080),
                 make_a_record(old_host, "192.0.2.10", address_ttl)});
}

void retarget(reconcile_rig &rig, std::vector<mdns_record_variant> records)
{
    clock_type::advance(2s);
    records.insert(records.begin(), flushing_srv(new_host));
    rig.receive(records, sender("192.0.2.2"));
}

}

TEST_CASE("a retargeted SRV lists only the new target's addresses", "[resolver_retarget]")
{
    reconcile_rig rig;
    establish_on_old_host(rig);

    retarget(rig, {make_a_record(new_host, "192.0.2.20")});

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a", "updated added srv",
                             "updated added a"});
    CHECK(rig.payloads[1].hostname == old_host);
    CHECK(rig.payloads[2].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(rig.payloads[3].hostname == new_host);
    CHECK(rig.payloads[4].ipv4_addresses == std::vector<std::string>{"192.0.2.20"});
    REQUIRE(rig.rec.services().size() == 1);
    CHECK(rig.rec.services()[0].hostname == new_host);
    CHECK(rig.rec.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.20"});
}

TEST_CASE("a retargeted SRV moves pinning from the old host to the new one", "[resolver_retarget]")
{
    reconcile_rig rig;
    establish_on_old_host(rig);
    REQUIRE(rig.rec.references(make_a_record(old_host, "192.0.2.10")));

    retarget(rig, {make_a_record(new_host, "192.0.2.20")});

    CHECK_FALSE(rig.rec.references(make_a_record(old_host, "192.0.2.10")));
    CHECK(rig.rec.references(make_a_record(new_host, "192.0.2.20")));
}

TEST_CASE("a retarget to a host without an address pins the new host and not the old one", "[resolver_retarget]")
{
    reconcile_rig rig;
    establish_on_old_host(rig);

    retarget(rig, {});

    CHECK_FALSE(rig.rec.references(make_a_record(old_host, "192.0.2.10")));
    CHECK(rig.rec.references(make_a_record(new_host, "192.0.2.20")));
}

TEST_CASE("a retargeted SRV whose target has no address leaves services() until an address arrives",
          "[resolver_retarget]")
{
    reconcile_rig rig;
    establish_on_old_host(rig);

    retarget(rig, {});

    const lines hidden{found_line(), "updated removed srv", "updated removed a"};
    REQUIRE(rig.log == hidden);
    CHECK(rig.payloads[1].hostname == old_host);
    CHECK(rig.payloads[2].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(rig.rec.services().empty());

    rig.receive({make_a_record(new_host, "192.0.2.20")});

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a", "updated added srv",
                             "updated added a"});
    CHECK(rig.payloads[3].hostname == new_host);
    CHECK(rig.payloads[3].ipv4_addresses == std::vector<std::string>{"192.0.2.20"});
    CHECK(rig.payloads[4].ipv4_addresses == std::vector<std::string>{"192.0.2.20"});
    REQUIRE(rig.rec.services().size() == 1);
    CHECK(rig.rec.services()[0].hostname == new_host);
}

TEST_CASE("an instance whose last address expires leaves services() and returns with its address",
          "[resolver_retarget]")
{
    reconcile_rig rig;
    establish_on_old_host(rig, 2);

    rig.advance_and_sweep(3s);

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a"});
    CHECK(rig.payloads[2].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(rig.rec.services().empty());

    rig.receive({make_a_record(old_host, "192.0.2.10")});

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a", "updated added srv",
                             "updated added a"});
    CHECK(rig.payloads[4].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(rig.rec.services().size() == 1);
}

TEST_CASE("a hidden instance reports nothing while it stays incomplete", "[resolver_retarget]")
{
    reconcile_rig rig;
    establish_on_old_host(rig, 2);
    rig.advance_and_sweep(3s);
    const auto before = rig.log;
    REQUIRE(before.size() == 3);

    rig.receive({make_txt(instance_name, {service_txt{"path", "/"}})});

    CHECK(rig.log == before);
    CHECK(rig.rec.services().empty());
}
