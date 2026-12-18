#include "monitor_detail/reconcile_rig.h"

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using lines = std::vector<std::string>;

std::string found_line() { return "found " + instance_name; }

record_srv flushing_srv(uint16_t port)
{
    auto srv = make_srv(instance_name, "host.local.", port);
    srv.cache_flush = true;
    return srv;
}

}

TEST_CASE("an SRV that expires beside its PTR is removed for every record type with the last known state",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name), make_srv(instance_name, "host.local.", 8080, 2),
                 make_a_record("host.local.", "192.0.2.10")});

    rig.advance_and_sweep(2s);

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a"});
    CHECK(rig.payloads[1].port == 8080);
    CHECK(rig.payloads[1].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(rig.payloads[2].port == 8080);
    CHECK(rig.payloads[2].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(rig.rec.services().empty());
}

TEST_CASE("an SRV that returns is added back for every record type with the new state and never a second on_found",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name), make_srv(instance_name, "host.local.", 8080, 2),
                 make_a_record("host.local.", "192.0.2.10")});
    rig.advance_and_sweep(2s);

    rig.receive({make_srv(instance_name, "host.local.", 9090)});

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a", "updated added srv",
                             "updated added a"});
    CHECK(rig.payloads[3].port == 9090);
    CHECK(rig.payloads[4].port == 9090);
    CHECK(rig.payloads[4].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(rig.rec.services().size() == 1);
}

TEST_CASE("a replacing SRV reports removed with the old state before added with the new state",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance(8080));

    clock_type::advance(2s);
    rig.receive({flushing_srv(9090)}, sender("192.0.2.2"));
    rig.advance_and_sweep(1s);

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated added srv"});
    CHECK(rig.payloads[1].port == 8080);
    CHECK(rig.payloads[2].port == 9090);
    CHECK(rig.rec.services()[0].port == 9090);
}

TEST_CASE("an address that expires while another stays is an A-removed update carrying the superseded state",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    auto packet = full_instance();
    packet.push_back(make_a_record("host.local.", "192.0.2.11", 2));
    rig.receive(packet);

    rig.advance_and_sweep(2s);

    REQUIRE(rig.log == lines{found_line(), "updated removed a"});
    CHECK(rig.payloads[1].ipv4_addresses == std::vector<std::string>{"192.0.2.10", "192.0.2.11"});
}

TEST_CASE("a TXT record that appears is a TXT-added update", "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance());

    rig.receive({make_txt(instance_name, {service_txt{"path", "/"}})});

    REQUIRE(rig.log == lines{found_line(), "updated added txt"});
    CHECK(rig.payloads[1].txt_entries == std::vector<service_txt>{service_txt{"path", "/"}});
}

TEST_CASE("a TXT record that gains a key is a TXT-removed update then a TXT-added update",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    auto packet = full_instance();
    packet.push_back(make_txt(instance_name, {service_txt{"path", "/"}}));
    rig.receive(packet);

    auto replacing = make_txt(instance_name, {service_txt{"path", "/"}, service_txt{"v", "2"}});
    replacing.cache_flush = true;
    clock_type::advance(2s);
    rig.receive({replacing}, sender("192.0.2.2"));

    REQUIRE(rig.log == lines{found_line(), "updated removed txt", "updated added txt"});
    CHECK(rig.payloads[1].txt_entries == std::vector<service_txt>{service_txt{"path", "/"}});
    CHECK(rig.payloads[2].txt_entries ==
          std::vector<service_txt>{service_txt{"path", "/"}, service_txt{"v", "2"}});
}

TEST_CASE("a same-content refresh fires nothing and keeps the ttl_remaining of the last change",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance());
    auto before = rig.rec.snapshot();

    clock_type::advance(10s);
    rig.receive(full_instance());

    CHECK(rig.log == lines{found_line()});
    CHECK(rig.rec.snapshot() == before);
    CHECK(rig.rec.services()[0].ttl_remaining == 120s);
}

TEST_CASE("every touched SRV with a positive TTL reaches the refresh hook and a live SRV is never forgotten",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance());
    rig.receive({make_a_record("host.local.", "192.0.2.11")});
    rig.receive({make_srv(instance_name, "host.local.", 8080, 60)});

    CHECK(rig.refreshes == lines{instance_name + " 120", instance_name + " 60"});
    CHECK(rig.forgets.empty());
}

TEST_CASE("the refresh schedule is forgotten when the SRV is gone or the PTR is gone", "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name, 5), make_srv(instance_name, "host.local.", 8080, 2),
                 make_a_record("host.local.", "192.0.2.10")});
    CHECK(rig.forgets.empty());

    rig.advance_and_sweep(2s);
    CHECK(rig.forgets == lines{instance_name});

    rig.advance_and_sweep(3s);
    CHECK(rig.forgets == lines{instance_name, instance_name});
}

TEST_CASE("an SRV that returns before an address stays withheld until the address arrives",
          "[monitor_reconciler_updates]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name, 4500), make_srv(instance_name, "host.local.", 8080, 2),
                 make_a_record("host.local.", "192.0.2.10", 2)});
    rig.advance_and_sweep(2s);
    const lines hidden{found_line(), "updated removed srv", "updated removed a"};
    REQUIRE(rig.log == hidden);

    rig.receive({make_srv(instance_name, "host.local.", 9090)});
    CHECK(rig.log == hidden);
    CHECK(rig.rec.services().empty());

    rig.receive({make_a_record("host.local.", "192.0.2.10")});
    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a", "updated added srv",
                             "updated added a"});
    CHECK(rig.payloads[3].port == 9090);
    CHECK(rig.payloads[4].port == 9090);
    CHECK(rig.rec.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
}
