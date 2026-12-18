#include "monitor_detail/reconcile_rig.h"

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using lines = std::vector<std::string>;

std::string found_line() { return "found " + instance_name; }

std::vector<mdns_record_variant> listed_instance()
{
    auto packet = full_instance();
    packet.push_back(make_txt(instance_name, {service_txt{"path", "/"}}));
    return packet;
}

struct listed_rig : reconcile_rig
{
    listed_rig()
    {
        watch(service_type);
        receive(listed_instance());
        before = rec.snapshot();
    }

    decltype(rec.snapshot()) before;
};

struct hidden_rig : listed_rig
{
    hidden_rig()
    {
        receive({make_a_record("host.local.", "192.0.2.10", 0)});
        advance_and_sweep(1s);
        REQUIRE(rec.services().empty());
        hidden = rec.snapshot();
        events = log.size();
    }

    decltype(rec.snapshot()) hidden;
    std::size_t events;
};

}

TEST_CASE("a re-announced SRV of a listed instance publishes no new snapshot", "[monitor_snapshot_publish]")
{
    listed_rig rig;

    rig.receive({make_srv(instance_name, "host.local.", 8080)});

    CHECK(rig.rec.snapshot() == rig.before);
    CHECK(rig.log == lines{found_line()});
}

TEST_CASE("a re-announced TXT of a listed instance publishes no new snapshot", "[monitor_snapshot_publish]")
{
    listed_rig rig;

    rig.receive({make_txt(instance_name, {service_txt{"path", "/"}})});

    CHECK(rig.rec.snapshot() == rig.before);
    CHECK(rig.log == lines{found_line()});
}

TEST_CASE("a later lifetime of the same SRV publishes no new snapshot", "[monitor_snapshot_publish]")
{
    listed_rig rig;

    clock_type::advance(10s);
    rig.receive({make_srv(instance_name, "host.local.", 8080)});

    CHECK(rig.rec.snapshot() == rig.before);
    CHECK(rig.log == lines{found_line()});
}

TEST_CASE("a changed TXT publishes a new snapshot that lists the new entries", "[monitor_snapshot_publish]")
{
    listed_rig rig;

    auto replacing = make_txt(instance_name, {service_txt{"path", "/other"}});
    replacing.cache_flush = true;
    clock_type::advance(2s);
    rig.receive({replacing}, sender("192.0.2.2"));

    CHECK(rig.rec.snapshot() != rig.before);
    REQUIRE(rig.rec.services().size() == 1);
    CHECK(rig.rec.services()[0].txt_entries == std::vector<service_txt>{service_txt{"path", "/other"}});
}

TEST_CASE("an instance that becomes visible again publishes a new snapshot", "[monitor_snapshot_publish]")
{
    hidden_rig rig;

    rig.receive({make_a_record("host.local.", "192.0.2.11")});

    CHECK(rig.rec.snapshot() != rig.hidden);
    CHECK(rig.rec.services().size() == 1);
}

TEST_CASE("an unlisted instance whose SRV is announced again publishes no new snapshot", "[monitor_snapshot_publish]")
{
    hidden_rig rig;

    rig.receive({make_srv(instance_name, "host.local.", 8080)});

    CHECK(rig.rec.snapshot() == rig.hidden);
    CHECK(rig.log.size() == rig.events);
}

TEST_CASE("an unlisted instance whose TXT is announced again publishes no new snapshot", "[monitor_snapshot_publish]")
{
    hidden_rig rig;

    rig.receive({make_txt(instance_name, {service_txt{"path", "/"}})});

    CHECK(rig.rec.snapshot() == rig.hidden);
    CHECK(rig.log.size() == rig.events);
}

TEST_CASE("an unlisted instance whose PTR is announced again publishes no new snapshot", "[monitor_snapshot_publish]")
{
    hidden_rig rig;

    rig.receive({make_ptr_record(service_type, instance_name)});

    CHECK(rig.rec.snapshot() == rig.hidden);
    CHECK(rig.log.size() == rig.events);
}
