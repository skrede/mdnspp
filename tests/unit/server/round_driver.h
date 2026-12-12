#ifndef HPP_GUARD_MDNSPP_SERVER_ROUND_DRIVER_H
#define HPP_GUARD_MDNSPP_SERVER_ROUND_DRIVER_H

#include "enumeration_helpers.h"

#include "mdnspp/detail/record_identity.h"

#include "mdnspp/testing/mock_timer.h"
#include "mdnspp/testing/test_clock.h"

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <algorithm>

using waits = std::vector<std::chrono::milliseconds>;

inline waits fire_waits(server_fixture &f, std::size_t limit = 16)
{
    waits observed;
    while(observed.size() < limit && f.server.timer().has_pending())
    {
        observed.push_back(f.server.timer().last_duration());
        mdnspp::testing::test_clock::advance(observed.back());
        f.fire();
    }
    return observed;
}

inline std::size_t count_of(const std::vector<mdnspp::mdns_record_variant> &records, dns_type type)
{
    return static_cast<std::size_t>(std::ranges::count(records, type, mdnspp::record_type));
}

struct multicast_entry
{
    mdnspp::testing::test_clock::time_point at;
    mdnspp::mdns_record_variant record;
};

// The mock timer keeps only its last duration, so the instant it was armed is noted from its arm count.
class armed_timer
{
    using time_point = mdnspp::testing::test_clock::time_point;

public:
    explicit armed_timer(mdnspp::testing::mock_timer &timer)
        : m_seen(timer.cancel_count())
        , m_due()
        , m_timer(timer)
    {
    }

    void note()
    {
        if(m_timer.cancel_count() == m_seen)
            return;
        m_seen = m_timer.cancel_count();
        m_due = mdnspp::testing::test_clock::now() + m_timer.last_duration();
    }

    std::optional<time_point> due() const
    {
        return m_timer.has_pending() ? std::optional<time_point>{m_due} : std::nullopt;
    }

    void fire() { m_timer.fire(); }

private:
    int32_t m_seen;
    time_point m_due;
    mdnspp::testing::mock_timer &m_timer;
};

// Runs the response and delay timers of a server at their deadlines and logs every record it multicasts.
class round_driver
{
    using test_clock = mdnspp::testing::test_clock;

public:
    explicit round_driver(server_fixture &f)
        : m_f(f)
        , m_delay(f.server.delay_timer())
        , m_response(f.server.timer())
        , m_log()
    {
    }

    // Call after every action that may send or arm a timer, at the instant it was taken.
    void settle()
    {
        m_response.note();
        m_delay.note();
        for(const auto &packet : responses_to(m_f, mdns_group()))
        {
            for(auto &record : parse_response(packet))
                m_log.push_back({test_clock::now(), std::move(record)});
        }
        m_f.clear_sent();
    }

    void run_for(std::chrono::milliseconds span)
    {
        const auto end = test_clock::now() + span;
        settle();
        for(auto next = next_due(); next && *next <= end; next = next_due())
        {
            test_clock::advance(std::max(*next - test_clock::now(), test_clock::duration{}));
            if(m_response.due() == next)
                m_response.fire();
            else
                m_delay.fire();
            settle();
        }
        test_clock::advance(end - test_clock::now());
    }

    std::vector<mdnspp::mdns_record_variant> sent_now() const
    {
        std::vector<mdnspp::mdns_record_variant> found;
        for(const auto &entry : m_log)
        {
            if(entry.at == test_clock::now())
                found.push_back(entry.record);
        }
        return found;
    }

    bool repeats_within_a_second() const
    {
        for(std::size_t i = 0; i < m_log.size(); ++i)
        {
            for(std::size_t j = i + 1; j < m_log.size(); ++j)
            {
                if(m_log[j].at - m_log[i].at < std::chrono::seconds{1}
                   && mdnspp::detail::record_identity_equal(m_log[i].record, m_log[j].record))
                    return true;
            }
        }
        return false;
    }

private:
    server_fixture &m_f;
    armed_timer m_delay;
    armed_timer m_response;
    std::vector<multicast_entry> m_log;

    std::optional<test_clock::time_point> next_due() const
    {
        const auto response = m_response.due();
        const auto delay = m_delay.due();
        if(!response || !delay)
            return response ? response : delay;
        return std::min(*response, *delay);
    }
};

#endif
