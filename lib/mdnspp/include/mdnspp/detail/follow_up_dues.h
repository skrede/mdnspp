#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_DUES_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_DUES_H

#include "mdnspp/detail/origin_quota.h"

#include <set>
#include <string>
#include <cstddef>

namespace mdnspp::detail {

template <typename Clock>
class follow_up_dues
{
    using time_point = typename Clock::time_point;

public:
    follow_up_dues(std::size_t capacity, std::size_t share)
        : m_points()
        , m_quota(capacity, share)
    {
    }

    bool admits(const std::string &origin) const { return m_quota.admits(origin); }

    bool empty() const noexcept { return m_points.empty(); }

    std::size_t size() const noexcept { return m_points.size(); }

    time_point first() const { return *m_points.begin(); }

    void insert(time_point due, const std::string &origin)
    {
        m_points.insert(due);
        m_quota.take(origin);
    }

    void erase(time_point due, const std::string &origin)
    {
        m_points.erase(m_points.find(due));
        m_quota.release(origin);
    }

private:
    std::multiset<time_point> m_points;
    origin_quota m_quota;
};

}

#endif
