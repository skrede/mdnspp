#ifndef HPP_GUARD_MDNSPP_DETAIL_ORIGIN_QUOTA_H
#define HPP_GUARD_MDNSPP_DETAIL_ORIGIN_QUOTA_H

#include <map>
#include <string>
#include <cstddef>
#include <unordered_map>

namespace mdnspp::detail {

// Library choice: the record cache's default max_entries and max_entries_per_origin.
inline constexpr std::size_t collected_record_capacity = 4096;
inline constexpr std::size_t collected_origin_share = 1024;

using origin_counts = std::unordered_map<std::string, std::size_t>;

inline bool heavier_origin(const origin_counts::value_type &a, const origin_counts::value_type &b,
                           const std::string &inserting)
{
    if(a.second != b.second)
        return a.second > b.second;
    return a.first == inserting || (b.first != inserting && a.first < b.first);
}

inline std::string largest_origin(const origin_counts &counts, const std::string &inserting)
{
    auto best = counts.end();
    for(auto it = counts.begin(); it != counts.end(); ++it)
    {
        if(best == counts.end() || heavier_origin(*it, *best, inserting))
            best = it;
    }
    return best == counts.end() ? inserting : best->first;
}

class origin_quota
{
public:
    origin_quota(std::size_t capacity, std::size_t share)
        : m_held()
        , m_capacity(capacity)
        , m_share(share)
        , m_total(0)
    {
    }

    bool admits(const std::string &origin) const { return m_total < m_capacity && held_by(origin) < m_share; }

    void take(const std::string &origin)
    {
        ++m_held[origin];
        ++m_total;
    }

    void release(const std::string &origin)
    {
        auto held = m_held.find(origin);
        if(held->second == 1)
            m_held.erase(held);
        else
            --held->second;
        --m_total;
    }

    std::size_t held_by(const std::string &origin) const
    {
        auto held = m_held.find(origin);
        return held == m_held.end() ? 0 : held->second;
    }

    void clear()
    {
        m_held.clear();
        m_total = 0;
    }

private:
    std::map<std::string, std::size_t> m_held;
    std::size_t m_capacity;
    std::size_t m_share;
    std::size_t m_total;
};

}

#endif
