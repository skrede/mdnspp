#ifndef HPP_GUARD_MDNSPP_SUPPORT_PERMUTATIONS_H
#define HPP_GUARD_MDNSPP_SUPPORT_PERMUTATIONS_H

#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <algorithm>

namespace mdnspp::test_support {

template <typename T, typename Fn>
void visit_ordered(const std::vector<T> &items, const std::vector<std::size_t> &index, Fn &fn)
{
    std::vector<T> ordered;
    for(std::size_t i : index)
        ordered.push_back(items[i]);
    fn(ordered);
}

// Exhaustive up to six items; above that a seeded sample of shuffles bounds the cost. The sampled orders repeat for one
// standard library only, because std::shuffle is implementation-defined.
template <typename T, typename Fn>
void for_each_order(std::vector<T> items, Fn &&fn, std::size_t sample = 200, uint32_t seed = 1)
{
    std::vector<std::size_t> index(items.size());
    std::iota(index.begin(), index.end(), std::size_t{0});

    if(items.size() <= 6)
    {
        do
            visit_ordered(items, index, fn);
        while(std::next_permutation(index.begin(), index.end()));
        return;
    }
    std::mt19937 generator{seed};
    for(std::size_t i = 0; i < sample; ++i)
    {
        std::shuffle(index.begin(), index.end(), generator);
        visit_ordered(items, index, fn);
    }
}

}

#endif
