#ifndef HPP_GUARD_MDNSPP_SUPPORT_PERMUTATIONS_H
#define HPP_GUARD_MDNSPP_SUPPORT_PERMUTATIONS_H

#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <algorithm>

namespace mdnspp::test_support {

// Exhaustive up to six items; above that a seeded sample of shuffles keeps the cost bounded and reproducible.
template <typename T, typename Fn>
void for_each_order(std::vector<T> items, Fn &&fn, std::size_t sample = 200, uint32_t seed = 1)
{
    std::vector<std::size_t> index(items.size());
    std::iota(index.begin(), index.end(), std::size_t{0});
    auto visit = [&]
    {
        std::vector<T> ordered;
        for(std::size_t i : index)
            ordered.push_back(items[i]);
        fn(ordered);
    };

    if(items.size() <= 6)
    {
        do
            visit();
        while(std::next_permutation(index.begin(), index.end()));
        return;
    }
    std::mt19937 generator{seed};
    for(std::size_t i = 0; i < sample; ++i)
    {
        std::shuffle(index.begin(), index.end(), generator);
        visit();
    }
}

}

#endif
