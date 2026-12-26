/*
 * Authored by Alex Hultman, 2018-2022.
 * Intellectual property of third-party.

 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at

 *     http://www.apache.org/licenses/LICENSE-2.0

 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef UWS_BLOOMFILTER_H
#define UWS_BLOOMFILTER_H

/* This filter has no false positives or collisions for the standard
 * and non-standard common request headers */

#include <cstdint>
#include <string_view>
#include <bitset>

namespace uWS {

struct BloomFilter {
private:
    std::bitset<256> filter;
    static inline uint32_t perfectHash(uint32_t features) {
        return features * 1843993368;
    }

    union ScrambleArea {
        unsigned char p[4];
        uint32_t val;
    };

    ScrambleArea getFeatures(std::string_view key) {
        ScrambleArea s;
        s.p[0] = reinterpret_cast<const unsigned char&>(key[0]);
        s.p[1] = reinterpret_cast<const unsigned char&>(key[key.length() - 1]);
        s.p[2] = reinterpret_cast<const unsigned char&>(key[key.length() - 2]);
        s.p[3] = reinterpret_cast<const unsigned char&>(key[key.length() >> 1]);
        return s;
    }

public:
    bool mightHave(std::string_view key) {
        if (key.length() < 2) {
            return true;
        }
    
        ScrambleArea s = getFeatures(key);
        s.val = perfectHash(s.val);
        return filter[s.p[0]] &&
        filter[s.p[1]] &&
        filter[s.p[2]] &&
        filter[s.p[3]];
    }

    void add(std::string_view key) {
        if (key.length() >= 2) {
            ScrambleArea s = getFeatures(key);
            s.val = perfectHash(s.val);
            filter[s.p[0]] = 1;
            filter[s.p[1]] = 1;
            filter[s.p[2]] = 1;
            filter[s.p[3]] = 1;
        }
    }

    void reset() {
        filter.reset();
    }
};

/* The filter of HttpRequest::getHeader. Three words, one bit in each per key, picked by sums of the
 * key length and its first, middle and last byte: no multiplication, three byte loads, and the
 * words stay in registers while the headers of a request are added (the BloomFilter above costs
 * four bit-indexed updates in memory per key). Tells header names apart about as well. */
struct HeaderLookupFilter {
private:
    uint64_t words[3] = {0, 0, 0};

    struct Bits {
        uint64_t bits[3];
    };

    /* The key must not be empty */
    static Bits getBits(std::string_view key) {
        unsigned int length = (unsigned int) key.length();
        unsigned int first = reinterpret_cast<const unsigned char&>(key[0]);
        unsigned int middle = reinterpret_cast<const unsigned char&>(key[key.length() >> 1]);
        unsigned int last = reinterpret_cast<const unsigned char&>(key[key.length() - 1]);
        return {{
            1ull << ((length + first) & 63),
            1ull << ((last + 2 * middle) & 63),
            1ull << ((first + 2 * last + length) & 63)
        }};
    }

public:
    bool mightHave(std::string_view key) const {
        if (!key.length()) {
            return false;
        }

        Bits b = getBits(key);
        return (words[0] & b.bits[0]) && (words[1] & b.bits[1]) && (words[2] & b.bits[2]);
    }

    void add(std::string_view key) {
        Bits b = getBits(key);
        words[0] |= b.bits[0];
        words[1] |= b.bits[1];
        words[2] |= b.bits[2];
    }
};

}

#endif // UWS_BLOOMFILTER_H
