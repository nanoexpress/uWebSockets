/*
 * Authored by Alex Hultman, 2018-2020.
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

/* This module implements URI query parsing and retrieval of value given key */

#ifndef UWS_QUERYPARSER_H
#define UWS_QUERYPARSER_H

#include <string>
#include <string_view>
#include <cstring>
#include <cstdint>

#if defined(__SSE2__) && !defined(UWS_NO_SIMD)
#include <immintrin.h>
#endif

namespace uWS {

    /* A key without equal sign (?debug) is given as empty string pointing here, so that it can be
     * told apart from an empty value (?debug=) by comparing data() == UWS_VALUELESS_QUERY */
    inline constexpr char UWS_VALUELESS_QUERY[] = "";

    /* Value of a hex digit, computed exactly as before for any char (garbage for non-hex chars), modulo 256 */
    inline constexpr auto queryHexTable = [] {
        struct { unsigned char value[256]; unsigned char operator[](unsigned char c) const { return value[c]; } } table = {};
        for (int c = 0; c < 256; c++) {
            int hex = (signed char) c - '0';
            if (hex > 9) {
                hex &= 223;
                hex -= 7;
            }
            table.value[c] = (unsigned char) hex;
        }
        return table;
    }();

    /* Decodes the value of a statement inplace, so input will mutate. The first start chars must be plain
     * (no '%', '+' or null char), they decode to themselves */
    static inline std::string_view decodeQueryValue(std::string_view statementValue, unsigned int start) {
        /* Decode value inplace, put null at end if before length of original */
        char *in = (char *) statementValue.data();

        /* Write offset */
        unsigned int out = start;

        /* Walk over all chars until end or null char, decoding in place */
        for (unsigned int i = start; i < statementValue.length() && in[i]; i++) {
                /* Only bother with '%' */
                if (in[i] == '%') {
                    /* Do we have enough data for two bytes hex? */
                    if (i + 2 >= statementValue.length()) {
                        return {};
                    }

                    /* Two bytes hex */
                    *((unsigned char *) &in[out]) = (unsigned char) (queryHexTable[(unsigned char) in[i + 1]] * 16 + queryHexTable[(unsigned char) in[i + 2]]);
                    i += 2;
                } else {
                    /* Is this even a rule? */
                    if (in[i] == '+') {
                        in[out] = ' ';
                    } else {
                        in[out] = in[i];
                    }
                }

                /* We always only write one char */
                out++;
        }

        /* If decoded string is shorter than original, put null char to stop next read */
        if (out < statementValue.length()) {
            in[out] = 0;
        }

        return statementValue.substr(0, out);
    }

    /* Same as !memcmp(a, b, length) for length >= 1, without a call: overlapping word compares */
    static inline bool equalQueryKey(const char *a, const char *b, size_t length) {
        if (length >= 8) {
            uint64_t x, y;
            for (size_t i = 0; i + 8 < length; i += 8) {
                memcpy(&x, a + i, 8);
                memcpy(&y, b + i, 8);
                if (x != y) {
                    return false;
                }
            }
            memcpy(&x, a + length - 8, 8);
            memcpy(&y, b + length - 8, 8);
            return x == y;
        }
        if (length >= 4) {
            uint32_t x1, y1, x2, y2;
            memcpy(&x1, a, 4);
            memcpy(&y1, b, 4);
            memcpy(&x2, a + length - 4, 4);
            memcpy(&y2, b + length - 4, 4);
            return ((x1 ^ y1) | (x2 ^ y2)) == 0;
        }
        if (length >= 2) {
            uint16_t x1, y1, x2, y2;
            memcpy(&x1, a, 2);
            memcpy(&y1, b, 2);
            memcpy(&x2, a + length - 2, 2);
            memcpy(&y2, b + length - 2, 2);
            return ((x1 ^ y1) | (x2 ^ y2)) == 0;
        }
        return a[0] == b[0];
    }

    /* Checks the statement starting at offset p (first char already matched), sets value if it is key */
    static inline bool matchQueryStatement(std::string_view key, std::string_view rawQuery, size_t p, std::string_view &value, std::string *copy) {
        if (rawQuery.length() - p < key.length() || !equalQueryKey(rawQuery.data() + p, key.data(), key.length())) {
            return false;
        }

        /* Statements are split by '&' and their key ends at the first '=', so such a key never matches */
        for (char c : key) {
            if (c == '&' || c == '=') {
                value = {nullptr, 0};
                return true;
            }
        }

        /* A statement without equal sign has no value */
        size_t end = p + key.length();
        if (end == rawQuery.length() || rawQuery[end] == '&') {
            value = {UWS_VALUELESS_QUERY, 0};
            return true;
        }
        if (rawQuery[end] != '=') {
            return false;
        }

        /* Find the end of the value; without '%', '+' or null char decoding would not change it */
        const char *in = rawQuery.data() + end + 1;
        size_t length = rawQuery.length() - end - 1, i = 0;
#if defined(__AVX2__) && !defined(UWS_NO_SIMD)
        if (length >= 32) {
            __m256i amp = _mm256_set1_epi8('&'), percent = _mm256_set1_epi8('%'), plus = _mm256_set1_epi8('+'), zero = _mm256_setzero_si256();
            for (;; i += 32) {
                if (i + 32 > length) {
                    i = length - 32;
                }
                __m256i v = _mm256_loadu_si256((const __m256i *) (in + i));
                uint32_t mask = (uint32_t) _mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(_mm256_cmpeq_epi8(v, amp), _mm256_cmpeq_epi8(v, percent)),
                    _mm256_or_si256(_mm256_cmpeq_epi8(v, plus), _mm256_cmpeq_epi8(v, zero))));
                if (mask) {
                    i += (size_t) __builtin_ctz(mask);
                    break;
                }
                if (i + 32 == length) {
                    i = length;
                    break;
                }
            }
            if (i == length || in[i] == '&') {
                value = {in, i};
                return true;
            }
        }
#endif
        for (; i < length && in[i] != '&'; i++) {
            if (in[i] == '%' || in[i] == '+' || !in[i]) {
                size_t valueEnd = rawQuery.find('&', end + 1 + i);
                value = rawQuery.substr(end + 1, valueEnd - end - 1);
                if (copy) {
                    copy->assign(value);
                    value = *copy;
                }
                value = decodeQueryValue(value, (unsigned int) i);
                return true;
            }
        }
        value = {in, i};
        return true;
    }

    /* Takes the raw query including the initial '?'. Decode in place unless given storage
     * for a copy. A value that needs no decoding is returned as a view either way. */
    static inline std::string_view getDecodedQueryValue(std::string_view key, std::string_view rawQuery, std::string *copy = nullptr) {

        /* Can't have a value without a key */
        if (!key.length()) {
            return {};
        }

        /* The first statement starts after the initial '?', the others after an '&' */
        const char *data = rawQuery.data();
        size_t length = rawQuery.length();
        if (length < 2) {
            return {nullptr, 0};
        }

        std::string_view value;
        if (data[1] == key[0] && matchQueryStatement(key, rawQuery, 1, value, copy)) {
            return value;
        }

        /* Candidates are positions p >= 2 holding the first char of key right after an '&' */
        size_t p = 2;
#if defined(__SSE2__) && !defined(UWS_NO_SIMD)
        /* Block scan for (data[p - 1] == '&' && data[p] == key[0]), the last block overlaps the previous */
        auto matchMask = [&](uint32_t mask, size_t block) {
            for (; mask; mask &= mask - 1) {
                if (matchQueryStatement(key, rawQuery, block + (size_t) __builtin_ctz(mask), value, copy)) {
                    return true;
                }
            }
            return false;
        };
#if defined(__AVX2__) && !defined(UWS_NO_SIMD)
        if (length >= 33) {
            __m256i amp = _mm256_set1_epi8('&'), first = _mm256_set1_epi8(key[0]);
            for (size_t block = 2; p < length; block = p) {
                uint32_t skip = 0;
                if (block + 32 > length) {
                    block = length - 32;
                    skip = (uint32_t) (p - block);
                }
                __m256i cur = _mm256_loadu_si256((const __m256i *) (data + block));
                __m256i prev = _mm256_loadu_si256((const __m256i *) (data + block - 1));
                uint32_t mask = (uint32_t) _mm256_movemask_epi8(_mm256_and_si256(_mm256_cmpeq_epi8(cur, first), _mm256_cmpeq_epi8(prev, amp)));
                if (matchMask(mask >> skip << skip, block)) {
                    return value;
                }
                p = block + 32;
            }
            return {nullptr, 0};
        }
#endif
        if (length >= 17) {
            __m128i amp = _mm_set1_epi8('&'), first = _mm_set1_epi8(key[0]);
            for (size_t block = 2; p < length; block = p) {
                uint32_t skip = 0;
                if (block + 16 > length) {
                    block = length - 16;
                    skip = (uint32_t) (p - block);
                }
                __m128i cur = _mm_loadu_si128((const __m128i *) (data + block));
                __m128i prev = _mm_loadu_si128((const __m128i *) (data + block - 1));
                uint32_t mask = (uint32_t) _mm_movemask_epi8(_mm_and_si128(_mm_cmpeq_epi8(cur, first), _mm_cmpeq_epi8(prev, amp)));
                if (matchMask(mask >> skip << skip, block)) {
                    return value;
                }
                p = block + 16;
            }
            return {nullptr, 0};
        }
#endif
        for (const char *amp; (amp = (const char *) memchr(data + p - 1, '&', length - p + 1)); ) {
            p = (size_t) (amp - data) + 2;
            if (p <= length && data[p - 1] == key[0] && matchQueryStatement(key, rawQuery, p - 1, value, copy)) {
                return value;
            }
        }

        /* Nothing found is given as nullptr, while empty value is given as some pointer to the given buffer */
        return {nullptr, 0};
    }

}

#endif
