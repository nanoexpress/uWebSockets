/*
 * Authored by Alex Hultman, 2018-2026.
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

#ifndef UWS_HTTPPARSER_H
#define UWS_HTTPPARSER_H

// todo: HttpParser is in need of a few clean-ups and refactorings

/* The HTTP parser is an independent module subject to unit testing / fuzz testing */

#include <string>
#include <cstring>
#include <algorithm>
#include <climits>
#include <memory>
#include <string_view>
#include <map>
#include <vector>
#include "MoveOnlyFunction.h"
#include "ChunkedEncoding.h"

#include "BloomFilter.h"
#include "ProxyParser.h"
#include "QueryParser.h"
#include "HttpErrors.h"

/* 16 bytes at a time where SSE2 is a given (UWS_NO_SIMD turns it off); everything else, and the last bytes
 * in front of the fence, keep the portable word-at-a-time scanning. Like the word scans, no load or store
 * reaches further than 7 bytes behind the fence, the 8 bytes of post padding they always needed. */
#if defined(__SSE2__) && !defined(UWS_NO_SIMD)
#include <emmintrin.h>
#define UWS_HTTP_USE_SSE2
/* With AVX2 (the x64 release build) one round of 32 bytes covers most field values, so that the
 * number of rounds of that scan stops being a guess for the branch predictor */
#ifdef __AVX2__
#include <immintrin.h>
#define UWS_HTTP_USE_AVX2
#endif
#endif

#if defined(__GNUC__)
#define UWS_HTTP_NOINLINE __attribute__((noinline))
#else
#define UWS_HTTP_NOINLINE
#endif

/* On little endian, the lowest flagged byte of the word scanners below is the first such byte in memory
 * (their false positives only ever sit above a true one), so it can be found with a count of trailing zeros */
#if (defined(__GNUC__) || defined(__clang__)) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define UWS_HTTP_SWAR_CTZ
#endif

namespace uWS {

/* We require at least this much post padding */
static const unsigned int MINIMUM_HTTP_POST_PADDING = 32;
static void *FULLPTR = (void *)~(uintptr_t)0;
/* What the data handler returns at the end of a request, in place of its user, when no other request is to be parsed */
static void *PAUSEPTR = (void *)(~(uintptr_t)0 - 1);

/* STL needs one of these */
template <typename T>
std::optional<T *> optional_ptr(T *ptr) {
    return ptr ? std::optional<T *>(ptr) : std::nullopt;
}

/* A request with a larger head, or with more headers, is refused with 431. The defaults are those of Node.js */
static const size_t MAX_FALLBACK_SIZE = (size_t) atoi(optional_ptr(getenv("UWS_HTTP_MAX_HEADERS_SIZE")).value_or((char *) "16384"));
#ifndef UWS_HTTP_MAX_HEADERS_COUNT
#define UWS_HTTP_MAX_HEADERS_COUNT 1000
#endif

struct HttpRequest {

    friend struct HttpParser;

private:
    struct Header {
        std::string_view key, value;
        /* Which letters of the key came as capitals, a bit for each of its first 64 characters */
        uint64_t capitals;
    };
    /* A table is the request line, this many headers and an empty key. The rare request with more headers
     * than there is room for in here gets a table from the heap */
    static const unsigned int USUAL_HEADERS_COUNT = UWS_HTTP_MAX_HEADERS_COUNT < 98 ? UWS_HTTP_MAX_HEADERS_COUNT : 98;
    /* In a union so that constructing a request does not zero the whole table:
     * the parser writes every entry up to the terminating empty key before any read */
    union {
        Header usualHeaders[USUAL_HEADERS_COUNT + 2];
    };
    std::unique_ptr<Header[]> manyHeaders;
    Header *headers = usualHeaders;
    /* Where the empty key goes at the latest */
    Header *lastHeader = usualHeaders + USUAL_HEADERS_COUNT + 1;
    bool ancientHttp;
    /* Whether a Connection field has anything but the keep-alive that most clients send with each request */
    bool hasOtherConnection;
    std::string_view path;
    /* The path of a tunnel, told from that of http://host by where it is */
    static constexpr char TUNNEL_PATH[] = "/";
    unsigned int querySeparator;
    bool didYield;
    /* Where the body would begin and where what was received ends: getBody tells from these
     * whether all of the body is here */
    const char *bodyStart;
    const char *receivedEnd;
    std::string_view keptHeaders;
    HeaderLookupFilter bf;
    std::pair<int, std::string_view *> currentParameters;
    std::map<std::string, unsigned short, std::less<>> *currentParameterOffsets = nullptr;

    /* Makes room for as many headers as are allowed and moves next, where the next one goes, along.
     * Returns false if there already is */
    bool growHeaders(Header *&next) {
        if (manyHeaders || USUAL_HEADERS_COUNT == UWS_HTTP_MAX_HEADERS_COUNT) {
            return false;
        }
        manyHeaders.reset(new Header[UWS_HTTP_MAX_HEADERS_COUNT + 2]);
        next = std::copy(headers, next, manyHeaders.get());
        headers = manyHeaders.get();
        lastHeader = headers + UWS_HTTP_MAX_HEADERS_COUNT + 1;
        return true;
    }

    /* From the first name to the empty line, where they were received */
    std::string_view headerBytes() {
        const char *first = headers[1].key.data();
        return headers[1].key.length() ? std::string_view(first, bodyStart - first) : std::string_view();
    }

public:
    HttpRequest() {}
    /* headers and lastHeader can point into the request itself, so it stays where it is made */
    HttpRequest(HttpRequest &&) = delete;

    bool isAncient() {
        return ancientHttp;
    }

    bool getYield() {
        return didYield;
    }

    /* Iteration over headers (key, value) */
    struct HeaderIterator {
        Header *ptr;

        bool operator!=(const HeaderIterator &other) const {
            /* Comparison with end is a special case */
            if (ptr != other.ptr) {
                return other.ptr || ptr->key.length();
            }
            return false;
        }

        HeaderIterator &operator++() {
            ptr++;
            return *this;
        }

        std::pair<std::string_view, std::string_view> operator*() const {
            return {ptr->key, ptr->value};
        }

        /* Which letters of the name, which is in lower case, came as capitals: bit n stands for character n, up to 63 */
        uint64_t capitals() const {
            return ptr->capitals;
        }
    };

    HeaderIterator begin() {
        return {headers + 1};
    }

    HeaderIterator end() {
        return {nullptr};
    }

    /* Whether more came in the same read behind the headers: the body, or without one another request, or its beginning */
    bool isFollowed() {
        return bodyStart < receivedEnd;
    }

    /* For whoever makes something of the headers and keeps it for a request behind this one in the same read, whose headers
     * may be the same: it was made of these */
    void keepHeaders() {
        keptHeaders = headerBytes();
    }

    /* Whether the headers are byte for byte those kept in this read, but for the capitals of their names, see capitals() */
    bool hasKeptHeaders() {
        return !keptHeaders.empty() && keptHeaders == headerBytes();
    }

    /* If you do not want to handle this route */
    void setYield(bool yield) {
        didYield = yield;
    }

    /* Whether this is in a comma separated list of tokens (RFC 9110 5.6.1), in any case. Give it in lower case */
    static bool hasToken(std::string_view list, std::string_view token) {
        while (list.length()) {
            std::string_view item = list.substr(0, list.find(','));
            list.remove_prefix(std::min(item.length() + 1, list.length()));
            while (item.length() && (item.front() == ' ' || item.front() == '\t')) {
                item.remove_prefix(1);
            }
            while (item.length() && (item.back() == ' ' || item.back() == '\t')) {
                item.remove_suffix(1);
            }
            if (item.length() == token.length() && std::equal(item.begin(), item.end(), token.begin(), [](char a, char b) {
                return a == b || (a >= 'A' && a <= 'Z' && (a | 32) == b);
            })) {
                return true;
            }
        }
        return false;
    }

    /* Whether one of the Connection fields, each a list, has this option. Give it in lower case */
    bool hasConnectionOption(std::string_view option) {
        if (!bf.mightHave("connection")) {
            return false;
        }
        for (Header *h = headers; (++h)->key.length(); ) {
            if (h->key == "connection" && hasToken(h->value, option)) {
                return true;
            }
        }
        return false;
    }

    /* Whether the client closes the connection after this request (RFC 9112 9.6) */
    bool isLast() {
        return hasOtherConnection && hasConnectionOption("close");
    }

    /* Whether the client asks for another protocol on this connection (RFC 9110 7.8) */
    bool isUpgrade() {
        if (!bf.mightHave("upgrade")) {
            return false;
        }
        bool hasUpgrade = false, hasOption = false;
        for (auto [key, value] : *this) {
            hasUpgrade |= key == "upgrade" && value.length();
            hasOption |= key == "connection" && hasToken(value, "upgrade");
        }
        return hasUpgrade && hasOption;
    }

    bool areIdentical(std::string_view lowerCasedHeader, std::string_view expectedValue) {
        for (Header *h = headers; (++h)->key.length(); ) {
            if (h->key.length() == lowerCasedHeader.length() && !memcmp(h->key.data(), lowerCasedHeader.data(), lowerCasedHeader.length())) {
                if (expectedValue != h->value) {
                    return false;
                }
            }
        }
        return true;
    }

    std::string_view getHeader(std::string_view lowerCasedHeader) {
        if (bf.mightHave(lowerCasedHeader)) {
            for (Header *h = headers; (++h)->key.length(); ) {
                if (h->key.length() == lowerCasedHeader.length() && !memcmp(h->key.data(), lowerCasedHeader.data(), lowerCasedHeader.length())) {
                    return h->value;
                }
            }
        }
        return std::string_view(nullptr, 0);
    }

    enum Expectation {
        EXPECTS_NOTHING,
        EXPECTS_CONTINUE,
        /* Something that nobody here can meet, with 100-continue or without */
        EXPECTS_OTHER
    };

    /* What the Expect fields ask for: together they are one list of tokens in any case, where empty items do not count
     * (RFC 9110 10.1.1, 5.6.1) */
    UWS_HTTP_NOINLINE Expectation getExpectation() {
        Expectation expectation = EXPECTS_NOTHING;
        for (Header *h = headers; (++h)->key.length(); ) {
            if (h->key != "expect") {
                continue;
            }
            for (std::string_view list = h->value; list.length(); ) {
                std::string_view item = list.substr(0, list.find(','));
                list.remove_prefix(std::min(item.length() + 1, list.length()));
                if (hasToken(item, "100-continue")) {
                    expectation = EXPECTS_CONTINUE;
                } else if (item.find_first_not_of(" \t") != std::string_view::npos) {
                    return EXPECTS_OTHER;
                }
            }
        }
        return expectation;
    }

    /* The path, which is what routes match */
    std::string_view getUrl() {
        return path;
    }

    /* The target as it came: path and query, all of http://host/path?query, or the host:port of CONNECT */
    std::string_view getFullUrl() {
        return std::string_view(headers->value.data(), headers->value.length());
    }

    /* Whether it asks for a connection to the host it names, not for something here (RFC 9110 9.3.6) */
    bool isTunnel() {
        return path.data() == TUNNEL_PATH;
    }

    /* Hack: this should be getMethod */
    std::string_view getCaseSensitiveMethod() {
        return std::string_view(headers->key.data(), headers->key.length());
    }

    std::string_view getMethod() {
        /* Compatibility hack: lower case method (todo: remove when major version bumps) */
        for (unsigned int i = 0; i < headers->key.length(); i++) {
            ((char *) headers->key.data())[i] |= 32;
        }

        return std::string_view(headers->key.data(), headers->key.length());
    }

    /* The whole body when it came in with the head (empty for a request without a body), nullopt for
     * a chunked body and for one of which some is still to come. Valid while the handler runs */
    std::optional<std::string_view> getBody() {
        if (getHeader("transfer-encoding").data()) {
            return std::nullopt;
        }
        uint64_t length = 0;
        std::string_view contentLength = getHeader("content-length");
        /* The parser checked the framing before the handler: a Content-Length here is digits, the same in every
         * field that has it, of a value that fits */
        for (char c : contentLength) {
            length = length * 10 + (uint64_t) (c - '0');
        }
        if ((uint64_t) (receivedEnd - bodyStart) < length) {
            return std::nullopt;
        }
        return std::string_view(bodyStart, (size_t) length);
    }

    /* Returns the raw querystring as a whole, still encoded */
    std::string_view getQuery() {
        if (querySeparator < headers->value.length()) {
            /* Strip the initial ? */
            return std::string_view(headers->value.data() + querySeparator + 1, headers->value.length() - querySeparator - 1);
        } else {
            return std::string_view(nullptr, 0);
        }
    }

    /* Finds and decodes the URI component. */
    std::string_view getQuery(std::string_view key) {
        /* Raw querystring including initial '?' sign */
        std::string_view queryString = std::string_view(headers->value.data() + querySeparator, headers->value.length() - querySeparator);

        return getDecodedQueryValue(key, queryString);
    }

    void setParameters(std::pair<int, std::string_view *> parameters) {
        currentParameters = parameters;
    }

    void setParameterOffsets(std::map<std::string, unsigned short, std::less<>> *offsets) {
        currentParameterOffsets = offsets;
    }

    std::string_view getParameter(std::string_view name) {
        if (!currentParameterOffsets) {
            return {nullptr, 0};
        }
        /* Routes have few parameters: a linear scan (length compared first) beats the tree search */
        if (currentParameterOffsets->size() <= 8) {
            for (auto &offset : *currentParameterOffsets) {
                if (offset.first == name) {
                    return getParameter(offset.second);
                }
            }
            return {nullptr, 0};
        }
        auto it = currentParameterOffsets->find(name);
        if (it == currentParameterOffsets->end()) {
            return {nullptr, 0};
        }
        return getParameter(it->second);
    }

    std::string_view getParameter(unsigned short index) {
        if (currentParameters.first < (int) index) {
            return {};
        } else {
            return currentParameters.second[index];
        }
    }

};

/* The fields behind a chunked body (RFC 9112 7.1.2): names and values as they came */
typedef std::vector<std::pair<std::string_view, std::string_view>> TrailerFields;

struct HttpParser {

private:
    /* A larger chunk of a body is not moved to the one before it, see gathersChunks */
    static const size_t MAX_MOVED_CHUNK = 8192;

    /* What came of a head, or of a trailer section, that is not all here */
    std::string fallback;
    /* This guy really has only 30 bits since we reserve two highest bits to chunked encoding parsing state */
    uint64_t remainingStreamingBytes = 0;
    /* Of the chunk whose size was read last */
    unsigned int chunkExtensionLength = 0;
    /* While the data handler is called with the end of a body that has a trailer section */
    const TrailerFields *trailers = nullptr;

    /* Returns UINT64_MAX on error. Maximum 999999999 is allowed. */
    static uint64_t toUnsignedInteger(std::string_view str) {
        /* We assume at least 64-bit integer giving us safely 999999999999999999 (18 number of 9s) */
        if (str.length() > 18) {
            return UINT64_MAX;
        }

        uint64_t unsignedIntegerValue = 0;
        for (char c : str) {
            /* As long as the letter is 0-9 we cannot overflow. */
            if (c < '0' || c > '9') {
                return UINT64_MAX;
            }
            unsignedIntegerValue = unsignedIntegerValue * 10ull + ((unsigned int) c - (unsigned int) '0');
        }
        return unsignedIntegerValue;
    }
    
    /* Whether the codings end with chunked, which comes once and with nothing behind it (RFC 9112 6.1, 6.3). Their
     * names are case-insensitive */
    static bool endsInChunked(std::string_view codings) {
        bool chunked = false;
        for (size_t from = 0; from <= codings.length(); ) {
            size_t comma = codings.find(',', from);
            std::string_view coding = codings.substr(from, comma - from);
            from = comma == std::string_view::npos ? codings.length() + 1 : comma + 1;
            if (chunked) {
                return false;
            }
            while (coding.length() && (coding.front() == ' ' || coding.front() == '\t')) {
                coding.remove_prefix(1);
            }
            while (coding.length() && (coding.back() == ' ' || coding.back() == '\t')) {
                coding.remove_suffix(1);
            }
            chunked = coding.length() == 7 && std::equal(coding.begin(), coding.end(), "chunked", [](char a, char b) {
                return (a | 32) == b;
            });
        }
        return chunked;
    }

    static inline uint64_t hasLess(uint64_t x, uint64_t n) {
        return (((x)-~0ULL/255*(n))&~(x)&~0ULL/255*128);
    }

    static inline uint64_t hasMore(uint64_t x, uint64_t n) {
        return (( ((x)+~0ULL/255*(127-(n))) |(x))&~0ULL/255*128);
    }

    static inline uint64_t hasBetween(uint64_t x, uint64_t m, uint64_t n) {
        return (( (~0ULL/255*(127+(n))-((x)&~0ULL/255*127)) &~(x)& (((x)&~0ULL/255*127)+~0ULL/255*(127-(m))) )&~0ULL/255*128);
    }

    static inline bool notFieldNameWord(uint64_t x) {
        return hasLess(x, '-') |
        hasBetween(x, '-', '0') |
        hasBetween(x, '9', 'A') |
        hasBetween(x, 'Z', 'a') |
        hasMore(x, 'z');
    }

    /* RFC 9110 5.6.2. Tokens */
    /* Hyphen is not checked here as it is very common */
    static inline bool isUnlikelyFieldNameByte(unsigned char c)
    {
        /* Digits and 14 of the 15 non-alphanum characters (lacking hyphen) */
        return ((c == '~') | (c == '|') | (c == '`') | (c == '_') | (c == '^') | (c == '.') | (c == '+')
            | (c == '*') | (c == '!')) || ((c >= 48) & (c <= 57)) || ((c <= 39) & (c >= 35));
    }

    static inline bool isFieldNameByteFastLowercased(unsigned char &in) {
        /* Most common is lowercase alpha and hyphen */
        if (((in >= 97) & (in <= 122)) | (in == '-')) [[likely]] {
            return true;
        /* Second is upper case alpha */
        } else if ((in >= 65) & (in <= 90)) [[unlikely]] {
            in |= 32;
            return true;
        /* These are rarely used but still valid */
        } else if (isUnlikelyFieldNameByte(in)) [[unlikely]] {
            return true;
        }
        return false;
    }
    
#ifdef UWS_HTTP_USE_SSE2
    /* Puts the letters and hyphens at p, which make up almost every field name, in lower case, up to 16 of them, and moves p
     * behind them. capitals gets a bit for each letter that came as one. Returns whether all 16 bytes were such */
    static inline bool lowerLetters(char *&p, unsigned int &capitals) {
        __m128i chunk = _mm_loadu_si128((const __m128i *) p);
        __m128i folded = _mm_sub_epi8(_mm_or_si128(chunk, _mm_set1_epi8(32)), _mm_set1_epi8('a'));
        __m128i alpha = _mm_cmpeq_epi8(_mm_min_epu8(folded, _mm_set1_epi8(25)), folded);
        unsigned int other = ~(unsigned int) _mm_movemask_epi8(_mm_or_si128(alpha, _mm_cmpeq_epi8(chunk, _mm_set1_epi8('-')))) & 0xffff;
        /* Upper case is a letter without bit 5 */
        unsigned int upper = (unsigned int) _mm_movemask_epi8(_mm_andnot_si128(_mm_slli_epi16(chunk, 2), alpha));
        unsigned int length = other ? (unsigned int) __builtin_ctz(other) : 16;
        capitals = upper & ((1u << length) - 1);
        if (capitals) {
            /* Set bit 5 of the letters of the name and write the chunk back as a whole: one store
             * however many letters, instead of a loop over them. The bytes behind the name are
             * rewritten as they are. */
            static const char lowerCase[32] = {32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32};
            __m128i lower = _mm_and_si128(alpha, _mm_loadu_si128((const __m128i *) (lowerCase + 16 - length)));
            _mm_storeu_si128((__m128i *) p, _mm_or_si128(chunk, lower));
        }
        p += length;
        return !other;
    }
#endif

    /* Returns where the name ends, and in capitals which of its letters came as such, as HttpRequest::Header has them */
    static inline void *consumeFieldName(char *p, char *end, uint64_t &capitals) {
        char *name = p;
        auto isCapital = [name, &capitals](char *letter) {
            if (letter - name < 64) {
                capitals |= (uint64_t) 1 << (letter - name);
            }
        };
#ifdef UWS_HTTP_USE_SSE2
        if (end - p >= 8) [[likely]] {
            unsigned int letters;
            bool more = lowerLetters(p, letters);
            capitals = letters;
            while (more && end - p >= 8) {
                ptrdiff_t at = p - name;
                more = lowerLetters(p, letters);
                if (at < 64) {
                    capitals |= (uint64_t) letters << at;
                }
            }
            if (*p == ':') [[likely]] {
                return (void *)p;
            }
        } else
#else
        (void) end;
#endif
        capitals = 0;
        /* Best case fast path (particularly useful with clang) */
        while (true) {
            while ((*p >= 65) & (*p <= 90)) [[likely]] {
                isCapital(p);
                *p |= 32;
                p++;
            }
            while (((*p >= 97) & (*p <= 122))) [[likely]] {
                p++;
            }
            if (*p == ':') {
                return (void *)p;
            }
            if (*p == '-') {
                p++;
            } else if (!((*p >= 65) & (*p <= 90))) {
                /* Exit fast path parsing */
                break;
            }
        }

        /* Generic */
        for (char received = *p; isFieldNameByteFastLowercased(*(unsigned char *)p); received = *++p) {
            if (received != *p) {
                isCapital(p);
            }
        }
        return (void *)p;
    }

    /* For a head of which more is to come: gives the names in front of last the capitals back that they came with, as it
     * is parsed again from its beginning then. Returns 0, what was parsed of it */
    static unsigned int restoreCapitals(HttpRequest *req, HttpRequest::Header *last) {
        for (HttpRequest::Header *header = req->headers + 1; header != last; header++) {
            char *letter = const_cast<char *>(header->key.data());
            for (uint64_t capitals = header->capitals; capitals; capitals >>= 1) {
                *letter++ ^= (char) ((capitals & 1) << 5);
            }
        }
        return 0;
    }

    /* Position of the first byte less than 33 (catches post padded CR) or more than 126 (not ASCII) */
    static inline char *findTargetEnd(char *data, char *end) {
#ifdef UWS_HTTP_USE_SSE2
        for (; end - data >= 8; data += 16) {
            __m128i chunk = _mm_sub_epi8(_mm_loadu_si128((const __m128i *) data), _mm_set1_epi8(33));
            unsigned int stop = ~(unsigned int) _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_min_epu8(chunk, _mm_set1_epi8(126 - 33)), chunk)) & 0xffff;
            if (stop) {
                return data + __builtin_ctz(stop);
            }
        }
#endif
        for (; true; data += 8) {
            uint64_t word;
            memcpy(&word, data, sizeof(uint64_t));
#ifdef UWS_HTTP_SWAR_CTZ
            if (uint64_t m = hasLess(word, 33) | hasMore(word, 126)) {
                return data + (__builtin_ctzll(m) >> 3);
            }
#else
            if (hasLess(word, 33) | hasMore(word, 126)) {
                while (*(unsigned char *)data > 32 && *(unsigned char *)data < 127) data++;
                return data;
            }
#endif
        }
    }

    /* Whether a target that does not begin with / is in one of the other forms a server is sent (RFC 9112 3.2), or
     * the beginning of one: * for OPTIONS, the host and port of CONNECT, or an absolute URL, of which what is in front of
     * :// is to be letters */
    static bool isOtherTarget(std::string_view method, char *target, char *end) {
        if (method == "CONNECT") {
            return (unsigned char) *target > 32 && *target != '?' && *target != '*';
        }
        if (*target == '*') {
            return method == "OPTIONS" && (target + 1 == end || target[1] == 32);
        }
        char *scheme = target;
        while (((*target | 32) >= 'a') & ((*target | 32) <= 'z')) target++;
        return target != scheme && !memcmp("://", target, (size_t) std::min<ptrdiff_t>(3, end - target));
    }

    /* Puts method as key, target as value and returns non-null (or nullptr on error). */
    static inline char *consumeRequestLine(char *data, char *end, HttpRequest::Header &header) {
        /* Scan until single SP, assume next is / (origin request) */
        char *start = data;
        /* The method is a token (RFC 9110 9.1): this stops at any other byte, also at the post padded CR */
        static constexpr struct TokenBytes {
            bool is[256] = {};
            constexpr TokenBytes() {
                for (unsigned char c : std::string_view("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")) {
                    is[c] = true;
                }
            }
        } token;
        while (token.is[(unsigned char) data[0]]) data++;
        if (&data[1] == end) [[unlikely]] {
            return nullptr;
        }
        if (data[0] == 32 && data != start && (data[1] == '/' || isOtherTarget({start, (size_t) (data - start)}, data + 1, end))) [[likely]] {
            header.key = {start, (size_t) (data - start)};
            data++;
            /* Scan for less than 33 (catches post padded CR and fails) or more than 126 (not ASCII, fails) */
            start = data;
            data = findTargetEnd(data, end);
            /* Now we stand on space */
            header.value = {start, (size_t) (data - start)};
            /* Check that the following is http 1.1, or 1.0 */
            if (data + 11 >= end) {
                /* Whatever we have must be part of the version string */
                size_t length = (size_t) std::min<unsigned int>(11, (unsigned int) (end - data));
                if (memcmp(" HTTP/1.1\r\n", data, length) == 0 || memcmp(" HTTP/1.0\r\n", data, length) == 0) {
                    return nullptr;
                }
                return (char *) 0x1;
            }
            if (memcmp(" HTTP/1.1\r\n", data, 11) == 0 || memcmp(" HTTP/1.0\r\n", data, 11) == 0) {
                return data + 11;
            }
            /* This is an error */
            return (char *) 0x1;
        }
        /* If we stand at the post padded CR, we have fragmented input so try again later */
        return data == end ? nullptr : (char *) 0x1;
    }

    /* RFC 9110: 5.5 Field Values (TLDR; anything above 31 but DEL (127) is allowed; htab (9) is also allowed)
     * Field values are usually constrained to the range of US-ASCII characters [...]
     * Field values containing CR, LF, or NUL characters are invalid and dangerous [...]
     * Field values containing other CTL characters are also invalid. */
    static inline void *tryConsumeFieldValue(char *p, char *end) {
#ifdef UWS_HTTP_USE_AVX2
        /* 32 bytes per round */
        for (; end - p >= 24; p += 32) {
            __m256i chunk = _mm256_loadu_si256((const __m256i *) p);
            unsigned int stop = (unsigned int) _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(_mm256_min_epu8(chunk, _mm256_set1_epi8(31)), chunk), _mm256_cmpeq_epi8(chunk, _mm256_set1_epi8(127))));
            if (stop) {
                return (void *)(p + __builtin_ctz(stop));
            }
        }
#endif
#ifdef UWS_HTTP_USE_SSE2
        for (; end - p >= 8; p += 16) {
            __m128i chunk = _mm_loadu_si128((const __m128i *) p);
            unsigned int stop = (unsigned int) _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8(chunk, _mm_set1_epi8(31)), chunk), _mm_cmpeq_epi8(chunk, _mm_set1_epi8(127))));
            if (stop) {
                return (void *)(p + __builtin_ctz(stop));
            }
        }
#endif
        for (; true; p += 8) {
            uint64_t word;
            memcpy(&word, p, sizeof(uint64_t));
#ifdef UWS_HTTP_SWAR_CTZ
            if (uint64_t m = hasLess(word, 32) | hasLess(word ^ (~0ULL / 255 * 127), 1)) {
                return (void *) (p + (__builtin_ctzll(m) >> 3));
            }
#else
            if (hasLess(word, 32) | hasLess(word ^ (~0ULL / 255 * 127), 1)) {
                while (*(unsigned char *)p > 31 && *(unsigned char *)p != 127) p++;
                return (void *)p;
            }
#endif
        }
    }

    /* End is only used for the proxy parser. The HTTP parser recognizes "\ra" as invalid "\r\n" scan and breaks. */
    static unsigned int getHeaders(char *postPaddedBuffer, char *end, HttpRequest *req, void *reserved, unsigned int &err) {
        char *preliminaryKey, *preliminaryValue, *start = postPaddedBuffer;

        #ifdef UWS_WITH_PROXY
            /* ProxyParser is passed as reserved parameter */
            ProxyParser *pp = (ProxyParser *) reserved;

            /* Parse PROXY protocol */
            auto [done, offset] = pp->parse({postPaddedBuffer, (size_t) (end - postPaddedBuffer)});
            if (!done) {
                /* We do not reset the ProxyParser (on filure) since it is tied to this
                * connection, which is really only supposed to ever get one PROXY frame
                * anyways. We do however allow multiple PROXY frames to be sent (overwrites former). */
                return 0;
            } else {
                /* We have consumed this data so skip it */
                postPaddedBuffer += offset;
            }
        #else
            /* This one is unused */
            (void) reserved;
            (void) end;
        #endif

        /* It is critical for fallback buffering logic that we only return with success
         * if we managed to parse a complete HTTP request (minus data). Returning success
         * for PROXY means we can end up succeeding, yet leaving bytes in the fallback buffer
         * which is then removed, and our counters to flip due to overflow and we end up with a crash */

        /* RFC 9112 2.2: ignore empty lines before the request line, some clients send one after a body */
        while (postPaddedBuffer[0] == '\r' && postPaddedBuffer[1] == '\n') [[unlikely]] {
            postPaddedBuffer += 2;
        }

        /* The request line is different from the field names / field values */
        HttpRequest::Header *headers = req->headers;
        if ((char *) 2 > (postPaddedBuffer = consumeRequestLine(postPaddedBuffer, end, *headers))) {
            /* Error - invalid request line */
            /* Assuming it is 400 Bad Request */
            err = postPaddedBuffer ? HTTP_ERROR_400_BAD_REQUEST : 0;
            return 0;
        }
        headers++;

        while (headers != req->lastHeader || req->growHeaders(headers)) {
            /* Lower case and consume the field name */
            preliminaryKey = postPaddedBuffer;
#ifdef UWS_HTTP_USE_SSE2
            /* No field name byte and no colon is a control character, so the end of the value is the same
             * when searched from the start of the line: the CPU runs this in parallel with the name scan
             * instead of waiting for the length of the name. Only used once the name is known to be valid. */
            char *valueEnd = (char *) tryConsumeFieldValue(postPaddedBuffer, end);
#endif
            postPaddedBuffer = (char *) consumeFieldName(postPaddedBuffer, end, headers->capitals);
            headers->key = std::string_view(preliminaryKey, (size_t) (postPaddedBuffer - preliminaryKey));

            /* We should not accept whitespace between key and colon, so colon must foloow immediately */
            /* We also cannot accept empty strings as keys */
            if (postPaddedBuffer[0] != ':' || preliminaryKey == postPaddedBuffer) {
                /* If we stand at the end, we are fragmented */
                if (postPaddedBuffer == end) {
                    return restoreCapitals(req, headers + 1);
                }
                /* A request without any header, as HTTP 1.0 may have it */
                if (headers == req->headers + 1 && preliminaryKey == postPaddedBuffer && postPaddedBuffer[0] == '\r' && (postPaddedBuffer[1] == '\n' || postPaddedBuffer + 1 == end)) {
                    headers->key = std::string_view(nullptr, 0);
                    return postPaddedBuffer[1] == '\n' ? (unsigned int) ((postPaddedBuffer + 2) - start) : 0;
                }
                /* Error: invalid chars in field name */
                err = HTTP_ERROR_400_BAD_REQUEST;
                return 0;
            }
            postPaddedBuffer++;

            preliminaryValue = postPaddedBuffer;
            /* The goal of this call is to find next "\r\n", or any invalid field value chars, fast */
            while (true) {
#ifdef UWS_HTTP_USE_SSE2
                postPaddedBuffer = valueEnd ? valueEnd : (char *) tryConsumeFieldValue(postPaddedBuffer, end);
                valueEnd = nullptr;
#else
                postPaddedBuffer = (char *) tryConsumeFieldValue(postPaddedBuffer, end);
#endif
                /* If this is not CR then we caught some stinky invalid char on the way */
                if (postPaddedBuffer[0] != '\r') {
                    /* If TAB then keep searching */
                    if (postPaddedBuffer[0] == '\t') {
                        postPaddedBuffer++;
                        continue;
                    }
                    /* Error - invalid chars in field value */
                    err = HTTP_ERROR_400_BAD_REQUEST;
                    return 0;
                }
                break;
            }
            /* We fence end[0] with \r, followed by end[1] being something that is "not \n", to signify "not found".
                * This way we can have this one single check to see if we found \r\n WITHIN our allowed search space. */
            if (postPaddedBuffer[1] == '\n') {
                /* Store this header, it is valid */
                headers->value = std::string_view(preliminaryValue, (size_t) (postPaddedBuffer - preliminaryValue));
                postPaddedBuffer += 2;

                /* Trim trailing whitespace (SP, HTAB). Unsigned: a byte from 0x80 up is part of the value, where char is signed too */
                while (headers->value.length() && (unsigned char) headers->value.back() < 33) {
                    headers->value.remove_suffix(1);
                }

                /* Trim initial whitespace (SP, HTAB) */
                while (headers->value.length() && (unsigned char) headers->value.front() < 33) {
                    headers->value.remove_prefix(1);
                }
                
                headers++;

                /* We definitely have at least one header (or request line), so check if we are done */
                if (*postPaddedBuffer == '\r') {
                    if (postPaddedBuffer[1] == '\n') {
                        /* This cann take the very last header space */
                        headers->key = std::string_view(nullptr, 0);
                        return (unsigned int) ((postPaddedBuffer + 2) - start);
                    } else {
                        /* \r\n\r plus non-\n letter is malformed request, or simply out of search space */
                        if (postPaddedBuffer + 1 < end) {
                            err = HTTP_ERROR_400_BAD_REQUEST;
                        }
                        return restoreCapitals(req, headers);
                    }
                }
            } else {
                /* We are either out of search space or this is a malformed request: a CR alone (RFC 9112 2.2) */
                if (postPaddedBuffer + 1 < end) {
                    err = HTTP_ERROR_400_BAD_REQUEST;
                }
                return restoreCapitals(req, headers + 1);
            }
        }
        /* We ran out of header space, too large request */
        err = HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE;
        return 0;
    }

    /* Takes what came of a trailer section, whose lines the chunked decoder has checked, and ends the body once all of it
     * is here. It has the limits of a head. Returns as consumeBody does */
    void *consumeTrailers(std::string_view section, unsigned int &length, void *user, MoveOnlyFunction<void *(void *, std::string_view, uint64_t)> &dataHandler) {
        if (fallback.length() + section.length() > MAX_FALLBACK_SIZE) {
            length = HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE;
            return FULLPTR;
        }
        std::string whole;
        if (remainingStreamingBytes || fallback.length()) {
            fallback.append(section);
            if (remainingStreamingBytes) {
                return user;
            }
            whole = std::move(fallback);
            fallback.clear();
            section = whole;
        }

        TrailerFields fields;
        for (size_t end; (end = section.find("\r\n")); section.remove_prefix(end + 2)) {
            size_t colon = section.find(':');
            std::string_view name = section.substr(0, colon), value = section.substr(colon + 1, end - colon - 1);
            while (value.length() && (value.front() == ' ' || value.front() == '\t')) {
                value.remove_prefix(1);
            }
            while (value.length() && (value.back() == ' ' || value.back() == '\t')) {
                value.remove_suffix(1);
            }
            /* Who merges the fields into those of the head must not find another framing here (RFC 9110 6.5.1) */
            if (HttpRequest::hasToken(name, "content-length") || HttpRequest::hasToken(name, "transfer-encoding")) {
                length = HTTP_ERROR_400_BAD_REQUEST;
                return FULLPTR;
            }
            if (fields.size() == UWS_HTTP_MAX_HEADERS_COUNT) {
                length = HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE;
                return FULLPTR;
            }
            fields.emplace_back(name, value);
        }

        /* The empty line alone may have come in a read of its own */
        trailers = fields.size() ? &fields : nullptr;
        void *returnedUser = dataHandler(user, {}, 0);
        if (returnedUser == user || returnedUser == PAUSEPTR) {
            trailers = nullptr;
        }
        return returnedUser;
    }

    /* consumeBody for a chunked body. By itself, so that the many requests without one do not set up its frame */
    UWS_HTTP_NOINLINE void *consumeChunks(char *&data, unsigned int &length, void *user, MoveOnlyFunction<void *(void *, std::string_view, uint64_t)> &dataHandler) {
        std::string_view dataToConsume(data, length);
        const char *trailerSection = remainingStreamingBytes & STATE_TRAILER_MODE ? data : nullptr;
        std::string_view gathered;
        /* The remaining length is practically infinity until the zero size chunk, which ends the message below. What follows
         * the gathered bytes is read already: to the handler the body is still coming in */
        auto emit = [&]() {
            uint64_t state = remainingStreamingBytes;
            remainingStreamingBytes |= STATE_IS_CHUNKED;
            void *returnedUser = dataHandler(user, gathered, UINT64_MAX);
            if (returnedUser == user) {
                remainingStreamingBytes = state;
            }
            return returnedUser;
        };
        for (auto chunk : uWS::ChunkIterator(&dataToConsume, &remainingStreamingBytes, true, &chunkExtensionLength)) {
            if (gathersChunks && gathered.length() && chunk.length() && chunk.length() <= MAX_MOVED_CHUNK) {
                memmove((char *) gathered.data() + gathered.length(), chunk.data(), chunk.length());
                gathered = {gathered.data(), gathered.length() + chunk.length()};
                continue;
            }
            if (gathered.length()) {
                void *returnedUser = emit();
                if (returnedUser != user) {
                    return returnedUser;
                }
            }
            gathered = chunk;
            if (!chunk.length()) {
                trailerSection = dataToConsume.data();
            }
        }
        if (gathered.length()) {
            void *returnedUser = emit();
            if (returnedUser != user) {
                return returnedUser;
            }
        }
        if (isParsingInvalidChunkedEncoding(remainingStreamingBytes)) {
            length = chunkExtensionLength > MAX_CHUNK_EXTENSION_LENGTH ? HTTP_ERROR_413_PAYLOAD_TOO_LARGE : HTTP_ERROR_400_BAD_REQUEST;
            return FULLPTR;
        }
        data = (char *) dataToConsume.data();
        length = (unsigned int) dataToConsume.length();
        /* Mostly it is the empty line alone, in one piece */
        if (trailerSection && (remainingStreamingBytes || data - trailerSection != 2 || fallback.length())) [[unlikely]] {
            return consumeTrailers({trailerSection, (size_t) (data - trailerSection)}, length, user, dataHandler);
        }
        return remainingStreamingBytes ? user : dataHandler(user, {}, 0);
    }

    /* Emits what is here of the body that remainingStreamingBytes stands for and moves data and length past it.
     * Returns what the data handler did, or fullptr for an invalid chunked encoding, with the error in length. The end is
     * emitted once the whole message is here, for a chunked one with its trailer section, so that the handler can return
     * pauseptr there.
     * Nothing of this parser is touched after a handler that did not return user: it may be gone. */
    void *consumeBody(char *&data, unsigned int &length, void *user, MoveOnlyFunction<void *(void *, std::string_view, uint64_t)> &dataHandler) {
        if (isParsingChunkedEncoding(remainingStreamingBytes)) [[unlikely]] {
            return consumeChunks(data, length, user, dataHandler);
        }

        std::string_view chunk(data, (size_t) std::min<uint64_t>(remainingStreamingBytes, length));
        data += chunk.length();
        length -= (unsigned int) chunk.length();
        remainingStreamingBytes -= chunk.length();
        return dataHandler(user, chunk, remainingStreamingBytes);
    }

    /* This is the only caller of getHeaders and is thus the deepest part of the parser.
     * From here we return either [consumed, user] for "keep going",
      * or [consumed, nullptr] for "break; I am closed or upgraded to websocket"
      * or [whatever, fullptr] for "break and close me, I am a parser error!" */
    template <int CONSUME_MINIMALLY>
    std::pair<unsigned int, void *> fenceAndConsumePostPadded(char *data, unsigned int length, void *user, void *reserved, HttpRequest *req, MoveOnlyFunction<void *(void *, HttpRequest *)> &requestHandler, MoveOnlyFunction<void *(void *, std::string_view, uint64_t)> &dataHandler) {

        /* How much data we CONSUMED (to throw away) */
        unsigned int consumedTotal = 0;
        unsigned int err = 0;

        /* Fence two bytes past end of our buffer (buffer has post padded margins).
         * This is to always catch scan for \r but not for \r\n. */
        data[length] = '\r';
        data[length + 1] = 'a'; /* Anything that is not \n, to trigger "invalid request" */
        req->receivedEnd = data + length;
        req->keptHeaders = {};

        for (unsigned int consumed; length && (consumed = getHeaders(data, data + length, req, reserved, err)); ) {
            data += consumed;
            length -= consumed;
            consumedTotal += consumed;
            req->bodyStart = data;

            /* Even if we could parse it, check for length here as well */
            if (consumed > MAX_FALLBACK_SIZE) {
                return {HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE, FULLPTR};
            }

            /* Store HTTP version (ancient 1.0 or 1.1), the last character of " HTTP/1.1" behind the target */
            req->ancientHttp = req->headers->value.data()[req->headers->value.length() + 8] == '0';

            /* Fill the filter of getHeader, and pick up the headers the parser itself needs on
             * the way (the first of each name, which is what getHeader would return) */
            HeaderLookupFilter lookupFilter;
            bool hasOtherConnection = false;
            std::string_view hostString(nullptr, 0), transferEncodingString(nullptr, 0), contentLengthString(nullptr, 0);
            for (HttpRequest::Header *h = req->headers; (++h)->key.length(); ) {
                lookupFilter.add(h->key);
                switch (h->key.length()) {
                case 4:
                    if (!memcmp(h->key.data(), "host", 4)) {
                        /* Host header is not allowed twice */
                        if (hostString.data()) [[unlikely]] {
                            return {HTTP_ERROR_400_BAD_REQUEST, FULLPTR};
                        }
                        hostString = h->value;
                    }
                    break;
                case 10:
                    if (!memcmp(h->key.data(), "connection", 10)) {
                        hasOtherConnection |= h->value != "keep-alive";
                    }
                    break;
                case 14:
                    if (!memcmp(h->key.data(), "content-length", 14)) {
                        /* Another one must say the same (RFC 9110 8.6) */
                        if (contentLengthString.data() && contentLengthString != h->value) [[unlikely]] {
                            return {HTTP_ERROR_400_BAD_REQUEST, FULLPTR};
                        }
                        contentLengthString = h->value;
                    }
                    break;
                case 17:
                    if (!memcmp(h->key.data(), "transfer-encoding", 17)) {
                        /* Another one would add its codings to those of the first */
                        if (transferEncodingString.data()) [[unlikely]] {
                            return {HTTP_ERROR_400_BAD_REQUEST, FULLPTR};
                        }
                        transferEncodingString = h->value;
                    }
                    break;
                }
            }
            req->bf = lookupFilter;
            req->hasOtherConnection = hasOtherConnection;

            /* Break if no host header, which HTTP 1.0 may come without. An empty one is valid (RFC 9112 3.2) */
            if (!hostString.data() && !req->ancientHttp) {
                return {req->getCaseSensitiveMethod() == "HEAD" ? HTTP_ERROR_400_NO_HOST_HEAD : HTTP_ERROR_400_NO_HOST, FULLPTR};
            }

            /* RFC 9112 6.3
            * If a message is received with both a Transfer-Encoding and a Content-Length header field,
            * the Transfer-Encoding overrides the Content-Length. Such a message might indicate an attempt
            * to perform request smuggling (Section 11.2) or response splitting (Section 11.1) and
            * ought to be handled as an error. */
            if (transferEncodingString.data() != nullptr && contentLengthString.data() != nullptr) {
                /* Returning fullptr is the same as calling the errorHandler */
                /* We could be smart and set an error in the context along with this, to indicate what 
                 * http error response we might want to return */
                return {HTTP_ERROR_400_BAD_REQUEST, FULLPTR};
            }

            /* The framing is checked before the request is handled: no handler is to see a request that ends elsewhere
             * for a proxy in front of us */
            uint64_t contentLength = 0;
            if (transferEncodingString.data() != nullptr) {
                /* RFC 9112 6.3
                 * If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the
                 * final encoding, the message body length cannot be determined reliably; the server MUST respond with the
                 * 400 (Bad Request) status code and then close the connection. */
                if (!endsInChunked(transferEncodingString)) {
                    return {HTTP_ERROR_400_BAD_REQUEST, FULLPTR};
                }
            } else if (contentLengthString.data() != nullptr) {
                /* The top bits of remainingStreamingBytes are the chunked state, a larger value would be parsed as chunked */
                contentLength = toUnsignedInteger(contentLengthString);
                if (contentLength > STATE_SIZE_MASK || contentLengthString.length() == 0) {
                    return {HTTP_ERROR_400_BAD_REQUEST, FULLPTR};
                }
            }

            /* Parse query */
            const char *querySeparatorPtr = (const char *) memchr(req->headers->value.data(), '?', req->headers->value.length());
            req->querySeparator = (unsigned int) ((querySeparatorPtr ? querySeparatorPtr : req->headers->value.data() + req->headers->value.length()) - req->headers->value.data());

            /* The path of an absolute URL is behind its host, which is left to the app, and / if empty (RFC 9110 4.2.3).
             * Of the host and port of CONNECT it is / as well */
            req->path = req->headers->value.substr(0, req->querySeparator);
            if (req->path.front() != '/' && req->path.front() != '*') [[unlikely]] {
                size_t scheme = 0;
                while ((req->path[scheme] | 32) >= 'a' && (req->path[scheme] | 32) <= 'z') scheme++;
                bool isTunnel = !scheme || req->path.compare(scheme, 3, "://");
                size_t authority = isTunnel ? 0 : scheme + 3;
                size_t start = req->path.find('/', authority);
                /* What may be in the host, the port and a user (RFC 3986 3.2) */
                for (char c : req->path.substr(authority, start - authority)) {
                    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) && std::string_view("-._~!$&'()*+,;=:@[]%").find(c) == std::string_view::npos) {
                        return {HTTP_ERROR_400_BAD_REQUEST, FULLPTR};
                    }
                }
                req->path = isTunnel ? std::string_view(HttpRequest::TUNNEL_PATH) : start == std::string_view::npos ? std::string_view("/") : req->path.substr(start);
            }

            /* If returned socket is not what we put in we need
             * to break here as we either have upgraded to
             * WebSockets or otherwise closed the socket. */
            void *returnedUser = requestHandler(user, req);
            if (returnedUser != user) {
                /* We are upgraded to WebSocket or otherwise broken */
                return {consumedTotal, returnedUser};
            }

            /* The rules at play here according to RFC 9112 for requests are essentially:
             * If both content-length and transfer-encoding then invalid message; must break.
             * If has transfer-encoding then must be chunked regardless of value.
             * If content-length then fixed length even if 0.
             * If none of the above then fixed length is 0. */

            /* RFC 9112 6.3
             * If a message is received with both a Transfer-Encoding and a Content-Length header field,
             * the Transfer-Encoding overrides the Content-Length. */
            if (transferEncodingString.data() != nullptr) {

                /* If a proxy sent us the transfer-encoding header that 100% means it must be chunked or else the proxy is
                 * not RFC 9112 compliant. Therefore it is always better to assume this is the case, since that entirely eliminates 
                 * all forms of transfer-encoding obfuscation tricks. We just rely on the header. */

                remainingStreamingBytes = STATE_IS_CHUNKED;
            } else {
                remainingStreamingBytes = contentLength;
            }

            /* Consume minimally should break as early as possible, the body is not in this buffer */
            if (CONSUME_MINIMALLY && remainingStreamingBytes) {
                break;
            }

            /* Without a body this emits an empty data chunk to signal no data */
            unsigned int before = length;
            returnedUser = consumeBody(data, length, user, dataHandler);
            consumedTotal += before - length;
            if (returnedUser != user) {
                return {returnedUser == FULLPTR ? length : consumedTotal, returnedUser};
            }

            if (CONSUME_MINIMALLY) {
                break;
            }
        }
        /* Whenever we return FULLPTR, the interpretation of "consumed" should be the HttpError enum. */
        if (err) {
            return {err, FULLPTR};
        }
        return {consumedTotal, user};
    }

public:
    /* Whether small chunks of a body are moved together, over the sizes between them, and emitted as one: a call into
     * JavaScript costs more than moving them does */
    bool gathersChunks = false;

    /* Whether the body of a request is still coming in */
    bool isStreamingBody() {
        return remainingStreamingBytes;
    }

    /* In the data handler, when it is called with the end of a body: the trailer fields behind it. Null when there are none */
    const TrailerFields *getTrailers() {
        return trailers;
    }

    /* Whether a request has begun to come in, with less than its whole head */
    bool hasPartialHead() {
        return fallback.length();
    }

    /* Whether a request would be cut short if nothing more came: empty lines in front of one are none (RFC 9112 2.2) */
    bool isInsideRequest() {
        return isStreamingBody() || fallback.find_first_not_of("\r\n") != std::string::npos;
    }

    /* Returns [0, user], or [how much at the end of data was not parsed, what a handler returned in place of it or pauseptr],
     * or [error, fullptr] */
    std::pair<unsigned int, void *> consumePostPadded(char *data, unsigned int length, void *user, void *reserved, MoveOnlyFunction<void *(void *, HttpRequest *)> &&requestHandler, MoveOnlyFunction<void *(void *, std::string_view, uint64_t)> &&dataHandler) {

        HttpRequest req;

        if (remainingStreamingBytes) {
            void *returnedUser = consumeBody(data, length, user, dataHandler);
            if (returnedUser != user) {
                return {length, returnedUser};
            }
        } else if (fallback.length()) {
            unsigned int had = (unsigned int) fallback.length();

            size_t maxCopyDistance = std::min<size_t>(MAX_FALLBACK_SIZE - fallback.length(), (size_t) length);

            /* We don't want fallback to be short string optimized, since we want to move it */
            fallback.reserve(fallback.length() + maxCopyDistance + std::max<unsigned int>(MINIMUM_HTTP_POST_PADDING, sizeof(std::string)));
            fallback.append(data, maxCopyDistance);

            /* The request points into this, also after its handler has closed the socket and this parser is gone */
            std::string head = std::move(fallback);
            fallback.clear();

            // break here on break
            std::pair<unsigned int, void *> consumed = fenceAndConsumePostPadded<true>(head.data(), (unsigned int) head.length(), user, reserved, &req, requestHandler, dataHandler);
            if (consumed.second == FULLPTR) {
                return consumed;
            }
            if (consumed.second != user && consumed.second != PAUSEPTR) {
                return {length - (consumed.first - had), consumed.second};
            }

            if (consumed.first) {

                /* This logic assumes that we consumed everything in fallback buffer.
                 * This is critically important, as we will get an integer overflow in case
                 * of "had" being larger than what we consumed, and that we would drop data */
                data += consumed.first - had;
                length -= consumed.first - had;

                void *returnedUser = consumed.second;
                if (remainingStreamingBytes) {
                    returnedUser = consumeBody(data, length, user, dataHandler);
                }
                if (returnedUser != user) {
                    return {length, returnedUser};
                }

            } else {
                if (head.length() == MAX_FALLBACK_SIZE) {
                    return {HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE, FULLPTR};
                }
                fallback = std::move(head);
                return {0, user};
            }
        }

        std::pair<unsigned int, void *> consumed = fenceAndConsumePostPadded<false>(data, length, user, reserved, &req, requestHandler, dataHandler);
        if (consumed.second == FULLPTR) {
            return consumed;
        }
        if (consumed.second != user) {
            return {length - consumed.first, consumed.second};
        }

        data += consumed.first;
        length -= consumed.first;

        if (length) {
            if (length < MAX_FALLBACK_SIZE) {
                fallback.append(data, length);
            } else {
                return {HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE, FULLPTR};
            }
        }

        // added for now
        return {0, user};
    }
};

}

#endif // UWS_HTTPPARSER_H
