/* The parsers have SSE2, AVX2 and portable code, and char is signed or not, depending on the target. This feeds
 * them the same random input everywhere and prints digests of all they give: every build has to print the same.
 * The first line that differs names the parser and the rounds to look at. */

#define WIN32_EXPORT
#define UWS_WITH_PROXY
/* Nothing here compresses */
#define UWS_NO_ZLIB

#include "../src/HttpContext.h"
#include "../src/HttpParser.h"
#include "../src/HttpRouter.h"
#include "../src/Multipart.h"
#include "../src/WebSocketExtensions.h"
#include "../src/WebSocketHandshake.h"
#include "../src/WebSocketProtocol.h"

#include <cinttypes>
#include <cstdio>
#include <memory>
#include <optional>

using namespace std::literals;

/* What the context looks for in Connection is its own: a specialization of a template it calls its friend reaches it */
namespace uWS {
template <bool> struct TemplatedApp;
template <> struct TemplatedApp<true> {
    static bool hasToken(std::string_view list, std::string_view token) {
        return HttpContext<false>::hasToken(list, token);
    }
};
}

static uint64_t seed, digest;

/* Splitmix64, as rand() is not the same on every target. One call per expression: compilers differ in the order */
static unsigned int below(unsigned int n) {
    uint64_t z = (seed += 0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return (unsigned int) ((z ^ (z >> 31)) % n);
}

static std::string pick(std::initializer_list<std::string_view> choices) {
    return std::string(choices.begin()[below((unsigned int) choices.size())]);
}

/* Mostly short, at times longer than any block of the parsers */
static std::string text(std::string_view alphabet) {
    std::string result(below(below(4) ? 17 : 100), 0);
    for (char &c : result) {
        c = alphabet[below((unsigned int) alphabet.length())];
    }
    return result;
}

static void replaceByte(std::string &bytes, unsigned int bound) {
    if (bytes.length()) {
        char &c = bytes[below((unsigned int) bytes.length())];
        c = (char) below(bound);
    }
}

static void record(std::string_view bytes) {
    for (unsigned char c : bytes) {
        digest = (digest ^ c) * 0x100000001b3;
    }
    digest = (digest ^ bytes.length()) * 0x100000001b3;
}

static void record(uint64_t number) {
    digest = (digest ^ number) * 0x100000001b3;
}

/* A copy with just the padding a parser may touch, so that the address sanitizer sees what goes beyond */
struct Padded {
    std::unique_ptr<char[]> buffer;
    char *data;

    Padded(std::string_view bytes, size_t before, size_t after) : buffer(new char[before + bytes.length() + after]), data(buffer.get() + before) {
        memset(buffer.get(), 'E', before + bytes.length() + after);
        memcpy(data, bytes.data(), bytes.length());
    }
};

static constexpr std::string_view LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-";
static constexpr std::string_view VISIBLE = "abcxyzABCXYZ019!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
/* What may be in the authority of an absolute URL, and at times what may not */
static constexpr std::string_view AUTHORITY = "abcxyzABZ019-._~!$&'()*+,;=:@[]%";
static constexpr std::string_view NEAR_AUTHORITY = "abcxyzABZ019-._~!$&'()*+,;=:@[]%<>\"{}|^`\\ ";
/* On both sides of the limits the parsers scan for */
static constexpr std::string_view ODD = "\0\x01\x08\t\n\x0b\r\x1f !,-./09:?@AZ[`az{~\x7f\x80\x81\xa0\xbf\xc3\xe2\xff"sv;

/* The alphabet, at times with one odd byte in the middle */
static std::string part(std::string_view first, std::string_view alphabet, std::string_view last = {}) {
    std::string result(first);
    result += text(alphabet);
    if (below(16) == 0) {
        result += ODD[below((unsigned int) ODD.length())];
        result += text(alphabet);
    }
    return result += last;
}

/* Mostly CRLF, at times a CR or a LF alone */
static std::string lineEnd() {
    return below(40) ? "\r\n" : pick({"\n", "\r", "\r\r\n", "\n\r"});
}

/* Sizes in either case, at times with leading zeros or none or too large, extensions, trailers */
static std::string randomChunkedBody() {
    std::string body;
    for (unsigned int n = below(4); n; n--) {
        std::string chunk = part("c", VISIBLE);
        char size[24];
        snprintf(size, sizeof(size), below(2) ? "%x" : "%X", (unsigned int) chunk.length());
        body += below(40) ? (below(8) ? "" : "00") + std::string(size) : pick({"", "x", "g", "G", "/", ":", "@", "`", " 1", "1 ", "-1", "fffffffffffffff01"});
        if (below(4) == 0) {
            body += part(";", LETTERS);
            body += pick({"", "=", "=v", "=\"q;\\\"\"", "=\"\xc3\xa9\"", ";b", " ;b", "=\"open"});
        }
        body += lineEnd() + chunk;
        body += lineEnd();
    }
    body += pick({"0", "0", "00", "0;e=1"});
    body += lineEnd();
    for (unsigned int n = below(4) ? 0 : 1 + below(2); n; n--) {
        body += part("T", LETTERS);
        body += pick({":", ":", ": ", " :", ""});
        body += part("v", VISIBLE);
        body += lineEnd();
    }
    return body + lineEnd();
}

/* How many header lines: mostly a few, at times none (HTTP/1.0 may come so), or about as many as the table of a
 * request holds before it grows, or as the parser takes */
static unsigned int headerCount() {
    static const unsigned int counts[] = {96, 97, 98, 99, 100, 101, 998, 999, 1000, 1001};
    return below(10) == 0 ? 0 : below(25) ? 1 + below(8) : counts[below(sizeof(counts) / sizeof(counts[0]))];
}

static std::string randomRequest() {
    std::string request;
    if (below(20) == 0) {
        request += "\r\n\r\n\0\r\nQUIT\n"sv;
        request += pick({"\x21", "\x21", "\x20", "\x11"});
        request += pick({"\x11", "\x21", "\0"sv});
        unsigned int length = request.back() == 0x11 ? 12 : 36;
        if (below(8) == 0) {
            length = below(300);
        }
        request += (char) (length >> 8);
        request += (char) length;
        for (; length; length--) {
            request += (char) below(256);
        }
    }

    /* The origin form, * (with OPTIONS about half the time), and absolute URLs whose authority is checked */
    unsigned int form = below(20);
    request += form < 2 && below(2) ? std::string("OPTIONS") : below(4) ? pick({"GET", "POST", "OPTIONS", "get"}) : part("G", LETTERS);
    if (form < 2) {
        request += pick({" *", " *", " **", " *?a"});
    } else if (form < 5) {
        request += " " + pick({"http", "HTTP", "https", "ws", "h", "", "a1"});
        request += pick({"://", "://", "://", ":/", ":"});
        request += part("", below(8) ? AUTHORITY : NEAR_AUTHORITY);
        request += below(3) ? part("/", VISIBLE) : "";
    } else {
        request += part(" /", VISIBLE);
        /* At times followed by a byte that ends the scans of the target */
        if (below(8) == 0) {
            request += pick({"\x7f", "\x80", "\xff", "\x1f"});
            request += text(VISIBLE);
        }
    }
    request += below(3) ? part("", "ab=&%+41?/") : "";
    request += below(4) ? " HTTP/1.1\r\n" : below(2) ? " HTTP/1.0\r\n" : pick({" HTTP/1.1\n", " HTTP/1.1\r", "\r\n", "  HTTP/1.1\r\n", " HTTP/1.2\r\n", " HTTP/2.0\r\n"});

    auto header = [&request](std::string name, std::string_view value) {
        request += name;
        request += ':';
        request += pick({"", " ", " ", " ", "\t", "  \t "});
        request += value;
        request += pick({"", "", "", " ", "\t "});
        request += "\r\n";
    };
    for (unsigned int count = headerCount(), host = below(count + 1), i = 0; i < count; i++) {
        if (i == host && below(20)) {
            std::string value = part("a", "abcxyzABZ019.-:[]_", "0");
            header(pick({"Host", "host", "HOST"}), value);
        } else if (count > 8) {
            std::string name = pick({"a", "x", "Accept"});
            header(name, pick({"", "1", "v"}));
        } else {
            std::string value = below(8) ? part("", VISIBLE) : pick({"", "\t \tx \t y", "1", "\xc3\xa9 \xff"});
            header(below(8) ? part("X", LETTERS) : pick({"a", "~", "x_y.z", "0!#$%&'*+^`|", "a", "Host", "Content-Length"}), value);
        }
    }

    /* The framing: a body by its length, or chunked, at times with framing headers that do not agree */
    std::string body;
    unsigned int kind = below(3);
    if (kind == 0) {
        body = text(VISIBLE);
        std::string length = below(20) ? std::to_string(body.length()) : pick({"", " ", "+1", "-1", "1a", "0x1", "1,1", "99999999999999999999", "00"});
        header(pick({"Content-Length", "content-length"}), length);
        if (below(10) == 0) {
            header("Content-Length", below(2) ? length : std::to_string(body.length() + 1));
        }
    } else if (kind == 1) {
        std::string codings = pick({"chunked", "chunked", "Chunked", "CHUNKED", "gzip, chunked", "gzip,chunked", "gzip ,\tchunked", "gzip",
            "chunked, gzip", "chunked,", ",chunked", " chunked ", "chunked, chunked", "xchunked", "chunkedx", "identity, chunked", "chunked\xc3\xa9", "ch\xffnked"});
        header(pick({"Transfer-Encoding", "transfer-encoding"}), codings);
        if (below(10) == 0) {
            std::string name = below(2) ? "Transfer-Encoding" : "Content-Length";
            header(name, below(2) ? codings : "0");
        }
        body = randomChunkedBody();
    }
    if (below(40) == 0) {
        /* A head of about the 16 KiB the parser takes: what it has, this field line, and the empty line */
        size_t size = 16384 - 2 + below(5), have = request.length() + 4 + 2;
        request += "f:" + std::string(size > have ? size - have : 0, 'v') + "\r\n";
    }
    request += "\r\n";

    if (below(4) == 0) {
        replaceByte(below(2) ? request : body, 256);
    }
    return request + body;
}

static void http() {
    std::string stream;
    for (unsigned int n = 1 + below(3); n; n--) {
        stream += randomRequest();
    }

    uWS::HttpParser parser;
    uWS::ProxyParser proxyParser;
    void *user = &parser;
    /* At times the end of each request pauses the parser, as the context does while a response is pending, and
     * what it leaves is given to it again, as the context does once the response has ended */
    bool pauses = below(4) == 0;
    /* A short stream at times comes a byte at a time, so that every state of the parser sees the end of a read */
    bool bytes = stream.length() < 1000 && below(16) == 0;
    for (size_t at = 0; at < stream.length(); ) {
        std::string_view read = std::string_view(stream).substr(at, bytes ? 1 : below(2) ? std::string::npos : 1 + below(below(2) ? 20 : 200));
        /* The parser asks for 32 bytes of padding and uses no more than 8 */
        Padded padded(read, 0, 8);
        auto [error, returnedUser] = parser.consumePostPadded(padded.data, (unsigned int) read.length(), user, &proxyParser, [&proxyParser](void *s, uWS::HttpRequest *req) -> void * {
            record(req->getCaseSensitiveMethod());
            record(req->getUrl());
            record(req->getQuery());
            record(req->isAncient());
            record(req->getHeader("host"));
            record(req->getHeader("a"));
            for (auto [key, value] : *req) {
                record(key);
                record(value);
            }
            record(req->getMethod());
            record(req->getQuery("a"));
            record(req->getFullUrl());
            std::optional<std::string_view> body = req->getBody();
            record(body.has_value());
            record(body.value_or(""));
            record(proxyParser.getSourceAddress());
            /* At times the socket is closed or upgraded by the handler */
            return below(50) ? s : nullptr;
        }, [pauses](void *s, std::string_view chunk, uint64_t remaining) -> void * {
            record(chunk);
            record(remaining);
            if (below(100) == 0) {
                return nullptr;
            }
            return pauses && !remaining ? uWS::PAUSEPTR : s;
        });
        record(returnedUser == user);
        if (returnedUser == uWS::PAUSEPTR) {
            record(error);
            at += read.length() - error;
            continue;
        }
        if (returnedUser != user) {
            record(error);
            break;
        }
        at += read.length();
    }
}

/* The chunk grammar alone, in pieces of any length, with and without the trailer section */
static void chunks() {
    std::string body = randomChunkedBody();
    if (below(4) == 0) {
        replaceByte(body, 256);
    }
    bool trailer = below(4);
    /* At times a byte at a time, so that each state is left at the end of what it is given */
    bool bytes = below(8) == 0;
    uint64_t state = uWS::STATE_IS_CHUNKED;
    for (std::string_view rest = body; rest.length(); ) {
        std::string_view piece = rest.substr(0, bytes ? 1 : below(2) ? rest.length() : 1 + below(below(2) ? 4 : 40));
        rest.remove_prefix(piece.length());
        Padded padded(piece, 0, 0);
        std::string_view data(padded.data, piece.length());
        for (std::string_view chunk : uWS::ChunkIterator(&data, &state, trailer)) {
            record(chunk);
        }
        record(state);
        record(data.length());
        if (!state || uWS::isParsingInvalidChunkedEncoding(state)) {
            break;
        }
    }
}

/* What HTTP/1.0 is kept alive by */
static void tokens() {
    std::string list;
    for (unsigned int n = below(4); n; n--) {
        list += pick({"", "", " ", "\t", " \t "});
        list += below(8) ? pick({"keep-alive", "Keep-Alive", "KEEP-ALIVE", "close", "upgrade", "keep-alive2", "keep", "kEEP-aLIVE"}) : text(ODD);
        list += pick({"", "", " ", "\t"});
        list += pick({",", ",", ", ", ",,", ""});
    }
    if (below(4) == 0) {
        replaceByte(list, 256);
    }
    record(list);
    record(uWS::TemplatedApp<true>::hasToken(list, "keep-alive"));
}

static void query() {
    std::string key = text("ab=&%"), raw = "?";
    key.resize(std::min<size_t>(key.length(), 1 + below(12)));
    for (unsigned int n = below(8); n; n--) {
        raw += pick({"&", "&", "&", ""});
        raw += below(3) ? key : text("abc%=");
        raw += below(4) ? "=" + text(below(2) ? "abcdefgh" : "ab=%+41f") : "";
    }
    if (below(4) == 0) {
        replaceByte(raw, 256);
    }
    Padded padded(raw, 0, 0);
    std::string_view value = uWS::getDecodedQueryValue(key, {padded.data, raw.length()});
    record(value);
    record(value.data() == nullptr);
    record(value.data() == uWS::UWS_VALUELESS_QUERY);
    record({padded.data, raw.length()});
}

static std::string randomUtf8() {
    std::string result = text("a");
    for (unsigned int n = below(40); n; n--) {
        /* The limits of the valid sequences, and at times what is just outside */
        result += below(40) ? pick({"a", "\x7f", "\xc2\x80", "\xdf\xbf", "\xe0\xa0\x80", "\xed\x9f\xbf", "\xee\x80\x80", "\xef\xbf\xbf", "\xf0\x90\x80\x80", "\xf4\x8f\xbf\xbf"})
            : pick({"\x80", "\xc1\xbf", "\xe0\x9f\xbf", "\xed\xa0\x80", "\xf0\x8f\xbf\xbf", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xff"});
    }
    if (below(4) == 0) {
        replaceByte(result, 256);
    }
    result.resize(result.length() - std::min<size_t>(result.length(), below(4)));
    return result;
}

static void utf8() {
    std::string characters = randomUtf8();
    Padded padded(characters, 0, 0);
    record(uWS::protocol::isValidUtf8((unsigned char *) padded.data, characters.length()));
}

struct WebSocketEvents {
    static bool refusePayloadLength(uint64_t length, uWS::WebSocketState<true> *, void *) {
        return length > 4 * LIBUS_RECV_BUFFER_LENGTH;
    }

    static bool setCompressed(uWS::WebSocketState<true> *, void *) {
        return true;
    }

    static void forceClose(uWS::WebSocketState<true> *, void *closed, std::string_view reason = {}) {
        record(reason);
        *(bool *) closed = true;
    }

    static bool handleFragment(char *data, size_t length, unsigned int remainingBytes, int opCode, bool fin, uWS::WebSocketState<true> *, void *closed) {
        record({data, length});
        record(remainingBytes);
        record((uint64_t) opCode * 2 + fin);
        if (opCode == uWS::CLOSE && !remainingBytes) {
            uWS::protocol::CloseFrame frame = uWS::protocol::parseClosePayload(data, length);
            record(frame.code);
            record({frame.message, frame.length});
            return *(bool *) closed = true;
        }
        return false;
    }
};

/* A frame as a client sends it */
static std::string maskedFrame(unsigned char first, std::string payload) {
    char mask[4];
    for (char &c : mask) {
        c = (char) below(256);
    }
    for (size_t i = 0; i < payload.length(); i++) {
        payload[i] ^= mask[i % 4];
    }
    std::string frame(uWS::protocol::messageFrameSize(payload.length()), 0);
    uWS::protocol::formatMessage<true>(frame.data(), payload.data(), payload.length(), uWS::BINARY, payload.length(), false, true);
    frame[0] = (char) first;
    frame[1] |= (char) 128;
    return frame.insert(frame.length() - payload.length(), mask, 4);
}

static void receive(std::string_view stream, bool inFullBuffers) {
    uWS::WebSocketState<true> state;
    bool closed = false;
    while (stream.length() && !closed) {
        std::string_view read = stream.substr(0, inFullBuffers ? LIBUS_RECV_BUFFER_LENGTH : 1 + below(below(2) ? 20 : 2000));
        stream.remove_prefix(read.length());
        Padded padded(read, LIBUS_RECV_BUFFER_PADDING, LIBUS_RECV_BUFFER_PADDING);
        uWS::WebSocketProtocol<true, WebSocketEvents>::consume(padded.data, (unsigned int) read.length(), &state, &closed);
    }
}

static void webSocket() {
    std::string stream;
    bool isFragmented = false;
    for (unsigned int n = 1 + below(8); n; n--) {
        unsigned int kind = below(60);
        if (kind == 0) {
            /* Any first byte, most of them are invalid */
            unsigned char first = (unsigned char) below(256);
            stream += maskedFrame(first, text(VISIBLE));
        } else if (kind < 4) {
            std::string payload = pick({"\x03\xe8", "\x03\xed", "\x0f\xa0", "\x13\x88", "\x03"});
            stream += maskedFrame(128 | uWS::CLOSE, payload += randomUtf8());
        } else if (kind < 10) {
            stream += maskedFrame(128 | uWS::PING, text(ODD));
        } else {
            unsigned char opCode = isFragmented ? uWS::CONTINUATION : uWS::TEXT;
            isFragmented = below(3) == 0;
            std::string payload = text(ODD);
            if (kind < 14) {
                payload.resize(below(kind == 10 ? 70000 : 300), 'x');
            }
            stream += maskedFrame((isFragmented ? 0 : 128) | opCode, payload);
        }
    }
    receive(stream, below(2));
}

/* Larger than the receive buffer, which is unmasked by a loop of its own when it is full */
static void largeWebSocketMessage() {
    std::string payload = text(ODD);
    payload.resize(3 * LIBUS_RECV_BUFFER_LENGTH + below(1000), 'x');
    receive(maskedFrame(128 | uWS::BINARY, payload), true);
}

static std::string randomPath(std::initializer_list<std::string_view> segments) {
    std::string result;
    for (unsigned int n = 1 + below(4); n; n--) {
        result += "/";
        result += below(8) ? pick(segments) : text("ab");
    }
    return result;
}

static void router() {
    uWS::HttpRouter<int> r;
    for (unsigned int n = 1 + below(40), i = 0; i < n; i++) {
        std::string pattern = randomPath({"a", "bc", "def", "segment", "segments", "a-longer-segment", "caf\xc3\xa9", ":p", ":p"});
        pattern += pick({"", "", "", "/", "/*"});
        r.add({pick({"GET", "POST", "*"})}, pattern, [i](uWS::HttpRouter<int> *h) {
            record(i);
            auto [last, parameters] = h->getParameters();
            for (int j = 0; j <= last; j++) {
                record(parameters[j]);
            }
            return false;
        });
    }
    for (int i = 0; i < 50; i++) {
        std::string url = randomPath({"a", "bc", "def", "segment", "segments", "a-longer-segment", "caf\xc3\xa9", ""});
        Padded padded(url, 0, 0);
        record(r.route(pick({"GET", "POST", "PUT"}), {padded.data, url.length()}));
    }
}

/* Fields whose parsers give a char to <cctype> */
static void fields() {
    std::string offer;
    for (unsigned int n = below(6); n; n--) {
        offer += pick({"permessage-deflate", "server_no_context_takeover", "client_no_context_takeover", "server_max_window_bits", "client_max_window_bits", "x-webkit-deflate-frame"});
        offer += below(2) ? "" : "=" + std::to_string(below(20));
        offer += pick({";", "; ", ",", " "});
    }
    if (below(2)) {
        replaceByte(offer, 256);
    }
    auto [compression, compressionWindow, inflationWindow, response] = uWS::negotiateCompression(true, 15, 15, offer);
    record(compression);
    record((uint64_t) compressionWindow);
    record((uint64_t) inflationWindow);
    record(response);

    std::string disposition = "form-data";
    for (unsigned int n = below(4); n; n--) {
        disposition += pick({";", "; ", " ; ", ";\xa0"});
        disposition += text("nam\xe9");
        disposition += pick({"=", "=\"", " = \""});
        disposition += text("ab \xe9");
        disposition += pick({"", "\""});
    }
    uWS::ParameterParser parameters(disposition);
    for (int i = 0; i < 8; i++) {
        auto [key, value] = parameters.getKeyValue();
        record(key);
        record(value);
    }

    char key[24], accept[28];
    for (char &c : key) {
        c = VISIBLE[below((unsigned int) VISIBLE.length())];
    }
    uWS::WebSocketHandshake::generate(key, accept);
    record({accept, sizeof(accept)});
}

int main(int argc, char **argv) {
    unsigned int thousands = argc > 1 ? (unsigned int) atoi(argv[1]) : 2;
    struct {
        const char *name;
        void (*round)();
        unsigned int rounds;
    } parsers[] = {
        {"HTTP", http, thousands * 1000}, {"chunks", chunks, thousands * 1000}, {"tokens", tokens, thousands * 1000},
        {"query", query, thousands * 1000}, {"UTF-8", utf8, thousands * 1000}, {"WebSocket", webSocket, thousands * 1000},
        {"large WebSocket message", largeWebSocketMessage, 4}, {"router", router, thousands * 100}, {"fields", fields, thousands * 1000}
    };
    for (auto &parser : parsers) {
        seed = digest = 0;
        for (unsigned int i = 1; i <= parser.rounds; i++) {
            parser.round();
            if (i % (parser.rounds / 4) == 0) {
                printf("%s %u: %016" PRIx64 "\n", parser.name, i, digest);
            }
        }
    }
}
