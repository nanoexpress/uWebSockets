#include <iostream>
#include <cassert>
#include <string>
#include <vector>

#include "../src/HttpParser.h"

/* The PROXY parser, which the parser above is built without */
#undef UWS_PROXY_PARSER_H
#define UWS_WITH_PROXY
#include "../src/ProxyParser.h"
#undef UWS_WITH_PROXY

static void require(bool ok, const std::string &what) {
    if (!ok) {
        std::cerr << "Failed: " << what << std::endl;
        std::exit(1);
    }
}

/* What a parser made of requests that came in the given reads. The data handler returns atEnd at the end of a request */
struct Parsed {
    int requests = 0;
    int tunnels = 0;
    int ends = 0;
    void *returned = nullptr;
    unsigned int err = 0;
    bool ancient = false;
    std::string url, fullUrl, query, last;
    /* "Name;" of each header as it came, of all requests */
    std::string names;
    /* "name=value;" of each, of all requests */
    std::string trailers;

    bool accepted() {
        return returned == (void *) 13;
    }
};

static Parsed parse(std::vector<std::string> reads, void *atEnd = nullptr) {
    Parsed parsed;
    uWS::HttpParser parser;
    for (std::string &read : reads) {
        unsigned int length = (unsigned int) read.size();
        read.append(uWS::MINIMUM_HTTP_POST_PADDING, 'E');
        auto [err, returned] = parser.consumePostPadded(read.data(), length, (void *) 13, nullptr, [&parsed](void *s, uWS::HttpRequest *req) -> void * {
            parsed.requests++;
            parsed.tunnels += req->isTunnel();
            parsed.ancient = req->isAncient();
            parsed.url = req->getUrl();
            parsed.fullUrl = req->getFullUrl();
            parsed.query = req->getQuery();
            parsed.last = req->getHeader("last");
            for (auto header = req->begin(); header != req->end(); ++header) {
                std::string name((*header).first);
                for (char &c : name) {
                    require(c < 'A' || c > 'Z', "a name with a capital: " + name);
                }
                for (size_t i = 0; i < 64; i++) {
                    if (header.capitals() >> i & 1) {
                        require(i < name.length() && name[i] >= 'a' && name[i] <= 'z', "a capital in " + name + " that is no letter");
                        name[i] ^= 32;
                    }
                }
                parsed.names.append(name).append(";");
            }
            return s;
        }, [&parsed, &parser, atEnd](void *s, std::string_view, uint64_t remaining) -> void * {
            require(!remaining || !parser.getTrailers(), "trailers before the end of the body");
            if (remaining) {
                return s;
            }
            parsed.ends++;
            if (parser.getTrailers()) {
                require(parser.getTrailers()->size(), "no trailers are not told from none");
                for (auto [name, value] : *parser.getTrailers()) {
                    parsed.trailers.append(name).append("=").append(value).append(";");
                }
            }
            return atEnd ? atEnd : s;
        });
        parsed.err = err;
        parsed.returned = returned;
        if (!parsed.accepted()) {
            break;
        }
    }
    return parsed;
}

/* The request cut in two reads at the given byte */
static std::vector<std::string> cut(const std::string &request, size_t at) {
    return {request.substr(0, at), request.substr(at)};
}

int main() {
    /* RFC 9112 3.2: the request target is visible ASCII, so raw UTF-8 and DEL get a 400.
     * The long one puts the UTF-8 in a word with no space, where only the word scan can see it */
    for (const char *target : {"/caf\xc3\xa9", "/caf\xc3\xa9/long/enough/to/fill/a/word", "/\xc0\xaf", "/a\x7f"}) {
        std::string req = std::string("GET ") + target + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        unsigned int length = (unsigned int) req.size();
        req.append(32, 'E');

        void *targetUser = (void *) 13;
        uWS::HttpParser targetParser;
        auto [targetErr, targetReturned] = targetParser.consumePostPadded(req.data(), length, targetUser, nullptr, [](void *s, uWS::HttpRequest *) -> void * {
            return s;
        }, [](void *s, std::string_view, bool) -> void * {
            return s;
        });

        if (targetReturned == targetUser) {
            std::cerr << "Target \"" << target << "\" expected 400" << std::endl;
            return 1;
        }
    }

    /* The same goes for the method, also where char is unsigned (Linux on arm64) */
    require(!parse({"G\xc3\x89T / HTTP/1.1\r\nHost: a\r\n\r\n"}).accepted(), "a method with UTF-8");

    /* Parser needs at least 8 bytes post padding */
    unsigned char data[] = {0x47, 0x45, 0x54, 0x20, 0x2f, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x31, 0x2e, 0x31, 0xd, 0xa, 0x61, 0x73, 0x63, 0x69, 0x69, 0x3a, 0x20, 0x74, 0x65, 0x73, 0x74, 0xd, 0xa, 0x75, 0x74, 0x66, 0x38, 0x3a, 0x20, 0xd1, 0x82, 0xd0, 0xb5, 0xd1, 0x81, 0xd1, 0x82, 0xd, 0xa, 0x48, 0x6f, 0x73, 0x74, 0x3a, 0x20, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30, 0x2e, 0x31, 0xd, 0xa, 0x43, 0x6f, 0x6e, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x3a, 0x20, 0x63, 0x6c, 0x6f, 0x73, 0x65, 0xd, 0xa, 0xd, 0xa, 'E', 'E', 'E', 'E', 'E', 'E', 'E', 'E'};
    int size = sizeof(data) - 8;
    void *user = nullptr;
    void *reserved = nullptr;

    uWS::HttpParser httpParser;

    auto [err, returnedUser] = httpParser.consumePostPadded((char *) data, size, user, reserved, [reserved](void *s, uWS::HttpRequest *httpRequest) -> void * {

        std::cout << httpRequest->getMethod() << std::endl;

        for (auto [key, value] : *httpRequest) {
            std::cout << key << ": " << value << std::endl;
        }

        /* Since we did proper whitespace trimming this thing is there, but empty */
        assert(httpRequest->getHeader("utf8").data());

        /* Return ok */
        return s;

    }, [](void *user, std::string_view data, bool fin) -> void * {

        /* Return ok */
        return user;

    });

    std::cout << "HTTP DONE" << std::endl;

    /* RFC 9112 7.1.2: trailer fields after the last chunk are skipped and the next request still parses.
     * A bare LF there is a 400, else the next request would be read as a trailer field */
    struct {
        const char *trailer;
        bool accept;
    } trailerCases[] = {
        {"X-Checksum: abc\r\n\r\n", true},
        {"\n", false},
        {"X-Checksum: abc\n\r\n", false},
    };

    for (auto &c : trailerCases) {
        std::string req = std::string("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n") + c.trailer
                          + "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        unsigned int length = (unsigned int) req.size();
        req.append(32, 'E');

        int requests = 0;
        void *trailerUser = (void *) 13;
        uWS::HttpParser trailerParser;
        auto [trailerErr, trailerReturned] = trailerParser.consumePostPadded(req.data(), length, trailerUser, nullptr, [&requests](void *s, uWS::HttpRequest *) -> void * {
            requests++;
            return s;
        }, [](void *s, std::string_view, bool) -> void * {
            return s;
        });

        bool ok = c.accept ? (trailerReturned == trailerUser && requests == 2) : trailerReturned != trailerUser;
        if (!ok) {
            std::cerr << "Trailer \"" << c.trailer << "\" expected " << (c.accept ? "accept" : "400")
                      << ", got err=" << trailerErr << " requests=" << requests << std::endl;
            return 1;
        }
    }

    /* RFC 9112 2.2: empty lines before a request line are ignored, also when they come after a body
     * and also when the read ends in the middle of them */
    for (std::string req : {"\r\nGET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nGET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\nhi\r\n\r\nGET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}) {
        for (size_t cut = 0; cut < req.size(); cut++) {
            int requests = 0;
            void *emptyLineUser = (void *) 13;
            void *emptyLineReturned = emptyLineUser;
            uWS::HttpParser emptyLineParser;
            for (std::string part : {req.substr(0, cut), req.substr(cut)}) {
                unsigned int length = (unsigned int) part.size();
                part.append(32, 'E');
                if (length && emptyLineReturned == emptyLineUser) {
                    emptyLineReturned = emptyLineParser.consumePostPadded(part.data(), length, emptyLineUser, nullptr, [&requests](void *s, uWS::HttpRequest *httpRequest) -> void * {
                        requests += httpRequest->getUrl() == "/";
                        return s;
                    }, [](void *s, std::string_view, bool) -> void * {
                        return s;
                    }).second;
                }
            }

            if (emptyLineReturned != emptyLineUser || requests != 2) {
                std::cerr << "Empty line before the request line, cut at " << cut << ": expected 2 requests, got " << requests << std::endl;
                return 1;
            }
        }
    }

    /* Issue 1941: accept Transfer-Encoding when the final coding is chunked (case-insensitive). */
    struct {
        const char *te;
        bool accept;
    } cases[] = {
        {"chunked", true},
        {"CHUNKED", true},
        {"gzip, chunked", true},
        {"gzip, CHUNKED", true},
        {"deflate, gzip, chunked", true},
        {"identity, chunked", true},
        {"gzip", false},
        {"chunked, gzip", false},
    };

    for (auto &c : cases) {
        std::string req = std::string("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: ") + c.te + "\r\n\r\n0\r\n\r\n";
        unsigned int length = (unsigned int) req.size();
        req.append(32, 'E');

        void *teUser = (void *) 13;
        uWS::HttpParser teParser;
        auto [teErr, teReturned] = teParser.consumePostPadded(req.data(), length, teUser, nullptr, [](void *s, uWS::HttpRequest *) -> void * {
            return s;
        }, [](void *s, std::string_view, bool) -> void * {
            return s;
        });

        bool accepted = teReturned == teUser;
        if (accepted != c.accept) {
            std::cerr << "Transfer-Encoding \"" << c.te << "\" expected " << (c.accept ? "accept" : "400")
                      << ", got err=" << teErr << std::endl;
            return 1;
        }
    }

    /* RFC 9112 3.2: a Host with a path, a query or a fragment is invalid, but Node.js takes it, and so do we */
    for (const char *host : {"localhost:8080/path", "localhost?a", "localhost#a"}) {
        std::string req = std::string("GET / HTTP/1.1\r\nHost: ") + host + "\r\n\r\n";
        unsigned int length = (unsigned int) req.size();
        req.append(32, 'E');

        void *hostUser = (void *) 13;
        uWS::HttpParser hostParser;
        auto [hostErr, hostReturned] = hostParser.consumePostPadded(req.data(), length, hostUser, nullptr, [](void *s, uWS::HttpRequest *) -> void * {
            return s;
        }, [](void *s, std::string_view, bool) -> void * {
            return s;
        });

        if (hostReturned != hostUser) {
            std::cerr << "Host \"" << host << "\" expected accept, got err=" << hostErr << std::endl;
            return 1;
        }
    }

    /* RFC 9112 3.2.4: the asterisk form is only for OPTIONS, the app gets "*" as URL */
    for (std::string method : {"OPTIONS", "GET"}) {
        std::string req = method + " * HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        unsigned int length = (unsigned int) req.size();
        req.append(32, 'E');

        std::string url;
        void *starUser = (void *) 13;
        uWS::HttpParser starParser;
        auto [starErr, starReturned] = starParser.consumePostPadded(req.data(), length, starUser, nullptr, [&url](void *s, uWS::HttpRequest *httpRequest) -> void * {
            url = httpRequest->getUrl();
            return s;
        }, [](void *s, std::string_view, bool) -> void * {
            return s;
        });

        bool accepted = starReturned == starUser && url == "*";
        if (accepted != (method == "OPTIONS")) {
            std::cerr << method << " * expected " << (method == "OPTIONS" ? "accept" : "400") << ", got err=" << starErr << std::endl;
            return 1;
        }
    }

    /* A Content-Length from 2^56 sets the chunked state bits, and the body in the next read was parsed as chunked */
    for (std::string contentLength : {"72057594037927935", "72057594037927936", "999999999999999999"}) {
        bool accept = contentLength == "72057594037927935";
        std::string parts[] = {"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " + contentLength + "\r\n\r\n",
                               "0\r\n\r\nGET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"};

        int requests = 0;
        void *clUser = (void *) 13;
        void *clReturned = clUser;
        uWS::HttpParser clParser;
        for (std::string &part : parts) {
            unsigned int length = (unsigned int) part.size();
            part.append(32, 'E');
            clReturned = clParser.consumePostPadded(part.data(), length, clUser, nullptr, [&requests](void *s, uWS::HttpRequest *) -> void * {
                requests++;
                return s;
            }, [](void *s, std::string_view, bool) -> void * {
                return s;
            }).second;
            if (clReturned != clUser) {
                break;
            }
        }

        bool ok = accept ? (clReturned == clUser && requests == 1) : clReturned != clUser;
        if (!ok) {
            std::cerr << "Content-Length " << contentLength << " expected " << (accept ? "one request" : "400")
                      << ", got requests=" << requests << std::endl;
            return 1;
        }
    }

    /* The end of a request is told once: for one without a body also when its head came in two reads, for a chunked
     * one only after its trailers. A data handler that returns PAUSEPTR there stops the parser, which tells how many
     * bytes it left behind */
    require(parse({"POST / HTTP/1.1\r\nHost: a\r\nContent-Le", "ngth: 0\r\n\r\n"}).ends == 1, "Content-Length: 0 behind a head in two reads");
    std::string chunkedRequest = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n";
    require(parse({chunkedRequest, "X: 1\r\n"}).ends == 0, "the end of a chunked request before its trailers");
    require(parse({chunkedRequest, "X: 1\r\n", "\r\n"}).ends == 1, "the end of a chunked request after its trailers");
    std::string second = "GET /b HTTP/1.1\r\nHost: a\r\n\r\n";
    Parsed paused = parse({"GET /a HTTP/1.1\r\nHost: a\r\n\r\n" + second}, uWS::PAUSEPTR);
    require(paused.requests == 1 && paused.returned == uWS::PAUSEPTR && paused.err == second.length(), "PAUSEPTR at the end of a request");

    /* HTTP/1.0 needs no Host and may come without any header, in any pieces */
    for (std::string request : {"GET /a HTTP/1.0\r\n\r\n", "GET /a HTTP/1.0\r\nX: y\r\n\r\n"}) {
        for (size_t at = 1; at < request.length(); at++) {
            Parsed parsed = parse(cut(request, at));
            require(parsed.accepted() && parsed.requests == 1 && parsed.ancient && parsed.url == "/a", request + " cut at " + std::to_string(at));
        }
    }
    require(!parse({"GET / HTTP/1.1\r\nHost: a\r\n\r\n"}).ancient, "HTTP/1.1 is not ancient");
    require(!parse({"GET / HTTP/1.0\r\nHost\r\n\r\n"}).accepted(), "HTTP/1.0 with a field line without a colon");
    require(!parse({"GET / HTTP/1.1\r\n\r\n"}).accepted(), "HTTP/1.1 without Host");
    require(parse({"GET / HTTP/1.1\r\n\r\n"}).err == uWS::HTTP_ERROR_400_NO_HOST, "the error of GET without Host");
    require(parse({"HEAD / HTTP/1.1\r\n\r\n"}).err == uWS::HTTP_ERROR_400_NO_HOST_HEAD, "the error of HEAD without Host");

    /* A request line that ended too early is refused, in any pieces: nothing that follows can complete it */
    for (std::string request : {"GARBAGE\r\n\r\n", "GET\r\n", "GET /\r\nHost: a\r\n\r\n", "GET /\r\n\r\n", "\rGET / HTTP/1.1\r\nHost: a\r\n\r\n"}) {
        for (size_t at = 1; at <= request.length(); at++) {
            Parsed parsed = parse(cut(request, at));
            require(parsed.returned == uWS::FULLPTR && parsed.err == uWS::HTTP_ERROR_400_BAD_REQUEST, "waited for the end of \"" + request + "\" cut at " + std::to_string(at));
        }
    }

    /* The extension of a chunk may have 16384 bytes, whatever came with the chunks in front; beyond, 413. In any pieces */
    for (auto [length, accept] : {std::pair{16384, true}, std::pair{16385, false}}) {
        std::string request = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1;" + std::string(16384, 'a') + "\r\nx\r\n0;" + std::string((size_t) length, 'a') + "\r\n\r\n";
        for (size_t at : {request.length() - 5000, request.length() - 5, request.length() - 4, request.length() - 3, request.length()}) {
            Parsed parsed = parse(cut(request, at));
            require(accept ? parsed.accepted() && parsed.ends == 1 : parsed.returned == uWS::FULLPTR && parsed.err == uWS::HTTP_ERROR_413_PAYLOAD_TOO_LARGE && !parsed.ends,
                "a chunk extension of " + std::to_string(length) + " bytes cut at " + std::to_string(at));
        }
    }

    /* The fields behind a chunked body come with its end, as they were sent, and are gone with the next request, in any
     * pieces. A body has none mostly */
    {
        std::string post = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n";
        std::string requests = post + "X-Sum: 1 \r\nSet-Cookie:a=b\r\nempty:\r\nX-Sum:\t 2\xe9\t\r\n\r\n" + post + "\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n" + post + "Last: 3\r\n\r\n";
        for (size_t at = 1; at <= requests.length(); at++) {
            for (size_t next = at; next <= requests.length(); next += 7) {
                Parsed parsed = parse({requests.substr(0, at), requests.substr(at, next - at), requests.substr(next)});
                require(parsed.accepted() && parsed.requests == 4 && parsed.ends == 4 && parsed.trailers == "X-Sum=1;Set-Cookie=a=b;empty=;X-Sum=2\xe9;Last=3;",
                    "trailers cut at " + std::to_string(at) + " and " + std::to_string(next) + ": " + parsed.trailers);
            }
        }
        /* They are field lines as those of a head, and may not frame another message (RFC 9110 6.5.1) */
        for (std::string line : {"Content-Length: 1", "transfer-ENCODING: chunked", "a: b\x7f", "a: b\x01", "a b: c", "a : b", ": b", "a", " a: b", "a: b\r\n c", "a: b\rc", "a: b\n"}) {
            std::string request = post + line + "\r\n\r\n";
            for (size_t at : {request.length(), request.length() - 3, request.length() - 5, post.length() + 1}) {
                Parsed parsed = parse(cut(request, at));
                require(parsed.returned == uWS::FULLPTR && parsed.err == uWS::HTTP_ERROR_400_BAD_REQUEST && !parsed.ends, "the trailer " + line + " cut at " + std::to_string(at));
            }
        }
        /* and have the limits of one: 16384 bytes with the empty line, and 1000 */
        auto field = [](size_t length) {
            return "a:" + std::string(length - 6, 'v') + "\r\n\r\n";
        };
        auto fields = [](int count) {
            std::string section;
            for (int i = 0; i < count; i++) {
                section += "a:\r\n";
            }
            return section + "\r\n";
        };
        for (auto [section, accept] : {std::pair{field(16384), true}, {field(16385), false}, {field(40000), false}, {fields(1000), true}, {fields(1001), false}}) {
            std::string request = post + section;
            for (size_t at : {request.length(), request.length() - 1, request.length() - 5, post.length() + 2, post.length() + 3000}) {
                Parsed parsed = parse(cut(request, at));
                require(accept ? parsed.accepted() && parsed.ends == 1 && parsed.trailers.length() : parsed.returned == uWS::FULLPTR && parsed.err == uWS::HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE && !parsed.ends,
                    "a trailer section of " + std::to_string(section.length()) + " bytes cut at " + std::to_string(at));
            }
        }
    }

    /* A head may have 16384 bytes and 1000 field lines, as with Node.js; beyond, 431. In one read and in two */
    auto sized = [](size_t total) {
        std::string start = "GET / HTTP/1.1\r\nHost: a\r\nX: ";
        return start + std::string(total - start.length() - 4, 'v') + "\r\n\r\n";
    };
    auto lines = [](int count) {
        std::string request = "GET / HTTP/1.1\r\nHost: a\r\n";
        for (int i = 2; i < count; i++) {
            request += "x" + std::to_string(i) + ": " + std::to_string(i) + "\r\n";
        }
        return request + "last: yes\r\n\r\n";
    };
    for (auto [request, accept] : {std::pair{sized(16384), true}, {sized(16385), false}, {lines(1000), true}, {lines(1001), false}}) {
        for (size_t at : {request.length(), request.length() / 2}) {
            Parsed parsed = parse(cut(request, at));
            bool ok = accept ? parsed.accepted() && parsed.last == (request.find("last") != std::string::npos ? "yes" : "")
                             : parsed.returned == uWS::FULLPTR && parsed.err == uWS::HTTP_ERROR_431_REQUEST_HEADER_FIELDS_TOO_LARGE;
            require(ok, "a head of " + std::to_string(request.length()) + " bytes cut at " + std::to_string(at));
        }
    }
    for (int count = 90; count < 110; count++) {
        require(parse({lines(count)}).last == "yes", "the last of " + std::to_string(count) + " field lines");
    }

    /* An absolute URL is routed by its path, / when it has none (RFC 9112 3.2.2, RFC 9110 4.2.3), in any pieces;
     * getFullUrl() has all of it. OPTIONS * too, and an empty Host is valid (RFC 9112 3.2) */
    struct {
        std::string target, url, query;
    } absolute[] = {
        {"http://example.com/path?x=1", "/path", "x=1"},
        {"http://example.com", "/", ""},
        {"http://example.com?x=1", "/", "x=1"},
        {"HTTPS://u:p@example.com:8080/p/q", "/p/q", ""},
    };
    for (auto &a : absolute) {
        std::string request = "GET " + a.target + " HTTP/1.1\r\nHost:\r\n\r\n";
        for (size_t at = 1; at <= request.length(); at++) {
            Parsed parsed = parse(cut(request, at));
            require(parsed.accepted() && parsed.url == a.url && parsed.fullUrl == a.target && parsed.query == a.query, a.target + " cut at " + std::to_string(at));
        }
    }
    for (std::string target : {"http://exa<mple.com/p", "http://a\\b/p", "http://a{b}/", "http://a|b"}) {
        require(!parse({"GET " + target + " HTTP/1.1\r\nHost: a\r\n\r\n"}).accepted(), target);
    }
    std::string asterisk = "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n";
    for (size_t at = 1; at <= asterisk.length(); at++) {
        Parsed parsed = parse(cut(asterisk, at));
        require(parsed.accepted() && parsed.url == "*", "OPTIONS * cut at " + std::to_string(at));
    }

    /* A name is handed out in lower case, with which of its first 64 letters were capitals, in any pieces */
    {
        std::string letters = "AbcDefGHIJKLMNOPqrstuvwxyZ-ABCDEFghijklmNOPQRSTUVWXYZ-aBcDeFgHiJkL";
        require(letters.length() == 66, "letters");
        std::string request, names;
        for (int i = 0; i < 2; i++) {
            request += "GET / HTTP/1.1\r\n";
            for (std::string name : {"Host", "accept", "A", "b", "CONTENT-type", "X-Real-IP", "x_Real_iP", "D0G", "Sec-CH-UA-Platform-Version", "0-A-B!C-D"}) {
                request += name + ": Value\r\n";
                names += name + ";";
            }
            for (size_t length : {15, 16, 17, 31, 32, 33, 48, 63, 64}) {
                request += letters.substr(0, length) + ":V\r\n";
                names += letters.substr(0, length) + ";";
            }
            request += letters + ":V\r\n\r\n";
            names += letters.substr(0, 64) + "kl;";
        }
        for (size_t at = 1; at <= request.length(); at++) {
            for (size_t next = at; next <= request.length(); next += 37) {
                Parsed parsed = parse({request.substr(0, at), request.substr(at, next - at), request.substr(next)});
                require(parsed.accepted() && parsed.requests == 2 && parsed.names == names, "names cut at " + std::to_string(at) + " and " + std::to_string(next) + ": " + parsed.names);
            }
        }
    }
    {
        std::string request = "GET / HTTP/1.1\r\nHost: a\r\n", names = "Host;";
        for (int i = 0; i < 300; i++) {
            std::string name = (i % 3 ? "X-Name" : "x-nAME") + std::to_string(i);
            request += name + ": 1\r\n";
            names += name + ";";
        }
        for (size_t at = 1; at <= request.length(); at += 3) {
            require(parse(cut(request + "\r\n", at)).names == names, "300 names cut at " + std::to_string(at));
        }
    }

    /* CONNECT names a host and a port in place of a path (RFC 9112 3.2.3), which no other method may, in any pieces */
    for (std::string target : {"a:1", "example.com:443", "[::1]:80", "u:p@a:80"}) {
        std::string request = "CONNECT " + target + " HTTP/1.1\r\nHost: a\r\n\r\n";
        for (size_t at = 1; at <= request.length(); at++) {
            Parsed parsed = parse(cut(request, at));
            require(parsed.accepted() && parsed.tunnels == 1 && parsed.url == "/" && parsed.fullUrl == target, "CONNECT " + target + " cut at " + std::to_string(at));
        }
        for (std::string method : {"GET", "OPTIONS", "CONNECTS", "connect"}) {
            require(!parse({method + request.substr(7)}).accepted(), method + " " + target);
        }
    }
    for (std::string target : {"", " a:1", "*", "?a", "a<b:1", "a\"b:1", "a:1#b", "\xc3\xa9:1"}) {
        require(!parse({"CONNECT " + target + " HTTP/1.1\r\nHost: a\r\n\r\n"}).accepted(), "CONNECT " + target);
    }
    /* A path or a URL is routed as that of any method */
    for (std::string target : {"/a:1", "http://b/a:1"}) {
        Parsed parsed = parse({"CONNECT " + target + " HTTP/1.1\r\nHost: a\r\n\r\n"});
        require(parsed.accepted() && !parsed.tunnels && parsed.url == "/a:1", "CONNECT " + target + " is no tunnel");
    }
    require(parse({"CONNECT b:1/c://d HTTP/1.1\r\nHost: a\r\n\r\n"}).tunnels == 1, "only letters in front of :// are a scheme");

    /* The framing of a request is checked before its handler is called: a proxy in front may frame it otherwise
     * (RFC 9112 6.1, 6.3; RFC 9110 8.6) */
    for (std::string framing : {"Content-Length: 5a", "Content-Length: +5", "Content-Length: 5,5", "Content-Length: -5", "Content-Length: ",
                                "Content-Length: 5\r\nContent-Length: 6", "Transfer-Encoding: xchunked", "Transfer-Encoding: chunked, chunked",
                                "Transfer-Encoding: chunked, identity", "Transfer-Encoding: identity", "Transfer-Encoding: ,", "Transfer-Encoding: chunked,",
                                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked", "X: a\rb"}) {
        Parsed parsed = parse({"POST / HTTP/1.1\r\nHost: a\r\n" + framing + "\r\n\r\n5\r\nhello\r\n0\r\n\r\n"});
        require(parsed.returned == uWS::FULLPTR && !parsed.requests, framing);
    }
    for (std::string framing : {"Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello", "Transfer-Encoding: gzip, ,\tChunked \r\n\r\n5\r\nhello\r\n0\r\n\r\n"}) {
        Parsed parsed = parse({"POST / HTTP/1.1\r\nHost: a\r\n" + framing + "GET / HTTP/1.1\r\nHost: a\r\n\r\n"});
        require(parsed.accepted() && parsed.requests == 2 && parsed.ends == 2, framing);
    }

    /* RFC 9112 2.2: empty lines in front of a request line are skipped, in any pieces */
    for (std::string request : {"\r\nGET /a HTTP/1.1\r\nHost: a\r\n\r\n", "\r\n\r\nGET /a HTTP/1.1\r\nHost: a\r\n\r\n"}) {
        for (size_t at = 1; at <= request.length(); at++) {
            Parsed parsed = parse(cut(request, at));
            require(parsed.accepted() && parsed.requests == 1 && parsed.url == "/a", "empty lines before a request line, cut at " + std::to_string(at));
        }
    }
    require(parse({"GET /a HTTP/1.1\r\nHost: a\r\n\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n"}).requests == 2, "an empty line between two requests");

    /* The method is a token (RFC 9110 9.1), and DEL is in no field value (RFC 9110 5.5), also where the value is
     * scanned many bytes at a time */
    for (std::string request : {std::string("G(T / HTTP/1.1\r\nHost: a\r\n\r\n"), std::string(" / HTTP/1.1\r\nHost: a\r\n\r\n"),
                                std::string("GE\x7f" "T / HTTP/1.1\r\nHost: a\r\n\r\n"), std::string("GET / HTTP/1.1\r\nHost: a\r\nX: a\x7f" "b\r\n\r\n"),
                                "GET / HTTP/1.1\r\nHost: a\r\nX: " + std::string(40, 'a') + "\x7f\r\n\r\n"}) {
        require(!parse({request}).accepted(), "taken: " + request);
    }
    for (std::string method : {"M-SEARCH", "X.Y~Z", "get"}) {
        std::string request = method + " / HTTP/1.1\r\nHost: a\r\nX: caf\xc3\xa9 " + std::string(40, 'a') + "\r\n\r\n";
        for (size_t at = 1; at <= request.length(); at++) {
            require(parse(cut(request, at)).accepted(), "not taken: " + method + " cut at " + std::to_string(at));
        }
    }

    /* getBody() of a request with a Content-Length, which the parser checked before the handler */
    for (auto [reads, expected] : {std::pair{std::vector<std::string>{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 005\r\n\r\nhello"}, "hello"},
                                   std::pair{std::vector<std::string>{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhe"}, "none"}}) {
        std::string body;
        uWS::HttpParser parser;
        for (std::string read : reads) {
            unsigned int length = (unsigned int) read.size();
            read.append(uWS::MINIMUM_HTTP_POST_PADDING, 'E');
            parser.consumePostPadded(read.data(), length, (void *) 13, nullptr, [&body](void *s, uWS::HttpRequest *req) -> void * {
                std::optional<std::string_view> whole = req->getBody();
                body = whole ? std::string(*whole) : "none";
                return s;
            }, [](void *s, std::string_view, uint64_t) -> void * {
                return s;
            });
        }
        require(body == expected, "getBody() gave " + body);
    }

    /* With PROXY on, empty lines in front of a request line are HTTP, though they start as its signature does */
    for (std::string text : {"\r\n\r\nGET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "\r\n\r\nG", "\r\nGET /a HTTP/1.1\r\n\r\n", "GE"}) {
        uWS::ProxyParser proxyParser;
        require(proxyParser.parse(text) == std::pair<bool, unsigned int>{true, 0}, "PROXY: " + std::to_string(text.length()) + " bytes of HTTP taken for PROXY");
    }
    for (std::string text : {std::string("\r\n"), std::string("\r\n\r\n"), std::string("\r\n\r\n\0\r\nQU", 9)}) {
        uWS::ProxyParser proxyParser;
        require(proxyParser.parse(text) == std::pair<bool, unsigned int>{false, 0}, "PROXY: the start of its signature (" + std::to_string(text.length()) + " bytes) not waited for");
    }

    /* A body of length 0 ends also when the head came in two reads, however the 0 is written */
    for (std::string contentLength : {"0", "00"}) {
        std::string request = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: " + contentLength + "\r\n\r\n";
        for (size_t at = 1; at <= request.length(); at++) {
            require(parse(cut(request, at)).ends == 1, "Content-Length: " + contentLength + " cut at " + std::to_string(at));
        }
    }

    std::cout << "ALL PARSER CASES DONE" << std::endl;
}
