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
    int ends = 0;
    void *returned = nullptr;
    unsigned int err = 0;
    bool ancient = false;
    std::string url, fullUrl, query, last;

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
            parsed.ancient = req->isAncient();
            parsed.url = req->getUrl();
            parsed.fullUrl = req->getFullUrl();
            parsed.query = req->getQuery();
            parsed.last = req->getHeader("last");
            return s;
        }, [&parsed, atEnd](void *s, std::string_view, uint64_t remaining) -> void * {
            if (remaining) {
                return s;
            }
            parsed.ends++;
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
