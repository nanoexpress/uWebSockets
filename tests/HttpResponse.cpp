#include "../src/App.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <memory>
#include <random>
#include <string>
#include <tuple>
#include <string_view>
#include <thread>

/* Regression tests for chunked response framing (issue #1939).
 * beginWrite() must terminate headers once; write()/end() must emit
 * complete chunks (size CRLF data CRLF) without a leading extra CRLF. */

static void dump(std::string_view s) {
    for (unsigned char c : s) {
        if (c == '\r') {
            std::cerr << "\\r";
        } else if (c == '\n') {
            std::cerr << "\\n";
        } else {
            std::cerr << (char) c;
        }
    }
}

static std::string request(int port, const char *path) {
    int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "socket failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t) port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int connected = -1;
    for (int i = 0; i < 50; i++) {
        connected = ::connect(fd, (sockaddr *) &addr, sizeof(addr));
        if (connected == 0) {
            break;
        }
        ::close(fd);
        fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
        usleep(10000);
    }

    if (connected != 0) {
        std::cerr << "connect failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    timeval tv{};
    tv.tv_sec = 2;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::string req = std::string("GET ") + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if (::send(fd, req.data(), req.size(), 0) != (ssize_t) req.size()) {
        std::cerr << "send failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    std::string response;
    char buf[2048];
    while (true) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            response.append(buf, (size_t) n);
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        std::cerr << "recv failed: " << std::strerror(errno) << std::endl;
        std::cerr << "partial response: ";
        dump(response);
        std::cerr << std::endl;
        std::abort();
    }

    ::close(fd);
    return response;
}

/* Send the request but do not read until the server has finished writing.
 * Small SO_RCVBUF so the sender hits backpressure (write() returns false). */
static std::string requestAfterBackpressure(int port, const char *path, std::atomic<bool> &written) {
    int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "socket failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    int rcv = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t) port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int connected = -1;
    for (int i = 0; i < 50; i++) {
        connected = ::connect(fd, (sockaddr *) &addr, sizeof(addr));
        if (connected == 0) {
            break;
        }
        ::close(fd);
        fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
        usleep(10000);
    }

    if (connected != 0) {
        std::cerr << "connect failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    std::string req = std::string("GET ") + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if (::send(fd, req.data(), req.size(), 0) != (ssize_t) req.size()) {
        std::cerr << "send failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    for (int i = 0; i < 500 && !written.load(); i++) {
        usleep(10000);
    }
    if (!written.load()) {
        std::cerr << "server did not finish backpressure writes" << std::endl;
        std::abort();
    }

    timeval tv{};
    tv.tv_sec = 10;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::string response;
    char buf[8192];
    while (true) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            response.append(buf, (size_t) n);
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        std::cerr << "recv failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    ::close(fd);
    return response;
}

static std::string_view bodyOf(const std::string &response) {
    size_t pos = response.find("\r\n\r\n");
    if (pos == std::string::npos) {
        std::cerr << "missing header terminator in: ";
        dump(response);
        std::cerr << std::endl;
        std::abort();
    }
    return std::string_view(response).substr(pos + 4);
}

/* Walk RFC 9112 chunks. Fails if any chunk-data is missing its trailing CRLF. */
static std::string decodeChunked(std::string_view body) {
    std::string out;
    size_t i = 0;

    while (i < body.size()) {
        size_t lineEnd = body.find("\r\n", i);
        if (lineEnd == std::string_view::npos) {
            std::cerr << "chunk-size line not terminated at offset " << i << "\nbody tail: ";
            dump(body.substr(i, 32));
            std::cerr << std::endl;
            std::abort();
        }

        unsigned long size = 0;
        for (size_t j = i; j < lineEnd; j++) {
            char c = body[j];
            size <<= 4;
            if (c >= '0' && c <= '9') {
                size += (unsigned long) (c - '0');
            } else if (c >= 'a' && c <= 'f') {
                size += (unsigned long) (c - 'a' + 10);
            } else {
                std::cerr << "invalid chunk-size hex at offset " << j << std::endl;
                std::abort();
            }
        }

        i = lineEnd + 2;
        if (size == 0) {
            if (body.substr(i) != "\r\n") {
                std::cerr << "bad last-chunk trailer: ";
                dump(body.substr(i));
                std::cerr << std::endl;
                std::abort();
            }
            return out;
        }

        if (i + size + 2 > body.size()) {
            std::cerr << "truncated chunk of size " << size << " at offset " << i << std::endl;
            std::abort();
        }

        if (body[i + size] != '\r' || body[i + size + 1] != '\n') {
            std::cerr << "missing chunk-data CRLF after " << size
                      << " byte chunk (backpressure write skipped the trailer)\nnext bytes: ";
            dump(body.substr(i + size, 16));
            std::cerr << std::endl;
            std::abort();
        }

        out.append(body.data() + i, size);
        i += size + 2;
    }

    std::cerr << "missing terminating 0 chunk" << std::endl;
    std::abort();
}

/* Sends the bytes as they are, and nothing more if it ends there, and returns what comes back until the server closes
 * the connection, or sends nothing for half a second */
static std::string exchange(int port, const std::string &bytes, bool &closed, bool end) {
    int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t) port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, (sockaddr *) &addr, sizeof(addr)) != 0 || ::send(fd, bytes.data(), bytes.size(), 0) != (ssize_t) bytes.size()) {
        std::cerr << "exchange failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }
    if (end) {
        ::shutdown(fd, SHUT_WR);
    }

    timeval tv{};
    tv.tv_usec = 500000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::string response;
    char buf[8192];
    ssize_t n;
    while ((n = ::recv(fd, buf, sizeof(buf), 0)) > 0) {
        response.append(buf, (size_t) n);
    }
    closed = n == 0;
    ::close(fd);
    return response;
}

/* The heads, without Date, and the bodies of the responses */
static void expectExchange(int port, const std::string &bytes, std::string_view expected, bool expectClosed, bool end = false) {
    bool closed;
    std::string response = exchange(port, bytes, closed, end);
    for (size_t date; (date = response.find("Date: ")) != std::string::npos; ) {
        response.erase(date, response.find("\r\n", date) + 2 - date);
    }
    if (response != expected || closed != expectClosed) {
        std::cerr << "unexpected response to ";
        dump(bytes);
        std::cerr << "\nexpected: ";
        dump(expected);
        std::cerr << (expectClosed ? " closed" : " open") << "\nactual:   ";
        dump(response);
        std::cerr << (closed ? " closed" : " open") << std::endl;
        std::abort();
    }
    std::cout << "OK ";
    dump(bytes.substr(0, bytes.find("\r\n")));
    std::cout << std::endl;
}

static void expectChunked(int port, const char *path, std::string_view expectedBody) {
    std::string response = request(port, path);

    if (response.find("Transfer-Encoding: chunked\r\n") == std::string::npos) {
        std::cerr << path << " missing Transfer-Encoding: chunked\n";
        dump(response);
        std::cerr << std::endl;
        std::abort();
    }

    std::string_view body = bodyOf(response);
    if (body != expectedBody) {
        std::cerr << path << " unexpected chunked body\nexpected: ";
        dump(expectedBody);
        std::cerr << "\nactual:   ";
        dump(body);
        std::cerr << std::endl;
        std::abort();
    }

    std::cout << "OK " << path << std::endl;
}

/* Uploads length bytes to path, with a request behind them, and reads nothing until the server takes no more. Then the
 * answer has to come whole: expectedBody, or else the upload itself */
static void expectUpload(int port, const char *path, size_t length, std::string_view expectedBody = {}) {
    std::string body;
    while (body.length() < length) {
        body += std::to_string(body.length()) + " ";
    }
    body.resize(length);
    if (expectedBody.empty()) {
        expectedBody = body;
    }
    std::string bytes = std::string("POST ") + path + " HTTP/1.1\r\nHost: a\r\nContent-Length: " + std::to_string(length) + "\r\n\r\n" + body
        + "GET /text HTTP/1.0\r\n\r\n";

    int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t) port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, (sockaddr *) &addr, sizeof(addr)) != 0) {
        std::cerr << "connect failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }

    std::string response;
    std::string buf(256 * 1024, 0);
    size_t sent = 0;
    size_t sentBeforeReading = 0;
    while (true) {
        pollfd poll{fd, (short) ((sent < bytes.length() ? POLLOUT : 0) | (sentBeforeReading ? POLLIN : 0)), 0};
        if (::poll(&poll, 1, sentBeforeReading ? 5000 : 300) == 0) {
            if (sentBeforeReading) {
                std::cerr << path << " stalled after " << sent << " bytes sent and " << response.length() << " received" << std::endl;
                std::abort();
            }
            sentBeforeReading = sent;
        }
        if (poll.revents & POLLOUT) {
            sent += (size_t) std::max<ssize_t>(0, ::send(fd, bytes.data() + sent, bytes.length() - sent, MSG_DONTWAIT | MSG_NOSIGNAL));
        }
        if (poll.revents & ~POLLOUT) {
            ssize_t n = ::recv(fd, buf.data(), buf.length(), MSG_DONTWAIT);
            if (n <= 0) {
                break;
            }
            response.append(buf.data(), (size_t) n);
        }
    }
    ::close(fd);

    std::string_view next = "\r\n\r\nhello";
    if (bodyOf(response).substr(0, expectedBody.length()) != expectedBody || response.length() < next.length() || response.substr(response.length() - next.length()) != next) {
        std::cerr << path << ": " << response.length() << " bytes came back for " << sent << " sent" << std::endl;
        std::abort();
    }
    std::cout << "OK " << path << " (" << sentBeforeReading << " of " << bytes.length() << " bytes taken while no answer was read)" << std::endl;
}

/* Sends an upload that is answered first and paused at its end, and then, when all of that is over, another request */
static void expectNextAfterPause(int port) {
    int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t) port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    timeval tv{};
    tv.tv_sec = 3;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (::connect(fd, (sockaddr *) &addr, sizeof(addr)) != 0) {
        std::cerr << "connect failed: " << std::strerror(errno) << std::endl;
        std::abort();
    }
    std::string response;
    char buf[1024];
    for (std::string_view bytes : {"POST /answered HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc", "GET /text HTTP/1.0\r\n\r\n"}) {
        ::send(fd, bytes.data(), bytes.length(), MSG_NOSIGNAL);
        usleep(100000);
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        response.append(buf, (size_t) std::max<ssize_t>(0, n));
    }
    ::close(fd);
    if (response.find("answered") == std::string::npos || response.find("hello") == std::string::npos) {
        std::cerr << "/answered, and a request after the pause at its end:" << std::endl;
        dump(response);
        std::abort();
    }
    std::cout << "OK a request after an upload that was paused at its end" << std::endl;
}

/* Resumes a few iterations of the loop later: without a pause, data would come in each of them */
static void resumeLater(uWS::Loop *loop, uWS::HttpResponse<false> *res, std::shared_ptr<size_t> held, int iterations = 8) {
    loop->defer([=]() {
        if (iterations) {
            resumeLater(loop, res, held, iterations - 1);
        } else {
            *held = 0;
            res->resume();
        }
    });
}

/* An open file with this content, which has no name any more */
static int makeFile(const std::string &content) {
    int fd = ::open("HttpResponse.tmp", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || ::unlink("HttpResponse.tmp") != 0 || ::write(fd, content.data(), content.size()) != (ssize_t) content.size()) {
        std::cerr << "no file: " << std::strerror(errno) << std::endl;
        std::abort();
    }
    return fd;
}

/* Random operations on what waits to be sent, against a string that holds just that. What was sent may stay in front of
 * it, but must not make it grow */
static void expectBackPressure() {
    std::mt19937 random(1);
    for (int round = 0; round < 400; round++) {
        uWS::BackPressure waiting;
        std::string expected;
        size_t most = round % 4 ? 300 : 70000, needed = 0;
        for (int i = 0; i < 300; i++) {
            std::string part(random() % most, (char) ('a' + i % 26));
            unsigned int operation = random() % 8;
            if (operation < 3) {
                waiting.append(part.data(), part.length());
                expected += part;
            } else if (operation == 3) {
                /* Room for the parser behind requests that are held, and off again */
                waiting.resize(expected.length() + part.length() + 32);
                memcpy((char *) waiting.data() + expected.length(), part.data(), part.length());
                expected += part;
                waiting.resize(expected.length());
            } else if (operation == 4) {
                waiting.reserve(expected.length() + part.length());
            } else if (expected.length()) {
                /* A socket clears it when nothing is left */
                size_t sent = random() % expected.length();
                waiting.erase((unsigned int) sent);
                expected.erase(0, sent);
            }
            needed = std::max(needed, waiting.totalLength() + part.length());
            if (std::string_view(waiting.data(), waiting.length()) != expected || waiting.buffer.capacity() > 2 * needed + 64) {
                std::cerr << "wrong backpressure, or too much memory for it, in round " << round << std::endl;
                std::abort();
            }
        }
        /* A WebSocket takes it over */
        uWS::BackPressure moved(std::move(waiting));
        if (std::string_view(moved.data(), moved.length()) != expected) {
            std::cerr << "wrong backpressure once moved, in round " << round << std::endl;
            std::abort();
        }
    }
    std::cout << "OK backpressure" << std::endl;
}

int main() {
    expectBackPressure();

    uWS::App app;
    uWS::Loop *loop = uWS::Loop::get();
    int port = 0;
    std::atomic<bool> backpressureWritten{false};
    std::atomic<int> bigServed{0};
    std::atomic<size_t> mostWaiting{0};
    std::string content(8000000, '0');
    for (size_t i = 0; i < content.size(); i++) {
        content[i] = (char) ('0' + i * i % 101 % 10);
    }
    int file = makeFile(content);
    std::atomic<bool> fileWritten{false};
    std::atomic<int> filesSent{0}, filesCut{0};
    constexpr int chunkSize = 64 * 1024;
    constexpr int maxFillChunks = 512;

    app.get("/write-end", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->write("foo");
            res->end();
        });
    }).get("/begin-write-end", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->beginWrite();
            res->write("foo");
            res->end();
        });
    }).get("/begin-end", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->beginWrite();
            res->end();
        });
    }).get("/begin-end-data", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->beginWrite();
            res->end("foo");
        });
    }).get("/write-write-end", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->write("foo");
            res->write("bar");
            res->end();
        });
    }).get("/begin-write-write-end", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->beginWrite();
            res->write("foo");
            res->write("bar");
            res->end();
        });
    }).get("/write-end-data", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->write("foo");
            res->end("bar");
        });
    }).get("/empty-write", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->beginWrite();
            res->write("");
            res->end();
        });
    }).get("/hex-size", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            res->beginWrite();
            res->write("hello world");
            res->end();
        });
    }).get("/try-end-empty", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            /* An empty chunk with a total ends nothing: the body is still to come */
            if (res->tryEnd("", 3) != std::pair<bool, bool>{true, false}) {
                std::cerr << "tryEnd(\"\", 3) ended the response" << std::endl;
                std::abort();
            }
            res->tryEnd("abc", 3);
        });
    }).get("/header-after-write", [](auto *res, auto * /*req*/) {
        /* Nothing of the head follows the start of the body */
        res->write("foo");
        res->writeHeader("x-late", "y");
        res->writeHeaderLines("x-late: y\r\n");
        res->end("bar");
    }).get("/write-after-try-end", [](auto *res, auto * /*req*/) {
        /* After a first tryEnd, a write is more of the body its Content-Length announced */
        res->onAborted([]() {});
        res->cork([res]() {
            res->tryEnd("ab", 10);
            res->writeHeader("x-late", "y");
            res->write("cdefgh");
            res->end("ijklmn");
        });
    }).get("/begin-after-try-end", [](auto *res, auto * /*req*/) {
        /* Nor is there anything before that body */
        res->onAborted([]() {});
        res->cork([res]() {
            res->tryEnd("ab", 4);
            res->writeContinue();
            res->beginWrite();
            res->end("cd");
        });
    }).get("/try-end-longer", [](auto *res, auto * /*req*/) {
        /* A chunk longer than the total is the whole body */
        res->onAborted([]() {});
        res->tryEnd("abc", 1);
    }).get("/backpressure", [&](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->cork([res]() {
            res->writeHeader("Content-Type", "text/plain");
            std::string chunk((size_t) chunkSize, 'a');
            int filled = 0;
            while (res->write(chunk)) {
                if (++filled >= maxFillChunks) {
                    std::cerr << "did not hit backpressure after " << filled << " writes" << std::endl;
                    std::abort();
                }
            }
            /* This write is also backpressured: data is queued, write() returns false.
             * The chunk trailer must still be present on the wire. */
            res->write("foo");
            res->end();
        });
        backpressureWritten.store(true);
    }).post("/echo", [&mostWaiting](auto *res, auto *req) {
        /* Sends the body back as the client takes it, and holds the rest of it back meanwhile */
        auto waiting = std::make_shared<std::string>();
        auto send = [res, waiting, length = std::stoull(std::string(req->getHeader("content-length")))]() {
            uintmax_t offset = res->getWriteOffset();
            auto [ok, done] = res->tryEnd(*waiting, length);
            if (!done) {
                waiting->erase(0, (size_t) (res->getWriteOffset() - offset));
            }
            return ok;
        };
        res->onAborted([]() {});
        res->onData([res, waiting, send, &mostWaiting](std::string_view data, bool /*isLast*/) {
            waiting->append(data);
            mostWaiting = std::max(mostWaiting.load(), waiting->length());
            if (!send()) {
                res->pause();
            }
        });
        res->onWritable([res, send](uintmax_t /*offset*/) {
            if (send()) {
                res->resume();
            }
            return true;
        });
    }).post("/answered", [&](auto *res, auto * /*req*/) {
        /* The upload comes after the answer, and is held back. Nobody resumes after its last chunk */
        res->end("answered");
        auto held = std::make_shared<size_t>(0);
        res->onData([res, held, loop, &mostWaiting](std::string_view data, bool isLast) {
            *held += data.length();
            mostWaiting = std::max(mostWaiting.load(), *held);
            res->pause();
            if (!isLast) {
                resumeLater(loop, res, held);
            }
        });
    }).post("/file-and-pause", [&](auto *res, auto * /*req*/) {
        /* The file goes out while the upload is held back */
        auto taken = std::make_shared<size_t>(0);
        res->onData([taken](std::string_view data, bool /*isLast*/) {
            *taken += data.length();
        });
        res->pause();
        res->sendFile(::dup(file), 0, content.size(), [&mostWaiting, taken](bool /*sent*/) {
            mostWaiting = *taken;
        });
    }).any("/file", [&](auto *res, auto *req) {
        /* The file from its second byte on, as many as the query says */
        auto ended = std::make_shared<bool>(false);
        if (!res->canSendFile()) {
            std::cerr << "cannot send a file" << std::endl;
            std::abort();
        }
        res->sendFile(::dup(file), 1, std::stoul(std::string(req->getQuery())), [&filesSent, &filesCut, ended](bool sent) {
            (sent ? filesSent : filesCut)++;
            *ended = true;
        });
        if (!*ended) {
            /* None of this goes out: the file is the body */
            res->writeContinue();
            res->writeHeader("x-late", "y");
            res->beginWrite();
            res->write("x");
            res->tryEnd("x", 1);
            res->end("x");
        }
        fileWritten.store(true);
    }).get("/file-after-write", [](auto *res, auto * /*req*/) {
        res->write("foo");
        res->end(res->canSendFile() ? "can" : "cannot");
    }).any("/text", [](auto *res, auto * /*req*/) {
        res->end("hello");
    }).get("/slow", [](auto *res, auto *req) {
        /* Answered once the parser has gone on, as by a handler that waits for something */
        res->onAborted([]() {});
        uWS::Loop::get()->defer([res, query = std::string(req->getQuery())]() {
            res->end(query);
        });
    }).get("/silent", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
    }).get("/te", [](auto *res, auto * /*req*/) {
        res->writeHeader("Transfer-Encoding", "chunked");
        res->end("hello");
    }).get("/no-content", [](auto *res, auto * /*req*/) {
        res->writeStatus("204 No Content");
        res->end("ignored");
    }).connect("/", [](auto *res, auto *req) {
        if (req->getFullUrl() != "open:1") {
            return req->setYield(true);
        }
        res->end("hello");
    }).any("/trailers", [](auto *res, auto *req) {
        /* ?w a part is written ahead, ?l with a length of the app, ?n no body in a 204, ?t the Transfer-Encoding of the app, ?c closes */
        std::string_view how = req->getQuery();
        if (how == "n") {
            res->writeStatus("204 No Content");
        } else if (how == "l") {
            res->writeHeader("Content-Length", "5");
        } else if (how == "t") {
            res->writeHeader("Transfer-Encoding", "chunked");
        } else if (how == "w") {
            res->write("foo");
        } else if (how == "e") {
            res->tryEnd("he", 5);
        }
        res->endWithTrailers(how == "e" ? "llo" : "hello", "X-A: b\r\nX-C: d\r\n", how == "c");
    }).any("/", [](auto *res, auto * /*req*/) {
        res->end("any");
    }).get("/big", [&bigServed](auto *res, auto * /*req*/) {
        bigServed++;
        res->end(std::string(5000, 'x'));
    }).listen(0, [&](us_listen_socket_t *listenSocket) {
        if (!listenSocket) {
            std::cerr << "Failed to listen" << std::endl;
            std::exit(1);
        }
        port = us_socket_local_port(0, (us_socket_t *) listenSocket);
    });

    if (port <= 0) {
        std::cerr << "listen returned no port" << std::endl;
        return 1;
    }

    std::thread client([loop, &app, port, &backpressureWritten, &bigServed, &content, &fileWritten, &filesSent, &filesCut, &mostWaiting]() {
        expectChunked(port, "/write-end", "3\r\nfoo\r\n0\r\n\r\n");
        expectChunked(port, "/begin-write-end", "3\r\nfoo\r\n0\r\n\r\n");
        expectChunked(port, "/begin-end", "0\r\n\r\n");
        expectChunked(port, "/begin-end-data", "3\r\nfoo\r\n0\r\n\r\n");
        expectChunked(port, "/write-write-end", "3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n");
        expectChunked(port, "/begin-write-write-end", "3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n");
        expectChunked(port, "/write-end-data", "3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n");
        expectChunked(port, "/empty-write", "0\r\n\r\n");
        expectChunked(port, "/hex-size", "b\r\nhello world\r\n0\r\n\r\n");

        /* The value of Expect is case-insensitive. The header is written in the path, request() puts the rest after it */
        for (const char *path : {"/write-end HTTP/1.1\r\nExpect: 100-continue\r\nX: ", "/write-end HTTP/1.1\r\nExpect: 100-Continue\r\nX: "}) {
            std::string continued = request(port, path);
            if (continued.rfind("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n", 0) != 0) {
                std::cerr << "missing 100 Continue in: ";
                dump(continued);
                std::cerr << std::endl;
                std::abort();
            }
        }
        std::cout << "OK Expect" << std::endl;

        std::string tryEndEmpty = request(port, "/try-end-empty");
        if (tryEndEmpty.find("Content-Length: 3\r\n") == std::string::npos || bodyOf(tryEndEmpty) != "abc") {
            std::cerr << "/try-end-empty: ";
            dump(tryEndEmpty);
            std::cerr << std::endl;
            std::abort();
        }
        std::cout << "OK /try-end-empty" << std::endl;

        expectChunked(port, "/header-after-write", "3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n");
        for (auto [path, length, body] : {std::tuple{"/write-after-try-end", "10", "abcdefghij"}, std::tuple{"/begin-after-try-end", "4", "abcd"}, std::tuple{"/try-end-longer", "3", "abc"}}) {
            std::string response = request(port, path);
            if (response.find(std::string("Content-Length: ") + length + "\r\n") == std::string::npos || response.find("x-late") != std::string::npos || bodyOf(response) != body) {
                std::cerr << path << ": ";
                dump(response);
                std::cerr << std::endl;
                std::abort();
            }
            std::cout << "OK " << path << std::endl;
        }

        std::string response = requestAfterBackpressure(port, "/backpressure", backpressureWritten);
        if (response.find("Transfer-Encoding: chunked\r\n") == std::string::npos) {
            std::cerr << "/backpressure missing Transfer-Encoding: chunked\n";
            std::abort();
        }
        std::string decoded = decodeChunked(bodyOf(response));
        if (decoded.size() < (size_t) chunkSize + 3 || decoded.compare(decoded.size() - 3, 3, "foo") != 0) {
            std::cerr << "/backpressure decoded body should be N*'a' + \"foo\", got size "
                      << decoded.size() << std::endl;
            std::abort();
        }
        for (size_t i = 0; i + 3 < decoded.size(); i++) {
            if (decoded[i] != 'a') {
                std::cerr << "/backpressure unexpected byte at " << i << std::endl;
                std::abort();
            }
        }
        std::cout << "OK /backpressure (" << decoded.size() << " decoded bytes)" << std::endl;

        /* Requests on a connection are answered one at a time, in order, also behind one that is answered later */
        expectExchange(port, "GET /slow?a HTTP/1.1\r\nHost: a\r\n\r\nGET /text HTTP/1.1\r\nHost: a\r\n\r\nGET /slow?b HTTP/1.1\r\nHost: a\r\n\r\n",
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 1\r\n\r\na"
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 5\r\n\r\nhello"
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 1\r\n\r\nb", false);

        /* HTTP/1.0: no chunks, the connection closes unless keep-alive was asked and the length is known */
        expectExchange(port, "GET /text HTTP/1.0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 5\r\n\r\nhello", true);
        expectExchange(port, "GET /text HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 5\r\n\r\nhello", false);
        expectExchange(port, "GET /write-end HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nuWebSockets: 20\r\nConnection: close\r\n\r\nfoo", true);

        /* A request without Host is refused as Node.js does it, without a body for HEAD */
        expectExchange(port, "GET /text HTTP/1.1\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", true);
        expectExchange(port, "HEAD /text HTTP/1.1\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", true);

        /* A client that shuts its side down in the middle of a request, also one that is answered already, still reads why it
         * gets no answer. Empty lines are no request, and nothing goes into an answer that has begun */
        std::string badRequest(uWS::httpErrorResponses[uWS::HTTP_ERROR_400_BAD_REQUEST]);
        std::string text = "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 5\r\n\r\nhello";
        expectExchange(port, "GET /te", badRequest, true, true);
        expectExchange(port, "GET /text HTTP/1.1\r\nHost: a\r\n\r\nGET /te", text + badRequest, true, true);
        expectExchange(port, "POST /text HTTP/1.1\r\nHost: a\r\nContent-Length: 50\r\n\r\nshort", text + badRequest, true, true);
        expectExchange(port, "GET /silent HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nA: b\r\n", badRequest, true, true);
        expectExchange(port, "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 50\r\n\r\nshort",
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 50\r\n\r\nshort", true, true);
        expectExchange(port, "GET /text HTTP/1.1\r\nHost: a\r\n\r\n\r\n", text, true, true);
        expectExchange(port, "\r\n", "", true, true);

        /* Expect is one list over all of its fields. 100-continue alone is answered and the request handled, anything else is
         * answered 417 and the connection closed: nothing behind that head is a request, neither its body nor what follows */
        {
            const std::string expected417 = "HTTP/1.1 417 Expectation Failed\r\nConnection: close\r\nuWebSockets: 20\r\nContent-Length: 0\r\n\r\n";
            const std::string go = "HTTP/1.1 100 Continue\r\n\r\n";
            auto get = [](const std::string &fields, const std::string &version = "1.1") {
                return "GET /text HTTP/" + version + "\r\nHost: a\r\n" + fields + "\r\n";
            };
            for (const char *fields : {"Expect: 100-continue\r\n", "expect: 100-Continue\r\n", "Expect:  100-continue \r\n", "Expect: \t100-CONTINUE\t\r\n",
                "Expect: 100-continue, 100-continue\r\n", "Expect: 100-continue \t,\t100-continue\r\n", "Expect: ,, 100-continue ,\r\n",
                "Expect: 100-continue\r\nExpect: 100-continue\r\n", "Expect:\r\nExpect: 100-continue\r\n"}) {
                expectExchange(port, get(fields), go + text, false);
            }
            for (const char *fields : {"", "Expect:\r\n", "Expect: ,\r\n", "Expect: , \t,\r\n", "X-Expect: foo\r\n"}) {
                expectExchange(port, get(fields), text, false);
            }
            for (const char *fields : {"Expect: foo\r\n", "Expect: 100-continue, foo\r\n", "Expect: foo,100-continue\r\n", "Expect: 100-continue\r\nExpect: foo\r\n",
                "Expect: foo\r\nExpect: 100-continue\r\n", "Expect: 100-continue foo\r\n", "Expect: 100-continue;a=b\r\n", "Expect: \"100-continue\"\r\n",
                "Expect: 100-continu\r\n", "Expect: 100-continued\r\n"}) {
                expectExchange(port, get(fields) + get(""), expected417, true);
            }

            /* HTTP 1.0 is sent no 1xx, and of 100-continue nothing else is due either */
            bool closed;
            std::string response = exchange(port, get("Expect: 100-continue\r\n", "1.0"), closed, false);
            if (response.rfind("HTTP/1.1 200 OK\r\n", 0) != 0 || !closed) {
                std::cerr << "HTTP 1.0 with 100-continue: ";
                dump(response);
                std::abort();
            }

            /* A body that looks like a request, all of it here, in chunks, or cut short; and one that came behind the answer */
            std::string body = get("");
            std::string length = "Content-Length: " + std::to_string(body.length()) + "\r\n";
            auto post = [](const std::string &fields) {
                return "POST /echo HTTP/1.1\r\nHost: a\r\nExpect: foo\r\n" + fields + "\r\n";
            };
            expectExchange(port, post(length) + body, expected417, true);
            expectExchange(port, post(length) + body + body, expected417, true);
            expectExchange(port, post(length), expected417, true);
            expectExchange(port, post(length) + body.substr(0, 20), expected417, true, true);
            char size[16];
            snprintf(size, sizeof(size), "%zx\r\n", body.length());
            expectExchange(port, post("Transfer-Encoding: chunked\r\n") + size + body + "\r\n0\r\n\r\n" + body, expected417, true);
            expectExchange(port, post("Content-Length: 300000\r\n") + std::string(300000, 'x') + body, expected417, true);
            expectExchange(port, get("") + get("Expect: foo\r\n") + get(""), text + expected417, true);

            /* An app can take them to its handlers, which are not sent the 100 Continue then */
            for (bool leave : {true, false}) {
                std::atomic<bool> set{false};
                loop->defer([&app, &set, leave]() {
                    app.leaveExpectations(leave);
                    set.store(true);
                });
                while (!set.load()) {
                    usleep(1000);
                }
                expectExchange(port, get("Expect: 100-continue, foo\r\n"), leave ? text : expected417, !leave);
                expectExchange(port, get("Expect: 100-continue\r\n"), go + text, false);
            }
        }

        /* CONNECT to a host goes to connect() only: what any() answers would say that the tunnel is open. To a path it is
         * a method as any other */
        expectExchange(port, "CONNECT open:1 HTTP/1.1\r\nHost: a\r\n\r\n", text, false);
        expectExchange(port, "GET /text HTTP/1.1\r\nHost: a\r\n\r\nCONNECT closed:1 HTTP/1.1\r\nHost: a\r\n\r\n", text + badRequest, true);
        expectExchange(port, "CONNECT /text HTTP/1.1\r\nHost: a\r\n\r\n", text, false);

        /* Framing: no body to HEAD and in a 204, the Transfer-Encoding of the app alone */
        expectExchange(port, "HEAD /text HTTP/1.1\r\nHost: a\r\n\r\nGET /no-content HTTP/1.1\r\nHost: a\r\n\r\nGET /te HTTP/1.1\r\nHost: a\r\n\r\n",
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 5\r\n\r\n"
            "HTTP/1.1 204 No Content\r\nuWebSockets: 20\r\n\r\n"
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nuWebSockets: 20\r\n\r\n5\r\nhello\r\n0\r\n\r\n", false);

        /* Trailers: behind chunks alone */
        {
            const std::string ok = "HTTP/1.1 200 OK\r\n", mark = "uWebSockets: 20\r\n", chunked = "Transfer-Encoding: chunked\r\n", sized = "Content-Length: 5\r\n";
            const std::string rest = "5\r\nhello\r\n0\r\nX-A: b\r\nX-C: d\r\n\r\n";
            auto get = [](std::string_view how, std::string_view version = "1.1") {
                return "GET /trailers?" + std::string(how) + " HTTP/" + std::string(version) + "\r\nHost: a\r\n\r\n";
            };
            expectExchange(port, get("") + get("w") + get("t") + get("l") + get("e") + get("n") + "HEAD" + get("").substr(3) + get("c") + get(""),
                ok + mark + chunked + "\r\n" + rest + ok + mark + chunked + "\r\n3\r\nfoo\r\n" + rest + ok + chunked + mark + "\r\n" + rest +
                ok + sized + mark + "\r\nhello" + ok + mark + sized + "\r\nhello" + "HTTP/1.1 204 No Content\r\n" + mark + "\r\n" + ok + mark + "\r\n" +
                ok + "Connection: close\r\n" + mark + chunked + "\r\n" + rest, true);
            expectExchange(port, get("", "1.0"), ok + mark + sized + "\r\nhello", true);
            expectExchange(port, get("w", "1.0"), ok + mark + "\r\nfoohello", true);
        }

        /* A file is a body like any other: what was asked behind it comes after it, and HEAD gets none of it. When it is
         * shorter than the head said, the connection closes */
        expectExchange(port, "GET /file?3 HTTP/1.1\r\nHost: a\r\n\r\nHEAD /file?3 HTTP/1.1\r\nHost: a\r\n\r\nGET /text HTTP/1.1\r\nHost: a\r\n\r\n",
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 3\r\n\r\n" + content.substr(1, 3) +
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 3\r\n\r\n"
            "HTTP/1.1 200 OK\r\nuWebSockets: 20\r\nContent-Length: 5\r\n\r\nhello", false);
        expectChunked(port, "/file-after-write", "3\r\nfoo\r\n6\r\ncannot\r\n0\r\n\r\n");
        fileWritten.store(false);
        if (bodyOf(requestAfterBackpressure(port, "/file?7999999", fileWritten)) != std::string_view(content).substr(1)) {
            std::cerr << "/file: other bytes than the file has" << std::endl;
            std::abort();
        }
        if (bodyOf(request(port, "/file?8000000")) != std::string_view(content).substr(1) || filesSent != 3 || filesCut != 1) {
            std::cerr << "/file: " << filesSent << " sent and " << filesCut << " cut short" << std::endl;
            std::abort();
        }
        std::cout << "OK /file" << std::endl;

        /* A client that pipelines requests and reads no answer: each waits for the answer in front of it to be sent */
        {
            int requests = 40000;
            std::string pipelined;
            for (int i = 0; i < requests; i++) {
                pipelined += "GET /big HTTP/1.1\r\nHost: a\r\n\r\n";
            }
            int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons((uint16_t) port);
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            timeval tv{};
            tv.tv_sec = 1;
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (::connect(fd, (sockaddr *) &addr, sizeof(addr)) != 0) {
                std::cerr << "connect failed: " << std::strerror(errno) << std::endl;
                std::abort();
            }
            for (size_t sent = 0; sent < pipelined.size(); ) {
                ssize_t n = ::send(fd, pipelined.data() + sent, pipelined.size() - sent, 0);
                if (n <= 0) {
                    break;
                }
                sent += (size_t) n;
            }
            for (int last = -1; last != bigServed.load(); usleep(200000)) {
                last = bigServed.load();
            }
            ::close(fd);
            if (bigServed.load() >= requests / 4) {
                std::cerr << bigServed.load() << " of " << requests << " pipelined requests answered without being read" << std::endl;
                std::abort();
            }
            std::cout << "OK " << bigServed.load() << " of " << requests << " unread answers" << std::endl;
        }

        /* A pause stops the reading alone, at once, until resume() */
        for (auto [path, expectedBody] : {std::pair{"/echo", std::string_view()}, std::pair{"/file-and-pause", std::string_view(content)}, std::pair{"/answered", std::string_view("answered")}}) {
            expectUpload(port, path, 64 * 1024 * 1024, expectedBody);
            if (mostWaiting.load() > 4 * LIBUS_RECV_BUFFER_LENGTH) {
                std::cerr << path << ": " << mostWaiting.load() << " bytes came in spite of the pause" << std::endl;
                std::abort();
            }
        }
        expectNextAfterPause(port);

        loop->defer([&app]() {
            app.close();
        });
    });

    app.run();
    client.join();
    return 0;
}
