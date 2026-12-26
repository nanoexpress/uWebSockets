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

#ifndef UWS_RAWSOCKET_H
#define UWS_RAWSOCKET_H

/* A connection that HttpResponse::upgradeRaw took out of HTTP, or one that RawClient opened: bytes both ways. Each
 * direction ends on its own, over TLS as well, nothing times out, and the app's close() leaves it alone */

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <string>
#include <string_view>

#include "AsyncSocket.h"
#include "Loop.h"
#include "MoveOnlyFunction.h"

#ifdef _WIN32
#include <afunix.h>
#else
#include <arpa/inet.h>
#include <sys/un.h>
#endif

#ifdef LIBUS_USE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

namespace uWS {

template <bool SSL>
struct RawSocketData : AsyncSocketData<SSL> {
    void *userData;

    /* By us, and not by an error of the connection */
    bool isClosed = false;

    /* What came in and TLS has not read yet */
    std::string_view ciphertext;

    RawSocketData(AsyncSocketData<SSL> &&asyncSocketData, void *userData) : AsyncSocketData<SSL>(std::move(asyncSocketData)), userData(userData) {}
};

template <bool SSL>
struct RawSocket : AsyncSocket<SSL> {
    template <bool> friend struct RawSocketContext;
private:
    typedef AsyncSocket<SSL> Super;

    RawSocketData<SSL> *getRawSocketData() {
        return (RawSocketData<SSL> *) Super::getAsyncSocketData();
    }

    /* The client has ended what it sends */
    bool hasEnded() {
        return getRawSocketData()->readingStoppedBy & RawSocketData<SSL>::ENDED;
    }

    /* uSockets takes a connection that is gone for one that is full, and such a one is always writable. The system knows
     * better: by an empty send, or on Windows, where that always succeeds, by a look at what there is to read */
    bool isGone() {
#ifdef _WIN32
        char byte;
        return recv(us_poll_fd((us_poll_t *) this), &byte, 1, MSG_PEEK) < 0 && WSAGetLastError() != WSAEWOULDBLOCK;
#else
#ifdef MSG_NOSIGNAL
        constexpr int flags = MSG_NOSIGNAL;
#else
        constexpr int flags = 0;
#endif
        return send(us_poll_fd((us_poll_t *) this), "", 0, flags) < 0 && errno != EWOULDBLOCK;
#endif
    }

public:
    /* Whether RawClient is still at opening it: then close() is the only other function to call */
    bool isConnecting() {
        return !us_socket_is_established(SSL, (us_socket_t *) this);
    }

    /* What upgradeRaw or connect was given. The close handler is the last to see it */
    void *getUserData() {
        return getRawSocketData()->userData;
    }

    /* Writes what the connection takes now and returns how much that is. When it is not all, the drain handler is called
     * once there is room again */
    size_t write(std::string_view data) {
        bool wasCorked = Super::isCorked();
        /* What was kept of an earlier write goes first */
        bool failed = Super::write(nullptr, 0, true).second;
        size_t total = 0;
        while (!failed && total < data.length()) {
            /* TLS cannot take back a record it has begun to send, so one that did not leave whole is kept: SSL_write gets
             * no more than a record at a time */
            size_t length = std::min<size_t>(data.length() - total, SSL ? 16384 : INT_MAX);
            auto result = Super::write(data.data() + total, (int) length, !SSL);
            total += (size_t) result.first;
            failed = result.second;
        }
        if (!failed && wasCorked && !Super::isCorked()) {
            /* What did not fit into the cork buffer has sent it: the next writes are to go as one again */
            Super::cork();
        }
        return total;
    }

    /* The same for two pieces too long for the cork buffer: they leave with one send when nothing is to go before them */
    size_t write(std::string_view first, std::string_view second) {
        if constexpr (!SSL) {
            RawSocketData<SSL> *data = getRawSocketData();
            bool isFirst = !data->buffer.length() && !(Super::isCorked() && Super::getLoopData()->corkOffset);
            if (isFirst && first.length() + second.length() <= INT_MAX) {
                int written = us_socket_write2(0, (us_socket_t *) this, first.data(), (int) first.length(), second.data(), (int) second.length());
                data->bytesSent += (unsigned int) written;
                return (size_t) written;
            }
        }
        size_t written = write(first);
        return written == first.length() ? written + write(second) : written;
    }

    /* Sends the writes of the handler as one, as far as the cork buffer is free */
    template <typename F>
    void cork(F &&handler) {
        bool isOurs = Super::canCork();
        if (isOurs) {
            Super::cork();
        }
        handler();
        if (isOurs) {
            Super::uncork();
        }
    }

    /* Sends what the handler that is running has written, the rest of which is not sent as one: for a handler that calls
     * others, who may want to cork sockets of their own */
    void uncork() {
        Super::uncork();
    }

    /* Ends what we send, over TLS with a close_notify. Returns false while not all that was written has left: then it is
     * to be called again by the drain handler. What the client sends still comes, until it ends that: if it has, this
     * closes the connection */
    bool end() {
        bool failed = Super::uncork().second;
#ifdef LIBUS_USE_OPENSSL
        if constexpr (SSL) {
            if (!failed && !getRawSocketData()->buffer.length()) {
                ::SSL *ssl = (::SSL *) Super::getNativeHandle();
                int sent = SSL_shutdown(ssl);
                failed = sent < 0 && SSL_get_error(ssl, sent) == SSL_ERROR_WANT_WRITE && !isGone();
                ERR_clear_error();
            }
        }
#endif
        if (failed || getRawSocketData()->buffer.length()) {
            return false;
        }
        us_socket_shutdown(0, (us_socket_t *) this);
        if (hasEnded()) {
            close();
        }
        return true;
    }

    /* Closes the connection. What write took and the kernel did not is lost */
    void close() {
        Super::uncork();
        getRawSocketData()->isClosed = true;
        Super::close();
    }

    /* Nothing more is read, which holds the client back: what was read already still comes. Writing goes on */
    void pause() {
        Super::stopReading(RawSocketData<SSL>::PAUSE);
    }

    void resume() {
        Super::startReading(RawSocketData<SSL>::PAUSE);
    }

    /* See AsyncSocket */
    using Super::setNoDelay;
    using Super::setKeepAlive;
    using Super::getRemoteAddressAsText;
    using Super::getRemotePort;
    using Super::getLocalAddressAsText;
    using Super::getLocalPort;
};

/* What becomes of the raw sockets of an app. All handlers are required. What they write is sent as one */
template <bool SSL>
struct RawSocketBehavior {
    /* Once, with what the client sent behind the request and is here already */
    MoveOnlyFunction<void(RawSocket<SSL> *, std::string_view)> open = nullptr;
    MoveOnlyFunction<void(RawSocket<SSL> *, std::string_view)> data = nullptr;
    /* There is room again after a write or an end that failed, and now and then without one */
    MoveOnlyFunction<void(RawSocket<SSL> *)> drain = nullptr;
    /* The client has ended what it sends, which may still receive */
    MoveOnlyFunction<void(RawSocket<SSL> *)> end = nullptr;
    /* The connection is gone: by close(), because both ends ended, or (true) by an error */
    MoveOnlyFunction<void(RawSocket<SSL> *, bool)> close = nullptr;
};

template <bool SSL>
struct RawSocketContext {
    template <bool> friend struct TemplatedApp;
    template <bool> friend struct HttpContext;
    template <bool> friend struct HttpResponse;
    friend struct RawClient;
private:
    RawSocketContext() = delete;

    us_socket_context_t *getSocketContext() {
        return (us_socket_context_t *) this;
    }

    RawSocketBehavior<SSL> *getBehavior() {
        return (RawSocketBehavior<SSL> *) us_socket_context_ext(SSL, getSocketContext());
    }

    static RawSocketBehavior<SSL> *getBehavior(us_socket_t *s) {
        return ((RawSocketContext *) us_socket_context(SSL, s))->getBehavior();
    }

    static us_socket_t *onData(us_socket_t *s, std::string_view data) {
        RawSocket<SSL> *rawSocket = (RawSocket<SSL> *) s;
        rawSocket->cork([rawSocket, data, s]() {
            getBehavior(s)->data(rawSocket, data);
        });
        return s;
    }

    static us_socket_t *onEnd(us_socket_t *s) {
        RawSocket<SSL> *rawSocket = (RawSocket<SSL> *) s;
        if (!rawSocket->hasEnded()) {
            rawSocket->AsyncSocket<SSL>::stopReading(RawSocketData<SSL>::ENDED);
            rawSocket->cork([rawSocket, s]() {
                getBehavior(s)->end(rawSocket);
            });
        }
        return s;
    }

#ifdef LIBUS_USE_OPENSSL
    /* How uSockets reads TLS is made for HTTP: a close_notify closes the connection, with what is still to be sent, and
     * nothing is read once ours was sent. So a raw socket reads its TLS here, through a BIO of its own */
    static int readCiphertext(BIO *bio, char *dst, int length) {
        std::string_view &ciphertext = ((RawSocket<SSL> *) BIO_get_data(bio))->getRawSocketData()->ciphertext;
        BIO_clear_retry_flags(bio);
        if (!ciphertext.length()) {
            BIO_set_retry_read(bio);
            return -1;
        }
        size_t copied = ciphertext.copy(dst, (size_t) length);
        ciphertext.remove_prefix(copied);
        return (int) copied;
    }

    static int writeCiphertext(BIO *bio, const char *data, int length) {
        BIO_clear_retry_flags(bio);
        us_socket_t *s = (us_socket_t *) BIO_get_data(bio);
        int written = us_socket_write(0, s, data, length, 0);
        if (!written) {
            BIO_set_retry_write(bio);
            return -1;
        }
        return written;
    }

    static void ownTls(us_socket_t *s) {
        static BIO_METHOD *method = []() {
            BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "raw socket");
            BIO_meth_set_read(method, readCiphertext);
            BIO_meth_set_write(method, writeCiphertext);
            BIO_meth_set_ctrl(method, [](BIO *, int cmd, long, void *) -> long {
                return cmd == BIO_CTRL_FLUSH;
            });
            return method;
        }();
        BIO *bio = BIO_new(method);
        BIO_set_init(bio, 1);
        BIO_set_data(bio, s);
        SSL_set_bio((::SSL *) us_socket_get_native_handle(SSL, s), bio, bio);
    }

    static us_socket_t *onCiphertext(us_socket_t *s, char *data, int length) {
        ((RawSocket<SSL> *) s)->getRawSocketData()->ciphertext = {data, (size_t) length};

        ::SSL *ssl = (::SSL *) us_socket_get_native_handle(SSL, s);
        char plaintext[65536];
        for (int read; ; ) {
            int total = 0;
            while (total < (int) sizeof(plaintext) && (read = SSL_read(ssl, plaintext + total, (int) sizeof(plaintext) - total)) > 0) {
                total += read;
            }
            /* Asked before the handler, which may write */
            int error = read > 0 ? SSL_ERROR_NONE : SSL_get_error(ssl, read);
            if (total && us_socket_is_closed(SSL, onData(s, {plaintext, (size_t) total}))) {
                return s;
            }
            switch (error) {
            case SSL_ERROR_NONE:
                break;
            case SSL_ERROR_WANT_READ:
                return s;
            case SSL_ERROR_ZERO_RETURN:
                return onEnd(s);
            default:
                ERR_clear_error();
                return us_socket_close(SSL, s, 0, nullptr);
            }
        }
    }
#endif

    RawSocketContext *init() {
        us_socket_context_on_data(0, getSocketContext(), [](us_socket_t *s, char *data, int length) {
#ifdef LIBUS_USE_OPENSSL
            if constexpr (SSL) {
                return onCiphertext(s, data, length);
            }
#endif
            return onData(s, {data, (size_t) length});
        });

        us_socket_context_on_writable(SSL, getSocketContext(), [](us_socket_t *s) {
            RawSocket<SSL> *rawSocket = (RawSocket<SSL> *) s;
            if (rawSocket->isGone()) {
                return us_socket_close(SSL, s, 0, nullptr);
            }
            /* What was corked and did not leave goes first */
            if (!rawSocket->AsyncSocket<SSL>::write(nullptr, 0, true).second) {
                rawSocket->cork([rawSocket, s]() {
                    getBehavior(s)->drain(rawSocket);
                });
            }
            return s;
        });

        /* Without SSL: with it uSockets closes instead */
        us_socket_context_on_end(0, getSocketContext(), onEnd);

        us_socket_context_on_close(SSL, getSocketContext(), [](us_socket_t *s, int, void *) {
            RawSocketData<SSL> *rawSocketData = ((RawSocket<SSL> *) s)->getRawSocketData();
            /* Once ours was sent, uSockets takes the end of the client for this */
            bool failed = !rawSocketData->isClosed && !us_socket_is_shut_down(0, s);
            getBehavior(s)->close((RawSocket<SSL> *) s, failed);
            rawSocketData->~RawSocketData<SSL>();
            return s;
        });

        return this;
    }

    static RawSocketContext *create(us_socket_context_t *parentSocketContext, RawSocketBehavior<SSL> &&behavior) {
        RawSocketContext *rawSocketContext = (RawSocketContext *) us_create_child_socket_context(SSL, parentSocketContext, sizeof(RawSocketBehavior<SSL>));
        new (rawSocketContext->getBehavior()) RawSocketBehavior<SSL>(std::move(behavior));
        return rawSocketContext->init();
    }

    void free() {
        getBehavior()->~RawSocketBehavior<SSL>();
        us_socket_context_free(SSL, getSocketContext());
    }

    /* Takes the socket over from the context it is in, whose ext is destructed already. This invalidates s */
    RawSocket<SSL> *adopt(us_socket_t *s, AsyncSocketData<SSL> &&asyncSocketData, void *userData) {
        s = us_socket_context_adopt_socket(SSL, getSocketContext(), s, sizeof(RawSocketData<SSL>));
        new (us_socket_ext(SSL, s)) RawSocketData<SSL>(std::move(asyncSocketData), userData);
#ifdef LIBUS_USE_OPENSSL
        if constexpr (SSL) {
            ownTls(s);
        }
#endif
        return (RawSocket<SSL> *) s;
    }

    /* Calls the open handler. Returns the socket */
    us_socket_t *open(RawSocket<SSL> *rawSocket, std::string_view head) {
        rawSocket->cork([this, rawSocket, head]() {
            getBehavior()->open(rawSocket, head);
        });
        return (us_socket_t *) rawSocket;
    }
};

/* Opens connections, without TLS. The handlers are called as for those of an app: open once there is a connection, or
 * close with true when there will be none */
struct RawClient {
private:
    RawSocketContext<false> *context;

    RawSocket<false> *init(us_socket_t *s, void *userData) {
        if (s) {
            new (us_socket_ext(0, s)) RawSocketData<false>(AsyncSocketData<false>(), userData);
        }
        return (RawSocket<false> *) s;
    }

public:
    RawClient(RawSocketBehavior<false> &&behavior) {
        us_socket_context_t *socketContext = us_create_socket_context(0, (us_loop_t *) Loop::get(), sizeof(RawSocketBehavior<false>), {});
        context = (RawSocketContext<false> *) socketContext;
        new (context->getBehavior()) RawSocketBehavior<false>(std::move(behavior));
        context->init();

        us_socket_context_on_open(0, socketContext, [](us_socket_t *s, int, char *, int) {
            /* uSockets takes a socket that failed to connect at once for one that is connected */
            struct sockaddr_storage address;
            socklen_t length = sizeof(address);
            if (getpeername(us_poll_fd((us_poll_t *) s), (struct sockaddr *) &address, &length)) {
                return us_socket_close(0, s, 0, nullptr);
            }
#ifndef _WIN32
            /* For a Unix socket path nobody listens on, uSockets gives one whose peer has already left */
            char next;
            if (address.ss_family == AF_UNIX && !recv(us_poll_fd((us_poll_t *) s), &next, 1, MSG_PEEK)) {
                return us_socket_close(0, s, 0, nullptr);
            }
#endif
#ifdef UWS_REMOTE_ADDRESS_USERSPACE
            AsyncSocketData<false> *data = (AsyncSocketData<false> *) us_socket_ext(0, s);
            /* A Unix domain socket has none */
            if (address.ss_family != AF_UNIX) {
                data->remoteAddressLength = sizeof(data->remoteAddress);
                us_socket_remote_address(0, s, data->remoteAddress, &data->remoteAddressLength);
            }
#endif
            return ((RawSocketContext<false> *) us_socket_context(0, s))->open((RawSocket<false> *) s, {});
        });
        us_socket_context_on_connect_error(0, socketContext, [](us_socket_t *s, int) {
            return us_socket_close(0, s, 0, nullptr);
        });
    }

    RawClient(const RawClient &) = delete;
    RawClient &operator=(const RawClient &) = delete;

    /* Closes all connections */
    ~RawClient() {
        us_socket_context_close(0, context->getSocketContext());
        context->free();
    }

    /* To an IPv4 or IPv6 address: a name is not looked up, which would block. Returns nullptr when it is not an address,
     * or when the system has no socket for it: then no handler is called */
    RawSocket<false> *connect(const std::string &address, int port, void *userData) {
        unsigned char binary[16];
        /* (the zone of a link-local address is for getaddrinfo, in uSockets) */
        if (inet_pton(AF_INET, address.c_str(), binary) != 1 && inet_pton(AF_INET6, address.substr(0, address.find('%')).c_str(), binary) != 1) {
            return nullptr;
        }
        return init(us_socket_context_connect(0, context->getSocketContext(), address.c_str(), port, nullptr, 0, sizeof(RawSocketData<false>)), userData);
    }

    /* To a unix domain socket. Returns nullptr also when the path is longer than one can be */
    RawSocket<false> *connect(const std::string &path, void *userData) {
        if (path.length() >= sizeof(sockaddr_un::sun_path) || strlen(path.c_str()) != path.length()) {
            return nullptr;
        }
        return init(us_socket_context_connect_unix(0, context->getSocketContext(), path.c_str(), 0, sizeof(RawSocketData<false>)), userData);
    }
};

}

#endif // UWS_RAWSOCKET_H
