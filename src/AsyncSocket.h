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

#ifndef UWS_ASYNCSOCKET_H
#define UWS_ASYNCSOCKET_H

/* This class implements async socket memory management strategies */

/* NOTE: Many unsigned/signed conversion warnings could be solved by moving from int length
 * to unsigned length for everything to/from uSockets - this would however remove the opportunity
 * to signal error with -1 (which is how the entire UNIX syscalling is built). */

#include <algorithm>
#include <cstring>
#include <iostream>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

#include "libusockets.h"

#include "LoopData.h"
#include "AsyncSocketData.h"

/* (the C++ of a program with TLS needs the define that uSockets is built with) */
#ifdef LIBUS_USE_OPENSSL
/* What uSockets calls with the data it read from a TLS socket, see splitTlsReads. It is in src/crypto/openssl.c of
 * uSockets, but in none of its headers */
struct us_internal_ssl_socket_t;
extern "C" us_internal_ssl_socket_t *ssl_on_data(us_internal_ssl_socket_t *s, void *data, int length);
#endif

namespace uWS {

    enum SendBufferAttribute {
        NEEDS_NOTHING,
        NEEDS_DRAIN,
        NEEDS_UNCORK
    };

    template <bool, bool, typename> struct WebSocketContext;
    template <bool> struct RawSocketContext;

template <bool SSL>
struct AsyncSocket {
    /* This guy is promiscuous */
    template <bool> friend struct HttpContext;
    template <bool, bool, typename> friend struct WebSocketContext;
    template <bool> friend struct TemplatedApp;
    template <bool, typename> friend struct WebSocketContextData;
    template <typename, typename> friend struct TopicTree;
    template <bool> friend struct HttpResponse;
    template <bool> friend struct RawSocket;
    template <bool> friend struct RawSocketContext;

private:
    /* The events a poll can be changed to. uSockets has names for them, but only in its internal headers */
    static const int POLL_READABLE = 1;
#ifdef LIBUS_USE_EPOLL
    static const int POLL_WRITABLE = 4;
#else
    static const int POLL_WRITABLE = 2;
#endif

    /* Poll for these events from now on, but not for readable ones while reading is stopped */
    void changePoll(int events) {
        if (us_socket_is_closed(SSL, (us_socket_t *) this)) {
            return;
        }
        if (getAsyncSocketData()->readingStoppedBy) {
            events &= POLL_WRITABLE;
        }
        us_poll_change((us_poll_t *) this, us_socket_context_loop(SSL, us_socket_context(SSL, (us_socket_t *) this)), events);
    }

    /* Read no more from the socket, so that TCP holds the other side back. Nothing else stops: what waits to be
     * written is written. The socket is read again once every reason to stop is taken back */
    void stopReading(int reason) {
        getAsyncSocketData()->readingStoppedBy |= reason;
        changePoll(us_poll_events((us_poll_t *) this));
    }

    void startReading(int reason) {
        getAsyncSocketData()->readingStoppedBy &= ~reason;
        changePoll(us_poll_events((us_poll_t *) this) | POLL_READABLE);
    }

    /* Whether the socket waits for the other side to take what was written */
    bool isWaitingToWrite() {
        return us_poll_events((us_poll_t *) this) & POLL_WRITABLE;
    }

    /* uSockets polls for both events after a write that did not go out whole, and under TLS also after one that
     * did in a second try: where reading is stopped, it stays so */
    int writeToSocket(const char *src, int length, int msgMore) {
        int written = us_socket_write(SSL, (us_socket_t *) this, src, length, msgMore);
        getAsyncSocketData()->bytesSent += (unsigned int) written;
        if (getAsyncSocketData()->readingStoppedBy) [[unlikely]] {
            changePoll(us_poll_events((us_poll_t *) this));
        }
        return written;
    }

    /* What to return to uSockets after a read: it reads again after one that filled its buffer, whatever is polled for,
     * unless it gets no socket back */
    static us_socket_t *afterRead(us_socket_t *s, int length) {
        bool isFull = length == LIBUS_RECV_BUFFER_LENGTH;
        return isFull && !us_socket_is_closed(SSL, s) && ((AsyncSocket<SSL> *) s)->getAsyncSocketData()->readingStoppedBy ? nullptr : s;
    }

    /* For a context whose handler for data is set: over TLS, hands a long read to uSockets in two parts.
     *
     * uSockets decrypts a read into a buffer as long as the read can be. When that is full, as with what was left of the
     * read before, it has the text handled with the rest not decrypted yet, and any write until then makes it forget the
     * rest, which breaks the connection. The text of half a read never fills it. ssl_on_data takes each part as it
     * takes a read: the context is that of the socket by then, which the first part may have upgraded, and one that the
     * first part shut down has no data handled. The second part is handed over also when the first paused the socket. One
     * that the first part made raw decrypts the second itself.
     *
     * This stands on what uSockets does not promise: that ssl_on_data is all it calls with a read, that this has all the
     * text handled before it returns, and that the loop reads no more when it gets no socket back. Were the function
     * gone, a program would not link, and one that loads this as a library would end with its name at the first read.
     * tests/tls.js and tests/flow.js of the bindings fail on the rest */
    static void splitTlsReads([[maybe_unused]] us_socket_context_t *context) {
#ifdef LIBUS_USE_OPENSSL
        if constexpr (SSL) {
            us_socket_context_on_data(0, context, [](us_socket_t *s, char *data, int length) {
                int first = std::min<int>(length, LIBUS_RECV_BUFFER_LENGTH / 2);
                s = (us_socket_t *) ssl_on_data((us_internal_ssl_socket_t *) s, data, first);
                if (first != length && !us_socket_is_closed(SSL, s)) {
                    s = RawSocketContext<SSL>::isRaw(s) ? RawSocketContext<SSL>::onCiphertext(s, data + first, length - first)
                        : (us_socket_t *) ssl_on_data((us_internal_ssl_socket_t *) s, data + first, length - first);
                }
                return afterRead(s, length);
            });
        }
#endif
    }

    void setOption(int level, int name, int value) {
        setsockopt(us_poll_fd((us_poll_t *) this), level, name, (const char *) &value, sizeof(value));
    }

protected:
    /* Returns SSL pointer or FD as pointer */
    void *getNativeHandle() {
        return us_socket_get_native_handle(SSL, (us_socket_t *) this);
    }

    /* Get loop data for socket */
    LoopData *getLoopData() {
        return (LoopData *) us_loop_ext(us_socket_context_loop(SSL, us_socket_context(SSL, (us_socket_t *) this)));
    }

    /* Get socket extension */
    AsyncSocketData<SSL> *getAsyncSocketData() {
        return (AsyncSocketData<SSL> *) us_socket_ext(SSL, (us_socket_t *) this);
    }

    /* Socket timeout */
    void timeout(unsigned int seconds) {
        us_socket_timeout(SSL, (us_socket_t *) this, seconds);
    }

    /* Shutdown socket without any automatic drainage */
    void shutdown() {
        us_socket_shutdown(SSL, (us_socket_t *) this);
    }

    /* Immediately close socket */
    us_socket_t *close() {
        return us_socket_close(SSL, (us_socket_t *) this, 0, nullptr);
    }

    void corkUnchecked() {
        /* What if another socket is corked? */
        getLoopData()->corkedSocket = this;
    }

    void uncorkWithoutSending() {
        if (isCorked()) {
            getLoopData()->corkedSocket = nullptr;
        }
    }

    /* Cork this socket. Only one socket may ever be corked per-loop at any given time */
    void cork() {
        /* Extra check for invalid corking of others */
        if (getLoopData()->corkOffset && getLoopData()->corkedSocket != this) {
            std::cerr << "Error: Cork buffer must not be acquired without checking canCork!" << std::endl;
            std::terminate();
        }

        /* What if another socket is corked? */
        getLoopData()->corkedSocket = this;
    }

    /* Returns whether we are corked or not */
    bool isCorked() {
        return getLoopData()->corkedSocket == this;
    }

    /* Returns whether we could cork (it is free) */
    bool canCork() {
        return getLoopData()->corkedSocket == nullptr;
    }

    /* Returns a suitable buffer for temporary assemblation of send data */
    std::pair<char *, SendBufferAttribute> getSendBuffer(size_t size) {
        /* First step is to determine if we already have backpressure or not */
        LoopData *loopData = getLoopData();
        BackPressure &backPressure = getAsyncSocketData()->buffer;
        size_t existingBackpressure = backPressure.length();
        if ((!existingBackpressure) && (isCorked() || canCork()) && (loopData->corkOffset + size < LoopData::CORK_BUFFER_SIZE)) {
            /* Cork automatically if we can */
            if (isCorked()) {
                char *sendBuffer = loopData->corkBuffer + loopData->corkOffset;
                loopData->corkOffset += (unsigned int) size;
                return {sendBuffer, SendBufferAttribute::NEEDS_NOTHING};
            } else {
                cork();
                char *sendBuffer = loopData->corkBuffer + loopData->corkOffset;
                loopData->corkOffset += (unsigned int) size;
                return {sendBuffer, SendBufferAttribute::NEEDS_UNCORK};
            }
        } else {

            /* If we are corked and there is already data in the cork buffer,
            mark how much is ours and reset it */
            unsigned int ourCorkOffset = 0;
            if (isCorked() && loopData->corkOffset) {
                ourCorkOffset = loopData->corkOffset;
                loopData->corkOffset = 0;
            }

            /* Fallback is to use the backpressure as buffer */
            backPressure.resize(ourCorkOffset + existingBackpressure + size);

            /* And copy corkbuffer in front */
            memcpy((char *) backPressure.data() + existingBackpressure, loopData->corkBuffer, ourCorkOffset);

            return {(char *) backPressure.data() + ourCorkOffset + existingBackpressure, SendBufferAttribute::NEEDS_DRAIN};
        }
    }

    /* Reserves length bytes of the cork buffer, if writing that many bytes would do nothing but
     * copy them there (corked, not closed, no backpressure, fits). Otherwise returns nullptr and
     * the caller falls back to write. Lets callers assemble many small pieces with one check. */
    char *tryCorkReserve(size_t length) {
        LoopData *loopData = getLoopData();
        if (loopData->corkedSocket != this || us_socket_is_closed(SSL, (us_socket_t *) this)
            || getAsyncSocketData()->buffer.length()
            || LoopData::CORK_BUFFER_SIZE - loopData->corkOffset < length) {
            return nullptr;
        }

        char *dst = loopData->corkBuffer + loopData->corkOffset;
        loopData->corkOffset += (unsigned int) length;
        return dst;
    }

    /* Returns the user space backpressure. */
    unsigned int getBufferedAmount() {
        /* We return the actual amount of bytes in backbuffer, including pendingRemoval */
        return (unsigned int) getAsyncSocketData()->buffer.totalLength();
    }

    /* Returns the text representation of an IPv4 or IPv6 address */
    std::string_view addressAsText(std::string_view binary) {
        static thread_local char buf[64];
        int ipLength = 0;

        if (!binary.length()) {
            return {};
        }

        unsigned char *b = (unsigned char *) binary.data();

        if (binary.length() == 4) {
            ipLength = snprintf(buf, 64, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        } else {
            ipLength = snprintf(buf, 64, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11],
                b[12], b[13], b[14], b[15]);
        }

        return {buf, (unsigned int) ipLength};
    }

    /* Returns the remote IP address or empty string on failure */
    std::string_view getRemoteAddress() {
#ifdef UWS_REMOTE_ADDRESS_USERSPACE
        AsyncSocketData<SSL> *data = getAsyncSocketData();
        return std::string_view(data->remoteAddress, (unsigned int) data->remoteAddressLength);
#else
        static thread_local char buf[16];
        int ipLength = 16;
        us_socket_remote_address(SSL, (us_socket_t *) this, buf, &ipLength);
        return std::string_view(buf, (unsigned int) ipLength);
#endif
    }

    /* Returns the text representation of IP */
    std::string_view getRemoteAddressAsText() {
        return addressAsText(getRemoteAddress());
    }

    /* Returns the remote port number or -1 on failure */
    unsigned int getRemotePort() {
        int port = us_socket_remote_port(SSL, (us_socket_t *) this);
        return (unsigned int) port;
    }

    /* Our address, empty on failure */
    std::string_view getLocalAddressAsText() {
        struct sockaddr_storage address;
        socklen_t length = sizeof(address);
        if (!getsockname(us_poll_fd((us_poll_t *) this), (struct sockaddr *) &address, &length)) {
            if (address.ss_family == AF_INET) {
                return addressAsText({(char *) &((struct sockaddr_in *) &address)->sin_addr, 4});
            }
            if (address.ss_family == AF_INET6) {
                return addressAsText({(char *) &((struct sockaddr_in6 *) &address)->sin6_addr, 16});
            }
        }
        return {};
    }

    /* Our port, or -1 on failure */
    int getLocalPort() {
        return us_socket_local_port(SSL, (us_socket_t *) this);
    }

    void setNoDelay(bool enable) {
        setOption(IPPROTO_TCP, TCP_NODELAY, enable);
    }

    /* Probes a client that says nothing, as libuv does: after delay seconds (0: when the system thinks fit) ten times, a
     * second apart */
    void setKeepAlive(bool enable, int delay) {
        setOption(SOL_SOCKET, SO_KEEPALIVE, enable);
        if (enable && delay > 0) {
#if defined(TCP_KEEPIDLE)
            setOption(IPPROTO_TCP, TCP_KEEPIDLE, delay);
#elif defined(TCP_KEEPALIVE)
            setOption(IPPROTO_TCP, TCP_KEEPALIVE, delay);
#endif
#if defined(TCP_KEEPINTVL) && defined(TCP_KEEPCNT)
            setOption(IPPROTO_TCP, TCP_KEEPINTVL, 1);
            setOption(IPPROTO_TCP, TCP_KEEPCNT, 10);
#endif
        }
    }

    uintmax_t getBytesRead() {
        return getAsyncSocketData()->bytesRead;
    }

    /* Also what was written and has to wait */
    uintmax_t getBytesWritten() {
        return getAsyncSocketData()->bytesSent + getAsyncSocketData()->buffer.length() + (isCorked() ? getLoopData()->corkOffset : 0);
    }

    /* Write in three levels of prioritization: cork-buffer, syscall, socket-buffer. Always drain if possible.
     * Returns pair of bytes written (anywhere) and whether or not this call resulted in the polling for
     * writable (or we are in a state that implies polling for writable). */
    std::pair<int, bool> write(const char *src, int length, bool optionally = false, int nextLength = 0) {
        /* Fake success if closed, simple fix to allow uncork of closed socket to succeed */
        if (us_socket_is_closed(SSL, (us_socket_t *) this)) {
            return {length, false};
        }

        LoopData *loopData = getLoopData();
        AsyncSocketData<SSL> *asyncSocketData = getAsyncSocketData();

        /* We are limited if we have a per-socket buffer */
        if (asyncSocketData->buffer.length()) {
            /* Write off as much as we can */
            int written = writeToSocket(asyncSocketData->buffer.data(), (int) asyncSocketData->buffer.length(), /*nextLength != 0 | */length);

            /* On failure return, otherwise continue down the function */
            if ((unsigned int) written < asyncSocketData->buffer.length()) {

                /* Update buffering (todo: we can do better here if we keep track of what happens to this guy later on) */
                asyncSocketData->buffer.erase((unsigned int) written);

                if (optionally) {
                    /* Thankfully we can exit early here */
                    return {0, true};
                } else {
                    /* This path is horrible and points towards erroneous usage */
                    asyncSocketData->buffer.append(src, (unsigned int) length);

                    return {length, true};
                }
            }

            /* At this point we simply have no buffer and can continue as normal */
            asyncSocketData->buffer.clear();
        }

        if (length) {
            if (loopData->corkedSocket == this) {
                /* We are corked */
                if (LoopData::CORK_BUFFER_SIZE - loopData->corkOffset >= (unsigned int) length) {
                    /* If the entire chunk fits in cork buffer */
                    memcpy(loopData->corkBuffer + loopData->corkOffset, src, (unsigned int) length);
                    loopData->corkOffset += (unsigned int) length;
                    /* Fall through to default return */
                } else {
                    /* Strategy differences between SSL and non-SSL regarding syscall minimizing */
                    if constexpr (false) {
                        /* Cork up as much as we can */
                        unsigned int stripped = LoopData::CORK_BUFFER_SIZE - loopData->corkOffset;
                        memcpy(loopData->corkBuffer + loopData->corkOffset, src, stripped);
                        loopData->corkOffset = LoopData::CORK_BUFFER_SIZE;

                        auto [written, failed] = uncork(src + stripped, length - (int) stripped, optionally);
                        return {written + (int) stripped, failed};
                    }

                    /* For non-SSL we take the penalty of two syscalls */
                    return uncork(src, length, optionally);
                }
            } else {
                /* We are not corked */
                int written = writeToSocket(src, length, nextLength != 0);

                /* Did we fail? */
                if (written < length) {
                    /* If the write was optional then just bail out */
                    if (optionally) {
                        return {written, true};
                    }

                    /* Fall back to worst possible case (should be very rare for HTTP) */
                    /* At least we can reserve room for next chunk if we know it up front */
                    if (nextLength) {
                        asyncSocketData->buffer.reserve(asyncSocketData->buffer.length() + (size_t) (length - written + nextLength));
                    }

                    /* Buffer this chunk */
                    asyncSocketData->buffer.append(src + written, (size_t) (length - written));

                    /* Return the failure */
                    return {length, true};
                }
                /* Fall through to default return */
            }
        }

        /* Default fall through return */
        return {length, false};
    }

    /* Uncork this socket and flush or buffer any corked and/or passed data. It is essential to remember doing this. */
    /* It does NOT count bytes written from cork buffer (they are already accounted for in the write call responsible for its corking)! */
    std::pair<int, bool> uncork(const char *src = nullptr, int length = 0, bool optionally = false) {
        LoopData *loopData = getLoopData();

        if (loopData->corkedSocket == this) {
            loopData->corkedSocket = nullptr;

            if (loopData->corkOffset) {
                /* Corked data is already accounted for via its write call */
                auto [written, failed] = write(loopData->corkBuffer, (int) loopData->corkOffset, false, length);
                loopData->corkOffset = 0;

                if (failed) {
                    /* If corked data fails to flush, and we have more data to write, immediately buffer it here 
                     * since the above call to write excludes src */
                    if (!optionally && src && length) {
                        AsyncSocketData<SSL> *asyncSocketData = getAsyncSocketData();
                        asyncSocketData->buffer.append(src, (size_t) length);

                        /* We wrote to per socket buffer, so report success */
                        return {length, true};
                    }

                    /* We do not need to care for buffering (of the corked data) here, write did that */
                    return {0, true};
                }
            }

            /* We should only return with new writes, not things written to cork already */
            return write(src, length, optionally, 0);
        } else {
            /* We are not even corked! */
            return {0, false};
        }
    }
};

}

#endif // UWS_ASYNCSOCKET_H
