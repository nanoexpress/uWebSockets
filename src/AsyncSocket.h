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
#include <climits>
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

namespace uWS {

    enum SendBufferAttribute {
        NEEDS_NOTHING,
        NEEDS_DRAIN,
        NEEDS_UNCORK
    };

    template <bool, bool, typename> struct WebSocketContext;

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
    template <bool> friend struct AsyncSocket;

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

    /* Whether something waits for the kernel, which had no room for it and tells when it has: a send() before that is most
     * likely in vain. (Nothing is in the cork buffer then) */
    bool isBufferingUntilWritable() {
        return getAsyncSocketData()->buffer.length() && isWaitingToWrite() && !us_socket_is_closed(SSL, (us_socket_t *) this);
    }

    int writeToSocket(const char *src, int length, int msgMore) {
        int written = us_socket_write(SSL, (us_socket_t *) this, src, length, msgMore);
        getAsyncSocketData()->bytesSent += (unsigned int) written;
        return written;
    }

    void setOption(int level, int name, int value) {
        setsockopt(us_poll_fd((us_poll_t *) this), level, name, (const char *) &value, sizeof(value));
    }

public:
    /* Before sockets of this context are closed or adopted: sends what waits in the cork buffer for the one that was
     * corked again, if it is of this context, which goes on uncorked */
    static void sendCorkedAgain(us_socket_context_t *context) {
        LoopData *loopData = (LoopData *) us_loop_ext(us_socket_context_loop(SSL, context));
        us_socket_t *s = (us_socket_t *) loopData->corkedAgain;
        if (s && us_socket_context(SSL, s) == context) {
            ((AsyncSocket *) s)->uncork();
        }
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
        sendCorkedAgain(us_socket_context(SSL, (us_socket_t *) this));
        return us_socket_close(SSL, (us_socket_t *) this, 0, nullptr);
    }

    void corkUnchecked() {
        /* What if another socket is corked? */
        getLoopData()->corkedSocket = this;
    }

    void uncorkWithoutSending() {
        if (isCorked()) {
            getLoopData()->corkedSocket = nullptr;
            getLoopData()->corkedAgain = nullptr;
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
        /* No answer waits in the buffer in front of what is written from here on */
        getLoopData()->responseOffset = 0;
    }

    /* Returns whether we are corked or not */
    bool isCorked() {
        return getLoopData()->corkedSocket == this;
    }

    /* Returns whether we could cork (it is free). A socket that is corked again gives way: what it has is sent */
    bool canCork() {
        LoopData *loopData = getLoopData();
        if (loopData->corkedAgain && loopData->corkedAgain != this) [[unlikely]] {
            if (loopData->isCorkedAgainSSL) {
                ((AsyncSocket<true> *) loopData->corkedAgain)->uncork();
            } else {
                ((AsyncSocket<false> *) loopData->corkedAgain)->uncork();
            }
        }
        return loopData->corkedSocket == nullptr;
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
            || LoopData::CORK_BUFFER_SIZE - loopData->corkOffset < length
            /* write sends it instead */
            || (!SSL && length >= LARGE_PIECE && isCorkedForLarge())) {
            return nullptr;
        }

        char *dst = loopData->corkBuffer + loopData->corkOffset;
        loopData->corkOffset += (unsigned int) length;
        return dst;
    }

    /* Whether writeThrough() can be called: nothing waits, no other socket is corked and the header fits behind what is */
    bool canWriteThrough(size_t headerLength) {
        LoopData *loopData = getLoopData();
        return (loopData->corkedSocket == this || !loopData->corkedSocket)
            && LoopData::CORK_BUFFER_SIZE - loopData->corkOffset >= headerLength
            && !us_socket_is_closed(SSL, (us_socket_t *) this) && !getAsyncSocketData()->buffer.length();
    }

    /* Writes what is corked and three parts with one call to the system, and keeps what has to wait. Returns false for
     * backpressure. The socket is uncorked, as behind any write that does not fit the buffer: what follows in the response
     * has a part in front of it that is sent, and is not to be dropped when the connection is closed */
    bool writeThrough(std::string_view header, std::string_view payload, std::string_view trailer) {
        LoopData *loopData = getLoopData();
        AsyncSocketData<SSL> *asyncSocketData = getAsyncSocketData();
        memcpy(loopData->corkBuffer + loopData->corkOffset, header.data(), header.length());
        std::string_view parts[3] = {{loopData->corkBuffer, loopData->corkOffset + header.length()}, payload, trailer};
        loopData->corkOffset = 0;
        loopData->corkedSocket = nullptr;
        loopData->corkedAgain = nullptr;

        size_t written = (size_t) us_socket_write3(SSL, (us_socket_t *) this, parts[0].data(), (int) parts[0].length(),
            payload.data(), (int) payload.length(), trailer.data(), (int) trailer.length());
        asyncSocketData->bytesSent += written;

        bool sent = written == parts[0].length() + payload.length() + trailer.length();
        if (!sent) {
            /* At once, or the few bytes of the trailer double the room for the payload */
            asyncSocketData->buffer.reserve(parts[0].length() + payload.length() + trailer.length() - written);
        }
        for (std::string_view part : parts) {
            size_t skipped = std::min(written, part.length());
            written -= skipped;
            if (skipped < part.length()) {
                asyncSocketData->buffer.append(part.data() + skipped, part.length() - skipped);
            }
        }
        return sent;
    }

    /* Returns the user space backpressure. */
    unsigned int getBufferedAmount() {
        /* We return the actual amount of bytes in backbuffer, including pendingRemoval */
        return (unsigned int) getAsyncSocketData()->buffer.totalLength();
    }

    /* Returns the text representation of an IPv4 or IPv6 address */
    std::string_view addressAsText(std::string_view binary) {
        static thread_local char buf[64];

        if (!binary.length()) {
            return {};
        }

        unsigned char *b = (unsigned char *) binary.data();
        char *end = buf;

        /* By hand: snprintf takes thousands of instructions for an address */
        if (binary.length() == 4) {
            for (int i = 0; i < 4; i++) {
                if (i) *end++ = '.';
                if (b[i] > 99) *end++ = (char) ('0' + b[i] / 100);
                if (b[i] > 9) *end++ = (char) ('0' + b[i] / 10 % 10);
                *end++ = (char) ('0' + b[i] % 10);
            }
        } else {
            for (int i = 0; i < 16; i++) {
                char *digits = buf + i / 2 * 5 + i % 2 * 2;
                digits[0] = "0123456789abcdef"[b[i] >> 4];
                digits[1] = "0123456789abcdef"[b[i] & 15];
                digits[2] = ':';
            }
            end = buf + 39;
        }

        return {buf, (size_t) (end - buf)};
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
                if (!SSL && length >= LARGE_PIECE && loopData->corkOffset && isCorkedForLarge()) {
                    /* The next piece of a large response: copying it takes more than sending it with what waits */
                    return uncorkWith(src, length, optionally);
                }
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

                    if (SSL || !loopData->corkOffset || length > INT_MAX - (int) LoopData::CORK_BUFFER_SIZE) {
                        return uncork(src, length, optionally);
                    }
                    return uncorkWith(src, length, optionally);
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

    /* From this length on a piece of a large response is not copied into the cork buffer */
    static const int LARGE_PIECE = 1536;

    /* Whether this socket was corked again behind a write that did not fit, for the next writes of the same response */
    bool isCorkedForLarge() {
        LoopData *loopData = getLoopData();
        return loopData->corkedAgain == this && loopData->responseOffset == LoopData::CORK_BUFFER_SIZE;
    }

    /* uncork(src, length, optionally) with something in the cork buffer and nothing buffered, in one syscall. Not for SSL */
    std::pair<int, bool> uncorkWith(const char *src, int length, bool optionally) {
        LoopData *loopData = getLoopData();
        AsyncSocketData<SSL> *asyncSocketData = getAsyncSocketData();
        int corked = (int) loopData->corkOffset;
        loopData->corkedSocket = nullptr;
        loopData->corkedAgain = nullptr;
        loopData->corkOffset = 0;

        int written = us_socket_write2(0, (us_socket_t *) this, loopData->corkBuffer, corked, src, length);
        asyncSocketData->bytesSent += (unsigned int) written;
        if (written == corked + length) {
            return {length, false};
        }

        int left = std::max(corked - written, 0), taken = std::max(written - corked, 0);
        if (optionally) {
            asyncSocketData->buffer.append(loopData->corkBuffer + corked - left, (size_t) left);
            return {taken, true};
        }
        asyncSocketData->buffer.reserve((size_t) (left + length - taken));
        asyncSocketData->buffer.append(loopData->corkBuffer + corked - left, (size_t) left);
        asyncSocketData->buffer.append(src + taken, (size_t) (length - taken));
        return {length, true};
    }

    /* Uncork this socket and flush or buffer any corked and/or passed data. It is essential to remember doing this. */
    /* It does NOT count bytes written from cork buffer (they are already accounted for in the write call responsible for its corking)! */
    std::pair<int, bool> uncork(const char *src = nullptr, int length = 0, bool optionally = false) {
        LoopData *loopData = getLoopData();

        if (loopData->corkedSocket == this) {
            loopData->corkedSocket = nullptr;
            loopData->corkedAgain = nullptr;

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
