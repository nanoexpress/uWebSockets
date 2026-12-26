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

#ifndef UWS_HTTPRESPONSE_H
#define UWS_HTTPRESPONSE_H

/* An HttpResponse is the channel on which you send back a response */

#include "AsyncSocket.h"
#include "HttpResponseData.h"
#ifdef __linux__
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif
#include "HttpContext.h"
#include "HttpContextData.h"
#include "Utilities.h"

#include "WebSocketExtensions.h"
#include "WebSocketHandshake.h"
#include "WebSocket.h"
#include "WebSocketContextData.h"

#include "MoveOnlyFunction.h"

#include <chrono>

/* todo: tryWrite is missing currently, only send smaller segments with write */

namespace uWS {

/* Some pre-defined status constants to use with writeStatus */
static const char *HTTP_200_OK = "200 OK";

template <bool SSL>
struct HttpResponse : public AsyncSocket<SSL> {
    /* Solely used for getHttpResponseData() */
    template <bool> friend struct TemplatedApp;
    /* Goes on with a file when the socket is writable */
    template <bool> friend struct HttpContext;
    typedef AsyncSocket<SSL> Super;
private:
    HttpResponseData<SSL> *getHttpResponseData() {
        return (HttpResponseData<SSL> *) Super::getAsyncSocketData();
    }

    /* Write an unsigned 32-bit integer in hex */
    void writeUnsignedHex(unsigned int value) {
        /* Buf really only needs to be 8 long but building with
         * -mavx2, GCC still wants to overstep it so made it 16 */
        char buf[16];
        int length = utils::u32toaHex(value, buf);

        /* For now we do this copy */
        Super::write(buf, length);
    }

    /* Switch to chunked encoding and terminate headers if we have not already.
     * The header/body separator is written here, once. Chunks themselves always
     * include their own trailing CRLF (RFC 9112). */
    void ensureChunkedBodyStarted() {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        if (!(httpResponseData->state & HttpResponseData<SSL>::HTTP_WRITE_CALLED)) {
            writeMark();
            /* An HTTP 1.0 client does not know chunks, the end of the connection is the end of a body without a length */
            if (httpResponseData->state & HttpResponseData<SSL>::HTTP_ANCIENT) {
                writeAncientConnection(httpResponseData->state & HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN);
            } else {
                writeKeepAlive();
            }
            if (!(httpResponseData->state & (HttpResponseData<SSL>::HTTP_ANCIENT | HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN | HttpResponseData<SSL>::HTTP_CODING_WRITTEN))) {
                writeHeader("Transfer-Encoding", "chunked");
            }
            httpResponseData->state |= HttpResponseData<SSL>::HTTP_WRITE_CALLED;

            /* Start of the body */
            Super::write("\r\n", 2);
        }
    }

    /* An HTTP 1.0 client that asked to keep the connection waits to be told that it is kept, for which the
     * length of the body has to be known. The timeout is shorter than HttpTimeouts::idle, and what Node.js says */
    void writeAncientConnection(bool keep) {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE) {
            return;
        }
        if (keep && getContextData()->keepAliveLines.length()) {
            writeKeepAlive();
        } else if (keep) {
            writeHeader("Connection", "keep-alive");
            writeHeader("Keep-Alive", "timeout=5");
        } else {
            writeHeader("Connection", "close");
            httpResponseData->state |= HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE;
        }
    }

    /* HttpTimeouts::keepAlive, in a response that keeps the connection */
    void writeKeepAlive() {
        const std::string &lines = getContextData()->keepAliveLines;
        if (!lines.length() || getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE | HttpResponseData<SSL>::HTTP_WITHOUT_KEEP_ALIVE)) {
            return;
        }
        writeOwnLines(lines);
    }

    /* Header lines of ours, as they are */
    void writeOwnLines(std::string_view lines) {
        if (char *dst = Super::tryCorkReserve(lines.length())) {
            memcpy(dst, lines.data(), lines.length());
        } else {
            Super::write(lines.data(), (int) lines.length());
        }
    }

    /* 1xx, 204 and 304 */
    static bool isBodilessStatus(std::string_view status) {
        return status.length() > 2 && (status[0] == '1' || ((status[0] == '2' || status[0] == '3') && status[1] == '0' && status[2] == '4'));
    }

    /* Whether what is written of the body goes as it is */
    bool isWithoutChunks() {
        int state = getHttpResponseData()->state;
        return state & HttpResponseData<SSL>::HTTP_ANCIENT ||
            (state & (HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN | HttpResponseData<SSL>::HTTP_CODING_WRITTEN)) == HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN;
    }

    /* With Content-Length or Transfer-Encoding the app frames the body itself: neither is written again, and the body
     * goes as they say. Returns whether this header is to be written, HTTP 1.0 has no Transfer-Encoding (RFC 9112 6.1) */
    bool noteFraming(std::string_view key) {
        auto is = [key](std::string_view name) {
            return std::equal(key.begin(), key.end(), name.begin(), name.end(), [](char a, char b) {
                return (a | 32) == b;
            });
        };
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        if (is("content-length")) {
            httpResponseData->state |= HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN;
        } else if (is("transfer-encoding")) {
            if (httpResponseData->state & HttpResponseData<SSL>::HTTP_ANCIENT) {
                return false;
            }
            httpResponseData->state |= HttpResponseData<SSL>::HTTP_CODING_WRITTEN;
        }
        return true;
    }

    /* End a response that has no body. One to HEAD says the length of the body, as the same one to GET would, if it is known */
    void endBodiless(size_t length, bool closeConnection) {
        int state = getHttpResponseData()->state;
        bool isLengthKnown = length && !(state & (HttpResponseData<SSL>::HTTP_WITHOUT_LENGTH | HttpResponseData<SSL>::HTTP_CODING_WRITTEN));
        /* A client may wait for the chunks of a 204 or 304, so no other response comes behind that, as in Node.js */
        closeConnection |= (state & HttpResponseData<SSL>::HTTP_WITHOUT_LENGTH) && (state & HttpResponseData<SSL>::HTTP_CODING_WRITTEN);
        endWithoutBody(isLengthKnown ? std::optional<size_t>(length) : std::nullopt, closeConnection);
    }

    /* So much goes behind what waits for the kernel between two tries to send: many small messages, and no part of a large
     * body, which many slow clients at once would each have in memory until the kernel takes it */
    static const size_t MAX_UNTRIED = 4 * 1024;

    /* Whether length bytes go behind what waits for the kernel without a send(), which would be in vain: a client that
     * is slow gets its messages so. But when that comes to more than MAX_UNTRIED it is tried, and counts anew */
    bool canBufferUntried(size_t length) {
        if (!Super::isBufferingUntilWritable()) {
            return false;
        }
        unsigned short &untriedLength = getHttpResponseData()->untriedLength;
        bool canBuffer = length <= MAX_UNTRIED - untriedLength;
        untriedLength = canBuffer ? (unsigned short) (untriedLength + length) : 0;
        return canBuffer;
    }

    /* A write that did not fit the cork buffer has sent it: the next ones of this response are to go as one again. A close
     * holds none of them back: without the cork they would have been sent */
    void corkAgain() {
        if (Super::canCork()) {
            Super::cork();
            LoopData *loopData = Super::getLoopData();
            loopData->corkedAgain = this;
            loopData->isCorkedAgainSSL = SSL;
            loopData->responseOffset = LoopData::CORK_BUFFER_SIZE;
        }
    }

    /* A response in several writes ends: when corkAgain() was called for it, let other sockets cork */
    void uncorkLarge() {
        if (Super::isCorkedForLarge()) {
            Super::uncork();
        }
    }

    /* Emit one complete chunk: chunk-size CRLF chunk-data CRLF.
     * Super::write reports failed=true for backpressure even when all bytes
     * were queued, so the trailer must still be written. */
    bool writeChunk(std::string_view data) {
        if (isWithoutChunks()) {
            return !Super::write(data.data(), (int) data.length()).second;
        }

        /* Common case: the whole chunk goes into the cork buffer in one piece */
        char buf[16];
        size_t hexLength = (size_t) utils::u32toaHex((unsigned int) data.length(), buf);
        if (char *dst = Super::tryCorkReserve(hexLength + 2 + data.length() + 2)) {
            memcpy(dst, buf, hexLength);
            memcpy(dst + hexLength, "\r\n", 2);
            memcpy(dst + hexLength + 2, data.data(), data.length());
            memcpy(dst + hexLength + 2 + data.length(), "\r\n", 2);
            return true;
        }

        bool wasCorked = Super::isCorked();
        /* A long one goes from where it is, in one call with what is corked, its size and its end */
        if constexpr (!SSL) {
            buf[hexLength] = '\r';
            buf[hexLength + 1] = '\n';
            if (Super::canWriteThrough(hexLength + 2)) {
                bool sent = Super::writeThrough({buf, hexLength + 2}, data, "\r\n");
                if (sent && wasCorked) {
                    corkAgain();
                }
                return sent;
            }
        }

        if (canBufferUntried(data.length())) [[unlikely]] {
            BackPressure &buffer = getHttpResponseData()->buffer;
            buffer.append(buf, hexLength);
            buffer.append("\r\n", 2);
            buffer.append(data.data(), data.length());
            buffer.append("\r\n", 2);
            return false;
        }

        writeUnsignedHex((unsigned int) data.length());
        Super::write("\r\n", 2);
        if (!Super::write(data.data(), (int) data.length()).second && wasCorked) {
            corkAgain();
        }
        return !Super::write("\r\n", 2).second;
    }

    /* Called only once per request */
    void writeMark() {
        /* Date is written unless omitDate() said otherwise */
        if (!(getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_WITHOUT_DATE)) {
            writeOwnLines({Super::getLoopData()->dateLine, 37});
        }

        /* You can disable this altogether */
#ifndef UWS_HTTPRESPONSE_NO_WRITEMARK
        if (!Super::getLoopData()->noMark) {
            /* We only expose major version */
            writeHeader("uWebSockets", "20");
        }
#endif
    }

    /* The response is complete */
    void markDone() {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        httpResponseData->markDone();

        /* Nobody resumes after the end: what is left of the body is read, and then the next request */
        if (httpResponseData->isPaused()) {
            Super::startReading(AsyncSocketData<SSL>::PAUSE);
        }

        /* The requests that waited for it go on in the writable event, not inside of the call that ended the response */
        if (httpResponseData->held) {
            Super::changePoll(Super::POLL_READABLE | Super::POLL_WRITABLE);
        }
    }

    HttpContextData<SSL> *getContextData() {
        return ((HttpContext<SSL> *) us_socket_context(SSL, (us_socket_t *) this))->getSocketContextData();
    }

    const HttpTimeouts &getTimeouts() {
        return getContextData()->timeouts;
    }

    static int64_t now() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    /* Something has to happen in this many seconds, or with 0 at any time, or the connection is closed. The first tick of
     * uSockets may come at once, so there is one more. The clock is looked at only where the request has a limit as well,
     * and for a time longer than uSockets counts */
    void expectWithin(unsigned int seconds) {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        if (httpResponseData->startedAt || seconds >= 238 * LIBUS_TIMEOUT_GRANULARITY) [[unlikely]] {
            int64_t time = now();
            httpResponseData->expectedBy = seconds ? time + seconds * 1000ll : 0;
            return setTick(time);
        }
        httpResponseData->expectedBy = 0;
        Super::timeout(seconds ? seconds + LIBUS_TIMEOUT_GRANULARITY : 0);
    }

    /* The client has to go on: with another request once the response is sent, else by sending more of the body or taking
     * more of the response */
    void waitForClient() {
        const HttpTimeouts &timeouts = getTimeouts();
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        unsigned int seconds;
        if (hasResponded() && !Super::isWaitingToWrite() && !(timeouts.stall && httpResponseData->isStreamingBody())) {
            seconds = httpResponseData->state ? timeouts.idle : timeouts.open;
        } else {
            seconds = httpResponseData->state & HttpResponseData<SSL>::HTTP_OWN_STALL ? httpResponseData->stall : timeouts.stall;
        }
        expectWithin(seconds);
    }

    /* Closes the connection once the response is out. While the client still sends the body of its request, a close has the
     * kernel answer that with a reset, and the client lose what it has not read yet of the response. So only the end is sent
     * then, and what comes is read and dropped, until the client closes, too much of it came or the time is over: 4 to 8
     * seconds, which nothing sets again (RFC 9112 9.6) */
    void closeAfterResponse() {
        /* In a handler of this connection the parser does not know yet whether there is a body. It asks again behind it */
        if (getContextData()->parsedSocket == this) {
            return;
        }
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        if (httpResponseData->isStreamingBody()) {
            httpResponseData->received_bytes_per_timeout = 0;
            httpResponseData->readingStoppedBy = 0;
            Super::changePoll(us_poll_events((us_poll_t *) this) | Super::POLL_READABLE);
            Super::shutdown();
            httpResponseData->startedAt = 0;
            expectWithin(LIBUS_TIMEOUT_GRANULARITY);
            return;
        }
        Super::shutdown();
        /* We need to force close after sending FIN since we want to hinder clients from keeping to send their huge data */
        Super::close();
    }

    /* Whether a client that let its time go by without room for more has taken something all the same. On Linux a socket is
     * writable again only when a third of its buffer is free, which can be megabytes: a slow client takes longer than the
     * timeout for them. The kernel sends as the client takes; what it sends again to one that is gone does not count */
    bool isTaking() {
#ifdef __linux__
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        unsigned int seconds = httpResponseData->state & HttpResponseData<SSL>::HTTP_OWN_STALL ? httpResponseData->stall : getTimeouts().stall;
        struct tcp_info info;
        socklen_t length = sizeof(info);
        return Super::isWaitingToWrite() && !getsockopt(us_poll_fd((us_poll_t *) this), IPPROTO_TCP, TCP_INFO, &info, &length) &&
            !info.tcpi_retransmits && info.tcpi_last_data_sent < seconds * 1000;
#else
        return false;
#endif
    }

    /* Called once a request is all there: the client has no timeout, unless it has to take the response or, after that, to
     * send another request. A file has a tick of its own */
    void waitAfterRequest() {
        if (getHttpResponseData()->file) {
            Super::timeout(getTimeouts().stall ? LIBUS_TIMEOUT_GRANULARITY : 0);
        } else if (Super::isWaitingToWrite() || hasResponded()) {
            waitForClient();
        } else {
            expectWithin(0);
        }
    }

    /* Called after a read that left a request unfinished */
    void waitForRequest() {
        const HttpTimeouts &timeouts = getTimeouts();
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        if (!timeouts.head && timeouts.stall) {
            return;
        }
        bool begins = !httpResponseData->startedAt;
        if (begins && timeouts.head) {
            httpResponseData->startedAt = now();
        }
        /* Where the response is out, every byte shows that the client goes on */
        if (begins || (hasResponded() && !(timeouts.stall && httpResponseData->isStreamingBody()))) {
            httpResponseData->isPaused() ? expectWithin(pauseTimeout()) : waitForClient();
        }
    }

    /* By when a request that has begun has to be there, or a time that never comes */
    int64_t getRequestLimit() {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        unsigned int seconds = httpResponseData->isStreamingBody() ? getTimeouts().request : getTimeouts().head;
        return httpResponseData->startedAt && seconds ? httpResponseData->startedAt + seconds * 1000ll : INT64_MAX;
    }

    /* Have the clock looked at when the next limit is due, or in half a minute, as the limits may have changed by then */
    void setTick(int64_t time) {
        int64_t due = std::min(time + 28000, getRequestLimit());
        if (getHttpResponseData()->expectedBy) {
            due = std::min(due, getHttpResponseData()->expectedBy);
        }
        Super::timeout(due > time ? (unsigned int) ((due - time + 999) / 1000) : 1);
    }

    /* Returns true on success, indicating that it might be feasible to write more data.
     * Will start timeout if stream reaches totalSize or write failure. */
    bool internalEnd(std::string_view data, uintmax_t totalSize, bool optional, bool allowContentLength = true, bool closeConnection = false) {
        /* Write status if not already done */
        writeStatus(HTTP_200_OK);

        /* If no total size given, or one this chunk does not fit in, then assume this chunk is everything */
        if (totalSize < data.length()) {
            totalSize = data.length();
        }

        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        /* In some cases, such as when refusing huge data we want to close the connection when drained */
        if (closeConnection) {

            /* HTTP 1.1 must send this back unless the client already sent it to us.
             * It is a connection close when either of the two parties say so but the
             * one party must tell the other one so.
             *
             * This check also serves to limit writing the header only once. Once the head is out
             * (a write or a first tryEnd ended it) the connection is still closed, but nothing more
             * can be said in the head. */
            if ((httpResponseData->state & (HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE | HttpResponseData<SSL>::HTTP_WRITE_CALLED | HttpResponseData<SSL>::HTTP_END_CALLED)) == 0) {
                writeHeader("Connection", "close");
            }

            httpResponseData->state |= HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE;
        }

        if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CODING_WRITTEN && allowContentLength) {
            ensureChunkedBodyStarted();
        }

        if (httpResponseData->state & HttpResponseData<SSL>::HTTP_WRITE_CALLED) {

            /* We do not have tryWrite-like functionalities, so ignore optional in this path */

            /* Do not allow sending 0 chunk here */
            if (data.length()) {
                /* Ignoring optional for now */
                writeChunk(data);
            }

            /* Terminating 0 chunk */
            if (!isWithoutChunks()) {
                Super::write("0\r\n\r\n", 5);
            }

            uncorkLarge();
            markDone();

            /* We need to check if we should close this socket here now */
            if (!Super::isCorked()) {
                if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE) {
                    if ((httpResponseData->state & HttpResponseData<SSL>::HTTP_RESPONSE_PENDING) == 0) {
                        if (((AsyncSocket<SSL> *) this)->getBufferedAmount() == 0) {
                            closeAfterResponse();
                            return true;
                        }
                    }
                }
            }

            /* tryEnd can never fail when in chunked mode, since we do not have tryWrite (yet), only write */
            waitForClient();
            return true;
        } else {
            size_t written = 0;

            /* Once the head is out, the total is the Content-Length it announced, and nothing goes beyond it */
            bool headWritten = httpResponseData->state & HttpResponseData<SSL>::HTTP_END_CALLED;
            if (headWritten) {
                /* A file that is being sent is all of the body */
                if (httpResponseData->file) {
                    return true;
                }
                totalSize = httpResponseData->contentLength;
                data = data.substr(0, std::min<uintmax_t>(data.length(), totalSize > httpResponseData->offset ? totalSize - httpResponseData->offset : 0));
            }
            httpResponseData->contentLength = totalSize;

            /* Write content-length on first call */
            if (!headWritten) {
                /* Write mark, this propagates to WebSockets too */
                writeMark();

                if (httpResponseData->state & HttpResponseData<SSL>::HTTP_ANCIENT) {
                    writeAncientConnection(allowContentLength);
                } else {
                    writeKeepAlive();
                }

                /* WebSocket upgrades does not allow content-length */
                if (allowContentLength && !(httpResponseData->state & HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN)) {
                    /* Even zero is a valid content-length */
                    char buf[20];
                    size_t length = (size_t) utils::u64toa(totalSize, buf);

                    /* Common case: the rest of the head and the whole body go into the cork buffer
                     * in one piece. Second best is the rest of the head in one piece. */
                    char *dst = Super::tryCorkReserve(16 + length + 4 + data.length());
                    if (dst) {
                        if (data.length()) {
                            memcpy(dst + 16 + length + 4, data.data(), data.length());
                        }
                        written = data.length();
                    } else {
                        dst = Super::tryCorkReserve(16 + length + 4);
                    }

                    if (dst) {
                        memcpy(dst, "Content-Length: ", 16);
                        memcpy(dst + 16, buf, length);
                        memcpy(dst + 16 + length, "\r\n\r\n", 4);
                    } else {
                        Super::write("Content-Length: ", 16);
                        Super::write(buf, (int) length);
                        Super::write("\r\n\r\n", 4);
                    }
                } else {
                    Super::write("\r\n", 2);
                }

                /* Mark end called */
                httpResponseData->state |= HttpResponseData<SSL>::HTTP_END_CALLED;
            }

            /* Even if we supply no new data to write, its failed boolean is useful to know
             * if it failed to drain any prior failed header writes */

            /* Write as much as possible without causing backpressure */
            bool failed = false;
            while (written < data.length() && !failed) {
                /* uSockets only deals with int sizes, so pass chunks of max signed int size */
                auto writtenFailed = Super::write(data.data() + written, (int) std::min<size_t>(data.length() - written, INT_MAX), optional);

                written += (size_t) writtenFailed.first;
                failed = writtenFailed.second;
            }

            httpResponseData->offset += written;

            /* Success is when we wrote the entire thing without any failures */
            bool success = written == data.length() && !failed;

            /* Start a timeout if we failed, or if an end left the body short of its Content-Length: the response stays open
             * until it times out */
            if (!success || (headWritten && !optional)) {
                waitForClient();
            }

            /* Remove onAborted, onWritable function and mark done if we reach the end, or if we were given no data (faked size like in HEAD response) */
            /* I need to figure out if this line should rather be simply httpResponseData->offset == data.length() */
            /* No that can't be right, tryEnd with fake length should not complete the response even if the smaller chunk wrote in one go */
            /* Possibly need  to separate endWithoutBody and tryEnd with fake length into two separate calls with a boolean that explicitly marks isHeadOnly */
            /* An empty chunk of tryEnd (optional) ends nothing: its total is still to come. Once the head is
             * out, only its total ends the body */
            if (httpResponseData->offset == totalSize || (!data.length() && !optional && !headWritten)) {
                if (headWritten) {
                    uncorkLarge();
                }
                markDone();
                waitForClient();

                /* We need to check if we should close this socket here now */
                if (!Super::isCorked()) {
                    if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE) {
                        if ((httpResponseData->state & HttpResponseData<SSL>::HTTP_RESPONSE_PENDING) == 0) {
                            if (((AsyncSocket<SSL> *) this)->getBufferedAmount() == 0) {
                                closeAfterResponse();
                            }
                        }
                    }
                }
            }

            return success;
        }
    }

    /* Have the socket take more of the file. Called by sendFile and then whenever the socket is writable */
    void sendMoreOfFile() {
#ifdef UWS_HAS_SENDFILE
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        FileTransfer *file = httpResponseData->file.get();

        /* What is buffered goes ahead of the file. When the socket has no room for it, the write polls for writable */
        if (!Super::write(nullptr, 0, true).second) {
            ptrdiff_t sent;
            if constexpr (SSL) {
                char bytes[FileTransfer::MAX_AT_ONCE_TLS];
                sent = file->read(bytes, sizeof(bytes));
                if (sent > 0) {
                    Super::write(bytes, (int) sent);
                }
            } else {
                sent = file->send((int) (intptr_t) Super::getNativeHandle());
                httpResponseData->bytesSent += (uintmax_t) std::max<ptrdiff_t>(sent, 0);
            }
            if (sent > 0) {
                httpResponseData->offset += (uintmax_t) sent;
            }

            if (!file->left && !Super::getBufferedAmount()) {
                std::unique_ptr<FileTransfer> finished = std::move(httpResponseData->file);
                httpResponseData->offset = httpResponseData->contentLength;
                internalEnd({nullptr, 0}, 0, true);
                endFile(std::move(finished), true);
                return;
            }

            /* The file was cut short or cannot be read, so that the length announced cannot be met, or the client left */
            if (!sent || (sent < 0 && errno != EAGAIN && errno != EINTR)) {
                Super::close();
                return;
            }

            /* uSockets goes on polling for writable only after a write that failed, and knows nothing of sendfile.
             * This write always fails, and sends nothing: it has no source. It goes past TLS, to the socket itself */
            us_socket_write(0, (us_socket_t *) this, nullptr, 1, 0);
        }

        /* HttpContext goes on from there, and counts the ticks at which the client took nothing */
        file->stalledTicks = 0;
        if (getTimeouts().stall) {
            Super::timeout(LIBUS_TIMEOUT_GRANULARITY);
        }
#endif
    }

    /* The descriptor is closed by the time onEnd is called */
    static void endFile(std::unique_ptr<FileTransfer> file, bool sent) {
        MoveOnlyFunction<void(bool)> onEnd = std::move(file->onEnd);
        file.reset();
        onEnd(sent);
    }

public:
    /* If we have proxy support; returns the proxed source address as reported by the proxy. */
#ifdef UWS_WITH_PROXY
    std::string_view getProxiedRemoteAddress() {
        return getHttpResponseData()->proxyParser.getSourceAddress();
    }

    std::string_view getProxiedRemoteAddressAsText() {
        return Super::addressAsText(getProxiedRemoteAddress());
    }

    unsigned int getProxiedRemotePort() {
        return getHttpResponseData()->proxyParser.getSourcePort();
    }
#endif

    /* Once a body is under way, upgrade() is no upgrade: it ends the response instead */
    bool canUpgrade() {
        return !(getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_WRITE_CALLED | HttpResponseData<SSL>::HTTP_END_CALLED));
    }

    /* Manually upgrade to WebSocket. Typically called in upgrade handler. Immediately calls open handler.
     * NOTE: Will invalidate 'this' as socket might change location in memory. Throw away after use. */
    template <typename UserData>
    void upgrade(UserData &&userData, std::string_view secWebSocketKey, std::string_view secWebSocketProtocol,
            std::string_view secWebSocketExtensions,
            struct us_socket_context_t *webSocketContext) {

        if (!canUpgrade()) {
            internalEnd({nullptr, 0}, 0, false, false);
            return;
        }

        /* Extract needed parameters from WebSocketContextData */
        WebSocketContextData<SSL, UserData> *webSocketContextData = (WebSocketContextData<SSL, UserData> *) us_socket_context_ext(SSL, webSocketContext);

        /* Note: OpenSSL can be used here to speed this up somewhat */
        char secWebSocketAccept[29] = {};
        WebSocketHandshake::generate(secWebSocketKey.data(), secWebSocketAccept);

        omitKeepAlive();
        writeStatus("101 Switching Protocols")
            ->writeHeader("Upgrade", "websocket")
            ->writeHeader("Connection", "Upgrade")
            ->writeHeader("Sec-WebSocket-Accept", secWebSocketAccept);

        /* Select first subprotocol if present */
        if (secWebSocketProtocol.length()) {
            writeHeader("Sec-WebSocket-Protocol", secWebSocketProtocol.substr(0, secWebSocketProtocol.find(',')));
        }

        /* Negotiate compression */
        bool perMessageDeflate = false;
        CompressOptions compressOptions = CompressOptions::DISABLED;
        if (secWebSocketExtensions.length() && webSocketContextData->compression != DISABLED) {

            /* Make sure to map SHARED_DECOMPRESSOR to windowBits = 0, not 1  */
            int wantedInflationWindow = 0;
            if ((webSocketContextData->compression & CompressOptions::_DECOMPRESSOR_MASK) != CompressOptions::SHARED_DECOMPRESSOR) {
                wantedInflationWindow = (webSocketContextData->compression & CompressOptions::_DECOMPRESSOR_MASK) >> 8;
            }

            /* Map from selected compressor (this automatically maps SHARED_COMPRESSOR to windowBits 0, not 1) */
            int wantedCompressionWindow = (webSocketContextData->compression & CompressOptions::_COMPRESSOR_MASK) >> 4;

            auto [negCompression, negCompressionWindow, negInflationWindow, negResponse] =
            negotiateCompression(true, wantedCompressionWindow, wantedInflationWindow,
                                        secWebSocketExtensions);

            if (negCompression) {
                perMessageDeflate = true;

                /* Map from negotiated windowBits to compressor and decompressor */
                if (negCompressionWindow == 0) {
                    compressOptions = CompressOptions::SHARED_COMPRESSOR;
                } else {
                    compressOptions = (CompressOptions) ((uint32_t) (negCompressionWindow << 4)
                                                        | (uint32_t) (negCompressionWindow - 7));

                    /* If we are dedicated and have the 3kb then correct any 4kb to 3kb,
                     * (they both share the windowBits = 9) */
                    if ((webSocketContextData->compression & CompressOptions::_COMPRESSOR_MASK) == DEDICATED_COMPRESSOR_3KB) {
                        compressOptions = DEDICATED_COMPRESSOR_3KB;
                    }
                }

                /* Here we modify the above compression with negotiated decompressor */
                if (negInflationWindow == 0) {
                    compressOptions = CompressOptions(compressOptions | CompressOptions::SHARED_DECOMPRESSOR);
                } else {
                    compressOptions = CompressOptions(compressOptions | (negInflationWindow << 8));
                }

                writeHeader("Sec-WebSocket-Extensions", negResponse);
            }
        }

        internalEnd({nullptr, 0}, 0, false, false);

        /* Grab the httpContext from res */
        HttpContext<SSL> *httpContext = (HttpContext<SSL> *) us_socket_context(SSL, (struct us_socket_t *) this);

        /* A socket corked again behind an overflow goes on as it was before that: uncorked */
        Super::sendCorkedAgain(us_socket_context(SSL, (us_socket_t *) this));

        /* What stopped the reading was of HTTP */
        Super::startReading(AsyncSocketData<SSL>::PAUSE | AsyncSocketData<SSL>::HELD_REQUESTS);

        /* Move any backpressure out of HttpResponse */
        BackPressure backpressure(std::move(((AsyncSocketData<SSL> *) getHttpResponseData())->buffer));

#ifdef UWS_REMOTE_ADDRESS_USERSPACE
        /* The remote address cached when the socket opened goes with it to the WebSocket */
        char remoteAddress[sizeof(AsyncSocketData<SSL>::remoteAddress)];
        int remoteAddressLength = ((AsyncSocketData<SSL> *) getHttpResponseData())->remoteAddressLength;
        memcpy(remoteAddress, ((AsyncSocketData<SSL> *) getHttpResponseData())->remoteAddress, sizeof(remoteAddress));
#endif

        /* Destroy HttpResponseData */
        getHttpResponseData()->~HttpResponseData();

        /* Before we adopt and potentially change socket, check if we are corked */
        bool wasCorked = Super::isCorked();

        /* Adopting a socket invalidates it, do not rely on it directly to carry any data */
        WebSocket<SSL, true, UserData> *webSocket = (WebSocket<SSL, true, UserData> *) us_socket_context_adopt_socket(SSL,
                    (us_socket_context_t *) webSocketContext, (us_socket_t *) this, sizeof(WebSocketData) + sizeof(UserData));

        /* For whatever reason we were corked, update cork to the new socket */
        if (wasCorked) {
            webSocket->AsyncSocket<SSL>::corkUnchecked();
        }

        /* Initialize websocket with any moved backpressure intact */
        webSocket->init(perMessageDeflate, compressOptions, std::move(backpressure));

#ifdef UWS_REMOTE_ADDRESS_USERSPACE
        AsyncSocketData<SSL> *webSocketData = (AsyncSocketData<SSL> *) us_socket_ext(SSL, (us_socket_t *) webSocket);
        memcpy(webSocketData->remoteAddress, remoteAddress, sizeof(remoteAddress));
        webSocketData->remoteAddressLength = remoteAddressLength;
#endif

        /* We should only mark this if inside the parser; if upgrading "async" we cannot set this */
        HttpContextData<SSL> *httpContextData = httpContext->getSocketContextData();
        if (httpContextData->parsedSocket == this) {
            /* We need to tell the Http parser that we changed socket */
            httpContextData->upgradedWebSocket = webSocket;
        } else if (httpContextData->calledSocket == this) {
            httpContextData->calledSocket = webSocket;
        }

        /* Arm maxLifetime timeout */
        us_socket_long_timeout(SSL, (us_socket_t *) webSocket, webSocketContextData->maxLifetime);

        /* Arm idleTimeout */
        us_socket_timeout(SSL, (us_socket_t *) webSocket, webSocketContextData->idleTimeoutComponents.first);

        /* Move construct the UserData right before calling open handler */
        new (webSocket->getUserData()) UserData(std::move(userData));

        /* Emit open event and start the timeout */
        if (webSocketContextData->openHandler) {
            webSocketContextData->openHandler(webSocket);
        }
    }

    /* Whether upgradeRaw() does anything: not when a part of the response is written already, the connection is closed or
     * App::raw was not called */
    bool canUpgradeRaw() {
        return !us_socket_is_closed(SSL, (us_socket_t *) this) && canUpgrade() && !(getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_STATUS_CALLED)
            && ((HttpContext<SSL> *) us_socket_context(SSL, (us_socket_t *) this))->getSocketContextData()->rawSocketContext;
    }

    /* Takes the connection out of HTTP: from here on it is a RawSocket with the behavior of App::raw and this user data,
     * and this response is gone. Its open handler is called with what the client sent behind the request: once the
     * request handler returned, or right away when that was earlier. Returns canUpgradeRaw() */
    bool upgradeRaw(void *userData) {
        if (!canUpgradeRaw()) {
            return false;
        }
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        HttpContextData<SSL> *httpContextData = ((HttpContext<SSL> *) us_socket_context(SSL, (us_socket_t *) this))->getSocketContextData();
        bool isParsed = httpContextData->parsedSocket == this;

        /* The responses before this one */
        Super::sendCorkedAgain(us_socket_context(SSL, (us_socket_t *) this));
        Super::uncork();

        AsyncSocketData<SSL> asyncSocketData(std::move((AsyncSocketData<SSL> &) *httpResponseData));
        std::unique_ptr<BackPressure> held = std::move(httpResponseData->held);
        httpResponseData->~HttpResponseData<SSL>();

        RawSocket<SSL> *rawSocket = httpContextData->rawSocketContext->adopt((us_socket_t *) this, std::move(asyncSocketData), userData);
        /* A pause was one of the request */
        rawSocket->AsyncSocket<SSL>::startReading(AsyncSocketData<SSL>::PAUSE | AsyncSocketData<SSL>::HELD_REQUESTS);
        if (httpContextData->calledSocket == this) {
            httpContextData->calledSocket = rawSocket;
        }
        if (isParsed) {
            httpContextData->upgradedWebSocket = rawSocket;
        } else {
            httpContextData->rawSocketContext->open(rawSocket, held ? std::string_view(held->data(), held->length()) : std::string_view());
        }
        return true;
    }

    /* Before this connection is closed: sends the complete answers that wait in the cork buffer, if it is the one that is
     * corked. One that has only begun is dropped */
    void sendAnswers() {
        if (!Super::isCorked()) {
            return;
        }
        LoopData *loopData = Super::getLoopData();
        /* Corked again behind a full buffer it is sent as far as it is */
        if (!hasResponded() && !loopData->corkedAgain) {
            /* Outside of a read there are no answers in front of it */
            unsigned int complete = getContextData()->parsedSocket == this ? loopData->responseOffset : 0;
            loopData->corkOffset = std::min(loopData->corkOffset, complete);
        }
        Super::uncork();
    }

    /* Immediately terminate this Http response. Those in front of it on its connection are sent */
    us_socket_t *close() {
        sendAnswers();
        return Super::close();
    }

    /* What the program keeps for the connection, for all of its requests: empty until it puts something in. It is destructed
     * when the connection closes, behind the filter and the abort handler, and when the connection is upgraded */
    std::unique_ptr<HttpConnectionData> &getConnectionData() {
        return getHttpResponseData()->connectionData;
    }

    /* Closes the connection, whether it has a request or not. What was written is sent as far as the kernel takes it */
    void closeConnection() {
        Super::uncork();
        Super::close();
    }

    /* The same in the handler of a request, without what it has written since it was called: the answers to the requests in
     * front of it go out alone. With onlyAlone that is dropped only when there are no such answers */
    void closeConnectionWithoutResponse(bool onlyAlone) {
        LoopData *loopData = Super::getLoopData();
        if (Super::isCorked() && loopData->corkOffset > loopData->responseOffset && !(onlyAlone && loopData->responseOffset)) {
            loopData->corkOffset = loopData->responseOffset;
        }
        Super::uncork();
        Super::close();
    }

    /* Closes the connection once all is sent, of the response under way as well: right away when there is nothing to send. No
     * more requests are handled */
    void endConnection() {
        closeConnectionAfterResponse();
        if (hasResponded() && !Super::isCorked() && !Super::getBufferedAmount()) {
            Super::shutdown();
            Super::close();
        }
    }

    /* See AsyncSocket. These are of the connection */
    using Super::getRemoteAddress;
    using Super::getRemoteAddressAsText;
    using Super::getRemotePort;
    using Super::getLocalAddressAsText;
    using Super::getLocalPort;
    using Super::getBytesRead;
    using Super::getBytesWritten;
    using Super::setNoDelay;
    using Super::setKeepAlive;
    using Super::getNativeHandle;

    /* Read no more of the request until resume() or the end of the response: the client is held back by TCP. The
     * response is sent as ever. What was read already still comes to onData: the rest of one read, and one read more
     * when called from onWritable. The client has the timeout of pauseTimeout() then, but for a response it does not
     * take. Called after the end of the response, it holds back the rest of the body */
    HttpResponse *pause() {
        Super::stopReading(AsyncSocketData<SSL>::PAUSE);
        if (!Super::isWaitingToWrite()) {
            expectWithin(pauseTimeout());
        }
        return this;
    }

    /* None (0) while the application works on the response. After it nothing else would tell that nobody resumes, or
     * that the client has left: long enough to work through one read (LIBUS_RECV_BUFFER_LENGTH) at 10 kB/s, which comes
     * out as 56 to 60 seconds, and no less than the client has */
    unsigned int pauseTimeout() {
        unsigned int idle = getTimeouts().idle;
        return hasResponded() && idle ? std::max(idle, 56u) : 0;
    }

    /* Read on. The client then has its timeout again to send a request, or more of a body that onData takes */
    HttpResponse *resume() {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        if (httpResponseData->isPaused()) {
            Super::startReading(AsyncSocketData<SSL>::PAUSE);
            if (hasResponded() || (httpResponseData->isStreamingBody() && httpResponseData->inStream)) {
                waitForClient();
            }
        }
        return this;
    }

    /* Note: Headers are not checked in regards to timeout.
     * We only check when you actively push data or end the request */

    /* Write 100 Continue, can be done any amount of times. An HTTP 1.0 client is not sent any 1xx (RFC 9110 15.2),
     * and nothing but the body follows a head that says its length */
    HttpResponse *writeContinue() {
        if (!(getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_ANCIENT | HttpResponseData<SSL>::HTTP_END_CALLED))) {
            Super::write("HTTP/1.1 100 Continue\r\n\r\n", 25);
        }
        return this;
    }

    /* Writes an interim response (1xx) ahead of the response, as writeContinue does 100 Continue: the
     * status, as "103 Early Hints", and header lines as writeHeaderLines takes them. Any number of them,
     * while nothing of the response itself is written: nothing is written after that */
    HttpResponse *writeInterim(std::string_view status, std::string_view lines = {}) {
        if (getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_STATUS_CALLED | HttpResponseData<SSL>::HTTP_ANCIENT)) {
            return this;
        }
        Super::write("HTTP/1.1 ", 9);
        if (status.length()) {
            Super::write(status.data(), (int) status.length());
        }
        Super::write("\r\n", 2);
        if (lines.length()) {
            Super::write(lines.data(), (int) lines.length());
        }
        Super::write("\r\n", 2);
        return this;
    }

    /* Write the HTTP status */
    HttpResponse *writeStatus(std::string_view status) {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        /* Do not allow writing more than one status */
        if (httpResponseData->state & HttpResponseData<SSL>::HTTP_STATUS_CALLED) {
            return this;
        }

        /* Update status */
        httpResponseData->state |= HttpResponseData<SSL>::HTTP_STATUS_CALLED;
        if (isBodilessStatus(status)) {
            httpResponseData->state |= HttpResponseData<SSL>::HTTP_WITHOUT_BODY | HttpResponseData<SSL>::HTTP_WITHOUT_LENGTH;
        }

        /* Common case: the whole line goes into the cork buffer in one piece */
        if (char *dst = Super::tryCorkReserve(9 + status.length() + 2)) {
            memcpy(dst, "HTTP/1.1 ", 9);
            /* An empty view may have no data, and memcpy must not be given a null pointer */
            if (status.length()) {
                memcpy(dst + 9, status.data(), status.length());
            }
            memcpy(dst + 9 + status.length(), "\r\n", 2);
            return this;
        }

        Super::write("HTTP/1.1 ", 9);
        Super::write(status.data(), (int) status.length());
        Super::write("\r\n", 2);
        return this;
    }

    /* Writes header lines as they are, "Name: value\r\n" each: several headers in one write */
    HttpResponse *writeHeaderLines(std::string_view lines) {
        writeStatus(HTTP_200_OK);

        /* Nothing of the head follows its end */
        if (getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_WRITE_CALLED | HttpResponseData<SSL>::HTTP_END_CALLED)) {
            return this;
        }

        /* An empty view may have no data, and memcpy must not be given a null pointer */
        if (lines.length()) {
            Super::write(lines.data(), (int) lines.length());
        }
        return this;
    }

    /* Write an HTTP header with string value */
    HttpResponse *writeHeader(std::string_view key, std::string_view value) {
        writeStatus(HTTP_200_OK);

        /* Nothing of the head follows its end, and what is not written says nothing of the framing */
        if (getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_WRITE_CALLED | HttpResponseData<SSL>::HTTP_END_CALLED)) {
            return this;
        }

        if ((key.length() == 14 || key.length() == 17) && !noteFraming(key)) [[unlikely]] {
            return this;
        }

        /* Common case: the whole line goes into the cork buffer in one piece */
        if (char *dst = Super::tryCorkReserve(key.length() + 2 + value.length() + 2)) {
            /* An empty view may have no data, and memcpy must not be given a null pointer */
            if (key.length()) {
                memcpy(dst, key.data(), key.length());
            }
            memcpy(dst + key.length(), ": ", 2);
            if (value.length()) {
                memcpy(dst + key.length() + 2, value.data(), value.length());
            }
            memcpy(dst + key.length() + 2 + value.length(), "\r\n", 2);
            return this;
        }

        Super::write(key.data(), (int) key.length());
        Super::write(": ", 2);
        Super::write(value.data(), (int) value.length());
        Super::write("\r\n", 2);
        return this;
    }

    /* Write an HTTP header with unsigned int value */
    HttpResponse *writeHeader(std::string_view key, uint64_t value) {
        char buf[20];
        int length = utils::u64toa(value, buf);
        return writeHeader(key, std::string_view(buf, (size_t) length));
    }

    /* Begin writing the response body. Useful for chunked encodings whose first chunk is not yet known */
    void beginWrite() {
        /* Write status if not already done */
        writeStatus(HTTP_200_OK);

        /* After a first tryEnd, or sendFile, the body has begun */
        if (getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_END_CALLED) {
            return;
        }

        if (getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_WITHOUT_BODY) {
            /* Nothing goes out before the end, which does not know the length then */
            getHttpResponseData()->state |= HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN;
            return;
        }

        /* Terminate headers now; later write()/end() emit complete chunks only */
        ensureChunkedBodyStarted();
    }

    /* End without a body (no content-length) or end with a spoofed content-length. */
    void endWithoutBody(std::optional<size_t> reportedContentLength = std::nullopt, bool closeConnection = false) {
        if (reportedContentLength.has_value()) {
            internalEnd({nullptr, 0}, reportedContentLength.value(), false, true, closeConnection);
        } else {
            internalEnd({nullptr, 0}, 0, false, false, closeConnection);
        }
    }

    /* End the response with an optional data chunk. Always starts a timeout. */
    void end(std::string_view data = {}, bool closeConnection = false) {
        if (getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_WITHOUT_BODY) [[unlikely]] {
            return endBodiless(data.length(), closeConnection);
        }
        internalEnd(data, data.length(), false, true, closeConnection);
    }

    /* writeStatus, writeHeaderLines and end in one piece, for the usual response: nothing of it is written yet, nothing is
     * special about its connection or framing, and all of it fits in the cork buffer. Else false, with nothing done */
    bool tryEndWhole(std::string_view status, std::string_view lines, std::string_view data) {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        if (httpResponseData->state != HttpResponseData<SSL>::HTTP_RESPONSE_PENDING || isBodilessStatus(status)) {
            return false;
        }

        std::string_view mark;
#ifndef UWS_HTTPRESPONSE_NO_WRITEMARK
        if (!Super::getLoopData()->noMark) {
            mark = "uWebSockets: 20\r\n";
        }
#endif
        std::string_view keepAlive = getContextData()->keepAliveLines;
        char buf[20];
        std::string_view length(buf, (size_t) utils::u64toa(data.length(), buf));

        char *dst = Super::tryCorkReserve(9 + status.length() + 2 + lines.length() + 37 + mark.length() + keepAlive.length() + 16 + length.length() + 4 + data.length());
        if (!dst) {
            return false;
        }
        auto append = [&dst](std::string_view part) {
            /* An empty view may have no data, and memcpy must not be given a null pointer */
            if (part.length()) {
                memcpy(dst, part.data(), part.length());
                dst += part.length();
            }
        };
        append("HTTP/1.1 ");
        append(status);
        append("\r\n");
        append(lines);
        append({Super::getLoopData()->dateLine, 37});
        append(mark);
        append(keepAlive);
        append("Content-Length: ");
        append(length);
        append("\r\n\r\n");
        append(data);

        httpResponseData->state |= HttpResponseData<SSL>::HTTP_STATUS_CALLED | HttpResponseData<SSL>::HTTP_END_CALLED;
        httpResponseData->offset = httpResponseData->contentLength = data.length();
        markDone();
        waitForClient();
        return true;
    }

    /* End the response with trailers behind its body, header lines as writeHeaderLines takes them. The body goes in chunks
     * for them; where it cannot (it has a Content-Length, the request is HTTP 1.0) and without a body they are left out */
    void endWithTrailers(std::string_view data, std::string_view trailers, bool closeConnection = false) {
        writeStatus(HTTP_200_OK);

        int &state = getHttpResponseData()->state;
        if (state & HttpResponseData<SSL>::HTTP_WITHOUT_BODY) {
            /* Chunks say no length */
            return endBodiless(0, closeConnection);
        }
        if (!isWithoutChunks() && !(state & HttpResponseData<SSL>::HTTP_END_CALLED)) {
            if (closeConnection && !(state & (HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE | HttpResponseData<SSL>::HTTP_WRITE_CALLED))) {
                writeHeader("Connection", "close");
            }
            beginWrite();
            write(data);
            Super::write("0\r\n", 3);
            Super::write(trailers.data(), (int) trailers.length());
            Super::write("\r\n", 2);

            /* All chunks are written: the end adds none */
            state = (state & ~HttpResponseData<SSL>::HTTP_CODING_WRITTEN) | HttpResponseData<SSL>::HTTP_LENGTH_WRITTEN;
            data = {};
        }
        internalEnd(data, data.length(), false, true, closeConnection);
    }

    /* End a body whose parts tryEnd() took, short of the length its head announced: the connection goes on with the next
     * request, as with Node.js, where end() leaves it to time out. The client takes what follows for the rest of the body */
    void endShort() {
        markDone();
        waitForClient();
    }

    /* Try and end the response. Returns [true, true] on success.
     * Starts a timeout in some cases. Returns [ok, hasResponded] */
    std::pair<bool, bool> tryEnd(std::string_view data, uintmax_t totalSize = 0, bool closeConnection = false) {
        if (getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_WITHOUT_BODY) [[unlikely]] {
            endBodiless(std::max<size_t>(totalSize, data.length()), closeConnection);
            return {true, true};
        }
        if (getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_CODING_WRITTEN) [[unlikely]] {
            /* In chunks, which are never written in part */
            bool ok = write(data);
            if ((getHttpResponseData()->offset += data.length()) >= totalSize) {
                end({}, closeConnection);
            }
            return {ok, hasResponded()};
        }
        bool ok = internalEnd(data, totalSize, true, true, closeConnection);
        return {ok, hasResponded()};
    }

    /* Whether sendFile can end this response: where the system has sendfile(2), and while neither a body nor a
     * Transfer-Encoding is written */
    bool canSendFile() {
#ifdef UWS_HAS_SENDFILE
        return !(getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_WRITE_CALLED | HttpResponseData<SSL>::HTTP_END_CALLED | HttpResponseData<SSL>::HTTP_CODING_WRITTEN));
#else
        return false;
#endif
    }

    /* End the response with length bytes of an open file, from offset on, which the kernel sends without them passing
     * through this process (with TLS they are read and encrypted here). Only if canSendFile says so. Takes the
     * descriptor over, and calls onEnd once, which may be before this returns: with true when the kernel has all of it,
     * or with false when the connection closed before, as it does when the file turns out to be shorter. Until then the
     * response is pending, and nothing else can be written. Reading the file blocks the event loop while it is not in
     * the page cache */
    void sendFile(int fd, uintmax_t offset, uintmax_t length, MoveOnlyFunction<void(bool)> &&onEnd) {
        auto file = std::make_unique<FileTransfer>(fd, offset, length, std::move(onEnd));

        cork([this, &file]() {
            /* Writes the head. A response without a body is complete with it */
            if (tryEnd({nullptr, 0}, file->left).second) {
                return;
            }
            getHttpResponseData()->file = std::move(file);

            /* Send the head now, in one packet with the beginning of the file */
            if (Super::isCorked()) {
                LoopData *loopData = Super::getLoopData();
                Super::uncorkWithoutSending();
                Super::write(loopData->corkBuffer, (int) loopData->corkOffset, false, 1);
                loopData->corkOffset = 0;
            }
            sendMoreOfFile();
        });

        if (file) {
            endFile(std::move(file), true);
        }
    }

    /* Write parts of the response in chunking fashion. Starts timeout if failed. */
    bool write(std::string_view data) {
        writeStatus(HTTP_200_OK);

        if (getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_WITHOUT_BODY) {
            beginWrite();
            return true;
        }

        /* Do not allow sending 0 chunks, they mark end of response */
        if (!data.length()) {
            /* If you called us, then according to you it was fine to call us so it's fine to still call us */
            return true;
        }

        /* After a first tryEnd the body has the length its head announced: a write is more of it */
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
        if (httpResponseData->state & HttpResponseData<SSL>::HTTP_END_CALLED) {
            /* But for a file, which is all of the body */
            if (httpResponseData->file) {
                return true;
            }
            data = data.substr(0, std::min<uintmax_t>(data.length(), httpResponseData->contentLength > httpResponseData->offset ? httpResponseData->contentLength - httpResponseData->offset : 0));
            httpResponseData->offset += data.length();
            bool wasCorked = Super::isCorked();
            bool failed = data.length() && Super::write(data.data(), (int) data.length()).second;
            if (!failed && wasCorked) {
                corkAgain();
            }
            return !failed;
        }

        ensureChunkedBodyStarted();

        bool ok = writeChunk(data);
        if (!ok) {
            waitForClient();
        }

        /* If we did not fail the write, accept more */
        return ok;
    }

    /* Get the current byte write offset for this Http response */
    uintmax_t getWriteOffset() {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        return httpResponseData->offset;
    }

    /* If you are messing around with sendfile you might want to override the offset. */
    void overrideWriteOffset(uintmax_t offset) {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        httpResponseData->offset = offset;
    }

    /* Leave the Date header out of this response. Call before anything of the head is written */
    HttpResponse *omitDate() {
        getHttpResponseData()->state |= HttpResponseData<SSL>::HTTP_WITHOUT_DATE;
        return this;
    }

    /* Leave HttpTimeouts::keepAlive out of this response, which has a Connection or Keep-Alive of its own. To be called
     * before the first of the body is written */
    HttpResponse *omitKeepAlive() {
        getHttpResponseData()->state |= HttpResponseData<SSL>::HTTP_WITHOUT_KEEP_ALIVE;
        return this;
    }

    /* HttpTimeouts::stall for this response alone, from what is written next on */
    HttpResponse *setStall(unsigned int seconds) {
        getHttpResponseData()->stall = seconds;
        getHttpResponseData()->state |= HttpResponseData<SSL>::HTTP_OWN_STALL;
        return this;
    }

    /* Whether the connection is closed once this response is sent: the request asked for it (an HTTP/1.0
     * request without Connection: keep-alive, or Connection: close), or end or closeConnectionAfterResponse was told to */
    bool closesConnection() {
        return getHttpResponseData()->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE;
    }

    /* Whether what ends this response may close the connection at once, unless it is told to: as closesConnection(), and
     * where that is known only as the head is written, to HTTP/1.0 (a response without a length or a body closes) and with
     * a Transfer-Encoding of the application (one that has no body closes) */
    bool mayClose() {
        return getHttpResponseData()->state & (HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE | HttpResponseData<SSL>::HTTP_ANCIENT | HttpResponseData<SSL>::HTTP_CODING_WRITTEN);
    }

    /* Closes the connection once this response is sent, whatever ends it, as end(data, true) does,
     * but writes nothing: Connection: close is to be written with the other headers. end(data, true)
     * does not write it again then */
    HttpResponse *closeConnectionAfterResponse() {
        getHttpResponseData()->state |= HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE;
        return this;
    }

    /* Checking if we have fully responded and are ready for another request */
    bool hasResponded() {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        return !(httpResponseData->state & HttpResponseData<SSL>::HTTP_RESPONSE_PENDING);
    }

    /* What a request handler may not return with: no response, and neither an abort handler nor a file being sent, so
     * that nothing would answer the request or hear that it is gone */
    bool isUnanswered() {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        return (httpResponseData->state & HttpResponseData<SSL>::HTTP_RESPONSE_PENDING) && !httpResponseData->onAborted && !httpResponseData->file;
    }

    /* Corks the response if possible. Leaves already corked socket be. */
    template <class F>
    HttpResponse *cork(F &&handler) {
        if (!Super::isCorked() && Super::canCork()) {
            LoopData *loopData = Super::getLoopData();
            /* Remember our socket context so we can detect a WebSocket upgrade in the
             * handler even when the poll realloc kept our address (see below). */
            struct us_socket_context_t *preCorkContext = us_socket_context(SSL, (struct us_socket_t *) this);
            Super::cork();
            try {
                handler();
            } catch (...) {
                /* Left corked, the socket would end the process at the end of this turn of the loop */
                if (loopData->corkedSocket) {
                    static_cast<Super *>(loopData->corkedSocket)->uncork();
                }
                throw;
            }

            /* The only way we could possibly have changed the corked socket during handler call, would be if 
             * the HTTP socket was upgraded to WebSocket and caused a realloc. Because of this we cannot use "this"
             * from here downwards. The corking is done with corkUnchecked() in upgrade. It steals cork. */
            auto *newCorkedSocket = loopData->corkedSocket;

            /* If nobody is corked, it means most probably that large amounts of data has
             * been written and the cork buffer has already been sent off and uncorked.
             * We are done here, if that is the case. */
            if (!newCorkedSocket) {
                return this;
            }

            /* The pointer check alone is not enough: us_socket_context_adopt_socket() can
             * realloc the poll in place, leaving the upgraded WebSocket at our old address
             * (this == newCorkedSocket). The socket context always changes on upgrade. */
            bool isUpgraded = this != newCorkedSocket ||
                us_socket_context(SSL, (struct us_socket_t *) newCorkedSocket) != preCorkContext;

            /* Timeout on uncork failure, since most writes will succeed while corked */
            bool failed = true;
            if (!isUpgraded && canBufferUntried(0)) [[unlikely]] {
                Super::uncorkWithoutSending();
            } else {
                failed = static_cast<Super *>(newCorkedSocket)->uncork().second;
            }

            /* If we are no longer an HTTP socket then early return the new "this".
             * We don't want to even overwrite timeout as it is set in upgrade already. */
            if (isUpgraded) {
                return static_cast<HttpResponse *>(newCorkedSocket);
            }

            if (failed) {
                /* For now we only have one single timeout so let's use it */
                /* This behavior should equal the behavior in HttpContext when uncorking fails */
                waitForClient();
            }

            /* If we have no backbuffer and we are connection close and we responded fully then close */
            HttpResponseData<SSL> *httpResponseData = getHttpResponseData();
            if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE) {
                if ((httpResponseData->state & HttpResponseData<SSL>::HTTP_RESPONSE_PENDING) == 0) {
                    if (((AsyncSocket<SSL> *) this)->getBufferedAmount() == 0) {
                        closeAfterResponse();
                    }
                }
            }
        } else {
            /* We are already corked, or can't cork so let's just call the handler */
            handler();
        }

        return this;
    }

    /* Attach handler for writable HTTP response */
    HttpResponse *onWritable(MoveOnlyFunction<bool(uintmax_t)> &&handler) {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        httpResponseData->onWritable = std::move(handler);
        return this;
    }

    /* Attach handler for aborted HTTP request */
    HttpResponse *onAborted(MoveOnlyFunction<void()> &&handler) {
        HttpResponseData<SSL> *httpResponseData = getHttpResponseData();

        httpResponseData->onAborted = std::move(handler);
        return this;
    }

    /* Attach a read handler for data sent. Will be called with FIN set true if last segment. */
    void onData(MoveOnlyFunction<void(std::string_view, bool)> &&handler) {
        if (handler) {
            onDataV2([handler = std::move(handler)](std::string_view chunk, uint64_t maxRemainingBodyLength) mutable {
                handler(chunk, maxRemainingBodyLength == 0);
            });
        } else {
            onDataV2(nullptr);
        }
    }

    /* In a read handler, when it is called with the last segment: the trailer fields that came behind a chunked body, names and
     * values as they came. Null when there are none */
    const TrailerFields *getTrailers() {
        return getHttpResponseData()->getTrailers();
    }

    /* Attach a read handler for data sent. Will be called with maxRemainingBodyLength. maxRemainingBodyLength == 0 is the same as isLast. */
    void onDataV2(MoveOnlyFunction<void(std::string_view, uint64_t)> &&handler) {
        HttpResponseData<SSL> *data = getHttpResponseData();
        data->inStream = std::move(handler);
        data->gathersChunks = false;

        /* Always reset this counter here */
        data->received_bytes_per_timeout = 0;
    }

    /* For the read handler just attached, which need not know where the chunks of a body begin and end: small ones that came
     * in together are given to it as one */
    void gatherChunks() {
        getHttpResponseData()->gathersChunks = true;
    }
};

}

#endif // UWS_HTTPRESPONSE_H
