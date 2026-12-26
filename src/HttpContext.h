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

#ifndef UWS_HTTPCONTEXT_H
#define UWS_HTTPCONTEXT_H

/* This class defines the main behavior of HTTP and emits various events */

#include "Loop.h"
#include "HttpContextData.h"
#include "HttpResponseData.h"
#include "AsyncSocket.h"
#include "WebSocketData.h"
#include "RawSocket.h"

#include <cstdint>
#include <cstring>
#include <string_view>
#include <iostream>
#include "MoveOnlyFunction.h"

namespace uWS {
template<bool> struct HttpResponse;

template <bool SSL>
struct HttpContext {
    template<bool> friend struct TemplatedApp;
    template<bool> friend struct HttpResponse;
private:
    HttpContext() = delete;

    /* Minimum allowed receive throughput per second (clients uploading less than 16kB/sec get dropped) */
    static const int HTTP_RECEIVE_THROUGHPUT_BYTES = 16 * 1024;

    /* Requests behind one that is not done are held. From MAX_FALLBACK_SIZE bytes of them on the socket is not read,
     * and what was read by then adds a read or two. Past this many bytes the connection is closed */
    static const unsigned int HTTP_MAX_HELD_BYTES = 16 * LIBUS_RECV_BUFFER_LENGTH;

    us_loop_t *getLoop() {
        return us_socket_context_loop(SSL, getSocketContext());
    }

    us_socket_context_t *getSocketContext() {
        return (us_socket_context_t *) this;
    }

    static us_socket_context_t *getSocketContext(us_socket_t *s) {
        return (us_socket_context_t *) us_socket_context(SSL, s);
    }

    HttpContextData<SSL> *getSocketContextData() {
        return (HttpContextData<SSL> *) us_socket_context_ext(SSL, getSocketContext());
    }

    static HttpContextData<SSL> *getSocketContextDataS(us_socket_t *s) {
        return (HttpContextData<SSL> *) us_socket_context_ext(SSL, getSocketContext(s));
    }

    /* Case-insensitive compare with "100-continue", as two words */
    static bool isExpectContinue(std::string_view expect) {
        if (expect.length() != 12) {
            return false;
        }

        uint32_t head, expectedHead;
        uint64_t tail, expectedTail;
        std::memcpy(&head, expect.data(), 4);
        std::memcpy(&expectedHead, "100-", 4);
        std::memcpy(&tail, expect.data() + 4, 8);
        std::memcpy(&expectedTail, "continue", 8);

        return (head == expectedHead) & ((tail | 0x2020202020202020ULL) == expectedTail);
    }

    /* The socket is corked for all the requests of a read, until a response does not fit the cork buffer and sends it
     * off. Each request behind that one is corked for its own handler, else every write of it would be a send of its
     * own. What closes the connection meanwhile sends the buffer first, see corkedAgain. Rare, so out of line */
    template <typename ROUTER>
    UWS_HTTP_NOINLINE static bool routeCorkedAgain(us_socket_t *s, ROUTER *router, HttpRequest *httpRequest) {
        LoopData *loopData = ((AsyncSocket<SSL> *) s)->getLoopData();
        bool routed = false;
        auto route = [&]() {
            routed = router->route(httpRequest->getCaseSensitiveMethod(), httpRequest->getUrl());
        };
        loopData->corkedAgain = s;
        /* A reference, which cork() keeps without an allocation */
        ((HttpResponse<SSL> *) s)->cork(std::ref(route));
        loopData->corkedAgain = nullptr;
        return routed;
    }

    /* Calls a handler of the socket that is not one of a request. Returns the socket, which an upgrade in there replaces:
     * it is of another context then */
    static us_socket_t *callHandler(us_socket_t *s, auto &&handler) {
        HttpContextData<SSL> *httpContextData = getSocketContextDataS(s);
        void *outer = std::exchange(httpContextData->calledSocket, s);
        handler();
        return (us_socket_t *) std::exchange(httpContextData->calledSocket, outer);
    }

    /* Stop reading the socket while it holds more than the head of a request: TCP then holds the client back */
    static void throttleHeld(us_socket_t *s) {
        HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) us_socket_ext(SSL, s);
        if (httpResponseData->held && httpResponseData->held->length() >= MAX_FALLBACK_SIZE) {
            ((AsyncSocket<SSL> *) s)->stopReading(AsyncSocketData<SSL>::HELD_REQUESTS);
        }
    }

    /* Keep what came in behind a request that is not done. Nothing is handled behind one that asked for the
     * connection to be closed (RFC 9112 9.6) */
    static us_socket_t *hold(us_socket_t *s, const char *data, size_t length) {
        HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) us_socket_ext(SSL, s);
        if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE) {
            return s;
        }
        if (!httpResponseData->held) {
            httpResponseData->held = std::make_unique<BackPressure>();
        } else if (httpResponseData->held->length() + length > HTTP_MAX_HELD_BYTES) {
            return us_socket_close(SSL, s, 0, nullptr);
        }
        httpResponseData->held->append(data, length);
        throttleHeld(s);
        return s;
    }

    /* Init the HttpContext by registering libusockets event handlers */
    HttpContext<SSL> *init() {
        /* Handle socket connections */
        us_socket_context_on_open(SSL, getSocketContext(), [](us_socket_t *s, int /*is_client*/, char *ip, int ip_length) {
            /* Init socket ext */
            HttpResponseData<SSL> *httpResponseData = new (us_socket_ext(SSL, s)) HttpResponseData<SSL>;

            /* Any connected socket should timeout until it has a request */
            if (getSocketContextDataS(s)->timeouts.head) {
                httpResponseData->startedAt = HttpResponse<SSL>::now();
            }
            ((HttpResponse<SSL> *) s)->waitForClient();

#ifdef UWS_REMOTE_ADDRESS_USERSPACE
            /* Copy remote address into per-socket cache for later retrieval */
            AsyncSocketData<SSL> *asyncSocketData = (AsyncSocketData<SSL> *) us_socket_ext(SSL, s);
            if (ip_length > 0 && ip_length <= 16) {
                memcpy(asyncSocketData->remoteAddress, ip, (size_t) ip_length);
                asyncSocketData->remoteAddressLength = ip_length;
            } else {
                asyncSocketData->remoteAddressLength = 0;
            }
#else
            (void) ip;
            (void) ip_length;
#endif

            /* Call filter */
            HttpContextData<SSL> *httpContextData = getSocketContextDataS(s);
            us_socket_context_t *socketContext = getSocketContext(s);
            for (auto &f : httpContextData->filterHandlers) {
                s = callHandler(s, [&]() {
                    f((HttpResponse<SSL> *) s, 1);
                });
                if (getSocketContext(s) != socketContext) {
                    break;
                }
            }

            return s;
        });

        /* Handle socket disconnections */
        us_socket_context_on_close(SSL, getSocketContext(), [](us_socket_t *s, int /*code*/, void */*reason*/) {
            /* Get socket ext */
            HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) us_socket_ext(SSL, s);

            /* Call filter */
            HttpContextData<SSL> *httpContextData = getSocketContextDataS(s);
            for (auto &f : httpContextData->filterHandlers) {
                f((HttpResponse<SSL> *) s, -1);
            }

            /* Signal broken HTTP request only if we have a pending request */
            if (httpResponseData->onAborted) {
                httpResponseData->onAborted();
            }

            std::unique_ptr<FileTransfer> file = std::move(httpResponseData->file);

            /* Destruct socket ext */
            httpResponseData->~HttpResponseData<SSL>();

            if (file) {
                HttpResponse<SSL>::endFile(std::move(file), false);
            }

            return s;
        });

        /* Answers a request that cannot be served, and closes the connection */
        static constexpr auto refuse = [](us_socket_t *s, unsigned int err) {
            /* For errors, we only deliver them "at most once". We don't care if they get halfways delivered or not.
             * They go behind the corked responses to the requests in front, and not into one that has begun. */
            int begun = HttpResponseData<SSL>::HTTP_RESPONSE_PENDING | HttpResponseData<SSL>::HTTP_STATUS_CALLED;
            if ((((HttpResponseData<SSL> *) us_socket_ext(SSL, s))->state & begun) != begun) {
                std::string response(httpErrorResponses[err]);
                if (err == HTTP_ERROR_400_NO_HOST || err == HTTP_ERROR_400_NO_HOST_HEAD) {
                    response.append(((AsyncSocket<SSL> *) s)->getLoopData()->dateLine, 37);
                    response += err == HTTP_ERROR_400_NO_HOST ? "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n" : "\r\n";
                }
                ((AsyncSocket<SSL> *) s)->write(response.data(), (int) response.length());
            }
            ((AsyncSocket<SSL> *) s)->uncork();
            us_socket_shutdown(SSL, s);
            us_socket_close(SSL, s, 0, nullptr);
        };

        /* Parse what came in and handle the requests in it. Returns the socket, which an upgrade replaces, and how much
         * at the end of data was not parsed because it waits for the request in front of it */
        static constexpr auto handleData = [](us_socket_t *s, char *data, int length) -> std::pair<us_socket_t *, unsigned int> {

            // total overhead is about 210k down to 180k
            // ~210k req/sec is the original perf with write in data
            // ~200k req/sec is with cork and formatting
            // ~190k req/sec is with http parsing
            // ~180k - 190k req/sec is with varying routing

            HttpContextData<SSL> *httpContextData = getSocketContextDataS(s);

            HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) us_socket_ext(SSL, s);

            /* Cork this socket */
            ((AsyncSocket<SSL> *) s)->cork();

            /* Mark that we are inside the parser now */
            httpContextData->parsedSocket = s;

            // clients need to know the cursor after http parse, not servers!
            // how far did we read then? we need to know to continue with websocket parsing data? or?

            void *proxyParser = nullptr;
#ifdef UWS_WITH_PROXY
            proxyParser = &httpResponseData->proxyParser;
#endif

            /* The return value is entirely up to us to interpret. The HttpParser only care for whether the returned value is DIFFERENT or not from passed user */
            auto [err, returnedSocket] = httpResponseData->consumePostPadded(data, (unsigned int) length, s, proxyParser, [httpContextData](void *s, HttpRequest *httpRequest) -> void * {
                /* For every request we reset the timeout and hang until user makes action */
                /* Warning: if we are in shutdown state, resetting the timer is a security issue! */
                ((HttpResponse<SSL> *) s)->expectWithin(0);

                /* Reset httpResponse */
                HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) us_socket_ext(SSL, (us_socket_t *) s);
                httpResponseData->offset = 0;

                /* Mark pending request and emit it */
                httpResponseData->state = HttpResponseData<SSL>::HTTP_RESPONSE_PENDING;
                LoopData *loopData = ((AsyncSocket<SSL> *) s)->getLoopData();
                loopData->responseOffset = loopData->corkOffset;

                if (httpRequest->getCaseSensitiveMethod() == "HEAD") {
                    httpResponseData->state |= HttpResponseData<SSL>::HTTP_WITHOUT_BODY;
                }

                /* Mark this response as connectionClose if connection: close, or if ancient without connection: keep-alive.
                 * Whoever forwarded an ancient message with a transfer-encoding may not have known of it, so that what
                 * follows may not be a request of the client: the connection is closed after it (RFC 9112 6.1) */
                if (httpRequest->isAncient()) {
                    httpResponseData->state |= HttpResponseData<SSL>::HTTP_ANCIENT;
                    if (!httpRequest->hasConnectionOption("keep-alive") || httpRequest->getHeader("transfer-encoding").data()) {
                        httpResponseData->state |= HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE;
                    }
                } else if (httpRequest->isLast()) {
                    httpResponseData->state |= HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE;
                }

                /* Select the router based on SNI (only possible for SSL) */
                auto *selectedRouter = &httpContextData->router;
                if constexpr (SSL) {
                    void *domainRouter = us_socket_server_name_userdata(SSL, (struct us_socket_t *) s);
                    if (domainRouter) {
                        selectedRouter = (decltype(selectedRouter)) domainRouter;
                    }
                }

                /* Route the method and URL */
                selectedRouter->getUserData() = {(HttpResponse<SSL> *) s, httpRequest};
                bool routed;
                if (((AsyncSocket<SSL> *) s)->canCork()) [[unlikely]] {
                    routed = routeCorkedAgain((us_socket_t *) s, selectedRouter, httpRequest);
                } else {
                    routed = selectedRouter->route(httpRequest->getCaseSensitiveMethod(), httpRequest->getUrl());
                }
                if (!routed) {
                    if (httpRequest->isTunnel()) {
                        refuse((us_socket_t *) s, HTTP_ERROR_400_BAD_REQUEST);
                        return nullptr;
                    }
                    /* We have to force close this socket as we have no handler for it */
                    ((HttpResponse<SSL> *) s)->close();
                    return nullptr;
                }

                /* First of all we need to check if this socket was deleted due to upgrade */
                if (httpContextData->upgradedWebSocket) {
                    /* We differ between closed and upgraded below */
                    return nullptr;
                }

                /* Was the socket closed? */
                if (us_socket_is_closed(SSL, (struct us_socket_t *) s)) {
                    return nullptr;
                }

                /* We absolutely have to terminate parsing if shutdown */
                if (us_socket_is_shut_down(SSL, (us_socket_t *) s)) {
                    return nullptr;
                }

                /* Returning from a request handler without responding or attaching an onAborted handler is ill-use */
                if (((HttpResponse<SSL> *) s)->isUnanswered()) {
                    /* Throw exception here? */
                    std::cerr << "Error: Returning from a request handler without responding or attaching an abort handler is forbidden!"
                              << std::endl
                              << "\tMethod: \"" << httpRequest->getCaseSensitiveMethod() << "\"" << std::endl
                              << "\tURL: \"" << httpRequest->getUrl() << "\"" << std::endl;
                    std::terminate();
                }

                /* If we have not responded and we have a data handler, we need to timeout to enfore client sending the data,
                 * unless it is the application that holds the data back */
                if (!((HttpResponse<SSL> *) s)->hasResponded() && httpResponseData->inStream && !httpResponseData->isPaused()) {
                    ((HttpResponse<SSL> *) s)->waitForClient();
                }

                /* Continue parsing */
                return s;

            }, [httpContextData, httpResponseData](void *user, std::string_view data, uint64_t maxRemainingBodyLength) -> void * {
                /* The request is all there, and has no limit any more */
                if (maxRemainingBodyLength == 0 && httpResponseData->startedAt) [[unlikely]] {
                    httpResponseData->startedAt = 0;
                    ((HttpResponse<SSL> *) user)->waitAfterRequest();
                }

                /* We always get an empty chunk even if there is no data */
                if (httpResponseData->inStream) {

                    /* Todo: can this handle timeout for non-post as well? */
                    if (maxRemainingBodyLength == 0) {
                        /* If we just got the last chunk (or empty chunk), disable timeout */
                        ((HttpResponse<SSL> *) user)->waitAfterRequest();
                    } else if (unsigned int stall = httpContextData->timeouts.stall; stall && !httpResponseData->isPaused()) {
                        /* We still have some more data coming in later, so reset timeout */
                        /* Only reset timeout if we got enough bytes (16kb/sec) since last time we reset here */
                        httpResponseData->received_bytes_per_timeout += (unsigned int) data.length();
                        if (httpResponseData->received_bytes_per_timeout >= (uint64_t) HTTP_RECEIVE_THROUGHPUT_BYTES * (stall + LIBUS_TIMEOUT_GRANULARITY)) {
                            ((HttpResponse<SSL> *) user)->expectWithin(stall);
                            httpResponseData->received_bytes_per_timeout = 0;
                        }
                    }

                    /* We might respond in the handler, so do not change timeout after this */
                    httpResponseData->inStream(data, maxRemainingBodyLength);

                    /* Was the socket deleted due to upgrade? */
                    if (httpContextData->upgradedWebSocket) {
                        return nullptr;
                    }

                    /* Was the socket closed? */
                    if (us_socket_is_closed(SSL, (struct us_socket_t *) user)) {
                        return nullptr;
                    }

                    /* We absolutely have to terminate parsing if shutdown */
                    if (us_socket_is_shut_down(SSL, (us_socket_t *) user)) {
                        return nullptr;
                    }

                    /* If we were given the last data chunk, reset data handler to ensure following
                     * requests on the same socket won't trigger any previously registered behavior */
                    if (maxRemainingBodyLength == 0) {
                        httpResponseData->inStream = nullptr;

                        /* Nor is there anybody to resume after the response: the next request is read */
                        if (((HttpResponse<SSL> *) user)->hasResponded()) {
                            ((HttpResponse<SSL> *) user)->resume();
                        }
                    }
                }

                /* That was the end of the request. Requests are handled one at a time: the next one waits for this one */
                if (maxRemainingBodyLength == 0 && !httpResponseData->isReadyForRequest()) {
                    return PAUSEPTR;
                }
                return user;
            });

            /* Mark that we are no longer parsing Http */
            httpContextData->parsedSocket = nullptr;

            /* If we got fullptr that means the parser wants us to close the socket from error (same as calling the errorHandler) */
            if (returnedSocket == FULLPTR) {
                refuse(s, err);
                /* This just makes the following code act as if the socket was closed from error inside the parser. */
                returnedSocket = nullptr;
            }

            unsigned int left = 0;
            if (returnedSocket == PAUSEPTR) {
                left = err;
                returnedSocket = s;
            }

            /* We need to uncork in all cases, except for nullptr (closed socket, or upgraded socket) */
            if (returnedSocket != nullptr) {
                /* Timeout on uncork failure */
                auto [written, failed] = ((AsyncSocket<SSL> *) returnedSocket)->uncork();
                if (failed) {
                    /* All Http sockets timeout by this, and this behavior match the one in HttpResponse::cork */
                    ((HttpResponse<SSL> *) s)->waitForClient();
                }

                if (httpResponseData->isStreamingBody() || httpResponseData->hasPartialHead()) {
                    ((HttpResponse<SSL> *) s)->waitForRequest();
                }

                /* We need to check if we should close this socket here now */
                if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE) {
                    left = 0;
                    if ((httpResponseData->state & HttpResponseData<SSL>::HTTP_RESPONSE_PENDING) == 0) {
                        if (((AsyncSocket<SSL> *) s)->getBufferedAmount() == 0) {
                            ((HttpResponse<SSL> *) s)->closeAfterResponse();
                        }
                    }
                }

                return {(us_socket_t *) returnedSocket, left};
            }

            /* If we upgraded, check here (differ between nullptr close and nullptr upgrade) */
            if (httpContextData->upgradedWebSocket) {
                /* A raw socket is opened with what is behind its request */
                if (httpContextData->rawSocketContext && us_socket_context(SSL, (us_socket_t *) httpContextData->upgradedWebSocket) == httpContextData->rawSocketContext->getSocketContext()) {
                    auto *rawSocket = (RawSocket<SSL> *) httpContextData->upgradedWebSocket;
                    httpContextData->upgradedWebSocket = nullptr;
                    return {httpContextData->rawSocketContext->open(rawSocket, {data + length - err, err}), 0};
                }

                /* This path is only for upgraded websockets */
                AsyncSocket<SSL> *asyncSocket = (AsyncSocket<SSL> *) httpContextData->upgradedWebSocket;

                /* Uncork here as well (note: what if we failed to uncork and we then pub/sub before we even upgraded?) */
                auto [written, failed] = asyncSocket->uncork();

                /* If we succeeded in uncorking, check if we have sent WebSocket FIN */
                if (!failed) {
                    WebSocketData *webSocketData = (WebSocketData *) asyncSocket->getAsyncSocketData();
                    if (webSocketData->isShuttingDown) {
                        /* In that case, also send TCP FIN (this is similar to what we have in ws drain handler) */
                        asyncSocket->shutdown();
                    }
                }

                /* Reset upgradedWebSocket before we return */
                httpContextData->upgradedWebSocket = nullptr;

                /* Return the new upgraded websocket */
                return {(us_socket_t *) asyncSocket, 0};
            }

            /* It is okay to uncork a closed socket and we need to */
            ((AsyncSocket<SSL> *) s)->uncork();

            /* We cannot return nullptr to the underlying stack in any case */
            return {s, 0};
        };

        /* Go on with the requests that were held behind one that now is done */
        static constexpr auto handleHeld = [](us_socket_t *s) -> us_socket_t * {
            HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) us_socket_ext(SSL, s);
            if (us_socket_is_closed(SSL, s) || !httpResponseData->held || !httpResponseData->isReadyForRequest()) {
                return s;
            }

            /* A handler may close the socket, which frees what it has, while its request still points in here */
            std::unique_ptr<BackPressure> held = std::move(httpResponseData->held);
            unsigned int length = (unsigned int) held->length();
            held->resize(length + MINIMUM_HTTP_POST_PADDING);
            /* Nothing is left to write. Read the socket again, which throttleHeld stopped: if what is left of this is
             * held again, it stops again */
            httpResponseData->readingStoppedBy &= ~AsyncSocketData<SSL>::HELD_REQUESTS;
            ((AsyncSocket<SSL> *) s)->changePoll(AsyncSocket<SSL>::POLL_READABLE);
            auto [returnedSocket, left] = handleData(s, (char *) held->data(), (int) length);
            if (left) {
                held->resize(length);
                held->erase(length - left);
                httpResponseData->held = std::move(held);
                throttleHeld(s);
            }
            return returnedSocket;
        };

        /* Handle HTTP data streams */
        us_socket_context_on_data(SSL, getSocketContext(), [](us_socket_t *s, char *data, int length) {

            HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) us_socket_ext(SSL, s);

            /* Do not accept any data while in shutdown state, and not without end, see closeAfterResponse() */
            if (us_socket_is_shut_down(SSL, (us_socket_t *) s)) {
                httpResponseData->received_bytes_per_timeout += (unsigned int) length;
                return httpResponseData->received_bytes_per_timeout < HTTP_MAX_HELD_BYTES ? s : us_socket_close(SSL, s, 0, nullptr);
            }

            httpResponseData->bytesRead += (unsigned int) length;

            /* Does this belong to requests that have to wait? */
            if (!httpResponseData->isStreamingBody() && (httpResponseData->held || !httpResponseData->isReadyForRequest())) {
                s = hold(s, data, (size_t) length);
            } else {
                /* The time of the first request counts from its first byte */
                if (!httpResponseData->state && !httpResponseData->hasPartialHead()) {
                    httpResponseData->startedAt = 0;
                }
                auto [returnedSocket, left] = handleData(s, data, length);
                s = left ? hold(returnedSocket, data + length - left, left) : returnedSocket;
            }

            return s;
        });

        /* Handle HTTP write out (note: SSL_read may trigger this spuriously, the app need to handle spurious calls) */
        us_socket_context_on_writable(SSL, getSocketContext(), [](us_socket_t *s) {

            AsyncSocket<SSL> *asyncSocket = (AsyncSocket<SSL> *) s;
            HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) asyncSocket->getAsyncSocketData();

            if (httpResponseData->file) {
                ((HttpResponse<SSL> *) s)->sendMoreOfFile();
                return handleHeld(s);
            }

            /* Drain any socket buffer, this might empty our backpressure and thus finish the request */
            bool drained = !asyncSocket->write(nullptr, 0, true, 0).second;

            /* Ask the developer to write data and return success (true) or failure (false), OR skip sending anything and return success (true). */
            if (drained && httpResponseData->onWritable) {
                /* We are now writable, so hang timeout again, the user does not have to do anything so we should hang until end or tryEnd rearms timeout */
                ((HttpResponse<SSL> *) s)->expectWithin(0);

                /* The developer returns whether or not write was successful, but nothing depends on it: after one that
                 * was not we are called again, and one that ended the response lets the next request go on */
                us_socket_context_t *socketContext = getSocketContext(s);
                s = callHandler(s, [&]() {
                    httpResponseData->callOnWritable(httpResponseData->offset);
                });
                if (getSocketContext(s) != socketContext) {
                    return s;
                }

                /* We don't want to fall through since we don't want to mess with timeout. */
                return handleHeld(s);
            }

            /* Expect another writable event, or another request within the timeout, unless it is the application that
             * goes on */
            if (drained && httpResponseData->isPaused()) {
                ((HttpResponse<SSL> *) s)->expectWithin(((HttpResponse<SSL> *) s)->pauseTimeout());
            } else {
                ((HttpResponse<SSL> *) s)->waitForClient();
            }

            /* Should we close this connection after a response - and is this response really done? */
            if (httpResponseData->state & HttpResponseData<SSL>::HTTP_CONNECTION_CLOSE) {
                if ((httpResponseData->state & HttpResponseData<SSL>::HTTP_RESPONSE_PENDING) == 0) {
                    if (asyncSocket->getBufferedAmount() == 0) {
                        ((HttpResponse<SSL> *) s)->closeAfterResponse();
                    }
                }
            }

            return handleHeld(s);
        });

        /* Handle FIN, HTTP does not support half-closed sockets, so simply close. A client that ended in the middle of a
         * request may still read why it gets no answer */
        us_socket_context_on_end(SSL, getSocketContext(), [](us_socket_t *s) {

            if (((HttpResponseData<SSL> *) us_socket_ext(SSL, s))->isInsideRequest()) {
                refuse(s, HTTP_ERROR_400_BAD_REQUEST);
                return s;
            }
            return ((AsyncSocket<SSL> *) s)->close();

        });

        /* Handle socket timeouts, simply close them so to not confuse client with FIN */
        us_socket_context_on_timeout(SSL, getSocketContext(), [](us_socket_t *s) {

            AsyncSocket<SSL> *asyncSocket = (AsyncSocket<SSL> *) s;
            HttpResponseData<SSL> *httpResponseData = (HttpResponseData<SSL> *) asyncSocket->getAsyncSocketData();
            int64_t time = httpResponseData->startedAt || httpResponseData->expectedBy ? HttpResponse<SSL>::now() : 0;
            if (time && time >= ((HttpResponse<SSL> *) s)->getRequestLimit()) {
                refuse(s, HTTP_ERROR_408_REQUEST_TIMEOUT);
                return s;
            }

#ifdef UWS_HAS_SENDFILE
            /* While a file is sent this is every tick, until the client has taken nothing for as long as it may */
            unsigned int stall = getSocketContextDataS(s)->timeouts.stall;
            if (httpResponseData->file && stall) {
                if ((unsigned int) httpResponseData->file->countStalledTicks((int) (intptr_t) us_socket_get_native_handle(0, s)) * LIBUS_TIMEOUT_GRANULARITY < stall + LIBUS_TIMEOUT_GRANULARITY) {
                    asyncSocket->timeout(LIBUS_TIMEOUT_GRANULARITY);
                    return s;
                }
                return asyncSocket->close();
            }
#endif

            /* The tick came early, or for the limit of the request alone */
            if (time && (!httpResponseData->expectedBy || time < httpResponseData->expectedBy)) {
                ((HttpResponse<SSL> *) s)->setTick(time);
                return s;
            }

            if (((HttpResponse<SSL> *) s)->isTaking()) {
                ((HttpResponse<SSL> *) s)->waitForClient();
                return s;
            }

            /* Force close rather than gracefully shutdown and risk confusing the client with a complete download */
            return asyncSocket->close();

        });

        return this;
    }

public:
    /* Construct a new HttpContext using specified loop */
    static HttpContext *create(Loop *loop, us_socket_context_options_t options = {}) {
        HttpContext *httpContext;

        httpContext = (HttpContext *) us_create_socket_context(SSL, (us_loop_t *) loop, sizeof(HttpContextData<SSL>), options);

        if (!httpContext) {
            return nullptr;
        }

        /* Init socket context data */
        new ((HttpContextData<SSL> *) us_socket_context_ext(SSL, (us_socket_context_t *) httpContext)) HttpContextData<SSL>();
        return httpContext->init();
    }

    /* Destruct the HttpContext, it does not follow RAII */
    void free() {
        /* Destruct socket context data */
        HttpContextData<SSL> *httpContextData = getSocketContextData();
        if (httpContextData->rawSocketContext) {
            httpContextData->rawSocketContext->free();
        }
        httpContextData->~HttpContextData<SSL>();

        /* Free the socket context in whole */
        us_socket_context_free(SSL, getSocketContext());
    }

    void filter(MoveOnlyFunction<void(HttpResponse<SSL> *, int)> &&filterHandler) {
        getSocketContextData()->filterHandlers.emplace_back(std::move(filterHandler));
    }

    /* Register an HTTP route handler acording to URL pattern */
    void onHttp(std::string method, std::string pattern, MoveOnlyFunction<void(HttpResponse<SSL> *, HttpRequest *)> &&handler, bool upgrade = false) {
        HttpContextData<SSL> *httpContextData = getSocketContextData();

        /* Todo: This is ugly, fix */
        std::vector<std::string> methods;
        if (method == "*") {
            methods = {"*"};
        } else {
            methods = {method};
        }

        uint32_t priority = method == httpContextData->currentRouter->EARLY_METHOD_TOKEN ? httpContextData->currentRouter->EARLY_PRIORITY : method == "*" ? httpContextData->currentRouter->LOW_PRIORITY : (upgrade ? httpContextData->currentRouter->HIGH_PRIORITY : httpContextData->currentRouter->MEDIUM_PRIORITY);

        /* If we are passed nullptr then remove this */
        if (!handler) {
            httpContextData->currentRouter->remove(methods[0], pattern, priority);
            return;
        }

        /* Record this route's parameter offsets: as for the router, only a segment that begins with : is a parameter */
        std::map<std::string, unsigned short, std::less<>> parameterOffsets;
        unsigned short offset = 0;
        for (unsigned int i = 1; i < pattern.length(); i++) {
            if (pattern[i] == ':' && pattern[i - 1] == '/') {
                i++;
                unsigned int start = i;
                while (i < pattern.length() && pattern[i] != '/') {
                    i++;
                }
                parameterOffsets[std::string(pattern.data() + start, i - start)] = offset;
                //std::cout << "<" << std::string(pattern.data() + start, i - start) << "> is offset " << offset;
                offset++;
            }
        }

        httpContextData->currentRouter->add(methods, pattern, [handler = std::move(handler), parameterOffsets = std::move(parameterOffsets), isAny = method == "*"](auto *r) mutable {
            auto user = r->getUserData();
            /* A tunnel goes to connect() only: what any() answers would say that it is open */
            if (isAny && user.httpRequest->isTunnel()) {
                return false;
            }
            user.httpRequest->setYield(false);
            user.httpRequest->setParameters(r->getParameters());
            user.httpRequest->setParameterOffsets(&parameterOffsets);

            /* Middleware? Automatically respond to expectations */
            if (user.httpRequest->getHeader("expect").data() && user.httpRequest->expectsContinue()) {
                user.httpResponse->writeContinue();
            }

            handler(user.httpResponse, user.httpRequest);

            /* If any handler yielded, the router will keep looking for a suitable handler. */
            if (user.httpRequest->getYield()) {
                return false;
            }
            return true;
        }, priority);
    }

    /* Listen to port using this HttpContext */
    us_listen_socket_t *listen(const char *host, int port, int options) {
        return us_socket_context_listen(SSL, getSocketContext(), host, port, options, sizeof(HttpResponseData<SSL>));
    }

    /* Listen to unix domain socket using this HttpContext */
    us_listen_socket_t *listen(const char *path, int options) {
        return us_socket_context_listen_unix(SSL, getSocketContext(), path, options, sizeof(HttpResponseData<SSL>));
    }

    void onPreOpen(LIBUS_SOCKET_DESCRIPTOR (*handler)(struct us_socket_context_t *, LIBUS_SOCKET_DESCRIPTOR, char *, int)) {
        us_socket_context_on_pre_open(SSL, getSocketContext(), handler);
    }

    /* Adopt an externally accepted socket into this HttpContext */
    us_socket_t *adoptAcceptedSocket(LIBUS_SOCKET_DESCRIPTOR accepted_fd, char *ip, int ip_length) {
        return us_adopt_accepted_socket(SSL, getSocketContext(), accepted_fd, sizeof(HttpResponseData<SSL>), ip, ip_length);
    }
};

}

#endif // UWS_HTTPCONTEXT_H
