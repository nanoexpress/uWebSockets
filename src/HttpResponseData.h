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

#ifndef UWS_HTTPRESPONSEDATA_H
#define UWS_HTTPRESPONSEDATA_H

/* This data belongs to the HttpResponse */

#include <memory>

#include "HttpParser.h"
#include "AsyncSocketData.h"
#include "FileTransfer.h"
#include "ProxyParser.h"

#include "MoveOnlyFunction.h"

namespace uWS {

/* What a program keeps for a connection derives from this, see HttpResponse::getConnectionData */
struct HttpConnectionData {
    virtual ~HttpConnectionData() = default;
};

template <bool SSL>
struct HttpResponseData : AsyncSocketData<SSL>, HttpParser {
    template <bool> friend struct HttpResponse;
    template <bool> friend struct HttpContext;

    /* When we are done with a response we mark it like so */
    void markDone() {
        onAborted = nullptr;
        /* Also remove onWritable so that we do not emit when draining behind the scenes. */
        onWritable = nullptr;

        /* We are done with this request */
        state &= ~HttpResponseData<SSL>::HTTP_RESPONSE_PENDING;
    }

    /* Whether another request can be handled: the last one is responded to, all of its response has left
     * for the kernel, and it did not ask for the connection to be closed */
    bool isReadyForRequest() {
        return !(state & (HTTP_RESPONSE_PENDING | HTTP_CONNECTION_CLOSE)) && !this->buffer.totalLength();
    }

    /* Whether the connection can be closed with nothing lost: all it asked for is answered, and it has not begun to ask
     * for more. One that has not asked for anything yet is not idle: its first request may be on the way */
    bool isIdle() {
        return state && isReadyForRequest() && !held && !isStreamingBody() && !hasPartialHead();
    }

    /* Caller of onWritable. It is possible onWritable calls markDone so we need to borrow it.
     * It is also possible user code sets a new onWritable while running user registered onWritable. */
    bool callOnWritable(uintmax_t offset) {
        /* 1. Borrow the real callback */
        MoveOnlyFunction<bool(uintmax_t)> borrowedOnWritable = std::move(onWritable);
    
        /* 2. Setup the stack-based detection flag */
        bool placeholderReplaced = false;
    
        struct Sentinel {
            bool *replacedFlag;
            Sentinel(bool *f) : replacedFlag(f) {}

            Sentinel(Sentinel &&other) noexcept : replacedFlag(other.replacedFlag) {
                other.replacedFlag = nullptr; 
            }
            
            ~Sentinel() {
                if (replacedFlag) {
                    *replacedFlag = true;
                }
            }
    
            /* Delete copy to ensure move-only semantics */
            Sentinel(const Sentinel&) = delete;
            Sentinel& operator=(const Sentinel&) = delete;
        };
    
        /* 3. Set placeholder with the captured Sentinel */
        onWritable = [tracker = Sentinel(&placeholderReplaced)](uintmax_t) {
            return true;
        };
    
        /* 4. Run the borrowed callback */
        bool ret = borrowedOnWritable(offset);
    
        /* 
           5. If placeholderReplaced is STILL false, it means the lambda (and its Sentinel) 
           is still sitting inside 'onWritable'. If it's true, the lambda was destroyed 
           to make room for a new one.
        */
        if (!placeholderReplaced) {
            onWritable = std::move(borrowedOnWritable);
        }
    
        return ret;
    }
private:
    /* Bits of status */
    enum {
        HTTP_STATUS_CALLED = 1, // used
        HTTP_WRITE_CALLED = 2, // used
        HTTP_END_CALLED = 4, // used
        HTTP_RESPONSE_PENDING = 8, // used
        HTTP_CONNECTION_CLOSE = 16, // used
        HTTP_WITHOUT_DATE = 32, // used
        HTTP_ANCIENT = 64, // used, the request was HTTP 1.0
        HTTP_WITHOUT_BODY = 128, // used, the response has no body: it is one to HEAD, or its status is 1xx, 204 or 304
        HTTP_WITHOUT_LENGTH = 256, // used, the status is 1xx, 204 or 304
        HTTP_LENGTH_WRITTEN = 512, // used, the app wrote Content-Length
        HTTP_CODING_WRITTEN = 1024, // used, the app wrote Transfer-Encoding
        HTTP_WITHOUT_KEEP_ALIVE = 2048, // used, HttpTimeouts::keepAlive is left out
        HTTP_OWN_STALL = 4096 // used, stall goes instead of HttpTimeouts::stall
    };

    /* Per socket event handlers */
    MoveOnlyFunction<bool(uintmax_t)> onWritable;
    MoveOnlyFunction<void()> onAborted;
    MoveOnlyFunction<void(std::string_view, uint64_t)> inStream; // onData
    /* Outgoing offset */
    uintmax_t offset = 0;
    /* The Content-Length the head announced, once a first tryEnd or end wrote it */
    uintmax_t contentLength = 0;

    /* Let's track number of bytes since last timeout reset in data handler */
    unsigned int received_bytes_per_timeout = 0;

    /* Current state (content-length sent, status sent, write called, etc */
    int state = 0;

    /* In milliseconds, 0 for never: when the request began that is not all there yet, if that is limited, and by when
     * the client has to go on, if the next tick of uSockets does not tell. See HttpResponse::expectWithin */
    int64_t startedAt = 0, expectedBy = 0;

    /* See HttpResponse::setStall */
    unsigned int stall = 0;

    /* What was buffered without a send() since the last one. See HttpResponse::canBufferUntried */
    unsigned short untriedLength = 0;

    /* What came in behind a request that is not done, if anything did */
    std::unique_ptr<BackPressure> held;

    /* The file that is the body of the response, while it is sent */
    std::unique_ptr<FileTransfer> file;

    std::unique_ptr<HttpConnectionData> connectionData;

#ifdef UWS_WITH_PROXY
    ProxyParser proxyParser;
#endif
};

}

#endif // UWS_HTTPRESPONSEDATA_H
