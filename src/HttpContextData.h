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

#ifndef UWS_HTTPCONTEXTDATA_H
#define UWS_HTTPCONTEXTDATA_H

#include "HttpRouter.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>
#include "MoveOnlyFunction.h"

namespace uWS {
template<bool> struct HttpResponse;
template<bool> struct RawSocketContext;
struct HttpRequest;

/* How long a client may take, in seconds, each 0 for as long as it likes. No time is over early. They all end on a tick of
 * uSockets, up to 8 seconds late: 6 comes out as 8 to 12 */
struct HttpTimeouts {
    /* To begin the first request of a connection, and the next one once a response is sent */
    unsigned int open = 6, idle = 6;
    /* To send more of a body, at 16 kB a second, and to take more of a response */
    unsigned int stall = 6;
    /* For the head of a request, and for all of it, from its first byte on, or from the opening of a connection that sends
     * nothing. The client is answered 408 then */
    unsigned int head = 0, request = 0;
    /* What a response that keeps the connection tells the client of it: Connection: keep-alive, and this as Keep-Alive
     * ("timeout=5"), unless it is empty. Nothing if not set: HTTP 1.1 goes without */
    std::optional<std::string> keepAlive;
};

template <bool SSL>
struct alignas(16) HttpContextData {
    template <bool> friend struct HttpContext;
    template <bool> friend struct HttpResponse;
    template <bool> friend struct TemplatedApp;
private:
    std::vector<MoveOnlyFunction<void(HttpResponse<SSL> *, int)>> filterHandlers;

    MoveOnlyFunction<void(const char *hostname)> missingServerNameHandler;

    struct RouterData {
        HttpResponse<SSL> *httpResponse;
        HttpRequest *httpRequest;
    };

    /* This is the currently browsed-to router when using SNI */
    HttpRouter<RouterData> *currentRouter = &router;

    /* This is the default router for default SNI or non-SSL */
    HttpRouter<RouterData> router;

    /* The routers of removed server names: a connection made under such a name is routed by its router until it closes */
    std::vector<std::unique_ptr<HttpRouter<RouterData>>> removedRouters;
    /* The context of the connections upgradeRaw takes out of HTTP, if App::raw was called */
    RawSocketContext<SSL> *rawSocketContext = nullptr;
    /* What became of the socket being parsed, if its request upgraded it */
    void *upgradedWebSocket = nullptr;
    /* The socket whose requests are being parsed and handled */
    void *parsedSocket = nullptr;
    /* The socket whose filter or onWritable runs. An upgrade in there puts the new one in its place */
    void *calledSocket = nullptr;

    HttpTimeouts timeouts;
    /* The header lines of their keepAlive */
    std::string keepAliveLines;

    /* If we are main acceptor, distribute to these apps */
    std::vector<void *> childApps;
    unsigned int roundRobin = 0;
};

}

#endif // UWS_HTTPCONTEXTDATA_H
