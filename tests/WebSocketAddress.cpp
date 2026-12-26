/* The remote address kept in user space (UWS_REMOTE_ADDRESS_USERSPACE, as uWebSockets.js builds): a WebSocket has
 * the address of the connection it was upgraded from, in open and after */
#define UWS_REMOTE_ADDRESS_USERSPACE
#include "../src/App.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <iostream>
#include <string>
#include <thread>

struct PerSocketData {};

static void client(int port, uWS::Loop *loop, us_listen_socket_t **listenSocket) {
    int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t) port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, (sockaddr *) &addr, sizeof(addr)) != 0) {
        std::cerr << "connect failed" << std::endl;
        std::abort();
    }
    std::string upgrade = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    ::send(fd, upgrade.data(), upgrade.size(), 0);
    /* until the server closes: the 101, then its close frame */
    char buffer[1024];
    while (::recv(fd, buffer, sizeof(buffer), 0) > 0) {
    }
    ::close(fd);
    loop->defer([listenSocket]() {
        us_listen_socket_close(0, *listenSocket);
    });
}

int main() {
    us_listen_socket_t *listenSocket = nullptr;
    int port = 0;
    std::string inUpgrade, inOpen, binaryInUpgrade, binaryInOpen;

    uWS::App app;
    app.ws<PerSocketData>("/*", {
        .upgrade = [&](auto *res, auto *req, auto *context) {
            inUpgrade = std::string(res->getRemoteAddressAsText());
            binaryInUpgrade = std::string(res->getRemoteAddress());
            res->template upgrade<PerSocketData>({}, req->getHeader("sec-websocket-key"), req->getHeader("sec-websocket-protocol"),
                                                 req->getHeader("sec-websocket-extensions"), context);
        },
        .open = [&](auto *ws) {
            inOpen = std::string(ws->getRemoteAddressAsText());
            binaryInOpen = std::string(ws->getRemoteAddress());
            ws->end(1000);
        }
    }).listen(0, [&](auto *token) {
        listenSocket = token;
        port = us_socket_local_port(0, (us_socket_t *) token);
    });
    if (!listenSocket) {
        std::cerr << "listen failed" << std::endl;
        return 1;
    }

    std::thread thread(client, port, uWS::Loop::get(), &listenSocket);
    app.run();
    thread.join();

    /* 127.0.0.1, or its IPv4-mapped IPv6 address on a listen on both */
    if (inUpgrade.empty() || inOpen != inUpgrade || binaryInUpgrade.empty() || binaryInOpen != binaryInUpgrade) {
        std::cerr << "address in upgrade: \"" << inUpgrade << "\", in open: \"" << inOpen << "\" (" << binaryInOpen.length() << " bytes)" << std::endl;
        return 1;
    }
    std::cout << "ALL PASS" << std::endl;
    return 0;
}
