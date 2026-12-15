/* The source address and port of a PROXY v2 header whose address block is shorter than that of its family: the
 * bytes the header has, then zeros, whatever was in the memory of the parser before (a socket's, reused) */
#define UWS_WITH_PROXY

#include <cstdint>
#include <cstring>
#include <iostream>
#include <new>
#include <string>
#include <string_view>
#include <utility>

#include "../src/ProxyParser.h"

int main() {
    alignas(uWS::ProxyParser) unsigned char memory[sizeof(uWS::ProxyParser)];
    memset(memory, 0xaa, sizeof(memory));
    uWS::ProxyParser *proxyParser = new (memory) uWS::ProxyParser;

    /* Version 2, PROXY, TCP over IPv6, and 10 bytes of addresses where 36 belong */
    std::string header("\r\n\r\n\0\r\nQUIT\n\x21\x21\x00\x0a" "0123456789", 26);
    auto [done, consumed] = proxyParser->parse(header);
    if (!done || consumed != 26 || proxyParser->getSourceAddress() != std::string_view("0123456789\0\0\0\0\0\0", 16)
        || proxyParser->getSourcePort() != 0) {
        std::cerr << "Failed: the source address and port of a short IPv6 address block" << std::endl;
        return 1;
    }
    return 0;
}
