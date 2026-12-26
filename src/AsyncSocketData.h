/*
 * Authored by Alex Hultman, 2018-2025.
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

#ifndef UWS_ASYNCSOCKETDATA_H
#define UWS_ASYNCSOCKETDATA_H

#include <string>

namespace uWS {

struct BackPressure {
    std::string buffer;
    unsigned int pendingRemoval = 0;
    /* What was sent and is no longer counted. It stays in front until room is needed, as moving the rest at every drain
     * copies a large buffer several times over for a client that reads slowly */
    size_t removed = 0;
    BackPressure(BackPressure &&other) {
        buffer = std::move(other.buffer);
        pendingRemoval = other.pendingRemoval;
        removed = other.removed;
    }
    BackPressure() = default;
    void append(const char *data, size_t length) {
        makeRoom(length);
        buffer.append(data, length);
    }
    void erase(unsigned int length) {
        pendingRemoval += length;
        /* Always erase a minimum of 1/32th the current backpressure */
        if (pendingRemoval > (totalLength() >> 5)) {
            removed += pendingRemoval;
            pendingRemoval = 0;
        }
    }
    size_t length() {
        return totalLength() - pendingRemoval;
    }
    /* Only used in AsyncSocket::write - what about replacing it with the other functions like erase(length())? */
    void clear() {
        pendingRemoval = 0;
        removed = 0;
        buffer.clear();
        buffer.shrink_to_fit();
    }
    /* Only used by AsyncSocket::write (optionally) before append */
    void reserve(size_t length) {
        makeRoom(length > this->length() ? length - this->length() : 0);
        buffer.reserve(length + pendingRemoval + removed);
    }
    /* Only used by getSendBuffer as last resort */
    void resize(size_t length) {
        makeRoom(length > this->length() ? length - this->length() : 0);
        buffer.resize(length + pendingRemoval + removed);
    }
    const char *data() {
        return buffer.data() + removed + pendingRemoval;
    }
    /* The total length, incuding pending removal */
    size_t totalLength() {
        return buffer.length() - removed;
    }

private:
    /* If the buffer would have to grow for length more bytes, first move what waits to its start */
    void makeRoom(size_t length) {
        if (removed && buffer.length() + length > buffer.capacity()) {
            buffer.erase(0, removed);
            removed = 0;
        }
    }
};

/* Depending on how we want AsyncSocket to function, this will need to change */

template <bool SSL>
struct AsyncSocketData {
    /* This will do for now */
    BackPressure buffer;

#ifdef UWS_REMOTE_ADDRESS_USERSPACE
    /* Cache for remote address, populated on socket open */
    char remoteAddress[16];
    int remoteAddressLength = 0;
#endif

    /* Allow move constructing us */
    AsyncSocketData(BackPressure &&backpressure) : buffer(std::move(backpressure)) {

    }

    /* Or emppty */
    AsyncSocketData() = default;
};

}

#endif // UWS_ASYNCSOCKETDATA_H
