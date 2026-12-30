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

#include <cstdint>
#include <memory>
#include <string>

namespace uWS {

struct BackPressure {
private:
    struct Storage {
        std::string buffer;
        unsigned int pendingRemoval = 0;
        /* What was sent and is no longer counted stays in front until room is needed behind it: to move the rest down at
         * every drain copied a body of 1 MB several times over, for a client that takes it slowly */
        size_t removed = 0;
    };

    /* Null while nothing waits, as on most sockets */
    std::unique_ptr<Storage> storage;

    /* Before the buffer grows by length: rather than into a larger one, what waits moves down to its start */
    Storage &makeRoom(size_t length) {
        if (!storage) {
            storage = std::make_unique<Storage>();
        } else if (storage->removed && storage->buffer.length() + length > storage->buffer.capacity()) {
            storage->buffer.erase(0, storage->removed);
            storage->removed = 0;
        }
        return *storage;
    }

public:
    void append(const char *data, size_t length) {
        makeRoom(length).buffer.append(data, length);
    }
    /* Only with something in it */
    void erase(unsigned int length) {
        storage->pendingRemoval += length;
        /* Always erase a minimum of 1/32th the current backpressure */
        if (storage->pendingRemoval > (totalLength() >> 5)) {
            storage->removed += storage->pendingRemoval;
            storage->pendingRemoval = 0;
        }
    }
    size_t length() {
        return storage ? totalLength() - storage->pendingRemoval : 0;
    }
    /* Only used in AsyncSocket::write - what about replacing it with the other functions like erase(length())? */
    void clear() {
        storage.reset();
    }
    /* Only used by AsyncSocket::write (optionally) before append */
    void reserve(size_t length) {
        Storage &s = makeRoom(length - this->length());
        s.buffer.reserve(length + s.pendingRemoval + s.removed);
    }
    /* Only used by getSendBuffer as last resort */
    void resize(size_t length) {
        Storage &s = makeRoom(length - this->length());
        s.buffer.resize(length + s.pendingRemoval + s.removed);
    }
    /* Null when nothing was put in */
    const char *data() {
        return storage ? storage->buffer.data() + storage->removed + storage->pendingRemoval : nullptr;
    }
    /* The total length, incuding pending removal */
    size_t totalLength() {
        return storage ? storage->buffer.length() - storage->removed : 0;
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

    /* Which of these stopped the reading of this socket, see AsyncSocket::stopReading. ENDED is for a raw socket: the other
     * side has ended what it sends */
    enum { PAUSE = 1, HELD_REQUESTS = 2, ENDED = 4 };
    int readingStoppedBy = 0;

    /* What came in and what was sent since the connection opened, over TLS without what that adds */
    uintmax_t bytesRead = 0, bytesSent = 0;

    /* Whether the application holds the other side back */
    bool isPaused() {
        return readingStoppedBy & PAUSE;
    }

    /* Allow move constructing us */
    AsyncSocketData(BackPressure &&backpressure) : buffer(std::move(backpressure)) {

    }

    /* Or emppty */
    AsyncSocketData() = default;
};

}

#endif // UWS_ASYNCSOCKETDATA_H
