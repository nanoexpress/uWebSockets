/*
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

#ifndef UWS_FILETRANSFER_H
#define UWS_FILETRANSFER_H

/* What is left to send of a file that is the body of a response (HttpResponse::sendFile). The kernel moves it from the
 * page cache to the socket with sendfile(2), which Linux and macOS have. For a socket with TLS it is read here */

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>

#include "MoveOnlyFunction.h"

#if defined(__linux__) || defined(__APPLE__)
#define UWS_HAS_SENDFILE
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <csignal>
#include <ctime>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#else
#include <sys/uio.h>
#endif
#endif

namespace uWS {

struct FileTransfer {
    /* At most this much goes at once: a client that reads as fast as the kernel sends would keep the event loop from
     * all others, and so would a file that is not in the page cache */
    static constexpr size_t MAX_AT_ONCE = 256 * 1024;
    /* With TLS, where it is read to a buffer on the stack and encrypted */
    static constexpr size_t MAX_AT_ONCE_TLS = 64 * 1024;

    int fd;
    uintmax_t offset;
    uintmax_t left;
    MoveOnlyFunction<void(bool)> onEnd;

    /* How much of what was sent the client had not acknowledged at the last tick of the timeouts, and at how many
     * ticks in a row, since the socket was writable, it was no less than at the one before */
    int unacknowledged = 0;
    int stalledTicks = 0;

    /* Takes the descriptor over */
    FileTransfer(int fd, uintmax_t offset, uintmax_t length, MoveOnlyFunction<void(bool)> &&onEnd)
        : fd(fd), offset(offset), left(length), onEnd(std::move(onEnd)) {
    }

    FileTransfer(const FileTransfer &) = delete;
    FileTransfer &operator=(const FileTransfer &) = delete;

#ifdef UWS_HAS_SENDFILE
    ~FileTransfer() {
        ::close(fd);
    }

    /* Returns how many bytes the socket took: 0 at the end of the file, -1 when it took none, which errno says why */
    ptrdiff_t send(int socket) {
        size_t length = (size_t) std::min<uintmax_t>(left, MAX_AT_ONCE);
#ifdef __linux__
        /* sendfile has no MSG_NOSIGNAL: to a client that is gone it raises SIGPIPE, for this thread. So it is held back
         * for the call, and taken off if this is where it came from */
        sigset_t pipe, before, pending;
        sigemptyset(&pipe);
        sigaddset(&pipe, SIGPIPE);
        pthread_sigmask(SIG_BLOCK, &pipe, &before);
        sigpending(&pending);

        off_t position = (off_t) offset;
        ptrdiff_t sent = ::sendfile(socket, fd, &position, length);

        int error = errno;
        if (sent != (ptrdiff_t) length && !sigismember(&pending, SIGPIPE)) {
            struct timespec now = {0, 0};
            sigtimedwait(&pipe, nullptr, &now);
        }
        pthread_sigmask(SIG_SETMASK, &before, nullptr);
        errno = error;
#else
        /* Says how much went in the length it was given, when it fails too */
        off_t went = (off_t) length;
        ptrdiff_t sent = ::sendfile(fd, socket, (off_t) offset, &went, nullptr, 0) && !went ? -1 : (ptrdiff_t) went;
#endif
        return advance(sent);
    }

    /* Reads what is next into buffer. Returns as send does */
    ptrdiff_t read(char *buffer, size_t size) {
        return advance(::pread(fd, buffer, (size_t) std::min<uintmax_t>(left, size), (off_t) offset));
    }

    /* Called at every tick of the timeouts. Returns for how many of them the client has taken nothing. On Linux a socket
     * is writable again only when a third of its buffer is free, for which the client may have to take all of what went
     * at once, and a slow one longer than the timeout. On macOS 2 kB are enough: one that is not writable takes nothing */
    int countStalledTicks(int socket) {
#ifdef __linux__
        int before = unacknowledged;
        ioctl(socket, SIOCOUTQ, &unacknowledged);
        if (unacknowledged < before) {
            stalledTicks = 0;
        }
#else
        (void) socket;
#endif
        return ++stalledTicks;
    }

private:
    ptrdiff_t advance(ptrdiff_t bytes) {
        if (bytes > 0) {
            offset += (uintmax_t) bytes;
            left -= (uintmax_t) bytes;
        }
        return bytes;
    }
#endif
};

}

#endif // UWS_FILETRANSFER_H
