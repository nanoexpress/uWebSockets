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

#ifndef UWS_HTTPROUTER_HPP
#define UWS_HTTPROUTER_HPP

#include <map>
#include <vector>
#include <cstring>
#include <cstdint>
#include <string_view>
#include <string>
#include <algorithm>
#include <memory>
#include <utility>

#include <iostream>

#include "MoveOnlyFunction.h"

#if defined(__GNUC__)
#define UWS_ROUTER_NOINLINE __attribute__((noinline))
#else
#define UWS_ROUTER_NOINLINE
#endif

namespace uWS {

template <class USERDATA>
struct HttpRouter {
    static constexpr std::string_view ANY_METHOD_TOKEN = "*";
    /* Not a method, and with its space it cannot be parsed as one: the tree of the early handlers,
     * tried before the method tree and for every method */
    static constexpr std::string_view EARLY_METHOD_TOKEN = " early";
    static const uint32_t EARLY_PRIORITY = 0xc0000000, HIGH_PRIORITY = 0xd0000000, MEDIUM_PRIORITY = 0xe0000000, LOW_PRIORITY = 0xf0000000;

private:
    USERDATA userData;
    static const unsigned int MAX_URL_SEGMENTS = 100;

    /* Handler ids are 32-bit */
    static const uint32_t HANDLER_MASK = 0x0fffffff;

    /* List of handlers */
    std::vector<MoveOnlyFunction<bool(HttpRouter *)>> handlers;

    /* Current URL cache */
    std::string_view currentUrl;
    std::string_view urlSegmentVector[MAX_URL_SEGMENTS];
    int urlSegmentTop;

    /* The matching tree */
    struct Node {
        /* What matching a segment needs of every child, in matching order and in one array: a child is
         * dereferenced only once its kind and length match. Mirrors children as of the last indexChildren */
        struct ChildKey {
            Node *node;
            uint32_t length;
            uint8_t kind;
        };
        std::vector<ChildKey> keys;
        std::vector<uint32_t> handlers;
        bool isHighPriority;
        /* Whether staticRuns has any run */
        bool isIndexed = false;
        /* Whether the node is in staleNodes */
        bool isStale = false;
        std::string name;
        std::vector<std::unique_ptr<Node>> children;

        /* Hash index of the long runs of static children, so that matching a segment does not scan them */
        struct StaticRun {
            uint32_t begin, end, mask;
            /* Open addressing. A slot holds what tells a child from the segment without a load from the
             * child: the hash and the length of its name. An empty slot has no node */
            struct Slot {
                Node *node;
                uint32_t hash, length;
            };
            std::vector<Slot> slots;
        };
        std::vector<StaticRun> staticRuns;

        Node(std::string name) : name(name) {}
    } root = {"rootNode"};

    /* Static runs shorter than this are scanned */
    static const unsigned int STATIC_RUN_INDEX_THRESHOLD = 6;

    static bool isStatic(const Node *node) {
        return !node->name.length() || (node->name[0] != '*' && node->name[0] != ':');
    }

    enum : uint8_t {
        STATIC_NODE,
        PARAMETER_NODE,
        WILDCARD_NODE
    };

    static uint32_t hashSegment(std::string_view segment) {
        const char *p = segment.data();
        size_t n = segment.length();
        uint64_t h = 0;
        if (n >= 8) {
            /* The first and the last 8 bytes cover up to 16 without a loop; longer names add what is between */
            uint64_t a, b;
            memcpy(&a, p, 8);
            memcpy(&b, p + n - 8, 8);
            h = (a * 0x9E3779B97F4A7C15ull) ^ b;
            for (size_t i = 8; i + 8 < n; i += 8) {
                memcpy(&a, p + i, 8);
                h = (h ^ a) * 0x9E3779B97F4A7C15ull;
            }
        } else if (n >= 4) {
            uint32_t a, b;
            memcpy(&a, p, 4);
            memcpy(&b, p + n - 4, 4);
            h = a | ((uint64_t) b << 32);
        } else if (n) {
            h = (unsigned char) p[0] | ((uint32_t) (unsigned char) p[n >> 1] << 8) | ((uint32_t) (unsigned char) p[n - 1] << 16);
        }
        /* Fold first: names often differ in their last bytes only, the high ones here, and a product
         * carries a difference upwards only */
        h ^= n;
        h = (h ^ (h >> 32)) * 0x9E3779B97F4A7C15ull;
        return (uint32_t) (h >> 32);
    }

    /* Brings keys and staticRuns up to date with children. A run is consecutive static children of one
     * priority: their names are unique, so at most one of them matches a segment */
    void indexChildren(Node *node) {
        node->staticRuns.clear();
        node->keys.clear();
        node->isStale = false;
        uint32_t n = (uint32_t) node->children.size();
        for (std::unique_ptr<Node> &child : node->children) {
            node->keys.push_back({child.get(), (uint32_t) child->name.length(), uint8_t(isStatic(child.get()) ? STATIC_NODE : child->name[0] == ':' ? PARAMETER_NODE : WILDCARD_NODE)});
        }
        for (uint32_t i = 0; i < n; ) {
            uint32_t j = i;
            while (j < n && isStatic(node->children[j].get()) && node->children[j]->isHighPriority == node->children[i]->isHighPriority) {
                j++;
            }
            if (j - i >= STATIC_RUN_INDEX_THRESHOLD) {
                uint32_t size = 4;
                while (size < (j - i) * 2) {
                    size *= 2;
                }
                typename Node::StaticRun run = {i, j, size - 1, {}};
                run.slots.resize(size);
                for (uint32_t k = i; k < j; k++) {
                    uint32_t hash = hashSegment(node->children[k]->name);
                    uint32_t slot = hash & run.mask;
                    while (run.slots[slot].node) {
                        slot = (slot + 1) & run.mask;
                    }
                    run.slots[slot] = {node->children[k].get(), hash, (uint32_t) node->children[k]->name.length()};
                }
                node->staticRuns.push_back(std::move(run));
            }
            i = j > i ? j : i + 1;
        }
        node->isIndexed = !node->staticRuns.empty();
    }

    /* The method node of the early handlers, null when there are none */
    Node *earlyNode = nullptr;

    /* The nodes whose children changed since their keys were made. They are indexed by the next route(), not
     * as routes are added: that made registering n siblings quadratic in hashing and copying */
    std::vector<Node *> staleNodes;

    void markStale(Node *node) {
        /* The root is not walked by keys */
        if (node != &root && !node->isStale) {
            node->isStale = true;
            staleNodes.push_back(node);
        }
    }

    /* Sort wildcards after alphanum */
    int lexicalOrder(std::string &name) {
        if (!name.length()) {
            return 2;
        }
        if (name[0] == ':') {
            return 1;
        }
        if (name[0] == '*') {
            return 0;
        }
        return 2;
    }

    /* How deep route() is: a handler that adds or removes routes while it runs must not change the tree,
     * the handlers (its own among them) and the URL that route() walks. Its changes wait here until then */
    int routingDepth = 0;
    std::vector<MoveOnlyFunction<void()>> pendingChanges;

    UWS_ROUTER_NOINLINE void applyPendingChanges() {
        std::vector<MoveOnlyFunction<void()>> changes = std::move(pendingChanges);
        pendingChanges.clear();
        for (MoveOnlyFunction<void()> &change : changes) {
            change();
        }
    }

    /* Kept out of route(): inlined there, its loop costs every request registers to save */
    UWS_ROUTER_NOINLINE void indexStaleNodes() {
        for (Node *node : staleNodes) {
            indexChildren(node);
        }
        staleNodes.clear();
    }

    /* Advance from parent to child, adding child if necessary */
    Node *getNode(Node *parent, std::string child, bool isHighPriority, bool wildcardsFirst = false) {
        for (std::unique_ptr<Node> &node : parent->children) {
            if (node->name == child && node->isHighPriority == isHighPriority) {
                return node.get();
            }
        }

        /* Insert sorted, but keep order if parent is root (we sort methods by priority elsewhere) */
        std::unique_ptr<Node> newNode(new Node(child));
        newNode->isHighPriority = isHighPriority;
        Node *added = parent->children.emplace(std::upper_bound(parent->children.begin(), parent->children.end(), newNode, [parent, wildcardsFirst, this](auto &a, auto &b) {

            if (a->isHighPriority != b->isHighPriority) {
                return a->isHighPriority;
            }

            /* The early tree is sorted the other way around: wildcards, parameters, then alphanum */
            if (wildcardsFirst) {
                return lexicalOrder(a->name) < lexicalOrder(b->name);
            }

            return b->name.length() && (parent != &root) && (lexicalOrder(b->name) < lexicalOrder(a->name));
        }), std::move(newNode))->get();
        markStale(parent);
        return added;
    }

    /* Basically a pre-allocated stack */
    struct RouteParameters {
        friend struct HttpRouter;
    private:
        std::string_view params[MAX_URL_SEGMENTS];
        int paramsTop;

        void reset() {
            paramsTop = -1;
        }

        void push(std::string_view param) {
            /* We check these bounds indirectly via the urlSegments limit */
            params[++paramsTop] = param;
        }

        void pop() {
            /* Same here, we cannot pop outside */
            paramsTop--;
        }
    } routeParameters;

    /* Set URL for router. Will reset any URL cache */
    inline void setUrl(std::string_view url) {

        /* Todo: URL may also start with "http://domain/" or "*", not only "/" */

        /* We expect to stand on a slash */
        currentUrl = url;
        urlSegmentTop = -1;
    }

    /* Whether length bytes are equal. Names and methods are short: a few inline loads beat a call to memcmp */
    static inline bool equalBytes(const char *a, const char *b, size_t length) {
        if (length >= 8) {
            uint64_t x, y;
            for (size_t i = 8; i < length; i += 8) {
                memcpy(&x, a + i - 8, 8);
                memcpy(&y, b + i - 8, 8);
                if (x != y) {
                    return false;
                }
            }
            /* The last 8 bytes, overlapping what was compared */
            memcpy(&x, a + length - 8, 8);
            memcpy(&y, b + length - 8, 8);
            return x == y;
        }
        if (length >= 4) {
            uint32_t x, y, z, w;
            memcpy(&x, a, 4);
            memcpy(&y, b, 4);
            memcpy(&z, a + length - 4, 4);
            memcpy(&w, b + length - 4, 4);
            return !((x ^ y) | (z ^ w));
        }
        if (length) {
            /* 1 to 3 bytes: first, middle and last */
            return !((a[0] ^ b[0]) | (a[length >> 1] ^ b[length >> 1]) | (a[length - 1] ^ b[length - 1]));
        }
        return true;
    }

    /* Offset of the first slash, or length when there is none. Segments are short: 8 bytes per step
     * inline beat a call to memchr */
    static inline size_t findSlash(const char *data, size_t length) {
        size_t i = 0;
#if defined(__GNUC__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        for (; i + 8 <= length; i += 8) {
            uint64_t v;
            memcpy(&v, data + i, 8);
            /* Zero bytes where there was a slash; the lowest bit set below is in the first of them */
            v ^= 0x2f2f2f2f2f2f2f2full;
            v = (v - 0x0101010101010101ull) & ~v & 0x8080808080808080ull;
            if (v) {
                return i + ((size_t) __builtin_ctzll(v) >> 3);
            }
        }
#endif
        for (; i < length; i++) {
            if (data[i] == '/') {
                break;
            }
        }
        return i;
    }

    /* Lazily parse or read from cache */
    inline std::pair<std::string_view, bool> getUrlSegment(int urlSegment) {
        if (urlSegment > urlSegmentTop) {
            /* Signal as STOP when we have no more URL or stack space */
            if (!currentUrl.length() || urlSegment > int(MAX_URL_SEGMENTS - 1)) {
                return {{}, true};
            }

            /* We always stand on a slash here, so step over it */
            currentUrl.remove_prefix(1);

            /* The segment ends at the next slash or with the URL */
            size_t segmentLength = findSlash(currentUrl.data(), currentUrl.length());

            /* Push to url segment vector */
            urlSegmentVector[urlSegment] = currentUrl.substr(0, segmentLength);
            urlSegmentTop++;

            /* Update currentUrl */
            currentUrl = currentUrl.substr(segmentLength);
        }
        /* In any case we return it */
        return {urlSegmentVector[urlSegment], false};
    }

    /* The same walk as executeHandlers below, for a parent with indexed runs of static children */
    bool executeIndexedHandlers(Node *parent, int urlSegment, std::string_view segment, USERDATA &userData) {
        const typename Node::StaticRun *run = parent->staticRuns.data(), *runEnd = run + parent->staticRuns.size();
        const typename Node::ChildKey *keys = parent->keys.data();
        for (size_t i = 0, n = parent->keys.size(); i < n; i++) {
            const typename Node::ChildKey &p = keys[i];
            if (run != runEnd && run->begin == i) {
                /* At most one child of the run matches: the names of a run are unique */
                uint32_t hash = hashSegment(segment);
                const typename Node::StaticRun::Slot *slots = run->slots.data();
                for (uint32_t slot = hash & run->mask; slots[slot].node; slot = (slot + 1) & run->mask) {
                    if (slots[slot].hash == hash && slots[slot].length == segment.length() && equalBytes(slots[slot].node->name.data(), segment.data(), segment.length())) {
                        if (executeHandlers(slots[slot].node, urlSegment + 1, userData)) {
                            return true;
                        }
                        break;
                    }
                }
                i = run->end - 1;
                run++;
            } else if (p.kind == WILDCARD_NODE) {
                for (uint32_t handler : p.node->handlers) {
                    if (handlers[handler & HANDLER_MASK](this)) {
                        return true;
                    }
                }
            } else if (p.kind == PARAMETER_NODE && segment.length()) {
                routeParameters.push(segment);
                if (executeHandlers(p.node, urlSegment + 1, userData)) {
                    return true;
                }
                routeParameters.pop();
            } else if (p.length == segment.length() && equalBytes(p.node->name.data(), segment.data(), segment.length())) {
                if (executeHandlers(p.node, urlSegment + 1, userData)) {
                    return true;
                }
            }
        }
        return false;
    }

    /* Executes as many handlers it can */
    bool executeHandlers(Node *parent, int urlSegment, USERDATA &userData) {

        auto [segment, isStop] = getUrlSegment(urlSegment);

        /* If we are on STOP, return where we may stand */
        if (isStop) {
            /* We have reached accross the entire URL with no stoppage, execute */
            for (uint32_t handler : parent->handlers) {
                if (handlers[handler & HANDLER_MASK](this)) {
                    return true;
                }
            }
            /* We reached the end, so go back */
            return false;
        }

        /* Long runs of static children are looked up, not scanned */
        if (parent->isIndexed) [[unlikely]] {
            return executeIndexedHandlers(parent, urlSegment, segment, userData);
        }

        for (const typename Node::ChildKey &p : parent->keys) {
            if (p.kind == WILDCARD_NODE) {
                /* Wildcard match (can be seen as a shortcut) */
                for (uint32_t handler : p.node->handlers) {
                    if (handlers[handler & HANDLER_MASK](this)) {
                        return true;
                    }
                }
            } else if (p.kind == PARAMETER_NODE && segment.length()) {
                /* Parameter match */
                routeParameters.push(segment);
                if (executeHandlers(p.node, urlSegment + 1, userData)) {
                    return true;
                }
                routeParameters.pop();
            } else if (p.length == segment.length() && equalBytes(p.node->name.data(), segment.data(), segment.length())) {
                /* Static match (a parameter node is no match for an empty segment: its name is not empty) */
                if (executeHandlers(p.node, urlSegment + 1, userData)) {
                    return true;
                }
            }
        }
        return false;
    }

    /* Scans for one matching handler, returning the handler and its priority or UINT32_MAX for not found */
    uint32_t findHandler(std::string method, std::string pattern, uint32_t priority) {
        for (std::unique_ptr<Node> &node : root.children) {
            if (method == node->name) {
                setUrl(pattern);
                Node *n = node.get();
                for (int i = 0; !getUrlSegment(i).second; i++) {
                    /* Go to next segment or quit */
                    std::string segment = std::string(getUrlSegment(i).first);
                    Node *next = nullptr;
                    for (std::unique_ptr<Node> &child : n->children) {
                        if (((segment.length() && child->name.length() && segment[0] == ':' && child->name[0] == ':') || child->name == segment) && child->isHighPriority == (priority == HIGH_PRIORITY)) {
                            next = child.get();
                            break;
                        }
                    }
                    if (!next) {
                        return UINT32_MAX;
                    }
                    n = next;
                }
                /* Seek for a priority match in the found node */
                for (unsigned int i = 0; i < n->handlers.size(); i++) {
                    if ((n->handlers[i] & ~HANDLER_MASK) == priority) {
                        return n->handlers[i];
                    }
                }
                return UINT32_MAX;
            }
        }
        return UINT32_MAX;
    }

public:
    HttpRouter() {
        /* Always have ANY route */
        getNode(&root, std::string(ANY_METHOD_TOKEN.data(), ANY_METHOD_TOKEN.length()), false);
    }

    std::pair<int, std::string_view *> getParameters() {
        return {routeParameters.paramsTop, routeParameters.params};
    }

    USERDATA &getUserData() {
        return userData;
    }

    /* Fast path */
    bool route(std::string_view method, std::string_view url) {
        struct RoutingScope {
            HttpRouter *router;
            ~RoutingScope() {
                if (!--router->routingDepth && !router->pendingChanges.empty()) [[unlikely]] {
                    router->applyPendingChanges();
                }
            }
        } routingScope = {this};
        routingDepth++;

        /* Reset url parsing cache */
        setUrl(url);
        routeParameters.reset();

        /* Routes were added or removed since the last request */
        if (!staleNodes.empty()) [[unlikely]] {
            indexStaleNodes();
        }

        /* Early handlers come before the method, whatever the method */
        if (earlyNode) [[unlikely]] {
            if (executeHandlers(earlyNode, 0, userData)) {
                return true;
            }
        }

        /* Begin by finding the method node */
        for (auto &p : root.children) {
            if (p->name.length() == method.length() && equalBytes(p->name.data(), method.data(), method.length())) {
                /* Then route the url (the early tree is not a method, it was done above) */
                if (p.get() != earlyNode && executeHandlers(p.get(), 0, userData)) {
                    return true;
                } else {
                    break;
                }
            }
        }

        /* Always test any route last (this check should not be necessary if we always have at least one handler) */
        if (root.children.empty()) [[unlikely]] {
            return false;
        }
        /* The any node is culled when it has no handlers: then the last is the tree of another method */
        Node *last = root.children.back().get();
        return last->name.length() == 1 && last->name[0] == ANY_METHOD_TOKEN[0] && executeHandlers(last, 0, userData);
    }

    /* Adds the corresponding entires in matching tree and handler list */
    void add(std::vector<std::string> methods, std::string pattern, MoveOnlyFunction<bool(HttpRouter *)> &&handler, uint32_t priority = MEDIUM_PRIORITY) {
        if (routingDepth) {
            pendingChanges.emplace_back([this, methods = std::move(methods), pattern = std::move(pattern), handler = std::move(handler), priority]() mutable {
                add(std::move(methods), std::move(pattern), std::move(handler), priority);
            });
            return;
        }

        /* First remove existing handler */
        remove(methods[0], pattern, priority);
        
        for (std::string method : methods) {
            /* Lookup method */
            Node *node = getNode(&root, method, false);
            if (priority == EARLY_PRIORITY) {
                earlyNode = node;
            }
            /* Iterate over all segments */
            setUrl(pattern);
            for (int i = 0; !getUrlSegment(i).second; i++) {
                std::string strippedSegment(getUrlSegment(i).first);
                if (strippedSegment.length() && strippedSegment[0] == ':') {
                    /* Parameter routes must be named only : */
                    strippedSegment = ":";
                }
                node = getNode(node, strippedSegment, priority == HIGH_PRIORITY, priority == EARLY_PRIORITY);
            }
            /* Insert handler in order sorted by priority (most significant 1 byte) */
            node->handlers.insert(std::upper_bound(node->handlers.begin(), node->handlers.end(), (uint32_t) (priority | handlers.size())), (uint32_t) (priority | handlers.size()));
        }

        /* Alloate this handler */
        handlers.emplace_back(std::move(handler));

        /* ANY method must be last, GET must be first */
        std::sort(root.children.begin(), root.children.end(), [](const auto &a, const auto &b) {
            if (a->name == "GET" && b->name != "GET") {
                return true;
            } else if (b->name == "GET" && a->name != "GET") {
                return false;
            } else if (a->name == ANY_METHOD_TOKEN && b->name != ANY_METHOD_TOKEN) {
                return false;
            } else if (b->name == ANY_METHOD_TOKEN && a->name != ANY_METHOD_TOKEN) {
                return true;
            } else {
                return a->name < b->name;
            }
        });
    }

    bool cullNode(Node *parent, Node *node, uint32_t handler) {
        /* For all children */
        for (unsigned int i = 0; i < node->children.size(); ) {
            /* Optimization todo: only enter those with same isHighPrioirty */
            /* Enter child so we get depth first */
            if (!cullNode(node, node->children[i].get(), handler)) {
                /* Only increase if this node was not removed */
                i++;
            }
        }

        /* Cull this node (but skip the root node) */
        if (parent /*&& parent != &root*/) {
            /* Scan for equal (remove), greater (lower by 1) */
            for (auto it = node->handlers.begin(); it != node->handlers.end(); ) {
                if ((*it & HANDLER_MASK) > (handler & HANDLER_MASK)) {
                    *it = ((*it & HANDLER_MASK) - 1) | (*it & ~HANDLER_MASK);
                } else if (*it == handler) {
                    it = node->handlers.erase(it);
                    continue;
                }
                it++;
            }

            /* If we have no children and no handlers, remove us from the parent->children list */
            if (!node->handlers.size() && !node->children.size()) {
                if (node == earlyNode) {
                    earlyNode = nullptr;
                }
                if (node->isStale) {
                    staleNodes.erase(std::find(staleNodes.begin(), staleNodes.end(), node));
                }
                parent->children.erase(std::find_if(parent->children.begin(), parent->children.end(), [node](const std::unique_ptr<Node> &a) {
                    return a.get() == node;
                }));
                markStale(parent);
                /* Returning true means we removed node from parent */
                return true;
            }
        }

        return false;
    }

    /* Removes ALL routes with the same handler as can be found with the given parameters.
     * Removing a wildcard is done by removing ONE OF the methods the wildcard would match with.
     * Example: If wildcard includes POST, GET, PUT, you can remove ALL THREE by removing GET. */
    bool remove(std::string method, std::string pattern, uint32_t priority) {
        /* Removed once route() returns: false, as nothing is removed yet */
        if (routingDepth) {
            pendingChanges.emplace_back([this, method = std::move(method), pattern = std::move(pattern), priority]() {
                remove(method, pattern, priority);
            });
            return false;
        }

        uint32_t handler = findHandler(method, pattern, priority);
        if (handler == UINT32_MAX) {
            /* Not found or already removed, do nothing */
            return false;
        }

        /* Cull the entire tree */
        /* For all nodes in depth first tree traveral;
         * if node contains handler - remove the handler -
         * if node holds no handlers after removal, remove the node and return */
        cullNode(nullptr, &root, handler);

        /* Now remove the actual handler */
        handlers.erase(handlers.begin() + (handler & HANDLER_MASK));

        return true;
    }
};

}

#undef UWS_ROUTER_NOINLINE

#endif // UWS_HTTPROUTER_HPP
