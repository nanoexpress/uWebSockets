#include "../src/HttpRouter.h"

#include <cassert>
#include <iostream>

void testMethodPriority() {
    std::cout << "TestMethodPriority" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;

    r.add({"*"}, "/static/route", [&result](auto *) {
        std::cout << "ANY static route" << std::endl;
        result += "AS";
        return true;
    }, r.LOW_PRIORITY);

    r.add({"PATCH"}, "/static/route", [&result](auto *) {
        std::cout << "PATCH static route" << std::endl;
        result += "PS";
        return false;
    });

    r.add({"GET"}, "/static/route", [&result](auto *) {
        std::cout << "GET static route" << std::endl;
        result += "GS";
        return true;
    });

    assert(r.route("nonsense", "/static/route") == true);
    assert(r.route("GET", "/static") == false);
    assert(result == "AS");

    /* Should end up directly in ANY handler */
    result.clear();
    assert(r.route("POST", "/static/route"));
    assert(result == "AS");

    /* Should up directly in GET handler */
    result.clear();
    assert(r.route("GET", "/static/route"));
    assert(result == "GS");

    /* Should end up in PATCH then in ANY handler */
    result.clear();
    assert(r.route("PATCH", "/static/route"));
    assert(result == "PSAS");
}

void testDeepParameterRoutes() {
    std::cout << "TestDeepParameterRoutes" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;

    r.add({"GET"}, "/something/:id/sync", [&result](auto *h) {
        result += "ETT";
        return false;
    });

    r.add({"GET"}, "/something/:somethingId/pin", [&result](auto *h) {
        result += "TVÅ";
        return false;
    });

    r.add({"GET"}, "/something/:id/:attribute", [&result](auto *h) {
        result += "TRE";
        return false;
    });

    assert(r.route("GET", "/something/1234/pin") == false);
    assert(result == "TVÅTRE");

    result.clear();
    assert(r.route("GET", "/something/1234/sync") == false);
    assert(result == "ETTTRE");
}

void testPatternPriority() {
    std::cout << "TestPatternPriority" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;

    r.add({"*"}, "/a/b/c", [&result](auto *) {
        std::cout << "ANY static route" << std::endl;
        result += "AS";
        return false;
    }, r.LOW_PRIORITY);

    r.add({"GET"}, "/a/:b/c", [&result](auto *) {
        std::cout << "GET parameter route" << std::endl;
        result += "GP";
        return false;
    });

    r.add({"GET"}, "/a/*", [&result](auto *) {
        std::cout << "GET wildcard route" << std::endl;
        result += "GW";
        return false;
    });

    r.add({"GET"}, "/a/b/c", [&result](auto *) {
        std::cout << "GET static route" << std::endl;
        result += "GS";
        return false;
    });

    r.add({"POST"}, "/a/:b/c", [&result](auto *) {
        std::cout << "POST parameter route" << std::endl;
        result += "PP";
        return false;
    });

    r.add({"*"}, "/a/:b/c", [&result](auto *) {
        std::cout << "ANY parameter route" << std::endl;
        result += "AP";
        return false;
    }, r.LOW_PRIORITY);

    assert(r.route("POST", "/a/b/c") == false);
    assert(result == "PPASAP");

    result.clear();
    assert(r.route("GET", "/a/b/c") == false);
    assert(result == "GSGPGWASAP");
}

void testUpgrade() {
    std::cout << "TestUpgrade" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;

    /* HTTP on / */
    r.add({"GET"}, "/something", [&result](auto *) {
        result += "GS";
        return true;
    }, r.MEDIUM_PRIORITY);

    /* HTTP on /* */
    r.add({"GET"}, "/*", [&result](auto *) {
        result += "GW";
        return false;
    }, r.MEDIUM_PRIORITY);

    /* WebSockets on /* */
    r.add({"GET"}, "/*", [&result](auto *) {
        result += "WW";
        return false;
    }, r.HIGH_PRIORITY);

    assert(r.route("GET", "/something"));
    assert(result == "WWGS");
    result.clear();

    assert(r.route("GET", "/") == false);
    assert(result == "WWGW");
}

void testBugReports() {
    std::cout << "TestBugReports" << std::endl;
    {
        uWS::HttpRouter<int> r;
        std::string result;

        r.add({"GET"}, "/route", [&result](auto *) {
            result += "ROUTE";
            return true;
        }, r.MEDIUM_PRIORITY);

        r.add({"GET"}, "/route/:id", [&result](auto *) {
            result += "ROUID";
            return true;
        }, r.MEDIUM_PRIORITY);

        r.route("GET", "/route/21");
        assert(result == "ROUID");

        result = "";
        r.route("GET", "/route");
        assert(result == "ROUTE");

        result = "";
        r.remove("GET", "/route", r.MEDIUM_PRIORITY);
        r.route("GET", "/route");
        assert(result == "");

        std::cout << "TRYING TO DELETE /route/:id" << std::endl;
        bool found = r.remove("GET", "/route/:id", r.MEDIUM_PRIORITY);
        std::cout << "Found:" << found << std::endl;

        /* The bug is really only this line, it does not remove parameter routes */
        r.route("GET", "/route/21");
        std::cout << "Found:" << found << ", " << result << std::endl;
        assert(result == "");
    }
    {
        uWS::HttpRouter<int> r;
        std::string result;

        r.add({"GET"}, "/foo//////bar/baz/qux", [&result](auto *) {
            result += "MANYSLASH";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.add({"GET"}, "/foo", [&result](auto *) {
            result += "FOO";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.route("GET", "/foo");
        r.route("GET", "/foo/");
        r.route("GET", "/foo//bar/baz/qux");
        r.route("GET", "/foo//////bar/baz/qux");
        assert(result == "FOOMANYSLASH");
    }

    {
        uWS::HttpRouter<int> r;
        std::string result;

        r.add({"GET"}, "/test/*", [&result](auto *) {
            result += "TEST";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.route("GET", "/test/");
        assert(result == "TEST");
    }

    {
        uWS::HttpRouter<int> r;
        std::string result;

        /* WS on /* */
        r.add({"GET"}, "/*", [&result](auto *) {
            result += "WW";
            return false;
        }, r.HIGH_PRIORITY);

        /* HTTP on /ok */
        r.add({"GET"}, "/ok", [&result](auto *) {
            result += "GS";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.add({"GET"}, "/*", [&result](auto *) {
            result += "GW";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.route("GET", "/ok");
        assert(result == "WWGSGW");
    }

    {
        uWS::HttpRouter<int> r;
        std::string result;

        /* WS on / */
        r.add({"GET"}, "/", [&result](auto *) {
            result += "WS";
            return false;
        }, r.HIGH_PRIORITY);

        /* HTTP on / */
        r.add({"GET"}, "/", [&result](auto *) {
            result += "GS";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.route("GET", "/");
        assert(result == "WSGS");
    }

    {
        uWS::HttpRouter<int> r;
        std::string result;

        /* WS on /* */
        r.add({"GET"}, "/*", [&result](auto *) {
            result += "WW";
            return false;
        }, r.HIGH_PRIORITY);

        /* GET on /static */
        r.add({"GET"}, "/static", [&result](auto *) {
            result += "GSL";
            return false;
        }, r.MEDIUM_PRIORITY);

        /* ANY on /* */
        r.add({"*"}, "/*", [&result](auto *) {
            result += "AW";
            return false;
        }, r.LOW_PRIORITY);

        r.route("GET", "/static");
        assert(result == "WWGSLAW");
    }

    {
        uWS::HttpRouter<int> r;
        std::string result;

        /* WS on /* */
        r.add({"GET"}, "/*", [&result](auto *) {
            result += "WW";
            return false;
        }, r.HIGH_PRIORITY);

        /* GET on / */
        r.add({"GET"}, "/", [&result](auto *) {
            result += "GSS";
            return false;
        }, r.MEDIUM_PRIORITY);

        /* GET on /static */
        r.add({"GET"}, "/static", [&result](auto *) {
            result += "GSL";
            return false;
        }, r.MEDIUM_PRIORITY);

        /* ANY on /* */
        r.add({"*"}, "/*", [&result](auto *) {
            result += "AW";
            return false;
        }, r.LOW_PRIORITY);

        r.route("GET", "/static");
        assert(result == "WWGSLAW");
    }

    {
        uWS::HttpRouter<int> r;
        std::string result;

        r.add({"GET"}, "/foo", [&result](auto *) {
            result += "FOO";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.add({"GET"}, "/:id", [&result](auto *) {
            result += "ID";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.add({"GET"}, "/1ab", [&result](auto *) {
            result += "ONEAB";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.route("GET", "/1ab");
        // this one fails with IDONEAB
        std::cout << result << std::endl;
        assert(result == "ONEABID");
    }

    {
        uWS::HttpRouter<int> r;
        std::string result;

        r.add({"GET"}, "/*", [&result](auto *) {
            result += "STAR";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.add({"GET"}, "/", [&result](auto *) {
            result += "STATIC";
            return false;
        }, r.MEDIUM_PRIORITY);

        r.route("GET", "/");
        std::cout << result << std::endl;
        // this one fails with STARSTATIC
        assert(result == "STATICSTAR");
    }

}

void testParameters() {
    std::cout << "TestParameters" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;

    r.add({"GET"}, "/candy/:kind/*", [&result](auto *h) {
        auto [paramsTop, params] = h->getParameters();

        assert(paramsTop == 0);
        assert(params[0] == "lollipop");

        result += "GPW";
        return false;
    });

    r.add({"GET"}, "/candy/lollipop/*", [&result](auto *h) {
        auto [paramsTop, params] = h->getParameters();

        assert(paramsTop == -1);

        result += "GLW";
        return false;
    });

    r.add({"GET"}, "/candy/:kind/:action", [&result](auto *h) {
        auto [paramsTop, params] = h->getParameters();

        assert(paramsTop == 1);
        assert(params[0] == "lollipop");
        assert(params[1] == "eat");

        result += "GPP";
        return false;
    });

    r.add({"GET"}, "/candy/lollipop/:action", [&result](auto *h) {
        auto [paramsTop, params] = h->getParameters();

        assert(params[0] == "eat");
        assert(paramsTop == 0);

        result += "GLP";
        return false;
    });

    r.add({"GET"}, "/candy/lollipop/eat", [&result](auto *h) {
        auto [paramsTop, params] = h->getParameters();

        assert(paramsTop == -1);

        result += "GLS";
        return false;
    });

    r.route("GET", "/candy/lollipop/eat");
    assert(result == "GLSGLPGLWGPPGPW");
    result.clear();

    r.route("GET", "/candy/lollipop/");
    r.route("GET", "/candy/lollipop");
    r.route("GET", "/candy/");
    assert(result == "GLWGPW");
}

/* Early handlers run before the method, the widest pattern first */
void testEarly() {
    std::cout << "TestEarly" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;
    std::string early(r.EARLY_METHOD_TOKEN);

    r.add({"GET"}, "/get/user", [&result](auto *h) {
        result += "R";
        return true;
    });

    r.add({"*"}, "/*", [&result](auto *h) {
        result += "A";
        return true;
    }, r.LOW_PRIORITY);

    /* Without any, routing is as before */
    r.route("GET", "/get/user");
    assert(result == "R");
    result.clear();

    /* Added most specific first, run widest first */
    r.add({early}, "/get/user", [&result](auto *h) {
        result += "3";
        return false;
    }, r.EARLY_PRIORITY);

    r.add({early}, "/get/*", [&result](auto *h) {
        result += "2";
        return false;
    }, r.EARLY_PRIORITY);

    r.add({early}, "/*", [&result](auto *h) {
        result += "x";
        return false;
    }, r.EARLY_PRIORITY);

    /* A pattern has one, the last added */
    r.add({early}, "/*", [&result](auto *h) {
        result += "1";
        return false;
    }, r.EARLY_PRIORITY);

    r.route("GET", "/get/user");
    assert(result == "123R");
    result.clear();

    /* Whatever the method */
    r.route("POST", "/get/other");
    assert(result == "12A");
    result.clear();

    /* It is not a method */
    r.route(r.EARLY_METHOD_TOKEN, "/x");
    assert(result == "1A");
    result.clear();

    /* One that does not yield ends the routing */
    r.add({early}, "/stop/*", [&result](auto *h) {
        result += "S";
        return true;
    }, r.EARLY_PRIORITY);

    r.route("GET", "/stop/here");
    assert(result == "1S");
    result.clear();

    /* Removed, down to an empty tree */
    assert(r.remove(early, "/*", r.EARLY_PRIORITY));
    assert(!r.remove(early, "/*", r.EARLY_PRIORITY));
    r.route("GET", "/get/user");
    assert(result == "23R");
    result.clear();

    assert(r.remove(early, "/get/*", r.EARLY_PRIORITY));
    assert(r.remove(early, "/get/user", r.EARLY_PRIORITY));
    assert(r.remove(early, "/stop/*", r.EARLY_PRIORITY));
    r.route("GET", "/get/user");
    r.route("GET", "/stop/here");
    assert(result == "RA");
    result.clear();

    /* With the any node culled the early tree is the last method node: it still runs once */
    assert(r.remove("*", "/*", r.LOW_PRIORITY));
    r.add({early}, "/*", [&result](auto *h) {
        result += "1";
        return false;
    }, r.EARLY_PRIORITY);
    r.route("GET", "/get/user");
    r.route("POST", "/get/user");
    assert(result == "1R1");
}

/* What removing handlers leaves behind: a method without routes never gets those of another method */
void testRemoved() {
    std::cout << "TestRemoved" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;

    r.add({"GET"}, "/a", [&result](auto *) {
        result += "G";
        return true;
    });
    r.add({"PUT"}, "/a", [&result](auto *) {
        result += "U";
        return true;
    });
    r.add({"*"}, "/*", [&result](auto *) {
        result += "A";
        return true;
    }, r.LOW_PRIORITY);
    assert(r.route("POST", "/a"));
    assert(result == "A");
    result.clear();

    /* With the any node culled, the last method node is PUT, then GET */
    assert(r.remove("*", "/*", r.LOW_PRIORITY));
    assert(!r.route("POST", "/a"));
    assert(!r.route("DELETE", "/a"));
    assert(r.route("PUT", "/a"));
    assert(r.route("GET", "/a"));
    assert(result == "UG");
    result.clear();
    assert(r.remove("PUT", "/a", r.MEDIUM_PRIORITY));
    assert(!r.route("PUT", "/a"));
    assert(!r.route("POST", "/a"));
    assert(result == "");
}

/* A handler that adds or removes routes, its own among them, changes nothing of the request being routed */
void testChangesWhileRouting() {
    std::cout << "TestChangesWhileRouting" << std::endl;
    uWS::HttpRouter<int> r;
    std::string result;

    r.add({"GET"}, "/a/:id", [&r, &result](auto *) {
        r.remove("GET", "/a/:id", r.MEDIUM_PRIORITY);
        for (int i = 0; i < 64; i++) {
            r.add({"GET"}, "/b" + std::to_string(i), [&result](auto *) {
                result += "B";
                return true;
            });
        }
        result += "R";
        return false;
    });
    r.add({"GET"}, "/a/*", [&result](auto *) {
        result += "W";
        return true;
    });
    assert(r.route("GET", "/a/1"));
    assert(result == "RW");
    result.clear();
    assert(r.route("GET", "/a/1"));
    assert(r.route("GET", "/b63"));
    assert(result == "WB");
}

#include <chrono>

void testPerformance() {
    std::cout << "TestPerformance" << std::endl;
    uWS::HttpRouter<int> r;

    r.add({"GET"}, "/*", [](auto *h) {
        return true;
    });

    r.add({"*"}, "/*", [](auto *h) {
        return true;
    });

    auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 1000000; i++) {
        r.route("GET", "/something");
        r.route("other", "/whatever");
    }
    auto end = std::chrono::steady_clock::now();

    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    std::cout << "Duration: " << duration << "ms" << std::endl;
}

int main() {
    testDeepParameterRoutes();
    testPatternPriority();
    testMethodPriority();
    testUpgrade();
    testBugReports();
    testParameters();
    testEarly();
    testRemoved();
    testChangesWhileRouting();
    testPerformance();
}
