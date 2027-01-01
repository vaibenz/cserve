/* Unit tests for the HTTP parser. Built with AddressSanitizer and UBSan by `make test`. */
#include "../src/http.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int failures = 0, checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                    \
    } while (0)

static parse_result parse(const char *s, http_request *r) {
    return http_parse_request(s, strlen(s), r);
}

static void test_basic_get(void) {
    http_request r;
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK);
    CHECK(r.method == M_GET);
    CHECK(strcmp(r.path, "/") == 0);
    CHECK(r.version_minor == 1);
    CHECK(r.keep_alive == 1);
    CHECK(r.header_len == strlen("GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
}

static void test_incomplete(void) {
    http_request r;
    CHECK(parse("", &r) == PARSE_INCOMPLETE);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\n", &r) == PARSE_INCOMPLETE);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\n\r", &r) == PARSE_INCOMPLETE);
}

static void test_methods(void) {
    http_request r;
    CHECK(parse("HEAD /x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.method == M_HEAD);
    CHECK(parse("POST /x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.method == M_OTHER);
    CHECK(parse("get /x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.method == M_OTHER);
    CHECK(parse("G(T /x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse(" / HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    /* A refused HEAD is still known to be one, so its error response leaves out the body. */
    CHECK(parse("HEAD / HTTP/2.0\r\nHost: a\r\n\r\n", &r) == PARSE_BAD_VERSION && r.method == M_HEAD);
    CHECK(parse("\r\nHEAD / HTTP/1.1\r\nHost: a b\r\n\r\n", &r) == PARSE_ERROR && r.method == M_HEAD);
    CHECK(parse("GET / HTTP/2.0\r\nHost: a\r\n\r\n", &r) == PARSE_BAD_VERSION && r.method == M_OTHER);
    CHECK(parse("HEADX / HTTP/1.1\r\nHost: a b\r\n\r\n", &r) == PARSE_ERROR && r.method == M_OTHER);
    static char big[MAX_HEADERS_SIZE + 64];
    memset(big, 'a', sizeof big);
    memcpy(big, "HEAD / HTTP/1.1\r\nX: ", 20);
    CHECK(http_parse_request(big, sizeof big, &r) == PARSE_TOO_LARGE && r.method == M_HEAD);
    /* A head that never finishes is answered 408 at its deadline, with no body for a HEAD either. */
    CHECK(http_starts_head("HEAD / HTTP/1.1\r\nHost: a\r\n", 25));
    CHECK(http_starts_head("\r\n\r\nHEAD ", 9));
    CHECK(!http_starts_head("HEAD", 4));
    CHECK(!http_starts_head("HEADX / HTTP/1.1", 16));
    CHECK(!http_starts_head("GET / HTTP/1.1\r\n", 16));
    CHECK(!http_starts_head("", 0));
}

static void test_keep_alive_rules(void) {
    http_request r;
    CHECK(parse("GET / HTTP/1.0\r\n\r\n", &r) == PARSE_OK && r.keep_alive == 0);
    CHECK(parse("GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n", &r) == PARSE_OK && r.keep_alive == 1);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", &r) == PARSE_OK && r.keep_alive == 0);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nconnection: Upgrade, CLOSE\r\n\r\n", &r) == PARSE_OK &&
          r.keep_alive == 0);
}

static void test_target(void) {
    http_request r;
    CHECK(parse("GET /a%20b.txt?x=1#f HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.path, "/a b.txt") == 0);
    CHECK(strcmp(r.query, "x=1") == 0); /* raw, without the '?' or the fragment */
    CHECK(parse("GET /d?a=%20&b=/c HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && strcmp(r.query, "a=%20&b=/c") == 0);
    CHECK(parse("GET /d#x?y HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.query[0] == '\0');
    CHECK(parse("GET /d? HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.query[0] == '\0');
    CHECK(parse("GET /d HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.query[0] == '\0');
    CHECK(parse("GET http://x?k=v HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && strcmp(r.query, "k=v") == 0);
    CHECK(parse("GET /a%00b HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET /a%zz HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET /a% HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET /a\x01 HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    /* Raw bytes from 0x80 up are not URI characters; the percent encoded form is the one to send. */
    CHECK(parse("GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET /d?q=\xff HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET /caf%C3%A9?q=%FF HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK &&
          strcmp(r.path, "/caf\xc3\xa9") == 0 && strcmp(r.query, "q=%FF") == 0);
    /* The asterisk form is only for OPTIONS (RFC 9112 section 3.2.4). */
    CHECK(parse("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.method == M_OTHER &&
          strcmp(r.path, "/") == 0 && r.query[0] == '\0');
    CHECK(parse("GET * HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("HEAD * HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("OPTIONS *x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("OPTIONS ** HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    /* The authority form is only for CONNECT (RFC 9112 section 3.2.3), and needs a host and a port. */
    CHECK(parse("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", &r) == PARSE_OK &&
          r.method == M_OTHER && strcmp(r.path, "/") == 0 && r.keep_alive);
    CHECK(parse("CONNECT [::1]:443 HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("CONNECT example.com HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);   /* no port */
    CHECK(parse("CONNECT example.com: HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);  /* empty port */
    CHECK(parse("CONNECT [::1] HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("CONNECT :443 HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);         /* no host */
    CHECK(parse("CONNECT a:443/x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("CONNECT u@a:443 HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);       /* no userinfo */
    CHECK(parse("GET example.com:443 HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);   /* CONNECT only */
}

/* RFC 9112 section 3.2.2: the absolute form must be accepted and mean the same path. */
static void test_absolute_form(void) {
    http_request r;
    CHECK(parse("GET http://x/a%20b.txt?q=1 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.path, "/a b.txt") == 0);
    CHECK(parse("GET HTTPS://x:8443/docs/ HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.path, "/docs/") == 0);
    CHECK(parse("GET http://x HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_OK && strcmp(r.path, "/") == 0);
    CHECK(parse("GET http://x?a=/b HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_OK && strcmp(r.path, "/") == 0);
    CHECK(parse("GET http://x/../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_OK &&
          strcmp(r.path, "/../etc/passwd") == 0); /* still refused later by http_path_is_safe */
    CHECK(parse("GET http:///a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR); /* no authority */
    CHECK(parse("GET http:// HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);
    /* RFC 9110 section 4.2.1: an empty host is invalid, even with a port after it. */
    CHECK(parse("GET http://:80/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET https://:/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET http://:80 HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET http://x:/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_OK); /* an empty port is fine */
    CHECK(parse("GET ftp://x/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR); /* other schemes */
    CHECK(parse("GET x/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET http://x/%zz HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);
    /* The authority must be host[:port], like a Host header. */
    CHECK(parse("GET http://[::1]:80/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_OK && strcmp(r.path, "/a") == 0);
    CHECK(parse("GET http://user:pw@x/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR); /* userinfo */
    CHECK(parse("GET http://x:8o/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);      /* bad port */
    CHECK(parse("GET http://x\"y/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET http://[::1/a HTTP/1.1\r\nHost: x\r\n\r\n", &r) == PARSE_ERROR);      /* unclosed */
}

static void test_versions_and_headers(void) {
    http_request r;
    CHECK(parse("GET / HTTP/2.0\r\nHost: a\r\n\r\n", &r) == PARSE_BAD_VERSION);
    /* A later HTTP/1 minor version is served as HTTP/1.1, with 1.1's rules (Host required, keep alive). */
    CHECK(parse("GET / HTTP/1.2\r\nHost: a\r\n\r\n", &r) == PARSE_OK && r.version_minor == 1 && r.keep_alive);
    CHECK(parse("GET / HTTP/1.9\r\nHost: a\r\nConnection: close\r\n\r\n", &r) == PARSE_OK && !r.keep_alive);
    CHECK(parse("GET / HTTP/1.2\r\n\r\n", &r) == PARSE_ERROR); /* no Host */
    CHECK(parse("GET / HTTP/0.9\r\nHost: a\r\n\r\n", &r) == PARSE_BAD_VERSION);
    CHECK(parse("GET / HTTP/1.x\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / FOO/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\n\r\n", &r) == PARSE_ERROR);                       /* no Host */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", &r) == PARSE_ERROR); /* two Hosts */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nBadHeader\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost : a\r\n\r\n", &r) == PARSE_ERROR);
    /* "Host : a" fails anyway, for want of a Host, so it does not show the name is checked. A body length
     * field with a space before its colon is the real case: a parser that read it as an unknown header
     * would see no body, where another that trims the space reads one, and the body becomes a request. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length : 5\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\t: chunked\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nX(y): z\r\n\r\n", &r) == PARSE_ERROR); /* not a token */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n", &r) == PARSE_ERROR); /* not 0 */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n", &r) == PARSE_ERROR);       /* bare LF */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\n\r\n", &r) == PARSE_OK &&
          r.content_length == 12);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", &r) ==
          PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n", &r) == PARSE_ERROR);
    /* 18 digits always fit a long long; 19 can overflow it (signed overflow, undefined) and wrap to a
     * small or negative length, so they are refused rather than read. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999999999999\r\n\r\n", &r) == PARSE_OK &&
          r.content_length == 999999999999999999LL);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 9999999999999999999\r\n\r\n", &r) ==
          PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551616\r\n\r\n", &r) ==
          PARSE_ERROR);
}

/* A Host value that is not host[:port] is a 400 (RFC 9112 3.2); an empty one is allowed. */
static void test_host_value(void) {
    http_request r;
    CHECK(parse("GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost:\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a b\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a/b\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: user@a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\"b\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.0\r\nHost: a,b c\r\n\r\n", &r) == PARSE_ERROR);
    /* The right characters in the wrong places: the port is digits only, there is at most one,
     * and brackets only wrap an IPv6 address at the very start. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a:\r\n\r\n", &r) == PARSE_OK); /* empty port is allowed */
    /* A port with no host makes a target URI with an empty host, "http://:80/", which must be refused
     * (RFC 9110 section 4.2.1), as the absolute form "http://:80/x" already was. An empty Host is fine. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: :80\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: :\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.0\r\nHost: :8080\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [2001:db8::7]\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [::ffff:10.0.0.1]:80\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a:8o\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a:80:81\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: ::1\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [::1\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: []\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [::1]x\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [a.com]\r\n\r\n", &r) == PARSE_ERROR);
    /* Brackets must hold a real IPv6 address, not just hex digits, colons and dots. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: [::]\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [1:2:3:4:5:6:7:8]:80\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [::1::]\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [1:::2]\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [:]\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [12345::]\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [1:2:3:4:5:6:7:8:9]\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: [::1.2.3]\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET http://[1::2::3]/x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR); /* the authority too */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a]b\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a:[80]\r\n\r\n", &r) == PARSE_ERROR);
    /* A '%' in a host name is only the start of an escape of two hex digits (RFC 3986 pct-encoded). */
    CHECK(parse("GET / HTTP/1.1\r\nHost: caf%C3%A9.example\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a%zz\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a%4\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a%\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a%:80\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET http://a%2g/x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR); /* the authority too */
    /* The text in brackets is copied into a 64 byte buffer for inet_pton, with its NUL. No address is
     * that long (45 characters at most), so 63 characters are refused by inet_pton and 64 by the length
     * check before the copy; without that check, or with it one off, the NUL goes one byte past the
     * buffer on the stack, from the Host line or the authority of any client's request. */
    char h[256], ip[80];
    for (int n = 62; n <= 66; n++) {
        memset(ip, '0', (size_t)n);
        ip[n] = '\0';
        snprintf(h, sizeof h, "GET / HTTP/1.1\r\nHost: [%s]\r\n\r\n", ip);
        CHECK(parse(h, &r) == PARSE_ERROR);
        snprintf(h, sizeof h, "GET http://[%s]:80/x HTTP/1.1\r\nHost: a\r\n\r\n", ip);
        CHECK(parse(h, &r) == PARSE_ERROR);
    }
    CHECK(parse("GET / HTTP/1.1\r\nHost: [0000:0000:0000:0000:0000:ffff:255.255.255.255]\r\n\r\n", &r) ==
          PARSE_OK); /* the longest form, 45 characters */
}

/* A NUL inside a header line must make the request a 400, not be skipped over (RFC 9110 5.5). */
static void test_nul_in_headers(void) {
    http_request r;
    static const char a[] = "GET / HTTP/1.1\r\nHost: a\r\nX-Foo: b\0c\r\n\r\n";
    CHECK(http_parse_request(a, sizeof a - 1, &r) == PARSE_ERROR);
    static const char b[] = "GET / HTTP/1.1\r\nHost: a\0b\r\n\r\n";
    CHECK(http_parse_request(b, sizeof b - 1, &r) == PARSE_ERROR);
    static const char c[] = "GET / HTTP/1.1\r\nHost: a\r\nRange: bytes=0-1\0\r\n\r\n";
    CHECK(http_parse_request(c, sizeof c - 1, &r) == PARSE_ERROR);
    static const char d[] = "GET / HTTP/1.1\r\nHost: a\r\nX\0Y: z\r\n\r\n";
    CHECK(http_parse_request(d, sizeof d - 1, &r) == PARSE_ERROR);
}

static void test_control_chars_in_headers(void) {
    http_request r;
    /* Every other control character in a value is refused too, wherever it sits: DEL included. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nX-Foo: b\x1b[31mc\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nRange: bytes=0-1\x0b\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nX-Foo: \x01\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nX-Foo: b\x7f\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\x0c\r\n\r\n", &r) == PARSE_ERROR);
    /* HTAB is whitespace, and bytes from 0x80 up (obs-text, UTF-8) are still allowed. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nX-Foo:\tb\tc\t\r\n\r\n", &r) == PARSE_OK);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nX-Name: J\xc3\xbcrgen\r\n\r\n", &r) == PARSE_OK);
}

static void test_limits(void) {
    http_request r;
    static char big[MAX_HEADERS_SIZE + 64];
    memset(big, 'a', sizeof big);
    memcpy(big, "GET / HTTP/1.1\r\nX: ", 19);
    CHECK(http_parse_request(big, sizeof big, &r) == PARSE_TOO_LARGE);

    static char uri[MAX_PATH_LEN + 64];
    int n = snprintf(uri, sizeof uri, "GET /");
    memset(uri + n, 'b', MAX_PATH_LEN);
    strcpy(uri + n + MAX_PATH_LEN, " HTTP/1.1\r\nHost: a\r\n\r\n");
    CHECK(parse(uri, &r) == PARSE_URI_TOO_LONG);

    /* A target longer than the whole head limit is still a URI too long, not a header too large, whether
     * the head never ends inside the limit or ends past it. A long header after a short target stays 431. */
    static char huge[MAX_HEADERS_SIZE + 64];
    n = snprintf(huge, sizeof huge, "GET /");
    memset(huge + n, 'b', sizeof huge - (size_t)n);
    CHECK(http_parse_request(huge, sizeof huge, &r) == PARSE_URI_TOO_LONG);
    memcpy(huge, "HEAD /", 6);
    CHECK(http_parse_request(huge, sizeof huge, &r) == PARSE_URI_TOO_LONG && r.method == M_HEAD);
    static char ended[MAX_HEADERS_SIZE + 64];
    n = snprintf(ended, sizeof ended, "\r\nGET /");
    memset(ended + n, 'b', MAX_HEADERS_SIZE);
    strcpy(ended + n + MAX_HEADERS_SIZE - 10, " HTTP/1.1\r\nHost: a\r\n\r\n");
    CHECK(parse(ended, &r) == PARSE_URI_TOO_LONG);
    CHECK(http_parse_request(big, sizeof big, &r) == PARSE_TOO_LARGE);
}

static void test_pipelining(void) {
    http_request r;
    const char *two = "GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK(parse(two, &r) == PARSE_OK && strcmp(r.path, "/1") == 0);
    const char *rest = two + r.header_len;
    CHECK(parse(rest, &r) == PARSE_OK && strcmp(r.path, "/2") == 0);
}

static void test_leading_empty_lines(void) {
    http_request r;
    const char *req = "\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK(parse(req, &r) == PARSE_OK && strcmp(r.path, "/x") == 0);
    CHECK(r.header_len == strlen(req)); /* the empty lines are consumed with the request */
    CHECK(parse("\r\n", &r) == PARSE_INCOMPLETE);
    CHECK(parse("\r\nGET /x HTTP/1.1\r\nHost: a\r\n", &r) == PARSE_INCOMPLETE);
    CHECK(parse("\r\n \r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR);
    CHECK(parse("\n\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_ERROR); /* bare LF still refused */
    /* A buffer full of nothing but CRLFs is too large, not forever incomplete. */
    static char crlfs[MAX_HEADERS_SIZE];
    for (size_t i = 0; i < sizeof crlfs; i += 2) { crlfs[i] = '\r'; crlfs[i + 1] = '\n'; }
    CHECK(http_parse_request(crlfs, sizeof crlfs, &r) == PARSE_TOO_LARGE);
}

static void test_path_safety(void) {
    CHECK(http_path_is_safe("/") == 1);
    CHECK(http_path_is_safe("/a/b.txt") == 1);
    CHECK(http_path_is_safe("/a/..b") == 1);
    CHECK(http_path_is_safe("/...") == 1);
    CHECK(http_path_is_safe("/..") == 0);
    CHECK(http_path_is_safe("/../etc/passwd") == 0);
    CHECK(http_path_is_safe("/a/../../b") == 0);
    CHECK(http_path_is_safe("//..//x") == 0);
    CHECK(http_path_is_safe("/a\\..\\b") == 0);
    CHECK(http_path_is_safe("relative") == 0);

    char enc[64];
    CHECK(http_url_encode("docs", enc, sizeof enc) == 4 && strcmp(enc, "docs") == 0);
    CHECK(http_url_encode("a b%?#", enc, sizeof enc) > 0 && strcmp(enc, "a%20b%25%3F%23") == 0);
    CHECK(http_url_encode("mailto:x", enc, sizeof enc) > 0 && strcmp(enc, "mailto%3Ax") == 0);
    CHECK(http_url_encode("\xc3\xa9", enc, sizeof enc) > 0 && strcmp(enc, "%C3%A9") == 0);
    CHECK(http_url_encode("abc", enc, 3) == -1); /* no room for the NUL */
    CHECK(http_url_encode("%", enc, 3) == -1);
    /* One segment: a '/' in it is escaped, so it cannot split the segment or start "//host". */
    CHECK(http_url_encode("a/b", enc, sizeof enc) > 0 && strcmp(enc, "a%2Fb") == 0);
    CHECK(http_url_encode("//evil.example", enc, sizeof enc) > 0 && strcmp(enc, "%2F%2Fevil.example") == 0);
    char dec[64]; /* decoding the encoding gives back the name */
    const char *name = "we\x01ird: name?#%.txt";
    int en = http_url_encode(name, enc, sizeof enc);
    CHECK(en > 0 && http_url_decode(enc, (size_t)en, dec, sizeof dec) >= 0 && strcmp(dec, name) == 0);

    /* The decoded bytes of the last raw segment, which a directory redirect must keep whole. */
    http_request s;
    CHECK(parse("GET /docs HTTP/1.1\r\nHost: a\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 4);
    CHECK(parse("GET /docs/ HTTP/1.1\r\nHost: a\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 0);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 0);
    CHECK(parse("GET /x/a%2Fdocs?q=1 HTTP/1.1\r\nHost: a\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 6 &&
          strcmp(s.path + strlen(s.path) - s.last_segment_len, "a/docs") == 0);
    CHECK(parse("GET /a%2F HTTP/1.1\r\nHost: a\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 2);
    CHECK(parse("GET /%41%42c HTTP/1.1\r\nHost: a\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 3);
    CHECK(parse("GET http://h/x/docs HTTP/1.1\r\nHost: h\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 4);
    CHECK(parse("GET http://h HTTP/1.1\r\nHost: h\r\n\r\n", &s) == PARSE_OK && s.last_segment_len == 0);

    http_request r; /* an encoded traversal decodes first, then is caught */
    CHECK(parse("GET /%2e%2e/secret HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK);
    CHECK(http_path_is_safe(r.path) == 0);
}

/* http_url_decode on its own. Through the parser the buffer is always MAX_PATH_LEN and the input shorter, so the
 * edge where the output exactly fills dst, and every malformed escape at the end of the input, are checked here. */
static void test_url_decode(void) {
    char out[8];
    CHECK(http_url_decode("abc", 3, out, sizeof out) == 3 && strcmp(out, "abc") == 0);
    CHECK(http_url_decode("", 0, out, sizeof out) == 0 && out[0] == '\0');
    CHECK(http_url_decode("%41%62%2f", 9, out, sizeof out) == 3 && strcmp(out, "Ab/") == 0); /* either hex case */
    CHECK(http_url_decode("a+b", 3, out, sizeof out) == 3 && strcmp(out, "a+b") == 0);       /* '+' is not a space */
    CHECK(http_url_decode("%2541", 5, out, sizeof out) == 3 && strcmp(out, "%41") == 0);     /* decoded once only */
    CHECK(http_url_decode("abc%41", 4, out, sizeof out) == -1); /* n stops inside the escape: "abc%" */
    CHECK(http_url_decode("abc%41", 5, out, sizeof out) == -1); /* "abc%4" */
    CHECK(http_url_decode("%", 1, out, sizeof out) == -1);
    CHECK(http_url_decode("%g1", 3, out, sizeof out) == -1);
    CHECK(http_url_decode("%1g", 3, out, sizeof out) == -1);
    CHECK(http_url_decode("% 1", 3, out, sizeof out) == -1);
    CHECK(http_url_decode("a%00b", 5, out, sizeof out) == -1); /* an encoded NUL would end the path early */

    /* Seven bytes and the NUL fill out[8] exactly; eight do not fit and nothing is written past the end. */
    char exact[8];
    CHECK(http_url_decode("abcdefg", 7, exact, sizeof exact) == 7 && strcmp(exact, "abcdefg") == 0);
    CHECK(http_url_decode("a%62cdef%67", 11, exact, sizeof exact) == 7 && strcmp(exact, "abcdefg") == 0);
    char guarded[9];
    memset(guarded, 'X', sizeof guarded);
    CHECK(http_url_decode("abcdefgh", 8, guarded, 8) == -1);
    CHECK(guarded[8] == 'X');
    CHECK(http_url_decode("x", 1, out, 1) == -1); /* no room for even the NUL after one byte */
    CHECK(http_url_decode("", 0, out, 1) == 0 && out[0] == '\0');
}

static void test_hidden_paths(void) {
    CHECK(http_path_is_hidden("/") == 0);
    CHECK(http_path_is_hidden("/a/b.txt") == 0);
    CHECK(http_path_is_hidden("/a/b.") == 0);
    CHECK(http_path_is_hidden("/a/./b") == 0);
    CHECK(http_path_is_hidden("/.git/config") == 1);
    CHECK(http_path_is_hidden("/.env") == 1);
    CHECK(http_path_is_hidden("/docs/.htpasswd") == 1);
    CHECK(http_path_is_hidden("/docs/.hidden/x.txt") == 1);
    CHECK(http_path_is_hidden("//.git//HEAD") == 1);
    CHECK(http_path_is_hidden("/...") == 1);
    CHECK(http_path_is_hidden("/.well-known/security.txt") == 0);
    CHECK(http_path_is_hidden("//.well-known/acme-challenge/t") == 0);
    CHECK(http_path_is_hidden("/.well-known/.secret") == 1);
    CHECK(http_path_is_hidden("/docs/.well-known/x") == 1); /* only at the top, per RFC 8615 */
    CHECK(http_path_is_hidden("/.well-knownx") == 1);

    http_request r; /* an encoded dot decodes first, then is caught */
    CHECK(parse("GET /%2egit/config HTTP/1.1\r\nHost: a\r\n\r\n", &r) == PARSE_OK);
    CHECK(http_path_is_hidden(r.path) == 1);
}

static void test_helpers(void) {
    CHECK(strncmp(http_mime_type("/x/index.HTML"), "text/html", 9) == 0);
    CHECK(strcmp(http_mime_type("/a.png"), "image/png") == 0);
    CHECK(strcmp(http_mime_type("/dir.d/noext"), "application/octet-stream") == 0);
    CHECK(strncmp(http_mime_type("/app.mjs"), "text/javascript", 15) == 0);
    CHECK(strcmp(http_mime_type("/a.AVIF"), "image/avif") == 0);
    CHECK(strcmp(http_mime_type("/f.woff"), "font/woff") == 0);
    CHECK(strcmp(http_mime_type("/f.woff2"), "font/woff2") == 0);
    CHECK(strcmp(http_mime_type("/site.webmanifest"), "application/manifest+json") == 0);
    CHECK(strcmp(http_mime_type("/a.tar.gz"), "application/gzip") == 0);
    CHECK(strcmp(http_mime_type("/subs/en.vtt"), "text/vtt; charset=utf-8") == 0);
    CHECK(strcmp(http_mime_type("/clip.MOV"), "video/quicktime") == 0);
    CHECK(strcmp(http_mime_type("/clip.m4v"), "video/mp4") == 0);
    CHECK(strcmp(http_mime_type("/clip.ogv"), "video/ogg") == 0);
    CHECK(strcmp(http_mime_type("/song.m4a"), "audio/mp4") == 0);
    CHECK(strcmp(http_mime_type("/song.aac"), "audio/aac") == 0);
    CHECK(strcmp(http_mime_type("/song.flac"), "audio/flac") == 0);
    CHECK(strcmp(http_mime_type("/song.opus"), "audio/ogg") == 0);
    CHECK(strcmp(http_mime_type("/song.oga"), "audio/ogg") == 0);

    char head[512];
    CHECK(http_format_head(head, sizeof head, 404, "text/html", 5, 0, "") > 0);
    CHECK(strstr(head, "\r\nX-Content-Type-Options: nosniff\r\n") != NULL);
    CHECK(http_format_head(head, sizeof head, 304, NULL, -1, 1, "ETag: \"a\"\r\n") > 0);
    CHECK(strstr(head, "\r\nX-Content-Type-Options: nosniff\r\n") != NULL);
    char buf[512];
    int n = http_format_head(buf, sizeof buf, 404, "text/plain", 7, 0, "");
    CHECK(n > 0);
    CHECK(strncmp(buf, "HTTP/1.1 404 Not Found\r\n", 24) == 0);
    CHECK(strstr(buf, "Content-Length: 7\r\n") != NULL);
    CHECK(strstr(buf, "Connection: close\r\n") != NULL);
    CHECK(n >= 4 && memcmp(buf + n - 4, "\r\n\r\n", 4) == 0);
    CHECK(http_format_head(buf, 16, 200, "text/plain", 1, 1, "") == -1);
}

/* Parses a request with one header "name: <value of len bytes>" followed by "If-None-Match: \"n\"", and
 * returns 1 if it was accepted. The value is fill repeated after prefix. */
static int parse_with_value(const char *name, const char *prefix, char fill, size_t len, http_request *r) {
    static char value[MAX_ETAGS_LEN + 8], req[MAX_ETAGS_LEN + 128];
    size_t pn = strlen(prefix);
    memcpy(value, prefix, pn);
    memset(value + pn, fill, len - pn);
    value[len] = '\0';
    snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: a\r\n%s: %s\r\nIf-None-Match: \"n\"\r\n\r\n", name, value);
    return parse(req, r) == PARSE_OK;
}

/* A copied header value is kept up to one byte less than its buffer, which leaves room for the NUL, and
 * dropped from its full size up. Kept at the full size, it would end without a NUL inside its own array, so
 * reading it runs on into the next field, and the NUL written past it lands on that field's first byte. */
static void test_header_value_limits(void) {
    http_request r;
    CHECK(parse_with_value("Range", "bytes=0-", '9', MAX_RANGE_LEN - 1, &r));
    CHECK(strlen(r.range) == MAX_RANGE_LEN - 1 && strcmp(r.if_none_match, "\"n\"") == 0);
    CHECK(parse_with_value("Range", "bytes=0-", '9', MAX_RANGE_LEN, &r));
    CHECK(r.range[0] == '\0' && strcmp(r.if_none_match, "\"n\"") == 0);
    CHECK(parse_with_value("If-Modified-Since", "", 'x', MAX_DATE_LEN - 1, &r));
    CHECK(strlen(r.if_modified_since) == MAX_DATE_LEN - 1);
    CHECK(parse_with_value("If-Modified-Since", "", 'x', MAX_DATE_LEN, &r) && r.if_modified_since[0] == '\0');
    CHECK(parse_with_value("If-Range", "\"", 'x', MAX_ETAGS_LEN - 1, &r));
    CHECK(strlen(r.if_range) == MAX_ETAGS_LEN - 1 && r.has_if_range);
    CHECK(parse_with_value("If-Range", "\"", 'x', MAX_ETAGS_LEN, &r) && r.if_range[0] == '\0' && r.has_if_range);
    CHECK(parse_with_value("If-Unmodified-Since", "", 'x', MAX_DATE_LEN, &r) && r.if_unmodified_since[0] == '\0');
    /* A list is held to the same limit once its lines are joined: "\"n\"" and ", " take 5 bytes. */
    CHECK(parse_with_value("If-None-Match", "\"", 'x', MAX_ETAGS_LEN - 6, &r));
    CHECK(strlen(r.if_none_match) == MAX_ETAGS_LEN - 1);
    CHECK(parse_with_value("If-None-Match", "\"", 'x', MAX_ETAGS_LEN - 5, &r));
    CHECK(r.if_none_match[0] == '\0' && r.has_if_none_match);
    /* Spaces and tabs around a value are not part of it. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nRange:\t bytes=0-5 \t\r\nIf-Range: \t\"e\"\t\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.range, "bytes=0-5") == 0 && strcmp(r.if_range, "\"e\"") == 0);
}

static void test_range(void) {
    long long a, b;
    CHECK(http_parse_range("bytes=0-499", 1000, &a, &b) == 1 && a == 0 && b == 499);
    CHECK(http_parse_range("bytes=500-", 1000, &a, &b) == 1 && a == 500 && b == 999);
    CHECK(http_parse_range("bytes=-200", 1000, &a, &b) == 1 && a == 800 && b == 999);
    CHECK(http_parse_range("bytes=-5000", 1000, &a, &b) == 1 && a == 0 && b == 999);
    CHECK(http_parse_range("bytes=900-5000", 1000, &a, &b) == 1 && a == 900 && b == 999);
    CHECK(http_parse_range("bytes=999-999", 1000, &a, &b) == 1 && a == 999 && b == 999);
    /* A last position equal to the size, one past the last byte, is clamped like any larger one (RFC 9110
     * section 14.1.2). Every end past the file was far past it, so clamping only ends above the size still
     * passed, and "bytes=0-1000" of 1,000 bytes promised 1,001 and cut the connection after the 1,000th. */
    CHECK(http_parse_range("bytes=0-1000", 1000, &a, &b) == 1 && a == 0 && b == 999);
    CHECK(http_parse_range("bytes=999-1000", 1000, &a, &b) == 1 && a == 999 && b == 999);
    CHECK(http_parse_range("bytes=0-1001", 1000, &a, &b) == 1 && a == 0 && b == 999);
    CHECK(http_parse_range("bytes=-1000", 1000, &a, &b) == 1 && a == 0 && b == 999);
    CHECK(http_parse_range("bytes=-999", 1000, &a, &b) == 1 && a == 1 && b == 999);
    CHECK(http_parse_range("bytes=1000-", 1000, &a, &b) == -1);
    CHECK(http_parse_range("bytes=1000-1000", 1000, &a, &b) == -1);
    CHECK(http_parse_range("bytes=-0", 1000, &a, &b) == -1);
    CHECK(http_parse_range("bytes=0-", 0, &a, &b) == -1);
    /* A suffix of an empty file is satisfiable (RFC 9110 section 14.1.1) but empty: the whole file, not 416. */
    CHECK(http_parse_range("bytes=-5", 0, &a, &b) == 0);
    CHECK(http_parse_range("bytes=-0", 0, &a, &b) == -1);
    CHECK(http_parse_range("bytes=5-3", 1000, &a, &b) == 0);
    CHECK(http_parse_range("bytes=0-1,5-6", 1000, &a, &b) == 0);
    CHECK(http_parse_range("items=0-1", 1000, &a, &b) == 0);
    CHECK(http_parse_range("Bytes=0-1", 1000, &a, &b) == 1 && a == 0 && b == 1); /* unit is case insensitive */
    CHECK(http_parse_range("BYTES=-1", 1000, &a, &b) == 1 && a == 999 && b == 999);
    CHECK(http_parse_range("bytes=", 1000, &a, &b) == 0);
    CHECK(http_parse_range("bytes=-", 1000, &a, &b) == 0);
    /* Positions past 18 digits saturate: a huge first-pos is past the end, a huge last-pos or
     * suffix length means the rest of the file, as for any other value beyond the end. */
    CHECK(http_parse_range("bytes=1234567890123456789-", 1000, &a, &b) == -1);
    CHECK(http_parse_range("bytes=0-99999999999999999999999999", 1000, &a, &b) == 1 && a == 0 && b == 999);
    CHECK(http_parse_range("bytes=10-9223372036854775807", 1000, &a, &b) == 1 && a == 10 && b == 999);
    CHECK(http_parse_range("bytes=-99999999999999999999999999", 1000, &a, &b) == 1 && a == 0 && b == 999);
    CHECK(http_parse_range("bytes=0000000000000000000005-9", 1000, &a, &b) == 1 && a == 5 && b == 9);
    /* Both ends past 18 digits saturate to one value: last < first must still be seen, and ignored. */
    CHECK(http_parse_range("bytes=20000000000000000000-10000000000000000000", 1000, &a, &b) == 0);
    CHECK(http_parse_range("bytes=10000000000000000001-10000000000000000000", 1000, &a, &b) == 0);
    CHECK(http_parse_range("bytes=10000000000000000000-10000000000000000000", 1000, &a, &b) == -1);
    CHECK(http_parse_range("bytes=10000000000000000000-0010000000000000000001", 1000, &a, &b) == -1);
    CHECK(http_parse_range("bytes=0005-0000000000000000000003", 1000, &a, &b) == 0);
    CHECK(http_parse_range("bytes=0-1x", 1000, &a, &b) == 0);
    /* Empty list elements are ignored (RFC 9110 section 5.6.1.2), so these are each one range. */
    CHECK(http_parse_range("bytes=0-99,", 1000, &a, &b) == 1 && a == 0 && b == 99);
    CHECK(http_parse_range("bytes=, 500-", 1000, &a, &b) == 1 && a == 500 && b == 999);
    CHECK(http_parse_range("bytes=,,-200 , ,", 1000, &a, &b) == 1 && a == 800 && b == 999);
    CHECK(http_parse_range("bytes=2000-,", 1000, &a, &b) == -1);
    CHECK(http_parse_range("bytes=,", 1000, &a, &b) == 0);
    CHECK(http_parse_range("bytes=0-1,,5-6", 1000, &a, &b) == 0); /* still two ranges */
    CHECK(http_parse_range("bytes=0-1,x", 1000, &a, &b) == 0);
}

static void test_conditional_helpers(void) {
    CHECK(http_parse_date("Sun, 06 Nov 1994 08:49:37 GMT") == 784111777LL);
    CHECK(http_parse_date("Thu, 01 Jan 1970 00:00:00 GMT") == 0);
    CHECK(http_parse_date("Mon, 06 Nov 1994 08:49:37 GMT") == HTTP_DATE_INVALID); /* wrong weekday */
    CHECK(http_parse_date("Sun, 06 Nov 1994 08:49:37 UTC") == HTTP_DATE_INVALID);
    /* The two obsolete forms, which a recipient MUST also accept (RFC 9110 section 5.6.7). */
    CHECK(http_parse_date("Sunday, 06-Nov-94 08:49:37 GMT") == 784111777LL);
    CHECK(http_parse_date("Sun Nov  6 08:49:37 1994") == 784111777LL);
    CHECK(http_parse_date("Tuesday, 29-Feb-00 12:00:00 GMT") == 951825600LL); /* 2000, not 2100 */
    /* "70" is within 50 years ahead, so it is 2070, not 1970 */
    CHECK(http_parse_date("Wednesday, 01-Jan-70 00:00:00 GMT") == 3155760000LL);
    CHECK(http_parse_date("Thursday, 01-Jan-70 00:00:00 GMT") == HTTP_DATE_INVALID);
    /* The 50 year rule counts the whole date, not just the year: 31 December of the year 50 years ahead
     * is more than 50 years away (unless today is its last second), so it is a date 50 years back, and
     * 1 January of that year is less than 50 years away, so it stays ahead. */
    {
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        int y = tm.tm_year + 1900;
        static const char *const wd[] = {"Sunday", "Monday", "Tuesday", "Wednesday",
                                         "Thursday", "Friday", "Saturday"};
        struct tm back = {.tm_year = y - 50 - 1900, .tm_mon = 11, .tm_mday = 31, .tm_hour = 23, .tm_min = 59,
                          .tm_sec = 59};
        long long t_back = (long long)timegm(&back); /* also sets tm_wday */
        char v[64];
        snprintf(v, sizeof v, "%s, 31-Dec-%02d 23:59:59 GMT", wd[back.tm_wday], (y + 50) % 100);
        CHECK(http_parse_date(v) == t_back);
        struct tm ahead = {.tm_year = y + 50 - 1900, .tm_mon = 0, .tm_mday = 1};
        long long t_ahead = (long long)timegm(&ahead);
        snprintf(v, sizeof v, "%s, 01-Jan-%02d 00:00:00 GMT", wd[ahead.tm_wday], (y + 50) % 100);
        CHECK(http_parse_date(v) == t_ahead);
    }
    CHECK(http_parse_date("Thu Jan  1 00:00:00 1970") == 0);
    CHECK(http_parse_date("Monday, 06-Nov-94 08:49:37 GMT") == HTTP_DATE_INVALID);  /* wrong weekday */
    CHECK(http_parse_date("Sun, 06-Nov-94 08:49:37 GMT") == HTTP_DATE_INVALID);     /* RFC 850 needs the full name */
    CHECK(http_parse_date("Sunday, 06-Nov-94 08:49:37 UTC") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Sunday, 06-Nov-1994 08:49:37 GMT") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Sun Nov 6 08:49:37 1994") == HTTP_DATE_INVALID);         /* the day is padded to two */
    CHECK(http_parse_date("Sun Nov  6 08:49:37 1994 GMT") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Mon Nov  6 08:49:37 1994") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Sun Nov  6 24:49:37 1994") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Sun Nov 6  08:49:37 1994") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Sat, 29 Feb 2025 00:00:00 GMT") == HTTP_DATE_INVALID);
    /* A day past the end of its month is refused, not read as the first of the next one. Each is given the
     * weekday of that next day, so the weekday check alone would let it through: 29 February is a leap day
     * only in a year divisible by 4 that is not a century, or one divisible by 400. */
    CHECK(http_parse_date("Thu, 29 Feb 1900 00:00:00 GMT") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Mon, 29 Feb 2100 00:00:00 GMT") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Tue, 29 Feb 2000 00:00:00 GMT") == 951782400LL);
    CHECK(http_parse_date("Tue, 29 Feb 2400 00:00:00 GMT") == 13574563200LL);
    CHECK(http_parse_date("Fri, 31 Apr 2026 00:00:00 GMT") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Wed, 31 Jun 2026 00:00:00 GMT") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Thu Sep 31 00:00:00 2026") == HTTP_DATE_INVALID);
    CHECK(http_parse_date("Sun, 00 Nov 1994 08:49:37 GMT") == HTTP_DATE_INVALID);
    /* Dates before 1970 are dates too, negative ones, and -1 is one of them: an If-Unmodified-Since from
     * before 1970 was taken for one that does not parse and ignored, so the file was sent, not a 412. */
    CHECK(http_parse_date("Wed, 31 Dec 1969 23:59:59 GMT") == -1);
    CHECK(http_parse_date("Sun, 06 Nov 1960 08:49:37 GMT") == -288803423LL);
    CHECK(http_parse_date("Wed Dec 31 23:59:59 1969") == -1);
    char d[64];
    CHECK(http_format_date(d, sizeof d, 784111777LL) > 0 && strcmp(d, "Sun, 06 Nov 1994 08:49:37 GMT") == 0);
    int roundtrip = 1; /* format then parse, every 37 days and an hour, through 2100 */
    for (long long t = 0; t < 4102444800LL && roundtrip; t += 86400LL * 37 + 3601)
        roundtrip = http_format_date(d, sizeof d, t) > 0 && http_parse_date(d) == t;
    CHECK(roundtrip);
    CHECK(http_etag_matches("\"abc\"", "\"abc\""));
    CHECK(http_etag_matches("\"x\", W/\"abc\"", "\"abc\""));
    CHECK(http_etag_matches("*", "\"abc\""));
    CHECK(http_etag_matches(" * ", "\"abc\""));
    CHECK(!http_etag_matches("*abc", "\"abc\"")); /* "*" only counts as the whole value */
    CHECK(!http_etag_matches("*, \"x\"", "\"abc\""));
    CHECK(!http_etag_matches("\"x\", *", "\"abc\""));
    CHECK(!http_etag_matches("\"abcd\"", "\"abc\""));
    CHECK(!http_etag_matches("abc", "\"abc\""));
    CHECK(!http_etag_matches("\"ab", "\"abc\""));
    /* A malformed list never matches, even when the tag appears in it. */
    CHECK(!http_etag_matches("\"abc\"junk", "\"abc\""));
    CHECK(!http_etag_matches("\"x\"\"abc\"", "\"abc\""));   /* no comma between tags */
    CHECK(!http_etag_matches("\"abc\" \"x\"", "\"abc\""));
    CHECK(!http_etag_matches("\"abc\", \"x", "\"abc\""));    /* unterminated later tag */
    CHECK(http_etag_matches(" \"x\" , \"abc\" ,", "\"abc\"")); /* OWS and empty elements are fine */
    /* If-Match compares strongly: a weak tag on either side never matches. */
    CHECK(http_etag_matches_strong("\"x\", \"abc\"", "\"abc\""));
    CHECK(http_etag_matches_strong("*", "\"abc\""));
    CHECK(!http_etag_matches_strong("W/\"abc\"", "\"abc\""));
    CHECK(!http_etag_matches_strong("\"abc\"", "W/\"abc\""));
    CHECK(!http_etag_matches_strong("\"abc\"junk", "\"abc\""));
    http_request r;
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nRange: bytes=1-2\r\nIf-None-Match: \"e\"\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.range, "bytes=1-2") == 0 && strcmp(r.if_none_match, "\"e\"") == 0 && r.if_range[0] == 0);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nRange: bytes=1-2\r\nRange: bytes=3-4\r\n\r\n", &r) == PARSE_OK);
    CHECK(r.range[0] == 0); /* two Range headers: ambiguous, so neither is used */
    CHECK(!r.has_if_range);
    /* An If-Range that is dropped is still known to have been sent, so the range is not served. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nIf-Range: \"a\"\r\nIf-Range: \"a\"\r\n\r\n", &r) == PARSE_OK);
    CHECK(r.if_range[0] == 0 && r.has_if_range);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nIf-Range:\r\n\r\n", &r) == PARSE_OK);
    CHECK(r.if_range[0] == 0 && r.has_if_range);
    CHECK(!r.has_if_none_match);
    /* If-None-Match and If-Match are lists, so their lines are joined into one (RFC 9110 section 5.3). */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nIf-None-Match: \"a\"\r\nIf-None-Match: \"b\"\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.if_none_match, "\"a\", \"b\"") == 0 && r.has_if_none_match);
    /* An empty line drops the list, and a later line does not bring part of it back. */
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nIf-None-Match:\r\nIf-None-Match: \"b\"\r\n\r\n", &r) == PARSE_OK);
    CHECK(r.if_none_match[0] == 0 && r.has_if_none_match);
    CHECK(!r.has_if_match);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nIf-Match: \"a\"\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.if_match, "\"a\"") == 0 && r.has_if_match);
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nIf-Match: \"a\"\r\nIf-Match: \"a\"\r\n\r\n", &r) == PARSE_OK);
    CHECK(strcmp(r.if_match, "\"a\", \"a\"") == 0 && r.has_if_match);
    {
        /* Lines that together pass the limit drop the whole list, and a third line does not start a new one. */
        char req[1600], big[400];
        memset(big, 'x', sizeof big - 1);
        big[sizeof big - 1] = '\0';
        snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: a\r\nIf-Match: \"%s\"\r\nIf-Match: \"%s\"\r\nIf-Match: \"a\"\r\n\r\n",
                 big, big);
        CHECK(parse(req, &r) == PARSE_OK && r.if_match[0] == 0 && r.has_if_match);
    }
    CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\nIf-Unmodified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n", &r) ==
          PARSE_OK);
    CHECK(strcmp(r.if_unmodified_since, "Sun, 06 Nov 1994 08:49:37 GMT") == 0);
}

int main(void) {
    test_basic_get();
    test_incomplete();
    test_methods();
    test_keep_alive_rules();
    test_target();
    test_absolute_form();
    test_versions_and_headers();
    test_nul_in_headers();
    test_control_chars_in_headers();
    test_host_value();
    test_limits();
    test_pipelining();
    test_leading_empty_lines();
    test_path_safety();
    test_url_decode();
    test_hidden_paths();
    test_helpers();
    test_header_value_limits();
    test_range();
    test_conditional_helpers();
    printf("%d/%d parser checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
