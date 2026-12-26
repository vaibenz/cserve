/*
 * fuzz_http.c: coverage guided fuzzing of the request parser (libFuzzer).
 *
 *   make fuzz FUZZ_TIME=60
 *
 * Built with AddressSanitizer and UndefinedBehaviorSanitizer, so any out of
 * bounds access, overflow or other undefined behaviour stops the run. On top
 * of "does not crash", each input is checked against properties the server
 * depends on:
 *
 *   1. The verdict depends only on the request head. Parsing exactly the head,
 *      or the head followed by whatever comes next (the start of a pipelined
 *      request), gives the same result and the same fields.
 *   2. A head is never judged before it is complete: every prefix shorter than
 *      the head is INCOMPLETE (or TOO_LARGE once over the size limit).
 *   3. An accepted request is well formed: the head ends in CRLFCRLF, the path
 *      is absolute and NUL terminated, the version is 1.0 or 1.1. Its last
 *      segment length and query are what the raw target says: the decoded text
 *      after the last raw '/', which the directory redirect reads back from
 *      the end of the path, and the query as sent, up to any fragment. And
 *      its body ends where a separate reading of the head says: no
 *      Transfer-Encoding line, and the value of every Content-Length line
 *      (0 without one) as its body length, so no request can be smuggled.
 *      Its method, version and keep_alive are what a separate reading of the
 *      request line and of every Connection line gives: kept unless a
 *      Connection element is the token "close", and for HTTP/1.0 only when
 *      one is "keep-alive". Its condition headers hold what a separate reading
 *      of their lines gives: Range, If-Range and the dates from their one line,
 *      dropped when empty, too long or sent twice, the If-None-Match and
 *      If-Match lines joined with ", ", dropped whole when one is empty or the
 *      list too long, and each "was it sent" flag set by any line at all.
 *   4. http_path_is_safe agrees with a separate, simple reimplementation of
 *      the rule (no ".." segment, no backslash, absolute), and so does
 *      http_path_is_hidden (a segment starting with a dot, other than "." and
 *      "..", hides the file, unless it is a leading "/.well-known").
 *   5. Percent encoding round trips: any bytes without NUL, encoded as %XX and
 *      decoded, come back unchanged. So do they through http_url_encode, which
 *      builds the directory redirect's Location: its output is one path segment
 *      of visible ASCII with no '/' or ':', it fits a buffer of exactly its
 *      length plus the NUL, and not one byte smaller.
 *   6. A satisfiable Range lies inside the file (0 <= first <= last < size),
 *      and writing it back out as "bytes=first-last" parses to the same range.
 *      And every verdict, range, 416 or whole file, is the one a separate
 *      reading of the rule gives, which keeps the positions as digit strings
 *      instead of saturating them.
 *   7. The condition headers mean one thing. Any date that parses is canonical:
 *      formatting it again gives back the exact input, so a parsed
 *      If-Modified-Since always means one instant. And an If-None-Match or
 *      If-Match list matches a tag exactly when a separate, character at a time
 *      reading of the list rule says so: "*" alone, or a well formed list of
 *      quoted tags that holds it, with a weak tag never matching strongly.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../src/http.h"

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) __builtin_trap();                                                             \
    } while (0)

/* Every field of the request, the condition headers and their "was it sent" flags included: those
 * decide between a 412, a 304 and a full answer, so a byte after the head must not change them either. */
static int same_request(const http_request *a, const http_request *b) {
    return a->method == b->method && strcmp(a->path, b->path) == 0 && strcmp(a->query, b->query) == 0 &&
           a->last_segment_len == b->last_segment_len && a->version_minor == b->version_minor &&
           a->keep_alive == b->keep_alive && a->content_length == b->content_length &&
           a->header_len == b->header_len && strcmp(a->range, b->range) == 0 &&
           strcmp(a->if_none_match, b->if_none_match) == 0 && a->has_if_none_match == b->has_if_none_match &&
           strcmp(a->if_modified_since, b->if_modified_since) == 0 && strcmp(a->if_range, b->if_range) == 0 &&
           a->has_if_range == b->has_if_range && strcmp(a->if_match, b->if_match) == 0 &&
           a->has_if_match == b->has_if_match && strcmp(a->if_unmodified_since, b->if_unmodified_since) == 0;
}

/* The path rule written a second, deliberately naive way. */
static int naive_safe(const char *path) {
    if (path[0] != '/') return 0;
    if (strchr(path, '\\')) return 0;
    size_t n = strlen(path);
    for (size_t i = 0; i + 1 < n + 1; i++) {
        int seg_start = i == 0 || path[i - 1] == '/';
        if (seg_start && path[i] == '.' && i + 1 < n && path[i + 1] == '.' && (i + 2 == n || path[i + 2] == '/'))
            return 0;
    }
    return 1;
}

/* The dotfile rule written a second way: split the path on '/', drop empty segments, and look at each.
 * A wrong answer here either serves .git/ or .env, or hides /.well-known/ from an ACME challenge. */
static int naive_hidden(const char *path) {
    char copy[MAX_PATH_LEN];
    snprintf(copy, sizeof copy, "%s", path);
    int index = 0;
    for (char *save = NULL, *seg = strtok_r(copy, "/", &save); seg; seg = strtok_r(NULL, "/", &save), index++) {
        if (seg[0] != '.' || strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0) continue;
        if (index == 0 && strcmp(seg, ".well-known") == 0) continue;
        return 1;
    }
    return 0;
}

/* The entity tag list rule written a second way, as a state machine over single characters: OWS and commas
 * between elements, each element "..." or W/"...", and after it only OWS before a comma or the end. Anything
 * else makes the whole list malformed, which matches nothing: a 304 or a pass of If-Match must never come
 * from a list the server cannot read. "*" counts only as the whole value. */
static int naive_etag_match(const char *list, const char *etag, int strong) {
    size_t n = strlen(list), a = 0, b = n;
    while (a < b && (list[a] == ' ' || list[a] == '\t')) a++;
    while (b > a && (list[b - 1] == ' ' || list[b - 1] == '\t')) b--;
    if (b - a == 1 && list[a] == '*') return 1;
    enum { BETWEEN, W, SLASH, TAG, AFTER } st = BETWEEN;
    int weak = 0, matched = 0;
    size_t start = 0, elen = strlen(etag);
    for (size_t i = 0; i < n; i++) {
        char c = list[i];
        switch (st) {
        case BETWEEN:
            if (c == ' ' || c == '\t' || c == ',') break;
            if (c == 'W') { weak = 1; st = W; break; }
            if (c != '"') return 0;
            weak = 0;
            start = i;
            st = TAG;
            break;
        case W:
            if (c != '/') return 0;
            st = SLASH;
            break;
        case SLASH:
            if (c != '"') return 0;
            start = i;
            st = TAG;
            break;
        case TAG:
            if (c != '"') break;
            if (!(strong && weak) && i + 1 - start == elen && memcmp(list + start, etag, elen) == 0) matched = 1;
            st = AFTER;
            break;
        case AFTER:
            if (c == ',') st = BETWEEN;
            else if (c != ' ' && c != '\t') return 0;
            break;
        }
    }
    return (st == BETWEEN || st == AFTER) && matched;
}

/* Compares a run of decimal digits, of any length, with x >= 0: <0, 0 or >0. */
static int cmp_dec(const char *d, size_t n, long long x) {
    while (n > 0 && *d == '0') d++, n--;
    char xs[32];
    int xn = snprintf(xs, sizeof xs, "%lld", x);
    if (x == 0) xn = 0; /* "0" with its zero stripped, like the digits */
    if (n != (size_t)xn) return n < (size_t)xn ? -1 : 1;
    return memcmp(d, xs, n);
}

/* The Range rule written a second way, with no saturation: positions stay digit strings and are only
 * compared, as text, with each other and with the size, and turned into numbers once they are known to be
 * below the size. "bytes=" in any case, OWS and commas, one first-last or -suffix, then only OWS and
 * commas. Returns what http_parse_range must: 1 with the range, -1 for a 416, 0 to send the whole file. */
static int naive_range(const char *v, long long size, long long *first, long long *last) {
    static const char unit[] = "bytes";
    for (int i = 0; i < 5; i++) /* letters only, so case folding cannot make another byte match */
        if (v[i] != unit[i] && v[i] != unit[i] - 'a' + 'A') return 0;
    if (v[5] != '=') return 0;
    const char *p = v + 6;
    while (*p == ' ' || *p == '\t' || *p == ',') p++;
    const char *as = p, *bs;
    size_t an = 0, bn = 0;
    while (p[an] >= '0' && p[an] <= '9') an++;
    p += an;
    if (*p++ != '-') return 0;
    bs = p;
    while (p[bn] >= '0' && p[bn] <= '9') bn++;
    p += bn;
    if (an == 0 && bn == 0) return 0;
    while (*p == ' ' || *p == '\t' || *p == ',') p++;
    if (*p != '\0') return 0;
    if (an == 0) { /* the last bn digits' worth of bytes */
        if (cmp_dec(bs, bn, 0) == 0) return -1;
        if (size == 0) return 0;
        *first = cmp_dec(bs, bn, size) >= 0 ? 0 : size - strtoll(bs, NULL, 10);
        *last = size - 1;
        return 1;
    }
    if (bn > 0) { /* last < first is invalid: compared as numbers of any length */
        const char *x = bs, *y = as;
        size_t xn = bn, yn = an;
        while (xn > 0 && *x == '0') x++, xn--;
        while (yn > 0 && *y == '0') y++, yn--;
        if (xn < yn || (xn == yn && memcmp(x, y, xn) < 0)) return 0;
    }
    if (cmp_dec(as, an, size) >= 0) return -1;
    *first = strtoll(as, NULL, 10);
    *last = bn == 0 || cmp_dec(bs, bn, size) >= 0 ? size - 1 : strtoll(bs, NULL, 10);
    return 1;
}

/* What the parser must report about the target, found again from the raw request line: the decoded text
 * after the last raw '/' of the path (the directory redirect's Location is built from that many bytes at the
 * end of req->path) and the raw query. Absolute form loses its scheme and authority first; "*" and the
 * CONNECT authority form have no path of their own. Decoding is one byte per %XX, no more checks: the
 * parser already accepted the target. */
static void check_target_fields(const char *line, const http_request *req) {
    const char *sp1 = strchr(line, ' ');
    const char *t = sp1 + 1, *te = strchr(t, ' ');
    size_t tn = (size_t)(te - t);
    if (tn > 7 && strncasecmp(t, "http://", 7) == 0) t += 7, tn -= 7;
    else if (tn > 8 && strncasecmp(t, "https://", 8) == 0) t += 8, tn -= 8;
    else if (t[0] != '/') tn = 0;
    else goto origin;
    while (tn > 0 && *t != '/' && *t != '?' && *t != '#') t++, tn--; /* the authority, or all of "*" */
origin:;
    size_t pn = 0;
    while (pn < tn && t[pn] != '?' && t[pn] != '#') pn++;
    size_t seg = pn;
    while (seg > 0 && t[seg - 1] != '/') seg--;
    char dec[MAX_PATH_LEN];
    size_t dn = 0;
    for (size_t i = seg; i < pn; i++) {
        if (t[i] == '%') {
            char hx[3] = {t[i + 1], t[i + 2], '\0'};
            dec[dn++] = (char)strtol(hx, NULL, 16);
            i += 2;
        } else {
            dec[dn++] = t[i];
        }
    }
    size_t plen = strlen(req->path);
    CHECK(req->last_segment_len == dn && dn <= plen && memcmp(req->path + plen - dn, dec, dn) == 0);
    size_t qs = pn < tn && t[pn] == '?' ? pn + 1 : tn, qe = qs;
    while (qe < tn && t[qe] != '#') qe++;
    CHECK(strlen(req->query) == qe - qs && memcmp(req->query, t + qs, qe - qs) == 0);
}

/* 1 if the header name n[0..len) is want, compared a byte at a time with ASCII letters folded to lower case. */
static int naive_name_is(const char *n, size_t len, const char *want) {
    if (len != strlen(want)) return 0;
    for (size_t i = 0; i < len; i++) {
        char c = n[i] >= 'A' && n[i] <= 'Z' ? (char)(n[i] - 'A' + 'a') : n[i];
        if (c != want[i]) return 0;
    }
    return 1;
}

/* Where an accepted request's body ends, read again from the raw head: no Transfer-Encoding line at all, since
 * bodies are only ever framed by length here, and a body length that is the value of every Content-Length line,
 * or 0 without one. Request smuggling is two parsers disagreeing on exactly this, so a front proxy that frames
 * the body by Transfer-Encoding while the server takes it for the next request must never get an OK. */
static void check_framing(const char *h, size_t n, const http_request *req) {
    const char *p = memchr(h, '\n', n) + 1, *end = h + n - 2; /* past the request line, before the empty line */
    int saw_length = 0;
    while (p < end) {
        const char *eol = p;
        while (eol[0] != '\r' || eol[1] != '\n') eol++;
        const char *colon = memchr(p, ':', (size_t)(eol - p));
        const char *v = colon + 1, *ve = eol;
        while (v < ve && (*v == ' ' || *v == '\t')) v++;
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
        CHECK(!naive_name_is(p, (size_t)(colon - p), "transfer-encoding"));
        if (naive_name_is(p, (size_t)(colon - p), "content-length")) {
            CHECK(ve > v);
            for (const char *d = v; d < ve; d++) CHECK(*d >= '0' && *d <= '9');
            CHECK(cmp_dec(v, (size_t)(ve - v), req->content_length) == 0);
            saw_length = 1;
        }
        p = eol + 2;
    }
    if (!saw_length) CHECK(req->content_length == 0);
}

/* What the request line and the Connection lines say, read again from the raw head: the method is GET or HEAD
 * only when it is exactly that, the version is 1.0 only for "HTTP/1.0", and the connection is kept unless a
 * Connection line lists the token "close", and for HTTP/1.0 only when one lists "keep-alive". Each comma
 * separated element is one token once spaces and tabs around it are gone, in whatever line it comes. This
 * decides whether a connection closes after its answer, and a close the client never asked for, or a kept
 * connection it thinks is closing, puts the two out of step about where the next answer starts. */
static void check_line_and_connection(const char *h, size_t n, const http_request *req) {
    const char *eol = memchr(h, '\r', n), *sp = memchr(h, ' ', n);
    size_t mlen = (size_t)(sp - h);
    http_method m = M_OTHER;
    if (mlen == 3 && memcmp(h, "GET", 3) == 0) m = M_GET;
    if (mlen == 4 && memcmp(h, "HEAD", 4) == 0) m = M_HEAD;
    CHECK(req->method == m);
    int minor = memcmp(eol - 8, "HTTP/1.0", 8) == 0 ? 0 : 1;
    CHECK(req->version_minor == minor);
    int close = 0, keep = 0;
    const char *p = eol + 2, *end = h + n - 2;
    while (p < end) {
        const char *le = p;
        while (le[0] != '\r' || le[1] != '\n') le++;
        const char *colon = memchr(p, ':', (size_t)(le - p));
        if (naive_name_is(p, (size_t)(colon - p), "connection")) {
            for (const char *t = colon + 1; t <= le;) {
                const char *te = t;
                while (te < le && *te != ',') te++;
                const char *a = t, *b = te;
                while (a < b && (*a == ' ' || *a == '\t')) a++;
                while (b > a && (b[-1] == ' ' || b[-1] == '\t')) b--;
                if (naive_name_is(a, (size_t)(b - a), "close")) close = 1;
                if (naive_name_is(a, (size_t)(b - a), "keep-alive")) keep = 1;
                t = te + 1;
            }
        }
        p = le + 2;
    }
    CHECK(req->keep_alive == (minor == 1 ? !close : keep && !close));
}

/* The value an accepted request must carry for one condition header, read again from the raw head, and whether
 * any line of it was sent. A single value (Range, If-Range, the dates) is kept only from the one line that holds
 * it, when it is not empty and leaves room for the NUL in its cap bytes; a second line drops it, since two Range
 * lines are ambiguous. A list (If-None-Match, If-Match) is every line joined with ", ", and one empty line, or a
 * list too long once joined, drops the whole list. A value that is dropped must stay dropped: what is left of it
 * could earn a 304, pass If-Match or select a range the full set of lines would not. */
static void expect_value(const char *h, size_t n, const char *name, int list, size_t cap, char *out, int *sent) {
    const char *p = memchr(h, '\n', n) + 1, *end = h + n - 2;
    size_t len = 0;
    int lines = 0, bad = 0;
    while (p < end) {
        const char *eol = p;
        while (eol[0] != '\r' || eol[1] != '\n') eol++;
        const char *colon = memchr(p, ':', (size_t)(eol - p));
        const char *v = colon + 1, *ve = eol;
        while (v < ve && (*v == ' ' || *v == '\t')) v++;
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
        if (naive_name_is(p, (size_t)(colon - p), name)) {
            size_t vn = (size_t)(ve - v), at = lines ? len + 2 : 0;
            if (vn == 0 || at + vn >= cap || (!list && lines > 0)) bad = 1;
            if (!bad) {
                if (lines) memcpy(out + len, ", ", 2);
                memcpy(out + at, v, vn);
                len = at + vn;
            }
            lines++;
        }
        p = eol + 2;
    }
    out[bad ? 0 : len] = '\0';
    *sent = lines > 0;
}

static void check_condition_values(const char *h, size_t n, const http_request *req) {
    char v[MAX_ETAGS_LEN];
    int sent;
    expect_value(h, n, "range", 0, MAX_RANGE_LEN, v, &sent);
    CHECK(strcmp(req->range, v) == 0);
    expect_value(h, n, "if-modified-since", 0, MAX_DATE_LEN, v, &sent);
    CHECK(strcmp(req->if_modified_since, v) == 0);
    expect_value(h, n, "if-unmodified-since", 0, MAX_DATE_LEN, v, &sent);
    CHECK(strcmp(req->if_unmodified_since, v) == 0);
    expect_value(h, n, "if-range", 0, MAX_ETAGS_LEN, v, &sent);
    CHECK(strcmp(req->if_range, v) == 0 && req->has_if_range == sent);
    expect_value(h, n, "if-none-match", 1, MAX_ETAGS_LEN, v, &sent);
    CHECK(strcmp(req->if_none_match, v) == 0 && req->has_if_none_match == sent);
    expect_value(h, n, "if-match", 1, MAX_ETAGS_LEN, v, &sent);
    CHECK(strcmp(req->if_match, v) == 0 && req->has_if_match == sent);
}

static void check_parser(const char *buf, size_t size) {
    http_request req, again;
    parse_result r = http_parse_request(buf, size, &req);
    CHECK(r == PARSE_INCOMPLETE || r == PARSE_OK || r == PARSE_ERROR || r == PARSE_TOO_LARGE ||
          r == PARSE_URI_TOO_LONG || r == PARSE_BAD_VERSION);
    if (r == PARSE_INCOMPLETE) CHECK(size < MAX_HEADERS_SIZE);

    /* Find where the head ends independently of the parser. Empty lines before the request
     * line are ignored (RFC 9112 section 2.2) and belong to the head that follows them. */
    size_t start = 0;
    while (start + 1 < size && buf[start] == '\r' && buf[start + 1] == '\n') start += 2;
    size_t head = 0;
    for (size_t i = start; i + 3 < size; i++)
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            head = i + 4;
            break;
        }

    if (r == PARSE_OK) {
        CHECK(head != 0 && req.header_len == head && head <= size && head <= MAX_HEADERS_SIZE);
        CHECK(memcmp(buf + head - 4, "\r\n\r\n", 4) == 0);
        CHECK(req.path[0] == '/');
        CHECK(memchr(req.path, '\0', MAX_PATH_LEN) != NULL);
        CHECK(req.version_minor == 0 || req.version_minor == 1);
        CHECK(req.keep_alive == 0 || req.keep_alive == 1);
        CHECK(req.content_length >= 0);
        CHECK(http_path_is_safe(req.path) == naive_safe(req.path));
        CHECK(http_path_is_hidden(req.path) == naive_hidden(req.path));
        check_target_fields(buf + start, &req);
        check_framing(buf + start, head - start, &req);
        check_line_and_connection(buf + start, head - start, &req);
        check_condition_values(buf + start, head - start, &req);
    }

    if (head != 0 && head <= MAX_HEADERS_SIZE) {
        /* Property 1: only the head matters. */
        parse_result r2 = http_parse_request(buf, head, &again);
        CHECK(r2 == r);
        if (r == PARSE_OK) CHECK(same_request(&req, &again));
        /* Property 2: no verdict before the head is complete. */
        size_t cuts[3] = {head - 1, head / 2, head > 3 ? head - 3 : 0};
        for (int k = 0; k < 3; k++) {
            parse_result rp = http_parse_request(buf, cuts[k], &again);
            CHECK(rp == PARSE_INCOMPLETE);
        }
    }
}

static void check_url_roundtrip(const uint8_t *data, size_t size) {
    if (size > 512) size = 512;
    char enc[512 * 3 + 1], dec[512 + 1];
    size_t raw = 0;
    uint8_t orig[512];
    for (size_t i = 0; i < size; i++) {
        if (data[i] == 0) continue; /* an encoded NUL is rejected on purpose */
        orig[raw] = data[i];
        static const char hex[] = "0123456789ABCDEF";
        enc[raw * 3] = '%';
        enc[raw * 3 + 1] = hex[data[i] >> 4];
        enc[raw * 3 + 2] = hex[data[i] & 15];
        raw++;
    }
    int n = http_url_decode(enc, raw * 3, dec, sizeof dec);
    CHECK(n == (int)raw);
    CHECK(memcmp(dec, orig, raw) == 0);

    /* The same bytes through http_url_encode. A '/' or ':' in its output would turn a name into another
     * path or a scheme in the relative Location, and a control byte would split the header. */
    char src[512 + 1], seg[512 * 3 + 1];
    memcpy(src, orig, raw);
    src[raw] = '\0';
    int m = http_url_encode(src, seg, sizeof seg);
    CHECK(m >= (int)raw && m == (int)strlen(seg));
    for (int i = 0; i < m; i++) {
        unsigned char c = (unsigned char)seg[i];
        int plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    (c != '\0' && strchr("-._~!$&'()*+,;=@", c));
        if (c == '%') {
            CHECK(i + 2 < m && strchr("0123456789ABCDEF", seg[i + 1]) && strchr("0123456789ABCDEF", seg[i + 2]));
            i += 2;
        } else {
            CHECK(plain);
        }
    }
    CHECK(http_url_decode(seg, (size_t)m, dec, sizeof dec) == (int)raw && memcmp(dec, orig, raw) == 0);
    /* The size check is exact: a heap buffer of m + 1 bytes takes it, so ASan sees any write past it,
     * and one of m bytes is refused. */
    char *exact = malloc((size_t)m + 1);
    CHECK(exact && http_url_encode(src, exact, (size_t)m + 1) == m && strcmp(exact, seg) == 0);
    CHECK(http_url_encode(src, exact, (size_t)m) == -1);
    free(exact);
}

static void check_range_and_date(const uint8_t *data, size_t size) {
    if (size < 8) return;
    /* The first 8 bytes choose the file size; the rest, as a string, is the header value. */
    unsigned long long raw = 0;
    memcpy(&raw, data, 8);
    long long fsize = (long long)(raw % (1ULL << 50));
    char v[256];
    size_t n = size - 8 < sizeof v - 1 ? size - 8 : sizeof v - 1;
    memcpy(v, data + 8, n);
    v[n] = '\0';

    long long a, b;
    int r = http_parse_range(v, fsize, &a, &b);
    CHECK(r == -1 || r == 0 || r == 1);
    if (r == 1) {
        CHECK(0 <= a && a <= b && b < fsize);
        char again[64];
        snprintf(again, sizeof again, "bytes=%lld-%lld", a, b);
        long long a2, b2;
        CHECK(http_parse_range(again, fsize, &a2, &b2) == 1 && a2 == a && b2 == b);
    }
    /* And the verdict is the one the rule gives, not just a range that lies inside the file: a 416 where
     * the file should be sent, or the file where a range or a 416 should be, broke nothing above. */
    long long na = -1, nb = -1;
    int nr = naive_range(v, fsize, &na, &nb);
    CHECK(r == nr);
    CHECK(r != 1 || (a == na && b == nb));

    long long t = http_parse_date(v);
    /* Only the IMF-fixdate form formats back to itself; the RFC 850 and asctime forms do not. */
    if (t != HTTP_DATE_INVALID && !strstr(v, ":60 ") && strlen(v) == 29 && v[3] == ',') {
        char d[64];
        CHECK(http_format_date(d, sizeof d, t) > 0 && strcmp(d, v) == 0);
    }
    /* Against a fixed tag, and against the first quoted string in the value, so that lists which do hold the
     * tag, in any position and with any junk after it, come up all the time. */
    char tag[256] = "\"1-2-3\"";
    const char *q1 = strchr(v, '"'), *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    for (int k = 0; k < (q2 ? 2 : 1); k++) {
        if (k == 1) {
            memcpy(tag, q1, (size_t)(q2 + 1 - q1));
            tag[q2 + 1 - q1] = '\0';
        }
        int weak = http_etag_matches(v, tag), strong = http_etag_matches_strong(v, tag);
        CHECK(weak == naive_etag_match(v, tag, 0));
        CHECK(strong == naive_etag_match(v, tag, 1));
        CHECK(!strong || weak);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    check_parser((const char *)data, size);
    check_url_roundtrip(data, size);
    check_range_and_date(data, size);
    return 0;
}
