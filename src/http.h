/*
 * http.h: a small, strict HTTP/1.x request parser and response helpers.
 *
 * The parser is a pure function over a byte buffer. It never allocates and
 * never touches sockets, which makes it easy to unit test and safe to call
 * repeatedly as more bytes arrive on a non blocking connection.
 */
#ifndef CSERVE_HTTP_H
#define CSERVE_HTTP_H

#include <stddef.h>

#define MAX_HEADERS_SIZE 8192 /* request line + headers, like nginx's default */
#define MAX_PATH_LEN 2048     /* decoded request path */
#define MAX_RANGE_LEN 64      /* a longer Range header is ignored (a full 200 is always allowed) */
#define MAX_ETAGS_LEN 512     /* a longer If-None-Match or If-Range is ignored too */
#define MAX_DATE_LEN 64

typedef enum { M_GET, M_HEAD, M_OTHER } http_method;

typedef enum {
    PARSE_INCOMPLETE = 0,     /* need more bytes */
    PARSE_OK = 1,             /* a full request head was parsed */
    PARSE_ERROR = -1,         /* malformed: 400 */
    PARSE_TOO_LARGE = -2,     /* head exceeds MAX_HEADERS_SIZE: 431 */
    PARSE_URI_TOO_LONG = -3,  /* 414 */
    PARSE_BAD_VERSION = -4    /* well formed but not HTTP/1.0 or 1.1: 505 */
} parse_result;

typedef struct {
    http_method method;
    char path[MAX_PATH_LEN]; /* percent decoded, query string removed */
    char query[MAX_PATH_LEN]; /* the raw query after '?', not decoded; empty when absent */
    /* How many bytes at the end of path were decoded from the target's last segment, the text after its
     * last raw '/'. 0 when the target ends in '/'. An encoded slash ("/a%2Fb") decodes to a '/' that is
     * not a segment boundary in the URL the client resolves relative references against. */
    size_t last_segment_len;
    int version_minor;       /* 0 or 1 */
    int keep_alive;          /* should the connection stay open afterwards */
    long long content_length;
    size_t header_len;       /* bytes consumed, including the final CRLFCRLF */
    /* Header values copied out, so they outlive the receive buffer. Empty when absent. */
    char range[MAX_RANGE_LEN];
    char if_none_match[MAX_ETAGS_LEN];
    char if_modified_since[MAX_DATE_LEN];
    char if_range[MAX_ETAGS_LEN];
    /* 1 if an If-Range header was sent at all, even one dropped above (empty, too long or repeated).
     * A Range under a condition that cannot be checked must not be served unconditionally. */
    int has_if_range;
    /* The same for If-None-Match: once sent, If-Modified-Since is ignored (RFC 9110 section 13.1.3).
     * If-None-Match and If-Match are lists, so their repeated lines are joined with ", " (RFC 9110
     * section 5.3), and the list is dropped only when a line is empty or the whole does not fit. */
    int has_if_none_match;
    /* If-Match, and whether it was sent at all: one that was sent but dropped cannot be checked, so the
     * file is not sent (412) rather than sent as if the client had asked for no particular version. */
    char if_match[MAX_ETAGS_LEN];
    int has_if_match;
    char if_unmodified_since[MAX_DATE_LEN];
} http_request;

/* On an error result only req->method is set: M_HEAD for a request line starting "HEAD ", else M_OTHER. */
parse_result http_parse_request(const char *buf, size_t len, http_request *req);

/* 1 if buf, past any empty lines, starts with "HEAD ": the request is a HEAD, though its head may be
 * refused or never finish. Any answer to it, an error or a 408 included, must carry no content. */
int http_starts_head(const char *buf, size_t len);

/* Percent decodes src[0..n) into dst. Returns decoded length, or -1 on a bad
 * escape, an encoded NUL byte, or if dst is too small. */
int http_url_decode(const char *src, size_t n, char *dst, size_t dstsz);

/* Percent encodes src into dst as one URL path segment: everything but unreserved
 * characters and the sub delimiters safe in a segment is escaped, ':' too, so a
 * relative reference can never be read as a scheme, and '/' too, so a name that
 * holds one stays one segment and cannot start a "//host" reference. Returns the
 * encoded length, or -1 if dst is too small. */
int http_url_encode(const char *src, char *dst, size_t dstsz);

/* 1 if path is absolute and has no ".." segment, else 0. */
int http_path_is_safe(const char *path);

/* 1 if a segment of path starts with a dot (".git", ".env", ".htpasswd"), else 0. Such files are
 * kept out of reach, answered 404 as if absent; a leading /.well-known/ (RFC 8615) is not hidden. */
int http_path_is_hidden(const char *path);

/*
 * Range: a single byte range against a representation of `size` bytes (RFC 9110
 * section 14). Returns 1 with the inclusive [*first, *last] for a satisfiable
 * range, -1 when it is well formed but unsatisfiable (416), or 0 when the
 * header should be ignored and the whole file sent: malformed, a multi range
 * request, which a server may always answer with a plain 200, or a suffix
 * range of an empty file, which is satisfiable but has no bytes to send.
 */
int http_parse_range(const char *v, long long size, long long *first, long long *last);

/* Validators. A strong ETag from the file's identity, size and modification time. */
int http_format_etag(char *out, size_t outsz, unsigned long long ino, long long size, long long mtime_sec,
                     long mtime_nsec);
/* IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT"). Returns HTTP_DATE_INVALID if it does not parse. A date
 * before 1970 is negative, and -1 is a date too: "Wed, 31 Dec 1969 23:59:59 GMT". */
#define HTTP_DATE_INVALID (-0x7fffffffffffffffLL - 1)
long long http_parse_date(const char *v);
int http_format_date(char *out, size_t outsz, long long t);

/* If-None-Match: 1 if etag is listed (weak comparison) or the list is "*". */
int http_etag_matches(const char *list, const char *etag);
/* If-Match: the same, but with strong comparison (RFC 9110 section 8.8.3.2): a weak tag in the list, or
 * a weak etag, never matches. A malformed list matches nothing. */
int http_etag_matches_strong(const char *list, const char *etag);

const char *http_mime_type(const char *path);
const char *http_status_text(int status);

/* Writes a response head into out. extra_headers may be "" and must end in
 * CRLF when non empty. A negative content_length omits the header (304).
 * Every response carries X-Content-Type-Options: nosniff, so a browser trusts
 * the Content-Type instead of sniffing, say, a user's .txt file as HTML.
 * Returns bytes written, or -1 if out is too small. */
int http_format_head(char *out, size_t outsz, int status, const char *content_type,
                     long long content_length, int keep_alive, const char *extra_headers);

#endif
