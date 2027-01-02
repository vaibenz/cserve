/*
 * server.c: the multi reactor core.
 *
 * Each worker thread owns:
 *   - its own listening socket, bound with SO_REUSEPORT so the kernel load
 *     balances new connections across workers (no shared accept lock, no
 *     thundering herd);
 *   - its own epoll instance, with client sockets registered edge triggered;
 *   - an LRU list of its connections, used to close idle keep alive clients;
 *   - a FIFO of connections still waiting for a complete request head, which
 *     enforces the header deadline (the Slowloris defence; see head_start).
 *
 * Nothing is shared between workers except read only configuration, so the
 * hot path takes no locks at all.
 *
 * With TLS, every connection carries an OpenSSL session. The state machine is
 * the same; reads and writes go through tls_read and tls_write, which return
 * TLS_WANT instead of blocking, and file bodies are encrypted in 16 KB chunks
 * (one TLS record each) instead of going out through sendfile.
 */
#include "server.h"
#include "http.h"
#include "tls.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <linux/sockios.h> /* SIOCOUTQ */
#include <linux/tcp.h> /* the kernel tcp_info, which has tcpi_bytes_acked */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define HAVE_OPENAT2 1
#endif
#endif

#define RBUF_SIZE MAX_HEADERS_SIZE
#define WBUF_SIZE 1024
#define MAX_EVENTS 256
#define SENDFILE_CHUNK (1 << 20)
#define TLS_CHUNK 16384 /* the largest TLS record */
#define MIN_SEND_RATE 1024 /* bytes/s a downloading client must take to count as active */
#define EVICT_SCAN 64      /* least recently active connections looked at for one to evict */

typedef struct conn {
    int fd;
    int file_fd;               /* file being streamed, or -1 */
    off_t file_off, file_end;
    size_t rlen;               /* bytes buffered in rbuf */
    size_t wlen, woff;         /* response head (or small error body) in wbuf */
    int keep_alive;            /* keep the connection after the current response */
    int eof;                   /* peer has closed its write side */
    int linger;                /* the response is an error that closes: drain the request first */
    int lingering;             /* answered and half closed, reading only to discard */
    int64_t last_active;        /* ms, monotonic */
    struct conn *prev, *next;  /* LRU list, most recently active first */
    int64_t head_deadline;     /* ms; meaningful while in the head FIFO */
    struct conn *hprev, *hnext;
    int in_head_fifo;
    uint64_t acked;            /* bytes the client had acknowledged at the last idle check */
    int64_t acked_at;          /* ms, when that was read */
    SSL *ssl;                  /* NULL for plain HTTP */
    int handshaked;
    char *tbuf;                /* TLS only: file bytes read but not yet fully encrypted and sent */
    size_t tlen, toff;
    char rbuf[RBUF_SIZE];
    char wbuf[WBUF_SIZE];
} conn;

typedef struct {
    int id, epfd, listen_fd;
    const server_config *cfg;
    conn *lru_head, *lru_tail;
    conn *head_first, *head_last; /* waiting for a request head, earliest deadline first */
    int nconns, max_conns;
    int spare_fd;                 /* held in reserve for running out of descriptors */
    int listen_paused;            /* listener out of the epoll set until a spare is held again */
    unsigned long long accepted, responses, head_timeouts, evicted, refused;
    pthread_t tid;
} worker;

static volatile sig_atomic_t g_running = 1;
static SSL_CTX *g_tls;
static int g_root_fd = -1;
static char g_root_real[PATH_MAX];
static size_t g_root_len;

static void on_signal(int sig) { (void)sig; g_running = 0; }

/* Milliseconds: whole seconds would let a connection touched at x.999 expire at x+1.001. */
static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---------- connection LRU ---------- */

static void lru_unlink(worker *w, conn *c) {
    if (c->prev) c->prev->next = c->next; else w->lru_head = c->next;
    if (c->next) c->next->prev = c->prev; else w->lru_tail = c->prev;
    c->prev = c->next = NULL;
}

static void lru_push_front(worker *w, conn *c) {
    c->prev = NULL;
    c->next = w->lru_head;
    if (w->lru_head) w->lru_head->prev = c;
    w->lru_head = c;
    if (!w->lru_tail) w->lru_tail = c;
}

static void conn_touch(worker *w, conn *c) {
    c->last_active = now_ms();
    if (w->lru_head != c) { lru_unlink(w, c); lru_push_front(w, c); }
}

/*
 * Slowloris holds connections open by sending a request head a byte at a time,
 * which keeps every connection active as far as the idle timeout is concerned.
 * So a head has a deadline of its own, counted from the connection (covering
 * the TLS handshake) or from the first byte of a later request, and not reset
 * by further bytes. Every deadline is now + the same timeout, so appending
 * keeps the FIFO sorted and the sweep only ever looks at its front.
 */
static void head_start(worker *w, conn *c) {
    if (c->in_head_fifo) return; /* the deadline runs from the first byte, not the latest */
    c->head_deadline = now_ms() + (int64_t)w->cfg->header_timeout_sec * 1000;
    c->hnext = NULL;
    c->hprev = w->head_last;
    if (w->head_last) w->head_last->hnext = c; else w->head_first = c;
    w->head_last = c;
    c->in_head_fifo = 1;
}

static void head_done(worker *w, conn *c) {
    if (!c->in_head_fifo) return;
    if (c->hprev) c->hprev->hnext = c->hnext; else w->head_first = c->hnext;
    if (c->hnext) c->hnext->hprev = c->hprev; else w->head_last = c->hprev;
    c->hprev = c->hnext = NULL;
    c->in_head_fifo = 0;
}

static void conn_close(worker *w, conn *c) {
    lru_unlink(w, c);
    head_done(w, c);
    w->nconns--;
    if (c->ssl) tls_close(c->ssl);
    free(c->tbuf);
    if (c->file_fd >= 0) close(c->file_fd);
    close(c->fd); /* also removes it from the epoll set */
    free(c);
}


/*
 * A connection in the middle of a large response can go a long time without an
 * event: the kernel send buffer autotunes to megabytes, and EPOLLOUT only fires
 * again once a good part of it has drained. The same is true after the last
 * write, when the server has nothing left to send but the kernel still holds
 * megabytes of the response. For a slow client that is still reading, neither
 * is idle. So an expired connection is judged by progress instead: if the
 * client has acknowledged at least MIN_SEND_RATE bytes per second over the
 * timeout that just ran out, it is taking data and the connection stays for another timeout.
 * A client that stops reading, or reads a trickle to hold the connection open
 * (a slow read attack), is reaped. During a response this check is the only
 * thing that keeps a connection alive; see conn_handle.
 *
 * The acknowledged byte count is used rather than the size of the send queue
 * because the queue is a sawtooth: the check runs one timeout after the last
 * refill, so it tends to sample the same point of the tooth and see the same
 * size even while the client reads steadily.
 */
static int made_progress(conn *c) {
    struct tcp_info ti;
    socklen_t len = sizeof ti;
    if (getsockopt(c->fd, IPPROTO_TCP, TCP_INFO, &ti, &len) < 0) return 0;
    /* At least MIN_SEND_RATE over the interval: a trickle, a slow read attack taking a few
     * bytes at a time to hold the connection open, does not count as taking data. The interval
     * is the idle timeout that just ran out, not all the time since the last check: before its
     * first check that is since the connection was accepted, so a keep alive client that had
     * spent minutes on small requests owed a KB for every second of them, and was reaped as a
     * slow reader while it took a large file at well over the floor. */
    int64_t now = now_ms();
    int64_t since = c->last_active > c->acked_at ? c->last_active : c->acked_at;
    uint64_t needed = (uint64_t)(now - since) * MIN_SEND_RATE / 1000;
    int progressed = ti.tcpi_bytes_acked >= c->acked + (needed > 0 ? needed : 1);
    c->acked = ti.tcpi_bytes_acked;
    c->acked_at = now;
    return progressed;
}

/*
 * Whether the connection still has response bytes on their way to the client: in our buffers, in
 * the file being sent, or in the kernel send queue, not yet acknowledged. Only then can acknowledged
 * bytes count as the client taking data. Without anything outstanding a connection is idle, whatever
 * it acknowledged before: the acked count is only read at idle checks, so the first check of an idle
 * keep alive connection would credit it every byte of its earlier downloads, and a client that had
 * fetched more than a timeout's worth at MIN_SEND_RATE was kept for a second timeout.
 */
static int sending(conn *c) {
    if (c->wlen > 0 || c->file_fd >= 0) return 1;
    int queued = 0;
    return ioctl(c->fd, SIOCOUTQ, &queued) == 0 && queued > 0;
}

/* ---------- safe file opening ---------- */

/*
 * Opens rel beneath the document root. With openat2 and RESOLVE_BENEATH the
 * kernel itself refuses any resolution (including via symlinks) that escapes
 * the root, failing with EXDEV. Older kernels fall back to checking the
 * resolved path of the opened descriptor.
 *
 * O_NONBLOCK because the root may hold something that is not a file: opening a
 * named pipe with no writer would block, and with it the whole worker thread
 * and every connection it owns. Such a node is answered 404 after fstat. On a
 * regular file or a directory the flag changes nothing.
 */
static int open_beneath(int dirfd, const char *rel) {
#ifdef HAVE_OPENAT2
    struct open_how how;
    memset(&how, 0, sizeof how);
    how.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    /* EAGAIN means a rename or mount anywhere on the host raced the walk of a ".." in a relative symlink
     * ("../shared/page.html"), so the kernel could not be sure the walk stayed beneath the root, and asks
     * the caller to try again. It was answered 500, so a busy host (rsync or a deploy renaming files into
     * place) made pages reached through such links fail now and then. Each try fails only if a rename lands
     * during its walk, but with another process renaming in a tight loop eight in a row still did now and
     * then, a 503 for a page that was there. 64 is ample, and costs nothing unless renames keep racing. */
    int fd = -1;
    for (int tries = 0; tries < 64; tries++) {
        fd = (int)syscall(SYS_openat2, dirfd, rel, &how, sizeof how);
        if (fd >= 0 || errno != EAGAIN) break;
    }
    /* ENOSYS is a kernel older than 5.6. EPERM is a seccomp filter that does not know openat2 and refuses
     * what it does not know with EPERM, as Docker's default profile did before 20.10: every file was then
     * answered 403. openat2 itself never says EPERM for an escape (that is EXDEV, or ELOOP for a magic
     * link), and a real EPERM, from fanotify say, comes back from the openat below just the same. */
    if (fd >= 0 || (errno != ENOSYS && errno != EPERM)) return fd;
#endif
    int ffd = openat(dirfd, rel, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (ffd < 0) return -1;
    char link[64], real[PATH_MAX];
    snprintf(link, sizeof link, "/proc/self/fd/%d", ffd);
    ssize_t n = readlink(link, real, sizeof real - 1);
    if (n < 0) { close(ffd); errno = EACCES; return -1; }
    real[n] = '\0';
    if (g_root_len > 1 && (strncmp(real, g_root_real, g_root_len) != 0 ||
                           (real[g_root_len] != '/' && real[g_root_len] != '\0'))) {
        close(ffd);
        errno = EXDEV;
        return -1;
    }
    return ffd;
}

/* ---------- responses ---------- */

static void build_error(conn *c, int status, int keep_alive, int head_only, const char *extra) {
    char body[128];
    int blen = snprintf(body, sizeof body, "<html><body><h1>%d %s</h1></body></html>\n", status,
                        http_status_text(status));
    int n = http_format_head(c->wbuf, sizeof c->wbuf, status, "text/html; charset=utf-8", blen,
                             keep_alive, extra);
    if (n < 0) n = 0;
    if (!head_only && (size_t)n + (size_t)blen <= sizeof c->wbuf) {
        memcpy(c->wbuf + n, body, (size_t)blen);
        n += blen;
    }
    c->wlen = (size_t)n;
    c->woff = 0;
    c->keep_alive = keep_alive;
    c->linger = !keep_alive;
}

static int status_for_errno(int err) {
    switch (err) {
    /* ENXIO: open() of a Unix domain socket (a dev server's or a database's, left in the root) always
     * fails with it. Like a named pipe, that is a node with nothing to serve, so 404, not a 500. */
    /* ENAMETOOLONG: the decoded path is far below PATH_MAX, so it can only be a name past NAME_MAX (255
     * bytes), which no file in the root can have. The URI was read whole, so 414 URI Too Long misled the
     * client into shortening a target the server had no trouble with: it is a file that is not there. */
    case ENOENT: case ENOTDIR: case ENXIO: case ENAMETOOLONG: return 404;
    case EACCES: case EPERM: case EXDEV: case ELOOP: return 403;
    default: return 500;
    }
}

/* The answer for a file or index that could not be opened. Running out of descriptors (EMFILE for the
 * process, ENFILE for the host) says nothing about the file: it is there, and a moment later, once other
 * connections close, it opens. A 500 told the client and any proxy in front that the request itself had
 * failed, so it was not retried; 503 with Retry-After says the server is briefly out of capacity. So does
 * an EAGAIN that outlasted the retries in open_beneath: renames racing every try, which also passes. */
static void build_open_error(conn *c, const http_request *req, int head, int err) {
    if (err == EMFILE || err == ENFILE || err == EAGAIN)
        build_error(c, 503, req->keep_alive, head, "Retry-After: 1\r\n");
    else
        build_error(c, status_for_errno(err), req->keep_alive, head, NULL);
}

static void build_response(conn *c, const http_request *req) {
    int head = req->method == M_HEAD;
    if (req->method == M_OTHER) {
        /* The connection only has to close when a body was sent, since bodies are never read. A bodyless
         * OPTIONS (every CORS preflight) or DELETE used to cost the client its connection as well. */
        build_error(c, 405, req->content_length == 0 ? req->keep_alive : 0, 0, "Allow: GET, HEAD\r\n");
        return;
    }
    if (req->content_length > 0) { /* a GET with a body: we do not read bodies, so close */
        build_error(c, 400, 0, head, NULL);
        return;
    }
    if (!http_path_is_safe(req->path)) {
        build_error(c, 403, req->keep_alive, head, NULL);
        return;
    }
    /* A document root is often a checkout or a build folder: .git/, .env and editor swap files
     * must not be downloadable. 404 rather than 403, so their presence is not confirmed either. */
    if (http_path_is_hidden(req->path)) {
        build_error(c, 404, req->keep_alive, head, NULL);
        return;
    }

    /* Every leading slash goes, not just the first: "//hello.txt" left as "/hello.txt" is an absolute
     * path, which openat resolves from the host's "/" and not from the root. openat2 then refuses it
     * outright (a 403 for a file that is there), and the fallback opens it and only then refuses it,
     * so "//etc/passwd" (403) and "//nope" (404) would tell a client which files exist on the host. */
    const char *rel = req->path;
    while (*rel == '/') rel++;
    if (*rel == '\0') rel = ".";
    int fd = open_beneath(g_root_fd, rel);
    if (fd < 0) { build_open_error(c, req, head, errno); return; }

    struct stat st;
    int is_index = 0;
    if (fstat(fd, &st) < 0) { close(fd); build_error(c, 500, 0, head, NULL); return; }
    if (S_ISDIR(st.st_mode)) { /* serve the directory's index.html, never a listing */
        /* "/docs" must become "/docs/" first, or the page's relative links ("style.css") would
         * resolve against "/" instead of "/docs/". The Location is relative (RFC 9110 section
         * 10.2.2 allows it), just the last segment plus a slash, so it stays short. The query
         * goes along, or "/search?q=x" would land on "/search/" having lost the search; if it
         * does not fit it is dropped. A name too long to encode is served in place, as before.
         * The segment is the one the client sent, not the text after the last decoded '/':
         * "/a%2Fdocs" is one segment, so "docs/" would resolve to "/docs/", another directory,
         * and "/a%2Fdocs%2F" ends in a decoded '/' but still needs its slash. */
        if (req->last_segment_len > 0) {
            const char *seg = req->path + strlen(req->path) - req->last_segment_len;
            char enc[600], loc[640];
            int fits = http_url_encode(seg, enc, sizeof enc) >= 0;
            if (fits && (!req->query[0] || snprintf(loc, sizeof loc, "Location: %s/?%s\r\n", enc, req->query) >=
                                               (int)sizeof loc))
                fits = snprintf(loc, sizeof loc, "Location: %s/\r\n", enc) < (int)sizeof loc;
            if (fits) {
                close(fd);
                build_error(c, 301, req->keep_alive, head, loc);
                return;
            }
        }
        /* Opened from the root, not from the directory: beneath the directory, a symlink to a page
         * elsewhere in the root ("../shared/page.html") was refused like an escape, though the same
         * link under any other name is served. The root is the boundary, for an index as for a file. */
        close(fd);
        char ipath[MAX_PATH_LEN + 16];
        size_t rlen = strlen(rel);
        if (rlen == 1 && rel[0] == '.') snprintf(ipath, sizeof ipath, "index.html");
        else snprintf(ipath, sizeof ipath, "%s%sindex.html", rel, rel[rlen - 1] == '/' ? "" : "/");
        int idx = open_beneath(g_root_fd, ipath);
        if (idx < 0) { build_open_error(c, req, head, errno); return; }
        fd = idx;
        is_index = 1;
        if (fstat(fd, &st) < 0) { close(fd); build_error(c, 500, 0, head, NULL); return; }
    }
    if (!S_ISREG(st.st_mode)) { close(fd); build_error(c, 404, req->keep_alive, head, NULL); return; }

    const char *type = http_mime_type(is_index ? "index.html" : req->path);

    /* Validators, sent with every file response. A Last-Modified later than the server's clock
     * MUST be replaced by the time of the response (RFC 9110 section 8.8.2.1): a file copied from a
     * machine whose clock runs ahead, or extracted from an archive with future dates, would otherwise
     * hand caches a date that has not happened yet. The real mtime still drives the conditions below,
     * so a client echoing the clamped date never gets a 304 for a file that is newer than it. */
    char etag[96], lastmod[48], extra[384];
    long long now = (long long)time(NULL), mtime = (long long)st.st_mtim.tv_sec;
    if (http_format_etag(etag, sizeof etag, (unsigned long long)st.st_ino, (long long)st.st_size,
                         mtime, st.st_mtim.tv_nsec) < 0 ||
        http_format_date(lastmod, sizeof lastmod, mtime > now ? now : mtime) < 0) {
        close(fd);
        build_error(c, 500, 0, head, NULL);
        return;
    }

    /* If-Match comes first (RFC 9110 section 13.2.2). A download manager resuming with a Range sends it
     * to make sure the bytes it gets are from the version it already holds; it used to be ignored, so a
     * file replaced in between was spliced onto the old part as a 206. Our tags are strong, so a weak
     * tag in the list never matches, and a list sent but dropped by the parser cannot be checked. */
    if (req->has_if_match && !(req->if_match[0] && http_etag_matches_strong(req->if_match, etag))) {
        close(fd);
        build_error(c, 412, req->keep_alive, head, NULL);
        return;
    }
    /* Without If-Match, If-Unmodified-Since does the same job by date (RFC 9110 section 13.1.4): a file
     * modified after it fails with 412. It was ignored, so a range was served from a newer file. A value
     * that is not a date is ignored, as the RFC requires; the real mtime is compared, not the clamped one. */
    if (!req->has_if_match && req->if_unmodified_since[0]) {
        long long since = http_parse_date(req->if_unmodified_since);
        if (since != HTTP_DATE_INVALID && mtime > since) {
            close(fd);
            build_error(c, 412, req->keep_alive, head, NULL);
            return;
        }
    }

    /* Conditional GET (RFC 9110 section 13): If-None-Match wins over If-Modified-Since, even when
     * the parser dropped it (empty, or too long once its lines are joined). Then nothing can match and the file is
     * sent: falling back to the date would answer 304 to a client whose tags all name other versions. */
    int not_modified = 0;
    if (req->has_if_none_match) {
        not_modified = req->if_none_match[0] && http_etag_matches(req->if_none_match, etag);
    } else if (req->if_modified_since[0]) {
        /* A date later than the server's clock is invalid (RFC 7232 section 3.3) and ignored, as
         * Apache does: otherwise "If-Modified-Since: <next year>" would keep getting 304s for a file
         * that changes before then, and a cache holding that date would never see the new version. */
        long long since = http_parse_date(req->if_modified_since);
        not_modified = since != HTTP_DATE_INVALID && since <= now && mtime <= since;
    }
    if (not_modified) {
        close(fd);
        snprintf(extra, sizeof extra, "ETag: %s\r\nLast-Modified: %s\r\n", etag, lastmod);
        int n = http_format_head(c->wbuf, sizeof c->wbuf, 304, NULL, -1, req->keep_alive, extra);
        if (n < 0) { build_error(c, 500, 0, head, NULL); return; }
        c->wlen = (size_t)n;
        c->woff = 0;
        c->keep_alive = req->keep_alive;
        c->linger = !req->keep_alive;
        return;
    }

    /* Range (RFC 9110 section 14), one range per request. If-Range makes it conditional on the
     * client still holding this exact version: a strong ETag match, or the exact Last-Modified.
     * A date only counts while Last-Modified is a strong validator, which it is not if the file
     * changed in the second the response is sent (RFC 9110 sections 8.8.2.2 and 13.1.5): two
     * writes inside one second share a Last-Modified, so the client's part may be from the first
     * and the range from the second. Then the whole file is sent, which is always safe. */
    int status = 200;
    long long first = 0, last = (long long)st.st_size - 1;
    if (req->range[0]) {
        /* An If-Range that was sent but dropped by the parser (empty, too long, or sent twice) is a
         * condition we cannot check, so the client gets the whole file rather than a range of what may
         * be a newer version than the part it holds (RFC 9110 section 13.1.5). */
        int use = 1;
        if (req->has_if_range && !req->if_range[0])
            use = 0;
        else if (req->if_range[0] == '"')
            use = strcmp(req->if_range, etag) == 0;
        else if (req->if_range[0])
            use = strcmp(req->if_range, lastmod) == 0 && mtime < now;
        int r = use ? http_parse_range(req->range, (long long)st.st_size, &first, &last) : 0;
        if (r < 0) {
            close(fd);
            char cr[64];
            snprintf(cr, sizeof cr, "Content-Range: bytes */%lld\r\n", (long long)st.st_size);
            build_error(c, 416, req->keep_alive, head, cr);
            return;
        }
        if (r > 0) status = 206;
        else { first = 0; last = (long long)st.st_size - 1; } /* ignored: the whole file */
    }

    int e = snprintf(extra, sizeof extra, "Accept-Ranges: bytes\r\nETag: %s\r\nLast-Modified: %s\r\n", etag,
                     lastmod);
    if (status == 206)
        snprintf(extra + e, sizeof extra - (size_t)e, "Content-Range: bytes %lld-%lld/%lld\r\n", first, last,
                 (long long)st.st_size);
    long long length = last - first + 1;
    int n = http_format_head(c->wbuf, sizeof c->wbuf, status, type, length, req->keep_alive, extra);
    if (n < 0) { close(fd); build_error(c, 500, 0, head, NULL); return; }
    c->wlen = (size_t)n;
    c->woff = 0;
    c->keep_alive = req->keep_alive;
    /* A good answer that closes (HTTP/1.0, or "Connection: close") lingers like an error does: a client
     * that sent more after its request, say a pipelined one, would otherwise get a reset the moment the
     * last byte is queued, and the reset throws away whatever the kernel still holds for it. */
    c->linger = !req->keep_alive;
    if (head || length == 0) {
        close(fd);
    } else {
        c->file_fd = fd;
        c->file_off = first;
        c->file_end = last + 1;
    }
}

/* ---------- socket I/O ---------- */

/* Reads until EAGAIN, EOF, or the buffer is full. Returns -1 on error. */
static int conn_read(conn *c) {
    while (c->rlen < RBUF_SIZE) {
        ssize_t n = c->ssl ? tls_read(c->ssl, c->rbuf + c->rlen, RBUF_SIZE - c->rlen)
                           : read(c->fd, c->rbuf + c->rlen, RBUF_SIZE - c->rlen);
        if (n > 0) { c->rlen += (size_t)n; continue; }
        if (n == 0) { c->eof = 1; return 0; }
        if (c->ssl) return n == TLS_WANT ? 0 : -1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return 0;
}

/*
 * Lingering close. An error that closes the connection (a request with a body, a head too large, a
 * malformed one) is answered as soon as the head is in, while the client may still be sending the rest.
 * A good answer that closes is no different once the client sends anything after its request.
 * close() with received bytes unread makes the kernel send a reset instead of a FIN, and a client that
 * sends its whole request before it reads, as most do, then gets ECONNRESET on its send and never sees
 * the answer. So the write side is shut first, which delivers the answer and a FIN, and whatever else
 * arrives is read and thrown away until the client closes. The connection is not touched while it
 * lingers, so the idle sweep ends it one idle timeout after its request at the latest.
 * Returns 0 to keep draining on the next event, -1 once the client has closed (or on an error).
 */
static int conn_drain(conn *c) {
    for (;;) {
        ssize_t n = read(c->fd, c->rbuf, RBUF_SIZE);
        if (n > 0) continue;
        if (n < 0 && errno == EINTR) continue;
        return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    }
}

/* One send of buffered bytes: >0 sent, TLS_WANT if the socket would block, -1 on error. */
static ssize_t conn_send(conn *c, const char *p, size_t n, int more) {
    if (c->ssl) return tls_write(c->ssl, p, n);
    for (;;) {
        /* MSG_MORE lets the kernel coalesce the head with the first file bytes. */
        ssize_t r = send(c->fd, p, n, MSG_NOSIGNAL | (more ? MSG_MORE : 0));
        if (r >= 0) return r;
        if (errno == EINTR) continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? TLS_WANT : -1;
    }
}

/* TLS file bodies: read a record's worth of the file, encrypt and send it, repeat.
 * Returns 1 when the whole body is sent, 0 if the socket would block, -1 on error. */
static int flush_file_tls(conn *c) {
    while (c->toff < c->tlen || c->file_off < c->file_end) {
        if (c->toff == c->tlen) {
            if (!c->tbuf && !(c->tbuf = malloc(TLS_CHUNK))) return -1;
            size_t want = (size_t)(c->file_end - c->file_off);
            if (want > TLS_CHUNK) want = TLS_CHUNK;
            ssize_t r = pread(c->file_fd, c->tbuf, want, c->file_off);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return -1; /* error, or the file shrank underneath us */
            c->tlen = (size_t)r;
            c->toff = 0;
            c->file_off += r;
        }
        /* A partial or would-block write must be retried with the same bytes: they stay in tbuf. */
        ssize_t n = tls_write(c->ssl, c->tbuf + c->toff, c->tlen - c->toff);
        if (n > 0) { c->toff += (size_t)n; continue; }
        return n == TLS_WANT ? 0 : -1;
    }
    c->tlen = c->toff = 0;
    return 1;
}

/* Returns 1 when the response is fully sent, 0 if the socket would block, -1 on error. */
static int conn_flush(conn *c) {
    while (c->woff < c->wlen) {
        ssize_t n = conn_send(c, c->wbuf + c->woff, c->wlen - c->woff, c->file_fd >= 0);
        if (n > 0) { c->woff += (size_t)n; continue; }
        return n == TLS_WANT ? 0 : -1;
    }
    if (c->ssl && c->file_fd >= 0) {
        int r = flush_file_tls(c);
        if (r <= 0) return r;
    }
    while (c->file_fd >= 0 && c->file_off < c->file_end) {
        size_t chunk = (size_t)(c->file_end - c->file_off);
        if (chunk > SENDFILE_CHUNK) chunk = SENDFILE_CHUNK;
        /* Zero copy: the kernel moves page cache pages straight to the socket. */
        ssize_t n = sendfile(c->fd, c->file_fd, &c->file_off, chunk);
        if (n > 0) { continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return -1; /* n == 0 means the file shrank underneath us */
    }
    if (c->file_fd >= 0) { close(c->file_fd); c->file_fd = -1; }
    c->wlen = c->woff = 0;
    return 1;
}

static int parse_status(parse_result pr) {
    switch (pr) {
    case PARSE_TOO_LARGE: return 431;
    case PARSE_URI_TOO_LONG: return 414;
    case PARSE_BAD_VERSION: return 505;
    default: return 400;
    }
}

/*
 * The per connection state machine, run on every readiness event. Because the
 * socket is edge triggered we must keep going until the kernel says EAGAIN;
 * otherwise we would never be woken for data that is already buffered.
 * The loop also handles pipelined requests: several requests may sit in rbuf.
 */
static void conn_handle(worker *w, conn *c) {
    if (c->lingering) { /* not touched either: see conn_drain */
        if (conn_drain(c) < 0) conn_close(w, c);
        return;
    }
    /* While a response is going out, events do not count as activity: only the rate at which
     * the client takes data does, judged by the sweep (see made_progress). Otherwise a client
     * reading a trickle, or sending a byte now and then, could hold the connection forever. */
    if (c->wlen == 0 && c->file_fd < 0) conn_touch(w, c);
    if (c->ssl && !c->handshaked) {
        int r = tls_handshake(c->ssl);
        if (r == TLS_WANT) return; /* idle reaping also covers clients that stall mid handshake */
        if (r < 0) { conn_close(w, c); return; }
        c->handshaked = 1; /* carry on: the first request may already be waiting */
    }
    for (;;) {
        if (c->wlen > 0 || c->file_fd >= 0) {
            int r = conn_flush(c);
            if (r < 0) { conn_close(w, c); return; }
            if (r == 0) return; /* wait for EPOLLOUT */
            w->responses++;
            if (!c->keep_alive) {
                /* A TLS connection lingers too, or a client still sending its body over HTTPS got a reset
                 * instead of the 405 or 431. Its close_notify goes out first, as the last thing before the
                 * write side is shut; then the records still arriving are read raw and thrown away. */
                if (!c->linger || c->eof || (c->ssl && tls_shutdown(c->ssl) < 0) ||
                    shutdown(c->fd, SHUT_WR) < 0) {
                    conn_close(w, c);
                    return;
                }
                c->lingering = 1;
                c->rlen = 0;
                if (conn_drain(c) < 0) conn_close(w, c);
                return;
            }
            /* A keep alive connection is idle from the end of its response, not from its request: the
             * clock is not touched while a response goes out, so a download that took most of the idle
             * timeout used to leave the client only the rest of it to send its next request. */
            conn_touch(w, c);
        }
        unsigned long long raw = c->ssl ? tls_bytes_received(c->ssl) : 0;
        if (!c->eof && c->rlen < RBUF_SIZE && conn_read(c) < 0) { conn_close(w, c); return; }
        if (c->rlen == 0) {
            if (c->eof) conn_close(w, c);
            /* Over TLS a request reaches rbuf only once its whole record is in, so bytes that came with
             * nothing to show for them are part of one: its head is on the clock as from its first byte,
             * like plain HTTP. Else a client trickling a record on a kept connection, each byte an event
             * that touches the idle clock, held the connection with no deadline at all. */
            else if (c->ssl && tls_bytes_received(c->ssl) != raw) head_start(w, c);
            return;
        }

        http_request req;
        parse_result pr = http_parse_request(c->rbuf, c->rlen, &req);
        if (pr == PARSE_INCOMPLETE) {
            if (c->eof) { conn_close(w, c); return; }
            head_start(w, c); /* part of a head is here: the rest must follow in time */
            return;
        }
        head_done(w, c);
        if (pr != PARSE_OK) {
            build_error(c, parse_status(pr), 0, req.method == M_HEAD, NULL);
            c->rlen = 0;
            continue;
        }
        c->rlen -= req.header_len;
        memmove(c->rbuf, c->rbuf + req.header_len, c->rlen);
        build_response(c, &req);
    }
}

static void accept_all(worker *w) {
    for (;;) {
        int fd = accept4(w->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0 && (errno == EMFILE || errno == ENFILE) && w->spare_fd >= 0) {
            /* Out of descriptors. The listener is level triggered, so leaving the connection in
             * the backlog would make epoll report it again at once, forever: a busy loop. Give
             * back the spare descriptor, accept and close the connection, and take it again.
             * (accept reports EMFILE before looking at the backlog, so it may be empty.) */
            close(w->spare_fd);
            fd = accept4(w->listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (fd >= 0) close(fd);
            w->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            if (fd < 0) return; /* the backlog is empty */
            w->refused++;
            continue;
        }
        if (fd < 0 && (errno == EMFILE || errno == ENFILE)) {
            /* Out of descriptors with no spare. The workers share one descriptor table, so the one this
             * worker gave back above can be taken by another worker before it opens it again, and then
             * the spare was gone for good: every later EMFILE fell through to here, printed, and returned
             * to a level triggered listener that woke it again at once, a busy loop until the process had
             * descriptors to spare. Take a spare now if one is free; if not, take the listener out of the
             * epoll set, and sweep_idle puts it back once a spare is held again. Meanwhile new connections
             * wait in the backlog. */
            w->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            if (w->spare_fd >= 0) continue;
            if (epoll_ctl(w->epfd, EPOLL_CTL_DEL, w->listen_fd, NULL) == 0) w->listen_paused = 1;
            return;
        }
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK && !w->cfg->quiet) perror("accept4");
            return;
        }
        if (w->nconns >= w->max_conns) {
            /* Full. Make room by closing the longest idle keep alive connection, one that is between
             * requests; if none is, refuse the newcomer instead. Busy connections are passed over, not
             * taken as the answer: a download is not touched while it goes out, so one that started
             * before the others went idle sits at the tail, and looking at the tail alone refused every
             * newcomer while idle connections were there to close. At most EVICT_SCAN are looked at,
             * so a server full of busy connections costs each newcomer a few steps, not a full walk. */
            conn *old = NULL;
            int looked = 0;
            for (conn *o = w->lru_tail; o && looked < EVICT_SCAN; o = o->prev, looked++) {
                if (o->rlen == 0 && o->wlen == 0 && o->file_fd < 0 && !o->in_head_fifo) {
                    old = o;
                    break;
                }
            }
            if (old) {
                conn_close(w, old);
                w->evicted++;
            } else {
                close(fd);
                w->refused++;
                continue;
            }
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        conn *c = calloc(1, sizeof *c);
        if (!c) { close(fd); continue; }
        c->fd = fd;
        c->file_fd = -1;
        if (g_tls && !(c->ssl = tls_session(g_tls, fd))) { close(fd); free(c); continue; }
        /* Register for both directions once. With EPOLLET we are only told
         * about transitions, so there is no busy wakeup for a writable socket. */
        struct epoll_event ev = {.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, .data.ptr = c};
        /* Can fail under load (ENOSPC once fs.epoll.max_user_watches is reached), so the TLS session
         * made above is freed here too, or every refused connection would leak one. */
        if (epoll_ctl(w->epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
            tls_close(c->ssl);
            close(fd);
            free(c);
            continue;
        }
        lru_push_front(w, c);
        c->last_active = c->acked_at = now_ms();
        head_start(w, c); /* the first request head, and with TLS the handshake, are on the clock */
        w->nconns++;
        w->accepted++;
    }
}

/* Idle connections sit at the tail of the LRU, and expired heads at the front of
 * the head FIFO, so this is O(number expired). */
static void sweep_idle(worker *w) {
    int64_t now = now_ms();
    while (w->head_first && now >= w->head_first->head_deadline) {
        conn *c = w->head_first;
        w->head_timeouts++;
        /* A best effort 408 on plain HTTP or a finished handshake; then close either way. Like any other
         * error it has no body when the unfinished head is a HEAD's (RFC 9110 section 9.3.2). */
        if (!c->ssl || c->handshaked) {
            build_error(c, 408, 0, http_starts_head(c->rbuf, c->rlen), NULL);
            (void)conn_send(c, c->wbuf, c->wlen, 0);
        }
        conn_close(w, c);
    }
    while (w->lru_tail && now - w->lru_tail->last_active >= (int64_t)w->cfg->idle_timeout_sec * 1000) {
        conn *c = w->lru_tail;
        if (sending(c) && made_progress(c)) conn_touch(w, c); /* a slow reader, not an idle one */
        else conn_close(w, c);
    }
    /* A listener paused for want of a spare descriptor (see accept_all) comes back once one is held. */
    if (w->listen_paused && (w->spare_fd >= 0 || (w->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC)) >= 0)) {
        struct epoll_event ev = {.events = EPOLLIN, .data.ptr = NULL};
        if (epoll_ctl(w->epfd, EPOLL_CTL_ADD, w->listen_fd, &ev) == 0) w->listen_paused = 0;
    }
}

static void *worker_main(void *arg) {
    worker *w = arg;
    struct epoll_event events[MAX_EVENTS];
    while (g_running) {
        int n = epoll_wait(w->epfd, events, MAX_EVENTS, 1000);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("epoll_wait");
            break;
        }
        /* New connections are accepted after the rest of the batch. A full worker makes room by closing
         * its longest idle connection, and that one may have an event further on in this same batch (its
         * next request, say), which would then be handled on a connection already freed. */
        int listener_ready = 0;
        for (int i = 0; i < n; i++) {
            if (events[i].data.ptr == NULL) listener_ready = 1;
            else conn_handle(w, events[i].data.ptr);
        }
        if (listener_ready) accept_all(w);
        sweep_idle(w);
    }
    while (w->lru_head) conn_close(w, w->lru_head);
    return NULL;
}

static int make_listener(int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) < 0) { close(fd); return -1; }
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                               .sin_addr.s_addr = htonl(INADDR_ANY)};
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(fd, SOMAXCONN) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/*
 * SO_REUSEPORT lets any socket of the same user that also sets it bind the port, so a second cserve
 * started on a port already served (a stale instance, a typo in -p) used to start quietly and take
 * about half of the new connections, serving them from its own root. A socket without SO_REUSEPORT
 * cannot join such a group, so one is bound first, before the workers' listeners, and fails with
 * EADDRINUSE if anything is already listening there. SO_REUSEADDR still lets a restart bind while old
 * connections sit in TIME_WAIT. Returns 0, or -1 with errno set.
 */
static int port_is_free(int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                               .sin_addr.s_addr = htonl(INADDR_ANY)};
    int r = bind(fd, (struct sockaddr *)&addr, sizeof addr);
    int err = errno;
    close(fd);
    errno = err;
    return r;
}

int server_run(const server_config *cfg) {
    if (!realpath(cfg->root, g_root_real)) { perror(cfg->root); return 1; }
    g_root_len = strlen(g_root_real);
    g_root_fd = open(g_root_real, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (g_root_fd < 0) { perror(cfg->root); return 1; }
    if (cfg->tls_cert && !(g_tls = tls_context(cfg->tls_cert, cfg->tls_key))) return 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN); /* a peer closing mid sendfile must not kill us */

    /* -m is a cap on the whole server, so it is split exactly: the first max_conns % threads workers
     * take one connection more than the rest. Rounding every share up instead let "-m 10 -t 4" hold 12
     * and "-m 1 -t 8" hold 8. A worker needs a share of at least one, so there are never more workers
     * than connections. */
    int threads = cfg->threads < cfg->max_conns ? cfg->threads : cfg->max_conns;
    if (port_is_free(cfg->port) < 0) {
        fprintf(stderr, "cserve: cannot listen on port %d: %s\n", cfg->port, strerror(errno));
        return 1;
    }
    worker *workers = calloc((size_t)threads, sizeof *workers);
    if (!workers) return 1;
    for (int i = 0; i < threads; i++) {
        worker *w = &workers[i];
        w->id = i;
        w->cfg = cfg;
        w->max_conns = cfg->max_conns / threads + (i < cfg->max_conns % threads);
        w->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        w->listen_fd = make_listener(cfg->port);
        w->epfd = epoll_create1(EPOLL_CLOEXEC);
        if (w->listen_fd < 0 || w->epfd < 0) {
            fprintf(stderr, "cserve: cannot listen on port %d: %s\n", cfg->port, strerror(errno));
            return 1;
        }
        /* The listener is level triggered: a burst we do not fully drain is reported again. Its result
         * went unchecked, but the listener is already in the SO_REUSEPORT group, so a worker whose epoll set
         * did not take it (ENOMEM, or ENOSPC at fs.epoll.max_user_watches) was still handed its share of new
         * connections and never woke for them: those clients hung while the server said it was listening. */
        struct epoll_event ev = {.events = EPOLLIN, .data.ptr = NULL};
        if (epoll_ctl(w->epfd, EPOLL_CTL_ADD, w->listen_fd, &ev) < 0) {
            fprintf(stderr, "cserve: cannot watch the listener of worker %d: %s\n", i + 1, strerror(errno));
            return 1;
        }
    }
    /* Every worker's listener is already in the SO_REUSEPORT group, so one whose thread did not start
     * would still be handed its share of new connections, and they would wait forever with nobody to
     * accept them. pthread_create can fail (EAGAIN at a process or memory limit), and its result went
     * unchecked: the server printed that it was listening, left those clients hanging, and at shutdown
     * joined a thread that never existed. Now it stops the workers it did start and exits with the cause. */
    int started = 0;
    for (; started < threads; started++) {
        int err = pthread_create(&workers[started].tid, NULL, worker_main, &workers[started]);
        if (err != 0) {
            fprintf(stderr, "cserve: cannot start worker thread %d of %d: %s\n", started + 1, threads,
                    strerror(err));
            g_running = 0;
            break;
        }
    }
    if (started == threads && !cfg->quiet)
        printf("cserve listening on :%d%s with %d worker%s, serving %s\n", cfg->port, g_tls ? " (TLS)" : "",
               threads, threads == 1 ? "" : "s", g_root_real);
    fflush(stdout);

    unsigned long long accepted = 0, responses = 0, head_timeouts = 0, evicted = 0, refused = 0;
    for (int i = 0; i < threads; i++) {
        if (i < started) pthread_join(workers[i].tid, NULL);
        accepted += workers[i].accepted;
        responses += workers[i].responses;
        head_timeouts += workers[i].head_timeouts;
        evicted += workers[i].evicted;
        refused += workers[i].refused;
        close(workers[i].listen_fd);
        if (workers[i].spare_fd >= 0) close(workers[i].spare_fd);
        close(workers[i].epfd);
    }
    if (started < threads) {
        free(workers);
        close(g_root_fd);
        if (g_tls) tls_free_context(g_tls);
        return 1;
    }
    if (!cfg->quiet)
        printf("\ncserve stopped: %llu connections, %llu responses, %llu header timeouts, %llu evicted, %llu "
               "refused\n", accepted, responses, head_timeouts, evicted, refused);
    free(workers);
    close(g_root_fd);
    if (g_tls) tls_free_context(g_tls);
    return 0;
}
