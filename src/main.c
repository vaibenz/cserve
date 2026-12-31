#include "server.h"

#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Asked for with -h, the usage is the answer and goes to stdout, so "cserve -h | less" pages it; after a
 * refused option it explains an error and goes to stderr. */
static void usage(FILE *out, const char *prog) {
    fprintf(out,
            "usage: %s [-p port] [-r root] [-t threads] [-i idle_sec] [-H header_sec] [-m max_conns]\n"
            "       [-c cert.pem -k key.pem] [-q]\n"
            "  -p  port to listen on (default 8080)\n"
            "  -r  directory to serve (default ./www)\n"
            "  -t  worker threads, each with its own epoll loop (default: CPU count)\n"
            "  -i  seconds before an idle keep alive connection is closed (default 30)\n"
            "  -H  seconds a client has to send a complete request head, counted from\n"
            "      the connection (with TLS, the handshake too) or from the first byte\n"
            "      of a later request; then 408 and close (default 10)\n"
            "  -m  most open connections; past it the longest idle keep alive one is\n"
            "      closed to make room, or the new one refused (default 10000)\n"
            "  -c  PEM certificate chain, and with -k serve HTTPS (TLS 1.2 or newer)\n"
            "  -k  PEM private key for -c\n"
            "  -q  quiet, no startup or shutdown output\n",
            prog);
}

/* A whole positive number that fits in an int, or 0. atoi would take "80x" as 80
 * and turn an overflowing value into some other number (undefined, in fact), so
 * a typo would quietly start a server configured differently from what was asked. */
static int positive_int(const char *s) {
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0' || errno == ERANGE || v <= 0 || v > INT_MAX) return 0;
    return (int)v;
}

/* Names the option and the value that was refused, then prints the usage. A bare usage text used to be the
 * only answer, so "-t 2000" or "-p 70000" left the user to guess which of several options was wrong and why. */
static int refuse(const char *prog, int opt, const char *value, const char *want) {
    fprintf(stderr, "%s: -%c wants %s, not '%s'\n", prog, opt, want, value);
    usage(stderr, prog);
    return 2;
}

int main(int argc, char **argv) {
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    server_config cfg = {.root = "./www", .port = 8080, .threads = cpus > 0 ? (int)cpus : 1,
                         .idle_timeout_sec = 30, .header_timeout_sec = 10, .max_conns = 10000,
                         .quiet = 0};
    int opt;
    while ((opt = getopt(argc, argv, "p:r:t:i:H:m:c:k:qh")) != -1) {
        switch (opt) {
        case 'p':
            cfg.port = positive_int(optarg);
            if (cfg.port <= 0 || cfg.port > 65535) return refuse(argv[0], opt, optarg, "a port from 1 to 65535");
            break;
        case 'r': cfg.root = optarg; break;
        case 't':
            cfg.threads = positive_int(optarg);
            if (cfg.threads <= 0 || cfg.threads > 1024)
                return refuse(argv[0], opt, optarg, "a number of threads from 1 to 1024");
            break;
        case 'i':
            if ((cfg.idle_timeout_sec = positive_int(optarg)) <= 0)
                return refuse(argv[0], opt, optarg, "a whole number of seconds, at least 1");
            break;
        case 'H':
            if ((cfg.header_timeout_sec = positive_int(optarg)) <= 0)
                return refuse(argv[0], opt, optarg, "a whole number of seconds, at least 1");
            break;
        case 'm':
            if ((cfg.max_conns = positive_int(optarg)) <= 0)
                return refuse(argv[0], opt, optarg, "a whole number of connections, at least 1");
            break;
        case 'c': cfg.tls_cert = optarg; break;
        case 'k': cfg.tls_key = optarg; break;
        case 'q': cfg.quiet = 1; break;
        default: usage(opt == 'h' ? stdout : stderr, argv[0]); return opt == 'h' ? 0 : 2;
        }
    }
    /* getopt stops at, or moves to the end, anything that is not an option. "cserve /srv/site"
     * would otherwise ignore the directory and quietly serve ./www instead. */
    if (optind < argc) {
        fprintf(stderr, "%s: unexpected argument '%s' (the directory to serve is given with -r)\n", argv[0],
                argv[optind]);
        usage(stderr, argv[0]);
        return 2;
    }
    if (!cfg.tls_cert != !cfg.tls_key) {
        fprintf(stderr, "%s: -c and -k go together, a certificate needs its key\n", argv[0]);
        usage(stderr, argv[0]);
        return 2;
    }
    /* The default thread count is the CPU count, which can pass the 1024 that -t allows on a large host. */
    if (cfg.threads > 1024) cfg.threads = 1024;
    return server_run(&cfg);
}
