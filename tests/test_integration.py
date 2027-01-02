"""End to end tests: start the real server binary and talk to it over TCP.

Usage: python3 tests/test_integration.py ./cserve-asan
Uses only the Python standard library.
"""
import datetime
import email.utils
import errno
import hashlib
import http.client
import os
import resource
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

BINARY = os.path.abspath(sys.argv.pop(1) if len(sys.argv) > 1 else "./cserve")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RawConn:
    """A tiny HTTP client over a raw socket, so tests control every byte."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""

    def send(self, data):
        self.sock.sendall(data)

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        self.buf += chunk

    def response(self, head_only=False):
        while b"\r\n\r\n" not in self.buf:
            self._fill()
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        status = int(lines[0].split()[1])
        headers = {k.lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
        length = 0 if head_only else int(headers.get("content-length", 0))
        while len(self.buf) < length:
            self._fill()
        body, self.buf = self.buf[:length], self.buf[length:]
        return status, headers, body

    def is_closed(self, wait=2.0):
        self.sock.settimeout(wait)
        try:
            return self.sock.recv(1) == b""
        except (ConnectionResetError, BrokenPipeError):
            return True
        except socket.timeout:
            return False

    def is_gone(self, wait=2.0):
        """Closed by the server, after whatever it sent last (a 408, say) has been read."""
        self.sock.settimeout(wait)
        try:
            while self.sock.recv(65536):
                pass
            return True
        except (ConnectionResetError, BrokenPipeError):
            return True
        except socket.timeout:
            return False

    def close(self):
        self.sock.close()


def start_server(root, extra, max_fds=None, env=None):
    port = free_port()
    limit = (lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (max_fds, max_fds))) if max_fds else None
    proc = subprocess.Popen([BINARY, "-p", str(port), "-r", root, "-t", "2", "-i", "2", "-q"] + extra,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=limit,
                            env=dict(os.environ, **env) if env else None)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            return port, proc
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start")


def stop_server(proc):
    proc.terminate()
    _, err = proc.communicate(timeout=10)
    # Any AddressSanitizer or UBSan report lands on stderr.
    if b"ERROR: AddressSanitizer" in err or b"runtime error" in err:
        raise AssertionError("sanitizer report:\n" + err.decode(errors="replace"))
    assert proc.returncode == 0, err.decode(errors="replace")


def get(port, path="/hello.txt"):
    return f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = cls.tmp.name
        root = os.path.join(base, "www")
        os.makedirs(os.path.join(root, "docs"))
        with open(os.path.join(root, "index.html"), "w") as f:
            f.write("<h1>home</h1>")
        with open(os.path.join(root, "hello.txt"), "w") as f:
            f.write("hello world\n")
        with open(os.path.join(root, "docs", "index.html"), "w") as f:
            f.write("<h1>docs</h1>")
        open(os.path.join(root, "empty.txt"), "w").close()
        with open(os.path.join(root, "space name.txt"), "w") as f:
            f.write("spaced")
        cls.big = os.urandom(8 * 1024 * 1024)
        with open(os.path.join(root, "big.bin"), "wb") as f:
            f.write(cls.big)
        with open(os.path.join(base, "secret.txt"), "w") as f:
            f.write("TOP SECRET")
        os.symlink(os.path.join(base, "secret.txt"), os.path.join(root, "escape.txt"))
        # Directories whose index.html is a symlink: to a file elsewhere in the root, which is served,
        # and to one outside it, which is not.
        os.makedirs(os.path.join(root, "shared"))
        with open(os.path.join(root, "shared", "page.html"), "w") as f:
            f.write("<h1>shared</h1>")
        os.makedirs(os.path.join(root, "linked"))
        os.symlink("../shared/page.html", os.path.join(root, "linked", "index.html"))
        os.makedirs(os.path.join(root, "leaky"))
        os.symlink(os.path.join(base, "secret.txt"), os.path.join(root, "leaky", "index.html"))
        os.makedirs(os.path.join(root, ".git"))
        with open(os.path.join(root, ".git", "config"), "w") as f:
            f.write("[remote] url = SECRET")
        with open(os.path.join(root, "docs", ".env"), "w") as f:
            f.write("TOKEN=SECRET")
        os.makedirs(os.path.join(root, ".well-known"))
        with open(os.path.join(root, ".well-known", "security.txt"), "w") as f:
            f.write("Contact: a@b")
        os.mkfifo(os.path.join(root, "pipe"))
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(os.path.join(root, "sock"))  # the socket file stays after the socket is closed

        cls.root = root
        cls.port, cls.proc = start_server(root, cls.extra_args())

    @classmethod
    def extra_args(cls):
        return []

    @classmethod
    def tearDownClass(cls):
        stop_server(cls.proc)
        cls.tmp.cleanup()

    def client(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(c.close)
        return c

    def raw(self):
        conn = RawConn(self.port)
        self.addCleanup(conn.close)
        return conn

    def test_index_and_file(self):
        c = self.client()
        c.request("GET", "/")
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        self.assertTrue(r.getheader("Content-Type").startswith("text/html"))
        self.assertEqual(r.read(), b"<h1>home</h1>")
        c.request("GET", "/hello.txt")
        r = c.getresponse()
        self.assertEqual((r.status, r.read()), (200, b"hello world\n"))
        self.assertTrue(r.getheader("Date"))
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")

    def test_directory_index_and_percent_decoding(self):
        c = self.client()
        c.request("GET", "/docs/")
        r = c.getresponse()
        self.assertEqual((r.status, r.read()), (200, b"<h1>docs</h1>"))
        # Without the slash the page's relative links would resolve against "/", so redirect.
        # The query string goes along, unless it would not fit in the response head.
        long_query = "q=" + "x" * 1500
        for path, location in [("/docs", "docs/"), ("/docs?page=2", "docs/?page=2"),
                               ("/docs?", "docs/"), ("/docs?" + long_query, "docs/")]:
            c.request("GET", path)
            r = c.getresponse()
            r.read()
            self.assertEqual((r.status, r.getheader("Location")), (301, location), path)
        c.request("GET", "/docs/")  # the same keep alive connection carries on
        r = c.getresponse()
        self.assertEqual((r.status, r.read()), (200, b"<h1>docs</h1>"))
        c.request("GET", "/space%20name.txt?cache=1")
        r = c.getresponse()
        self.assertEqual((r.status, r.read()), (200, b"spaced"))

    def test_directory_redirect_keeps_an_encoded_slash_in_its_segment(self):
        # "/nest%2Fdeep" is one segment of the URL the client holds, though it decodes to the directory
        # nest/deep. The redirect used "deep/", the text after the last decoded '/', which the client
        # resolves to "/deep/": another directory. "/nest%2Fdeep%2F" ends in a decoded '/' and was served
        # in place, where the page's relative links resolve against "/". Both must land on the index.
        import urllib.parse
        os.makedirs(os.path.join(self.root, "nest", "deep"), exist_ok=True)
        with open(os.path.join(self.root, "nest", "deep", "index.html"), "w") as f:
            f.write("<h1>deep</h1>")
        os.makedirs(os.path.join(self.root, "deep"), exist_ok=True)  # the wrong target, to be sure
        with open(os.path.join(self.root, "deep", "index.html"), "w") as f:
            f.write("<h1>wrong</h1>")
        c = self.client()
        for path in ["/nest%2Fdeep", "/nest%2Fdeep%2F", "/nest%2Fdeep?x=1"]:
            c.request("GET", path)
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 301, path)
            target = urllib.parse.urljoin("http://h" + path, r.getheader("Location"))
            self.assertNotIn("//", target[len("http://"):], path)
            c.request("GET", target[len("http://h"):])
            r = c.getresponse()
            self.assertEqual((r.status, r.read()), (200, b"<h1>deep</h1>"), path)
        # A segment that decodes to "//host" stays a path: it can never become a redirect to another site.
        os.makedirs(os.path.join(self.root, "nest", "evil.example"), exist_ok=True)
        c.request("GET", "/nest/%2F%2Fevil.example")
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 301)
        target = urllib.parse.urljoin("http://h/nest/%2F%2Fevil.example", r.getheader("Location"))
        self.assertEqual(urllib.parse.urlsplit(target).netloc, "h", r.getheader("Location"))

    def test_absolute_form_target(self):
        # RFC 9112 section 3.2.2: a server must accept "GET http://host/path", not answer 400.
        conn = self.raw()
        conn.send(b"GET http://localhost/hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertEqual(conn.response()[::2], (200, b"hello world\n"))
        conn.send(b"GET http://localhost/../secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
        status, _, body = conn.response()
        self.assertEqual(status, 403)
        self.assertNotIn(b"SECRET", body)

    def test_not_found(self):
        c = self.client()
        c.request("GET", "/nope.txt")
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 404)

    def test_path_through_a_file_is_not_found(self):
        # A file used as a directory ("/hello.txt/", "/hello.txt/x") fails the open with ENOTDIR, which no
        # test reached since every missing path was missing at its last segment. It is a page that is not
        # there, so a 404 that keeps the connection, never the file itself (a trailing slash would then
        # resolve the page's relative links one level too deep) and never a 500, which tells a client or
        # proxy the server failed and the request is worth retrying.
        conn = self.raw()
        for path in ["/hello.txt/", "/hello.txt/x", "/docs/index.html/", "/hello.txt/index.html"]:
            conn.send(get(self.port, path))
            status, _, body = conn.response()
            self.assertEqual(status, 404, path)
            self.assertNotIn(b"hello world", body, path)
        conn.send(get(self.port, "/hello.txt"))
        self.assertEqual(conn.response()[::2], (200, b"hello world\n"))

    def test_name_longer_than_a_file_name_can_be_is_not_found(self):
        # A segment past NAME_MAX (255 bytes) fails the open with ENAMETOOLONG. It was answered 414 URI Too
        # Long, though the target is well under the server's limit; no such file can exist, so it is a 404,
        # and like any other 404 it keeps the connection.
        conn = self.raw()
        for path in ["/" + "a" * 256, "/docs/" + "b" * 300 + ".html", "/" + "c" * 256 + "/index.html"]:
            conn.send(get(self.port, path))
            self.assertEqual(conn.response()[0], 404, path[:20])
        conn.send(get(self.port, "/hello.txt"))
        self.assertEqual(conn.response()[::2], (200, b"hello world\n"))

    def test_traversal_is_blocked(self):
        for path in ["/../secret.txt", "/%2e%2e/secret.txt", "/docs/../../secret.txt", "/escape.txt"]:
            conn = self.raw()
            conn.send(get(self.port, path))
            status, _, body = conn.response()
            self.assertEqual(status, 403, path)
            self.assertNotIn(b"SECRET", body)
            conn.close()

    def test_symlink_escapes_are_refused_without_openat2(self):
        # Before Linux 5.6 there is no openat2, and the file is opened with openat and then refused unless
        # its real path lies in the root. Every other test runs where openat2 exists, so that check never
        # ran: a preloaded shim makes openat2 fail with ENOSYS, as an old kernel does, and then with EPERM,
        # as a seccomp filter that does not know openat2 does (Docker's default profile before 20.10): that
        # EPERM was taken as the file's answer, so every file got 403. A sibling directory whose name starts
        # with the root's ("www2" next to "www") must not pass as inside it.
        base = os.path.dirname(self.root)
        sibling = self.root + "2"
        os.makedirs(sibling, exist_ok=True)
        with open(os.path.join(sibling, "secret.txt"), "w") as f:
            f.write("SIBLING SECRET")
        link = os.path.join(self.root, "sibling.txt")
        os.symlink("../" + os.path.basename(sibling) + "/secret.txt", link)
        self.addCleanup(os.unlink, link)
        shim_c, shim = os.path.join(base, "openat2_shim.c"), os.path.join(base, "openat2_shim.so")
        marker = os.path.join(base, "openat2_refused")
        with open(shim_c, "w") as f:
            f.write("#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <errno.h>\n#include <fcntl.h>\n"
                    "#include <stdarg.h>\n#include <stdlib.h>\n#include <sys/syscall.h>\n#include <unistd.h>\n"
                    "long syscall(long n, ...) {\n"
                    "    static long (*real)(long, ...);\n"
                    "    if (!real) real = (long (*)(long, ...))dlsym(RTLD_NEXT, \"syscall\");\n"
                    "    if (n == SYS_openat2) {\n"
                    "        close(open(getenv(\"OPENAT2_MARKER\"), O_WRONLY | O_CREAT, 0600));\n"
                    "        errno = atoi(getenv(\"OPENAT2_ERRNO\"));\n"
                    "        return -1;\n"
                    "    }\n"
                    "    va_list ap;\n    va_start(ap, n);\n    long a[6];\n"
                    "    for (int i = 0; i < 6; i++) a[i] = va_arg(ap, long);\n    va_end(ap);\n"
                    "    return real(n, a[0], a[1], a[2], a[3], a[4], a[5]);\n}\n")
        subprocess.run([os.environ.get("CC", "cc"), "-shared", "-fPIC", "-o", shim, shim_c, "-ldl"],
                       check=True, capture_output=True)
        for err in (errno.ENOSYS, errno.EPERM):
            if os.path.exists(marker):
                os.unlink(marker)
            env = {"LD_PRELOAD": shim, "ASAN_OPTIONS": "verify_asan_link_order=0", "OPENAT2_MARKER": marker,
                   "OPENAT2_ERRNO": str(err)}
            port, proc = start_server(self.root, [], env=env)
            try:
                for path, status, body in [("/hello.txt", 200, b"hello world\n"),
                                           ("/docs/", 200, b"<h1>docs</h1>"),
                                           ("/linked/", 200, b"<h1>shared</h1>"), ("/escape.txt", 403, None),
                                           ("/leaky/", 403, None), ("/sibling.txt", 403, None),
                                           ("/../secret.txt", 403, None), ("//etc/passwd", 404, None)]:
                    conn = RawConn(port)
                    conn.send(get(port, path))
                    got, _, got_body = conn.response()
                    conn.close()
                    self.assertEqual(got, status, (errno.errorcode[err], path))
                    if body is not None:
                        self.assertEqual(got_body, body, (errno.errorcode[err], path))
                    self.assertNotIn(b"SECRET", got_body, path)
            finally:
                stop_server(proc)
            self.assertTrue(os.path.exists(marker), "the shim never saw an openat2, so the fallback did not run")

    def test_extra_leading_slashes_stay_in_the_root(self):
        # "//hello.txt" was opened as the absolute path "/hello.txt", from the host's "/" instead of the
        # root, so a file that is there got 403 and, without openat2, a host path's existence leaked.
        for path, status, body in [("//hello.txt", 200, b"hello world\n"), ("///docs/", 200, b"<h1>docs</h1>"),
                                   ("//", 200, b"<h1>home</h1>"), ("//etc/passwd", 404, None),
                                   ("//nope", 404, None), ("//%2e%2e/secret.txt", 403, None)]:
            conn = self.raw()
            conn.send(get(self.port, path))
            got, _, got_body = conn.response()
            self.assertEqual(got, status, path)
            if body is not None:
                self.assertEqual(got_body, body, path)
            self.assertNotIn(b"SECRET", got_body)
            self.assertNotIn(b"root:", got_body)
            conn.close()

    def test_index_symlink_within_the_root(self):
        # A directory's index.html was opened beneath the directory itself, so a symlink to a page
        # elsewhere in the root ("../shared/page.html") was refused with a 403 like an escape, while
        # the same symlink under any other name was served. The root is the boundary for both.
        conn = self.raw()
        conn.send(get(self.port, "/linked/"))
        status, _, body = conn.response()
        self.assertEqual(status, 200)
        self.assertEqual(body, b"<h1>shared</h1>")
        conn.send(get(self.port, "/leaky/"))
        status, _, body = conn.response()
        self.assertEqual(status, 403)
        self.assertNotIn(b"SECRET", body)

    def test_symlink_with_dot_dot_survives_renames_elsewhere(self):
        # RESOLVE_BENEATH makes openat2 fail with EAGAIN when a rename anywhere on the host races the
        # walk of a ".." in a relative symlink, since the kernel can no longer be sure the walk stayed
        # beneath the root. That was answered 500, so a site whose host was busy renaming files (rsync
        # or a deploy putting files in place) failed now and then on every page reached by such a link.
        deep = os.path.join(self.root, "deep", *"abcdefghijklmnop")
        os.makedirs(deep, exist_ok=True)
        link = os.path.join(deep, "index.html")
        if not os.path.islink(link):
            os.symlink("../" * 17 + "shared/page.html", link)
        path = "/deep/" + "/".join("abcdefghijklmnop") + "/index.html"
        spot = os.path.join(self.tmp.name, "renamed")
        open(spot, "w").close()
        renamer = subprocess.Popen([sys.executable, "-c", "import os, sys\na, b = sys.argv[1], sys.argv[1] + '.x'\n"
                                    "while True:\n    os.rename(a, b)\n    os.rename(b, a)", spot])
        self.addCleanup(renamer.wait)
        self.addCleanup(renamer.kill)
        time.sleep(0.2)
        conn = self.raw()
        statuses = {}
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and set(statuses) <= {200}:
            conn.send(get(self.port, path))
            status, _, body = conn.response()
            statuses[status] = statuses.get(status, 0) + 1
        self.assertEqual(set(statuses), {200}, statuses)
        self.assertEqual(body, b"<h1>shared</h1>")

    def test_dotfiles_are_hidden(self):
        # A root that is a checkout or build folder must not hand out .git/ or .env, and 404
        # does not even confirm they exist. /.well-known/ (RFC 8615) is still served.
        for path in ["/.git/config", "/.git/", "/.git", "/docs/.env", "/%2egit/config", "/docs/%2Eenv"]:
            conn = self.raw()
            conn.send(get(self.port, path))
            status, _, body = conn.response()
            self.assertEqual(status, 404, path)
            self.assertNotIn(b"SECRET", body)
            conn.close()
        c = self.client()
        c.request("GET", "/.well-known/security.txt")
        r = c.getresponse()
        self.assertEqual((r.status, r.read()), (200, b"Contact: a@b"))

    def test_fifo_is_not_served_and_does_not_block_a_worker(self):
        # A named pipe in the root has no writer, so a blocking open() of it would never return and
        # the worker thread, with every connection it owns, would hang. It is not a file either: 404.
        for _ in range(4):  # new connections, so both workers get a turn
            conn = self.raw()
            conn.send(get(self.port, "/pipe"))
            self.assertEqual(conn.response()[0], 404)
            conn.send(get(self.port))  # and the worker is still serving
            self.assertEqual(conn.response()[::2], (200, b"hello world\n"))
            conn.close()

    def test_unix_socket_is_not_found(self):
        # open() of a Unix domain socket fails (ENXIO) rather than giving a descriptor to fstat, and
        # that must not read as a server fault: it is a node with nothing to serve, like the pipe.
        conn = self.raw()
        conn.send(get(self.port, "/sock"))
        self.assertEqual(conn.response()[0], 404)
        conn.send(get(self.port))  # and the connection is kept
        self.assertEqual(conn.response()[::2], (200, b"hello world\n"))

    def test_head_has_no_body(self):
        conn = self.raw()
        conn.send(b"HEAD /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
        status, headers, _ = conn.response(head_only=True)
        self.assertEqual((status, headers["content-length"]), (200, "12"))
        conn.send(get(self.port))  # a body leak would corrupt this next response
        status, _, body = conn.response()
        self.assertEqual((status, body), (200, b"hello world\n"))
        conn.close()

    def test_head_error_has_no_body(self):
        # An error answer to HEAD must carry no content either (RFC 9110 section 9.3.2), but a refused HEAD
        # got the HTML error page after its head, as a GET would.
        for req, status in [(b"HEAD / HTTP/2.0\r\nHost: x\r\n\r\n", 505),
                            (b"HEAD / HTTP/1.1\r\nHost: a b\r\n\r\n", 400),
                            (b"HEAD / HTTP/1.1\r\nHost: x\r\nX-Big: " + b"a" * 10000 + b"\r\n\r\n", 431)]:
            with self.subTest(status=status):
                conn = self.raw()
                conn.send(req)
                got, _, _ = conn.response(head_only=True)
                self.assertEqual(got, status)
                self.assertEqual(conn.buf, b"")
                self.assertTrue(conn.is_closed())  # nothing but the close follows the head

    def test_head_answers_that_keep_the_connection_have_no_body(self):
        # The answers to HEAD that keep the connection are the ones where a stray body does harm: the
        # client reads the next answer from where the head ends, so an HTML page left after a 301, 403,
        # 404 or 416 head would be taken as the start of the next answer. Only the 412 was checked.
        conn = self.raw()
        cases = [("/docs", 301), ("/../secret.txt", 403), ("/nope.txt", 404), ("/.git/config", 404)]
        for path, status in cases:
            conn.send(f"HEAD {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        conn.send(b"HEAD /hello.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=99-\r\n\r\n")
        conn.send(get(self.port))
        for path, status in cases + [("/hello.txt with Range: bytes=99-", 416)]:
            got, headers, _ = conn.response(head_only=True)
            self.assertEqual((got, headers["connection"]), (status, "keep-alive"), path)
        status, _, body = conn.response()
        self.assertEqual((status, body), (200, b"hello world\n"))
        self.assertEqual(conn.buf, b"")

    def test_keep_alive_many_requests(self):
        conn = self.raw()
        for _ in range(200):
            conn.send(get(self.port))
            status, headers, body = conn.response()
            self.assertEqual((status, body, headers["connection"]), (200, b"hello world\n", "keep-alive"))
        conn.close()

    def test_pipelining(self):
        conn = self.raw()
        conn.send(get(self.port, "/hello.txt") + get(self.port, "/") + get(self.port, "/missing"))
        self.assertEqual([conn.response()[0] for _ in range(3)], [200, 200, 404])
        conn.close()

    def test_client_that_shuts_its_write_side_gets_every_answer(self):
        # "printf 'GET ...' | nc -N" and many scripts send their requests and then shut their write side
        # at once, so the end of the stream arrives with, or just after, the requests. It is the end of
        # what the client sends, not a hang up: every request already sent is answered, a large file whole,
        # and only then is the connection closed, at once rather than at the idle sweep. No test ever shut
        # a write side, so reading the end of the stream as an error, or closing as soon as it was seen,
        # dropped those answers and passed everything else.
        conn = self.raw()
        # The large file first: it cannot fit the socket buffers, so the end of the stream is in before it
        # is all sent, and two requests are still waiting behind it.
        conn.send(get(self.port, "/big.bin") + get(self.port, "/hello.txt") + get(self.port, "/missing"))
        conn.sock.shutdown(socket.SHUT_WR)
        status, _, body = conn.response()
        self.assertEqual(status, 200)
        self.assertEqual(hashlib.sha256(body).digest(), hashlib.sha256(self.big).digest())
        status, _, body = conn.response()
        self.assertEqual((status, body), (200, b"hello world\n"))
        self.assertEqual(conn.response()[0], 404)
        self.assertTrue(conn.is_closed(wait=1.0))  # the idle timeout is 2 s

    def test_empty_lines_between_pipelined_requests(self):
        # RFC 9112 section 2.2: a stray CRLF before a request line is ignored, not a 400.
        conn = self.raw()
        conn.send(get(self.port, "/hello.txt") + b"\r\n" + get(self.port, "/hello.txt"))
        self.assertEqual([conn.response()[0] for _ in range(2)], [200, 200])
        conn.close()

    def test_request_split_across_packets(self):
        conn = self.raw()
        for b in get(self.port):
            conn.send(bytes([b]))
            time.sleep(0.001)
        self.assertEqual(conn.response()[0], 200)
        conn.close()

    def test_malformed_request_closes(self):
        conn = self.raw()
        conn.send(b"GARBAGE\r\n\r\n")
        self.assertEqual(conn.response()[0], 400)
        self.assertTrue(conn.is_closed())

    def test_http2_version(self):
        conn = self.raw()
        conn.send(b"GET / HTTP/2.0\r\nHost: x\r\n\r\n")
        self.assertEqual(conn.response()[0], 505)

    def test_later_http1_minor_version_is_served_as_1_1(self):
        conn = self.raw()
        conn.send(b"GET /hello.txt HTTP/1.2\r\nHost: x\r\n\r\n")
        status, headers, body = conn.response()
        self.assertEqual((status, headers["connection"], body), (200, "keep-alive", b"hello world\n"))

    def test_method_not_allowed(self):
        conn = self.raw()
        conn.send(b"DELETE /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
        status, headers, _ = conn.response()
        self.assertEqual((status, headers["allow"]), (405, "GET, HEAD"))
        # "OPTIONS *" asks about the server as a whole and is well formed: 405 with Allow, not 400.
        conn = self.raw()
        conn.send(b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
        status, headers, _ = conn.response()
        self.assertEqual((status, headers["allow"]), (405, "GET, HEAD"))
        # So is CONNECT with its authority form target, which used to get a 400 and lose the connection.
        conn = self.raw()
        conn.send(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
                  b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
        status, headers, _ = conn.response()
        self.assertEqual((status, headers["allow"]), (405, "GET, HEAD"))
        self.assertEqual(conn.response()[0], 200)

    def test_method_not_allowed_keeps_the_connection_unless_a_body_was_sent(self):
        # A bodyless OPTIONS (a CORS preflight) or DELETE used to close the connection after its 405, so the
        # next request needed a new one. Only a request with a body, which is never read, must close it.
        conn = self.raw()
        conn.send(b"OPTIONS /hello.txt HTTP/1.1\r\nHost: x\r\n\r\nDELETE /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n"
                  b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
        for _ in range(2):
            status, headers, _ = conn.response()
            self.assertEqual((status, headers["connection"]), (405, "keep-alive"))
        self.assertEqual(conn.response()[0], 200)
        conn = self.raw()
        conn.send(b"POST /hello.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nGET /x"
                  b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
        status, headers, _ = conn.response()
        self.assertEqual((status, headers["connection"]), (405, "close"))
        self.assertTrue(conn.is_closed())
        conn = self.raw()
        conn.send(b"OPTIONS * HTTP/1.0\r\n\r\n")  # HTTP/1.0 without keep-alive still closes
        status, headers, _ = conn.response()
        self.assertEqual((status, headers["connection"]), (405, "close"))

    def test_error_that_closes_reaches_a_client_still_sending(self):
        # The server answers as soon as it has the head, then closes. A client that sends the whole
        # request before it reads, as most do, is still sending: closing with its bytes unread made the
        # kernel answer with a reset, and the client got ECONNRESET instead of the 405, 400 or 431.
        body = b"x" * (4 * 1024 * 1024)
        for request, expected in [
                (b"POST /hello.txt HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body) + body, 405),
                (b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body) + body, 400),
                (b"GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + body + b"\r\n\r\n", 431)]:
            conn = self.raw()
            conn.send(request)
            status, headers, _ = conn.response()
            self.assertEqual((status, headers["connection"]), (expected, "close"))
            self.assertTrue(conn.is_closed())

    def test_connection_close_download_reaches_a_client_that_sends_more(self):
        # The same reset after a good answer: a client asks for a large file with "Connection: close" and
        # then sends more (a pipelined request it will retry elsewhere). The server closed its socket the
        # moment the last byte was queued, with those bytes unread, so the kernel sent a reset and threw
        # away the megabytes still queued for the client, which saw ECONNRESET partway through.
        conn = self.raw()
        conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        conn.send(b"GET /big.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        data = b""
        while len(data) < 65536:
            data += conn.sock.recv(16384)
        conn.send(b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
        conn.sock.settimeout(10.0)
        while True:
            try:
                chunk = conn.sock.recv(65536)
            except ConnectionResetError:
                self.fail("reset after %d of %d bytes" % (len(data), len(self.big)))
            if not chunk:
                break
            data += chunk
        head, body = data.split(b"\r\n\r\n", 1)
        self.assertIn(b"Connection: close", head)
        self.assertEqual(hashlib.sha256(body).digest(), hashlib.sha256(self.big).digest())

    def test_not_modified_that_closes_reaches_a_client_still_sending(self):
        # A 304 that closes (HTTP/1.0, or "Connection: close") lingers like any other answer that closes:
        # a client that pipelined more requests behind its revalidation is still sending when the 304 is
        # queued, and closing with those bytes unread would have the kernel reset the connection, losing
        # the 304. The 304 is built on a path of its own, and no test sent more after one that closes.
        etag = self.fetch("/hello.txt")[0].getheader("ETag")
        more = b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n" * (4 * 1024 * 1024 // 37)
        for head in [f"GET /hello.txt HTTP/1.0\r\nIf-None-Match: {etag}\r\n\r\n",
                     f"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\nIf-None-Match: {etag}\r\n\r\n"]:
            conn = self.raw()
            conn.send(head.encode() + more)
            status, headers, body = conn.response()
            self.assertEqual((status, headers["connection"], body), (304, "close", b""), head)
            self.assertTrue(conn.is_closed())

    def test_header_too_large(self):
        conn = self.raw()
        conn.send(b"GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + b"a" * 10000 + b"\r\n\r\n")
        self.assertEqual(conn.response()[0], 431)

    def test_target_longer_than_the_head_limit_is_414(self):
        # The URI is what is too long, so 414, not the 431 for headers it used to get once the target
        # alone passed the 8 KB head limit (a 3 KB one already got 414).
        for size in (3000, 10000):
            conn = self.raw()
            conn.send(b"GET /" + b"a" * size + b" HTTP/1.1\r\nHost: x\r\n\r\n")
            self.assertEqual(conn.response()[0], 414, size)

    def test_http10_closes_by_default(self):
        conn = self.raw()
        conn.send(b"GET /hello.txt HTTP/1.0\r\n\r\n")
        status, headers, _ = conn.response()
        self.assertEqual((status, headers["connection"]), (200, "close"))
        self.assertTrue(conn.is_closed())

    def test_large_file_integrity(self):
        c = self.client()
        c.request("GET", "/big.bin")
        r = c.getresponse()
        data = r.read()
        self.assertEqual(r.status, 200)
        self.assertEqual(hashlib.sha256(data).digest(), hashlib.sha256(self.big).digest())

    def test_slow_reader_large_file(self):
        conn = self.raw()
        conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        conn.send(get(self.port, "/big.bin"))
        got = 0
        while got < 512 * 1024:  # drip read so the server hits EAGAIN and waits on EPOLLOUT
            got += len(conn.sock.recv(4096))
        conn.close()

    def test_concurrent_clients(self):
        errors = []

        def worker():
            try:
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
                for _ in range(25):
                    c.request("GET", "/hello.txt")
                    r = c.getresponse()
                    if (r.status, r.read()) != (200, b"hello world\n"):
                        errors.append("bad response")
                c.close()
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))

        threads = [threading.Thread(target=worker) for _ in range(64)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_slow_but_steady_reader_is_not_reaped(self):
        # Regression test, on its own server with a 1 s idle timeout. A client that downloads 8 MB at
        # about 800 KB/s goes longer than 1 s without the server seeing an event: the kernel send buffer
        # autotunes to about 4 MB and EPOLLOUT only fires again after a large part of it has drained.
        # It used to be closed as idle, about 4 MB in, every time. Now bytes acknowledged keep it alive.
        port, proc = start_server(self.root, ["-t", "1", "-i", "1"])
        self.addCleanup(stop_server, proc)
        conn = RawConn(port)
        self.addCleanup(conn.close)
        conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        conn.send(get(port, "/big.bin"))
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.sock.recv(16384)
        body = data.split(b"\r\n\r\n", 1)[1]
        while len(body) < len(self.big):
            chunk = conn.sock.recv(16384)
            self.assertTrue(chunk, "closed as idle after %d of %d bytes" % (len(body), len(self.big)))
            body += chunk
            time.sleep(0.02)
        self.assertEqual(hashlib.sha256(body).digest(), hashlib.sha256(self.big).digest())

    def test_slow_reader_on_an_old_connection_is_not_reaped(self):
        # The first idle check of a download asked for 1 KB/s over the time since the connection was
        # accepted, not since its idle clock last started. A keep alive client that had sat on its
        # connection a while, making small requests, then took a large file at 3 KB/s owed more than it
        # could have read in one timeout, and was closed as a slow read attacker at its first check.
        port, proc = start_server(self.root, ["-t", "1", "-i", "2"])
        self.addCleanup(stop_server, proc)
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # so the server waits on the client
        sock.connect(("127.0.0.1", port))
        sock.settimeout(5)
        for _ in range(14):  # 21 s of a kept alive connection, a few KB of answers
            sock.sendall(b"HEAD /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
            self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 200 "))
            time.sleep(1.5)
        sock.sendall(get(port, "/big.bin"))
        start = time.monotonic()
        got = 0
        while time.monotonic() - start < 6.0:  # three timeouts at 3 KB/s, three times the floor
            chunk = sock.recv(1024)
            self.assertTrue(chunk, "closed as a slow reader after %d bytes" % got)
            got += len(chunk)
            time.sleep(max(0, start + got / 3072 - time.monotonic()))
        # Reading alone cannot tell, since the kernel still delivers what was queued before the close, but
        # once the server has closed its socket a byte sent to it is answered with a reset.
        try:
            for _ in range(3):
                sock.send(b"G")
                time.sleep(0.2)
                sock.recv(1024)
        except (ConnectionResetError, BrokenPipeError):
            self.fail("closed as a slow reader after %d bytes at 3 KB/s" % got)

    def test_file_cut_short_mid_download_closes_the_connection(self):
        # A file truncated while it is being sent (a log rotated, a deploy rewriting it in place) makes
        # sendfile return 0 with bytes of the response still owed, and nothing can ever complete it, so the
        # connection must close at once. No test ever shrank a file under a download: taking that 0 as
        # "would block" waits for an EPOLLOUT that brings no more bytes, until the idle sweep, here 30 s.
        root = tempfile.mkdtemp(dir=self.tmp.name)
        path = os.path.join(root, "shrinking.bin")
        with open(path, "wb") as f:
            f.write(self.big)
        port, proc = start_server(root, ["-t", "1", "-i", "30"])
        self.addCleanup(stop_server, proc)
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)  # so the server is still sending
        sock.connect(("127.0.0.1", port))
        sock.settimeout(5)
        sock.sendall(get(port, "/shrinking.bin"))
        data = b""
        while b"\r\n\r\n" not in data:
            data += sock.recv(16384)
        self.assertTrue(data.startswith(b"HTTP/1.1 200 "), data[:40])
        os.truncate(path, 0)
        got = len(data)
        try:
            while chunk := sock.recv(65536):
                got += len(chunk)
        except socket.timeout:
            self.fail("still open 5 s after the file was cut short, %d bytes in" % got)
        except ConnectionResetError:
            pass
        self.assertLess(got, len(self.big))
        with open(path, "wb") as f:
            f.write(b"back")
        conn = RawConn(port)  # and the worker carries on
        self.addCleanup(conn.close)
        conn.send(get(port, "/shrinking.bin"))
        self.assertEqual(conn.response()[::2], (200, b"back"))

    def test_stalled_reader_is_still_reaped(self):
        # The other side of the same rule: a client that stops reading mid download acknowledges
        # nothing, so it is closed once the idle timeout passes.
        conn = self.raw()
        conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        conn.send(get(self.port, "/big.bin"))
        conn.sock.recv(16384)
        time.sleep(7.0)  # server runs with -i 2: closed by the second check with nothing acknowledged
        # The server has closed its socket, so anything we send now is answered with a reset.
        conn.sock.settimeout(5.0)
        with self.assertRaises((ConnectionResetError, BrokenPipeError)):
            for _ in range(50):
                conn.sock.send(get(self.port))
                conn.sock.recv(16384)
                time.sleep(0.1)

    def fetch(self, path, **headers):
        c = self.client()
        c.request("GET", path, headers=headers)
        r = c.getresponse()
        return r, r.read()

    def test_validators_on_every_file(self):
        r, _ = self.fetch("/hello.txt")
        self.assertEqual(r.getheader("Accept-Ranges"), "bytes")
        self.assertTrue(r.getheader("ETag").startswith('"'))
        mtime = os.stat(os.path.join(self.root, "hello.txt")).st_mtime
        self.assertEqual(r.getheader("Last-Modified"), email.utils.formatdate(int(mtime), usegmt=True))

    def test_last_modified_is_never_later_than_the_response(self):
        # RFC 9110 section 8.8.2.1: an mtime ahead of the clock (a copy from a machine whose clock runs
        # fast) is sent as the response's own date, and echoing that date back must not earn a 304.
        path = os.path.join(self.root, "from_the_future.txt")
        with open(path, "w") as f:
            f.write("hello world\n")
        ahead = time.time() + 365 * 86400
        os.utime(path, (ahead, ahead))
        r, _ = self.fetch("/from_the_future.txt")
        lm = email.utils.parsedate_to_datetime(r.getheader("Last-Modified")).timestamp()
        self.assertLessEqual(lm, email.utils.parsedate_to_datetime(r.getheader("Date")).timestamp())
        r, body = self.fetch("/from_the_future.txt", **{"If-Modified-Since": r.getheader("Last-Modified")})
        self.assertEqual((r.status, body), (200, b"hello world\n"))

    def test_range_forms(self):
        cases = {"bytes=0-4": (0, 4), "bytes=6-": (6, 11), "bytes=-3": (9, 11), "bytes=6-1000": (6, 11), "Bytes=0-4": (0, 4),
                 "bytes=0-4,": (0, 4), "bytes=, -3": (9, 11)}  # empty list elements are ignored (RFC 9110 5.6.1.2)
        for spec, (a, b) in cases.items():
            r, body = self.fetch("/hello.txt", Range=spec)
            self.assertEqual(r.status, 206, spec)
            self.assertEqual(body, b"hello world\n"[a:b + 1], spec)
            self.assertEqual(r.getheader("Content-Range"), "bytes %d-%d/12" % (a, b), spec)

    def test_range_in_a_large_file(self):
        a, b = 3_000_001, 7_654_320
        r, body = self.fetch("/big.bin", Range="bytes=%d-%d" % (a, b))
        self.assertEqual(r.status, 206)
        self.assertEqual(body, self.big[a:b + 1])

    def test_unsatisfiable_range(self):
        r, _ = self.fetch("/hello.txt", Range="bytes=12-")
        self.assertEqual(r.status, 416)
        self.assertEqual(r.getheader("Content-Range"), "bytes */12")

    def test_suffix_range_of_an_empty_file(self):
        # "The last 5 bytes" of an empty file is satisfiable (RFC 9110 section 14.1.1) but there is no
        # 206 for zero bytes, so the empty file comes back whole. A first-pos range is still a 416.
        r, body = self.fetch("/empty.txt", Range="bytes=-5")
        self.assertEqual((r.status, r.getheader("Content-Length"), body), (200, "0", b""))
        r, _ = self.fetch("/empty.txt", Range="bytes=0-")
        self.assertEqual((r.status, r.getheader("Content-Range")), (416, "bytes */0"))

    def test_etag_changes_with_a_same_second_same_size_rewrite(self):
        # The usual way a cache goes stale: an editor or a deploy rewrites a file in place within one
        # second, keeping its size and inode. Last-Modified cannot tell the versions apart, so the
        # ETag must (it carries the nanoseconds), or If-None-Match would answer 304 with the old copy.
        path = os.path.join(self.root, "rewritten.txt")
        with open(path, "w") as f:
            f.write("version A")
        os.utime(path, ns=(1_700_000_000_000_000_100, 1_700_000_000_000_000_100))
        r, _ = self.fetch("/rewritten.txt")
        old_etag, old_lm = r.getheader("ETag"), r.getheader("Last-Modified")
        with open(path, "w") as f:
            f.write("version B")
        os.utime(path, ns=(1_700_000_000_000_000_200, 1_700_000_000_000_000_200))
        r, body = self.fetch("/rewritten.txt", **{"If-None-Match": old_etag})
        self.assertEqual((r.status, body), (200, b"version B"))
        self.assertEqual(r.getheader("Last-Modified"), old_lm)  # same second: the date alone cannot tell
        self.assertNotEqual(r.getheader("ETag"), old_etag)

    def test_ignored_ranges_send_the_whole_file(self):
        for spec in ("bytes=0-1,4-5", "bytes=5-2", "lines=1-2", "bytes=x"):
            r, body = self.fetch("/hello.txt", Range=spec)
            self.assertEqual((r.status, body), (200, b"hello world\n"), spec)

    def test_if_none_match(self):
        r, _ = self.fetch("/hello.txt")
        etag = r.getheader("ETag")
        r, body = self.fetch("/hello.txt", **{"If-None-Match": etag})
        self.assertEqual((r.status, body), (304, b""))
        self.assertEqual(r.getheader("ETag"), etag)
        r, _ = self.fetch("/hello.txt", **{"If-None-Match": '"stale", W/' + etag})
        self.assertEqual(r.status, 304)  # weak comparison, any entry in the list
        r, _ = self.fetch("/hello.txt", **{"If-None-Match": '"stale"'})
        self.assertEqual(r.status, 200)
        r, _ = self.fetch("/hello.txt", **{"If-None-Match": "*"})
        self.assertEqual(r.status, 304)
        for bad in ('"stale", *', "*junk"):  # "*" mixed into a list is malformed: no 304
            r, body = self.fetch("/hello.txt", **{"If-None-Match": bad})
            self.assertEqual((r.status, body), (200, b"hello world\n"), bad)
        # The lines of a list header are one list (RFC 9110 section 5.3): the tag on the second line
        # gets the 304. Both lines used to be dropped, so a matching revalidation got the whole file.
        c = self.raw()
        c.send(f'GET /hello.txt HTTP/1.1\r\nHost: a\r\nIf-None-Match: "a"\r\nIf-None-Match: {etag}\r\n\r\n'.encode())
        self.assertEqual(c.response()[0], 304)

    def test_if_modified_since(self):
        r, _ = self.fetch("/hello.txt")
        lm = r.getheader("Last-Modified")
        self.assertEqual(self.fetch("/hello.txt", **{"If-Modified-Since": lm})[0].status, 304)
        earlier = email.utils.formatdate(email.utils.parsedate_to_datetime(lm).timestamp() - 1, usegmt=True)
        self.assertEqual(self.fetch("/hello.txt", **{"If-Modified-Since": earlier})[0].status, 200)
        self.assertEqual(self.fetch("/hello.txt", **{"If-Modified-Since": "yesterday"})[0].status, 200)
        # The obsolete RFC 850 and asctime forms are dates too (RFC 9110 section 5.6.7).
        when = email.utils.parsedate_to_datetime(lm)
        for form in (when.strftime("%A, %d-%b-%y %H:%M:%S GMT"), when.strftime("%a %b ") + f"{when.day:2d}" +
                     when.strftime(" %H:%M:%S %Y")):
            self.assertEqual(self.fetch("/hello.txt", **{"If-Modified-Since": form})[0].status, 304, form)
            earlier = (when - datetime.timedelta(seconds=1)).strftime("%A, %d-%b-%y %H:%M:%S GMT")
            self.assertEqual(self.fetch("/hello.txt", **{"If-Modified-Since": earlier})[0].status, 200)
        # A date in the future is invalid and ignored, so the file is sent, not a 304.
        future = email.utils.formatdate(time.time() + 365 * 86400, usegmt=True)
        self.assertEqual(self.fetch("/hello.txt", **{"If-Modified-Since": future})[0].status, 200)
        # If-None-Match takes precedence: a stale ETag means 200 even with a current date.
        r, _ = self.fetch("/hello.txt", **{"If-None-Match": '"stale"', "If-Modified-Since": lm})
        self.assertEqual(r.status, 200)
        # Even an If-None-Match the parser drops (empty, or too long) still overrides the date: the
        # client named versions, and falling back to the date would 304 a stale copy. Two lines naming
        # only other versions are one list of other versions, so the date is not looked at either.
        for inm in ['If-None-Match: "a"\r\nIf-None-Match: "b"', "If-None-Match:", 'If-None-Match: "' + "x" * 600 + '"',
                    'If-None-Match: "a"\r\nIf-None-Match: "' + "x" * 500 + '"']:
            c = self.raw()
            c.send(f"GET /hello.txt HTTP/1.1\r\nHost: a\r\n{inm}\r\nIf-Modified-Since: {lm}\r\n\r\n".encode())
            self.assertEqual(c.response()[0], 200, inm[:40])

    def test_if_match(self):
        # A resumed download sends If-Match with the ETag of the part it holds. It used to be ignored,
        # so a file replaced in between had its new bytes spliced onto the old part as a 206.
        r, _ = self.fetch("/hello.txt")
        etag = r.getheader("ETag")
        r, body = self.fetch("/hello.txt", Range="bytes=0-4", **{"If-Match": etag})
        self.assertEqual((r.status, body), (206, b"hello"))
        for ok in ('"stale", ' + etag, "*"):
            self.assertEqual(self.fetch("/hello.txt", **{"If-Match": ok})[0].status, 200, ok)
        # A tag of another version, a weak tag (If-Match compares strongly) and a malformed list fail.
        for bad in ('"stale"', "W/" + etag, etag + "junk", '"stale", *'):
            r, body = self.fetch("/hello.txt", Range="bytes=0-4", **{"If-Match": bad})
            self.assertEqual(r.status, 412, bad)
        # A HEAD gets the 412 with no body, and the connection is kept.
        c = self.raw()
        c.send(b'HEAD /hello.txt HTTP/1.1\r\nHost: a\r\nIf-Match: "stale"\r\n\r\n')
        self.assertEqual(c.response(head_only=True)[0], 412)
        c.send(b"GET /hello.txt HTTP/1.1\r\nHost: a\r\n\r\n")
        self.assertEqual(c.response()[0], 200)
        # One the parser drops (empty, or too long, alone or once its lines are joined) cannot be checked,
        # so it fails too. A line that is dropped is not brought back by a later one holding the tag.
        for im in ["If-Match:", 'If-Match: "' + "x" * 600 + '"', f'If-Match: "{"x" * 500}"\r\nIf-Match: {etag}',
                   f"If-Match:\r\nIf-Match: {etag}", f'If-Match: "{"x" * 600}"\r\nIf-Match: {etag}']:
            c = self.raw()
            c.send(f"GET /hello.txt HTTP/1.1\r\nHost: a\r\n{im}\r\n\r\n".encode())
            self.assertEqual(c.response()[0], 412, im[:40])
        # Two lines are one list (RFC 9110 section 5.3), so the tag on either line lets a resumed download
        # have its bytes. Both lines used to be dropped and the download refused with 412.
        for im in [f'If-Match: "stale"\r\nIf-Match: {etag}', f"If-Match: {etag}\r\nIf-Match: {etag}"]:
            c = self.raw()
            c.send(f"GET /hello.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=0-4\r\n{im}\r\n\r\n".encode())
            self.assertEqual(c.response()[0], 206, im[:40])
        c = self.raw()
        c.send(f'GET /hello.txt HTTP/1.1\r\nHost: a\r\nIf-Match: "stale"\r\nIf-Match: "older"\r\n\r\n'.encode())
        self.assertEqual(c.response()[0], 412)

    def test_if_unmodified_since(self):
        # The date form of If-Match: a file modified after the date fails with 412 instead of handing
        # out a range of the newer file. It used to be ignored.
        path = os.path.join(self.root, "dated.txt")
        with open(path, "w") as f:
            f.write("hello world\n")
        os.utime(path, (time.time() - 60, time.time() - 60))
        lm = self.fetch("/dated.txt")[0].getheader("Last-Modified")
        when = email.utils.parsedate_to_datetime(lm).timestamp()
        r, body = self.fetch("/dated.txt", Range="bytes=0-4", **{"If-Unmodified-Since": lm})
        self.assertEqual((r.status, body), (206, b"hello"))
        later = email.utils.formatdate(when + 30, usegmt=True)
        self.assertEqual(self.fetch("/dated.txt", **{"If-Unmodified-Since": later})[0].status, 200)
        earlier = email.utils.formatdate(when - 1, usegmt=True)
        r, _ = self.fetch("/dated.txt", Range="bytes=0-4", **{"If-Unmodified-Since": earlier})
        self.assertEqual(r.status, 412)
        # A date before 1970 is a date too, and every file was modified after it. It was read as a date that
        # does not parse, -1 above all, which is "Wed, 31 Dec 1969 23:59:59 GMT", and the range was served.
        for old in ("Wed, 31 Dec 1969 23:59:59 GMT", "Sun, 06 Nov 1960 08:49:37 GMT"):
            r, _ = self.fetch("/dated.txt", Range="bytes=0-4", **{"If-Unmodified-Since": old})
            self.assertEqual(r.status, 412, old)
        # Not a date: ignored (RFC 9110 section 13.1.4). With If-Match sent, the date is not looked at.
        self.assertEqual(self.fetch("/dated.txt", **{"If-Unmodified-Since": "yesterday"})[0].status, 200)
        etag = self.fetch("/dated.txt")[0].getheader("ETag")
        r, _ = self.fetch("/dated.txt", **{"If-Match": etag, "If-Unmodified-Since": earlier})
        self.assertEqual(r.status, 200)

    def test_if_range(self):
        path = os.path.join(self.root, "settled.txt")
        with open(path, "w") as f:
            f.write("hello world\n")
        os.utime(path, (time.time() - 60, time.time() - 60))
        r, _ = self.fetch("/settled.txt")
        etag, lm = r.getheader("ETag"), r.getheader("Last-Modified")
        self.assertEqual(self.fetch("/settled.txt", Range="bytes=0-4", **{"If-Range": etag})[0].status, 206)
        self.assertEqual(self.fetch("/settled.txt", Range="bytes=0-4", **{"If-Range": lm})[0].status, 206)
        r, body = self.fetch("/settled.txt", Range="bytes=0-4", **{"If-Range": '"old"'})
        self.assertEqual((r.status, body), (200, b"hello world\n"))  # changed since: whole file
        r, body = self.fetch("/settled.txt", Range="bytes=0-4", **{"If-Range": "W/" + etag})
        self.assertEqual((r.status, body), (200, b"hello world\n"))  # a weak tag never matches

    def test_if_range_that_cannot_be_checked_sends_the_whole_file(self):
        # An If-Range the parser drops (empty, longer than it keeps, or sent twice) is still a
        # condition: serving the range anyway could splice bytes of a newer file onto an old part.
        path = os.path.join(self.root, "settled2.txt")
        with open(path, "w") as f:
            f.write("hello world\n")
        os.utime(path, (time.time() - 60, time.time() - 60))
        etag = self.fetch("/settled2.txt")[0].getheader("ETag")
        for cond in ['If-Range: "old"\r\nIf-Range: "old"', f"If-Range: {etag}\r\nIf-Range: {etag}",
                     "If-Range:", 'If-Range: "' + "x" * 600 + '"']:
            c = self.raw()
            c.send(f"GET /settled2.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=0-4\r\n{cond}\r\n\r\n".encode())
            status, _, body = c.response()
            self.assertEqual((status, body), (200, b"hello world\n"), cond[:40])

    def test_if_range_date_needs_a_strong_last_modified(self):
        # A file modified in the current second has a weak Last-Modified: a second write in the
        # same second would keep the date, so If-Range with that date must send the whole file.
        # The mtime is set ahead of the clock so the test does not depend on when the second ticks.
        path = os.path.join(self.root, "fresh.txt")
        with open(path, "w") as f:
            f.write("hello world\n")
        os.utime(path, (time.time() + 30, time.time() + 30))
        r, _ = self.fetch("/fresh.txt")
        etag, lm = r.getheader("ETag"), r.getheader("Last-Modified")
        r, body = self.fetch("/fresh.txt", Range="bytes=0-4", **{"If-Range": lm})
        self.assertEqual((r.status, body), (200, b"hello world\n"))
        self.assertEqual(self.fetch("/fresh.txt", Range="bytes=0-4", **{"If-Range": etag})[0].status, 206)

    def test_etag_changes_when_the_file_does(self):
        path = os.path.join(self.root, "changing.txt")
        with open(path, "w") as f:
            f.write("one")
        e1 = self.fetch("/changing.txt")[0].getheader("ETag")
        with open(path, "w") as f:
            f.write("two")  # same size, so only the nanosecond mtime tells them apart
        os.utime(path, ns=(os.stat(path).st_atime_ns, os.stat(path).st_mtime_ns + 1))
        r, body = self.fetch("/changing.txt", **{"If-None-Match": e1})
        self.assertEqual((r.status, body), (200, b"two"))

    def test_head_with_range(self):
        c = self.client()
        c.request("HEAD", "/big.bin", headers={"Range": "bytes=10-19"})
        r = c.getresponse()
        self.assertEqual((r.status, r.getheader("Content-Length"), r.read()), (206, "10", b""))

    def test_resume_a_download_over_keep_alive(self):
        # How a download manager resumes: the first part, then the rest, on one connection.
        c = self.client()
        c.request("GET", "/big.bin", headers={"Range": "bytes=0-1048575"})
        r = c.getresponse()
        part1, etag = r.read(), r.getheader("ETag")
        c.request("GET", "/big.bin", headers={"Range": "bytes=1048576-", "If-Range": etag})
        part2 = c.getresponse().read()
        self.assertEqual(part1 + part2, self.big)

    def test_every_answer_closes_the_file_it_opened(self):
        # Most answers that open a file end before sending it: a 304, 412, 416, a HEAD, a redirect, a
        # directory with no index, a pipe. Each such branch must close the descriptor itself, and so must a
        # download the client walks away from. AddressSanitizer reports a lost malloc but not a lost
        # descriptor, and every other test passes with one leaked per answer, while a real server would run
        # out of descriptors after enough 304s and turn every client away. So its open files are counted.
        d = os.path.realpath(os.path.join(self.root, "fdcheck"))  # as the server's /proc links name it
        os.makedirs(os.path.join(d, "noindex"))
        for name, data in (("page.txt", b"hello world\n"), ("index.html", b"<h1>i</h1>"), ("empty.txt", b""),
                           ("big.bin", bytes(32 * 1024 * 1024))):
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        os.mkfifo(os.path.join(d, "pipe"))
        old = time.time() - 60
        os.utime(os.path.join(d, "page.txt"), (old, old))

        def open_here():
            fds = f"/proc/{self.proc.pid}/fd"
            found = []
            for fd in os.listdir(fds):
                try:
                    target = os.readlink(os.path.join(fds, fd))
                except OSError:
                    continue  # closed while listing
                if target.startswith(d):
                    found.append(target)
            return found

        r, _ = self.fetch("/fdcheck/page.txt")
        etag, lm = r.getheader("ETag"), r.getheader("Last-Modified")
        earlier = email.utils.formatdate(email.utils.parsedate_to_datetime(lm).timestamp() - 1, usegmt=True)
        cases = [("GET /fdcheck/page.txt", "", 200), ("HEAD /fdcheck/page.txt", "", 200),
                 ("GET /fdcheck/page.txt", f"If-None-Match: {etag}\r\n", 304),
                 ("GET /fdcheck/page.txt", f"If-Modified-Since: {lm}\r\n", 304),
                 ("GET /fdcheck/page.txt", 'If-Match: "stale"\r\n', 412),
                 ("GET /fdcheck/page.txt", f"If-Unmodified-Since: {earlier}\r\n", 412),
                 ("GET /fdcheck/page.txt", "Range: bytes=100-\r\n", 416),
                 ("GET /fdcheck/page.txt", "Range: bytes=0-4\r\n", 206),
                 ("GET /fdcheck/empty.txt", "", 200), ("GET /fdcheck", "", 301), ("GET /fdcheck/", "", 200),
                 ("GET /fdcheck/noindex/", "", 404), ("GET /fdcheck/pipe", "", 404)]
        conn = self.raw()
        for _ in range(3):
            for line, extra, status in cases:
                conn.send(f"{line} HTTP/1.1\r\nHost: a\r\n{extra}\r\n".encode())
                self.assertEqual(conn.response(head_only=line.startswith("HEAD"))[0], status, line + " " + extra)
        self.assertEqual(open_here(), [])  # every answer has been read, so its file is closed
        abandoned = []
        for _ in range(4):  # downloads abandoned with megabytes still to send
            s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            s.sendall(get(self.port, "/fdcheck/big.bin"))
            s.recv(1024)
            self.addCleanup(s.close)
            abandoned.append(s)
        time.sleep(0.2)
        self.assertEqual(len(open_here()), 4)  # the count sees the files the server does hold
        for s in abandoned:
            s.close()
        deadline = time.monotonic() + 5
        while open_here() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(open_here(), [])

    def test_idle_connection_is_reaped(self):
        conn = self.raw()
        conn.send(get(self.port))
        conn.response()
        self.assertTrue(conn.is_closed(wait=5.0))  # server runs with -i 2

    def test_idle_connection_is_reaped_on_time_after_a_download(self):
        # The idle check credited a connection with every byte acknowledged since it was accepted, so one
        # that had downloaded more than a timeout's worth at 1 KB/s (here 64 KB) and then went quiet counted
        # as a slow reader and was kept for a second timeout: closed after 4 s instead of 2.
        conn = self.raw()
        conn.send(b"GET /big.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-65535\r\n\r\n")
        status, _, body = conn.response()
        self.assertEqual((status, len(body)), (206, 65536))
        start = time.monotonic()
        self.assertTrue(conn.is_closed(wait=6.0))
        self.assertLess(time.monotonic() - start, 3.5)  # -i 2, swept at least once a second

    def test_idle_timeout_runs_from_the_end_of_a_long_download(self):
        # The idle clock was last set when the request came in, so a download that took most of the
        # timeout left the connection only the rest of it once done: with -i 3, a 2.8 s download was
        # closed at the next sweep after 3 s, a second or so into its idleness, and a client asking
        # for the next file 1.7 s after the last byte found the connection gone.
        with tempfile.TemporaryDirectory() as root:
            size = 32 << 20  # large enough that the kernel buffers hold only a fraction of a second
            with open(os.path.join(root, "big.bin"), "wb") as f:
                f.write(b"\0" * size)
            with open(os.path.join(root, "hello.txt"), "w") as f:
                f.write("hello world\n")
            port, proc = start_server(root, ["-t", "1", "-i", "3"])
            self.addCleanup(stop_server, proc)
            conn = RawConn(port)
            self.addCleanup(conn.close)
            start = time.monotonic()
            conn.send(get(port, "/big.bin"))
            while b"\r\n\r\n" not in conn.buf:
                conn._fill()
            got = len(conn.buf.split(b"\r\n\r\n", 1)[1])
            while got < size:  # read at a steady pace that ends 2.8 s after the request
                chunk = conn.sock.recv(1 << 20)
                self.assertTrue(chunk)
                got += len(chunk)
                ahead = start + 2.8 * got / size - time.monotonic()
                if ahead > 0:
                    time.sleep(ahead)
            conn.buf = b""
            time.sleep(max(0, start + 4.5 - time.monotonic()))
            conn.send(get(port))
            self.assertEqual(conn.response()[0], 200)


class AttackTest(unittest.TestCase):
    """Resource exhaustion: Slowloris, slow reads, and running out of connections.

    The server runs with a 2 s header deadline, a 30 s idle timeout (so only the
    defence under test can close a connection), one worker and at most 64
    connections.
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = os.path.join(cls.tmp.name, "www")
        os.makedirs(root)
        with open(os.path.join(root, "hello.txt"), "w") as f:
            f.write("hello world\n")
        with open(os.path.join(root, "big.bin"), "wb") as f:
            f.write(os.urandom(8 * 1024 * 1024))
        cls.port, cls.proc = start_server(root, ["-t", "1", "-i", "30", "-H", "2", "-m", "64"])

    @classmethod
    def tearDownClass(cls):
        stop_server(cls.proc)
        cls.tmp.cleanup()

    def raw(self):
        conn = RawConn(self.port)
        self.addCleanup(conn.close)
        return conn

    def served(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.request("GET", "/hello.txt")
            r = c.getresponse()
            return r.status == 200 and r.read() == b"hello world\n"
        finally:
            c.close()

    def test_slowloris_gets_408_at_the_deadline(self):
        # One header byte every 0.25 s keeps the connection busy forever as far as an idle
        # timeout can tell. The head deadline does not move, so it ends at about 2 s.
        conn = self.raw()
        conn.send(b"GET /hello.txt HTTP/1.1\r\nHost: a\r\n")
        start = time.time()
        with self.assertRaises((ConnectionError, BrokenPipeError)):
            for _ in range(40):
                conn.send(b"X")
                time.sleep(0.25)
        self.assertLess(time.time() - start, 4.5)

    def test_slowloris_response_is_408(self):
        conn = self.raw()
        conn.send(b"GET /hello.txt HTTP/1.1\r\nHost: a\r\n")
        time.sleep(3.5)
        status, _, _ = conn.response()
        self.assertEqual(status, 408)
        self.assertTrue(conn.is_closed())

    def test_slowloris_408_to_head_has_no_body(self):
        # Every other error answer to HEAD leaves out its HTML page (RFC 9110 section 9.3.2), but the 408
        # for a HEAD whose head ran out of time still carried one after its head.
        conn = self.raw()
        conn.send(b"HEAD /hello.txt HTTP/1.1\r\nHost: a\r\n")
        time.sleep(3.5)
        status, _, _ = conn.response(head_only=True)
        self.assertEqual(status, 408)
        self.assertEqual(conn.buf, b"")
        self.assertTrue(conn.is_closed())  # nothing but the close follows the head

    def test_silent_connection_is_closed_at_the_deadline(self):
        conn = self.raw()
        start = time.time()
        self.assertEqual(conn.response()[0], 408)
        self.assertTrue(conn.is_closed())
        self.assertLess(time.time() - start, 4.0)

    def test_deadline_is_per_request_not_per_connection(self):
        # A keep alive client that pauses between requests is governed by the idle timeout:
        # each new head gets a fresh 2 s from its first byte.
        conn = self.raw()
        for _ in range(3):
            conn.send(get(self.port))
            self.assertEqual(conn.response()[0], 200)
            time.sleep(2.5)

    def test_attack_does_not_stop_service(self):
        # 50 Slowloris connections at once: real clients are still served throughout, and every
        # attacker is gone shortly after the deadline.
        attackers = [RawConn(self.port) for _ in range(50)]
        for a in attackers:
            self.addCleanup(a.close)
            a.send(b"GET / HTTP/1.1\r\n")
        for _ in range(6):
            for a in attackers:
                try:
                    a.send(b"X")
                except OSError:
                    pass
            self.assertTrue(self.served())
            time.sleep(0.5)
        self.assertTrue(all(a.is_gone(wait=2.0) for a in attackers))

    def test_full_server_evicts_the_longest_idle_connection(self):
        idle = []
        for _ in range(64):  # fill every slot with an idle keep alive connection
            conn = self.raw()
            conn.send(get(self.port))
            self.assertEqual(conn.response()[0], 200)
            idle.append(conn)
            time.sleep(0.002)
        self.assertTrue(self.served())  # room is made rather than the newcomer refused
        self.assertTrue(idle[0].is_closed(wait=2.0))  # the oldest one went
        self.assertFalse(idle[-1].is_closed(wait=0.2))

    def test_eviction_cannot_free_a_connection_with_an_event_still_to_handle(self):
        # A newcomer and the next request of the idle connection it evicts, reported in one epoll batch,
        # listener first. The eviction freed that connection, and its event was then handled on freed
        # memory. The server is stopped so both events are waiting when it wakes.
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "hello.txt"), "w") as f:
                f.write("hello world\n")
            port, proc = start_server(root, ["-t", "1", "-m", "1", "-i", "30"])
            time.sleep(0.2)  # let the server drop start_server's probe connection
            idle = RawConn(port)
            self.addCleanup(idle.close)
            idle.send(get(port))
            self.assertEqual(idle.response()[0], 200)
            os.kill(proc.pid, signal.SIGSTOP)
            try:
                tasks = f"/proc/{proc.pid}/task"
                while not all(open(f"{tasks}/{t}/stat").read().rsplit(")", 1)[1].split()[0] == "T"
                              for t in os.listdir(tasks)):
                    time.sleep(0.01)
                newcomer = RawConn(port)
                self.addCleanup(newcomer.close)
                time.sleep(0.1)
                idle.send(get(port))
                time.sleep(0.1)
            finally:
                os.kill(proc.pid, signal.SIGCONT)
            try:
                newcomer.send(get(port))
                status = newcomer.response()[0]
            except OSError:
                status = None  # the server crashed: stop_server shows the sanitizer report
            stop_server(proc)
            self.assertEqual(status, 200)

    def test_full_server_of_busy_connections_refuses(self):
        # When every slot holds a connection mid request, nothing can be evicted: the newcomer is
        # refused, and served again once the deadline has cleared the attackers.
        busy = []
        for _ in range(64):
            conn = self.raw()
            conn.send(b"GET / HTTP/1.1\r\n")
            busy.append(conn)
        time.sleep(0.2)
        with self.assertRaises((ConnectionError, OSError, http.client.HTTPException)):
            self.served()
        time.sleep(2.5)
        self.assertTrue(self.served())

    def test_a_download_in_progress_does_not_stop_eviction(self):
        # A download is not touched while it goes out, so one that started before the other connections
        # went idle sits at the tail of the LRU. Only the tail was looked at, so a full server refused
        # every newcomer while it held idle keep alive connections it could have closed.
        port, proc = start_server(self.tmp.name + "/www", ["-t", "1", "-m", "4", "-i", "30"])
        self.addCleanup(stop_server, proc)
        time.sleep(0.2)  # let the server drop start_server's probe connection
        downloader = socket.socket()
        self.addCleanup(downloader.close)
        downloader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # 8 MB cannot all be queued
        downloader.connect(("127.0.0.1", port))
        downloader.settimeout(5)
        downloader.sendall(get(port, "/big.bin"))
        self.assertTrue(downloader.recv(4096).startswith(b"HTTP/1.1 200 "))
        idle = []
        for _ in range(3):  # the other three slots: idle keep alive connections, newer than the download
            conn = RawConn(port)
            self.addCleanup(conn.close)
            conn.send(get(port))
            self.assertEqual(conn.response()[0], 200)
            idle.append(conn)
            time.sleep(0.01)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        self.addCleanup(c.close)
        c.request("GET", "/hello.txt")
        self.assertEqual(c.getresponse().status, 200)
        self.assertTrue(idle[0].is_closed(wait=2.0))  # the longest idle one made room
        self.assertFalse(idle[-1].is_closed(wait=0.2))

    def test_out_of_descriptors_does_not_spin(self):
        # With 64 descriptors and 100 clients the server runs out. The listener is level triggered,
        # so a naive accept loop would be woken for the waiting connections forever, at 100% CPU.
        port, proc = start_server(self.tmp.name + "/www", ["-t", "1"], max_fds=64)
        self.addCleanup(stop_server, proc)

        def cpu_ticks():
            with open("/proc/%d/stat" % proc.pid) as f:
                fields = f.read().rsplit(")", 1)[1].split()
            return int(fields[11]) + int(fields[12])

        held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(100)]
        time.sleep(0.5)
        before = cpu_ticks()
        time.sleep(2.0)
        used = (cpu_ticks() - before) / os.sysconf("SC_CLK_TCK") / 2.0
        self.assertLess(used, 0.2, "server used %.0f%% CPU while out of descriptors" % (used * 100))
        for s in held:
            s.close()
        time.sleep(0.5)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        self.addCleanup(c.close)
        c.request("GET", "/hello.txt")
        self.assertEqual(c.getresponse().status, 200)  # and it recovers once they are released

    def test_out_of_descriptors_answers_503_not_500(self):
        # A connection accepted before the server ran out asks for a file it cannot open: EMFILE is the
        # server's momentary state, not the request's fault, so 503 with Retry-After, not a final 500.
        port, proc = start_server(self.tmp.name + "/www", ["-t", "1"], max_fds=64)
        self.addCleanup(stop_server, proc)
        first = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(first.close)
        held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(100)]
        time.sleep(0.5)
        # start_server's readiness probe can still be open in the server while the 100 fill it up; when its
        # close is seen, that descriptor is free again and the file opens (a 200). A few late connections
        # take it back, so the server is out of descriptors for certain when the request arrives.
        held += [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(10)]
        time.sleep(0.5)
        first.sendall(get(port, "/hello.txt"))
        head = first.recv(4096).split(b"\r\n\r\n")[0].decode()
        self.assertTrue(head.startswith("HTTP/1.1 503 Service Unavailable"), head)
        self.assertIn("Retry-After: 1", head)
        self.assertIn("Connection: keep-alive", head)
        for s in held:
            s.close()
        time.sleep(0.5)
        first.sendall(get(port, "/hello.txt"))  # the same connection, once descriptors are free again
        self.assertTrue(first.recv(4096).startswith(b"HTTP/1.1 200 "))

    def test_slow_read_is_reaped(self):
        # The reverse attack: request a large file and take it a trickle at a time, 4 KB every 6 s
        # (under 700 B/s), below the 1 KB/s floor. The small receive window is set before
        # connecting, so every 4 KB read reopens it and the server sees new bytes acknowledged
        # within each 8 s idle interval: "any progress" would keep this connection forever.
        port, proc = start_server(self.tmp.name + "/www", ["-t", "1", "-i", "8"])
        self.addCleanup(stop_server, proc)
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.connect(("127.0.0.1", port))
        sock.settimeout(5)
        sock.sendall(get(port, "/big.bin"))
        start = time.time()
        with self.assertRaises((ConnectionResetError, BrokenPipeError)):
            while time.time() - start < 40:
                got = 0
                while got < 4096:
                    chunk = sock.recv(4096 - got)
                    self.assertTrue(chunk)
                    got += len(chunk)
                time.sleep(6.0)
                # Once the server has closed its socket, a byte sent to it is answered with a reset.
                # (Reading alone cannot tell: the kernel still delivers what was queued before.)
                sock.send(b"G")
        self.assertLess(time.time() - start, 30)


class TlsTest(unittest.TestCase):
    """The same server over TLS, with a throwaway certificate made by the openssl tool."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = cls.tmp.name
        root = os.path.join(base, "www")
        os.makedirs(root)
        with open(os.path.join(root, "hello.txt"), "w") as f:
            f.write("hello world\n")
        cls.big = os.urandom(8 * 1024 * 1024 + 12345)  # not a multiple of the 16 KB record size
        with open(os.path.join(root, "big.bin"), "wb") as f:
            f.write(cls.big)
        cls.cert, cls.key = os.path.join(base, "cert.pem"), os.path.join(base, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-keyout", cls.key, "-out", cls.cert, "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                       check=True, capture_output=True)
        cls.port, cls.proc = start_server(root, ["-c", cls.cert, "-k", cls.key])

    @classmethod
    def tearDownClass(cls):
        stop_server(cls.proc)
        cls.tmp.cleanup()

    def context(self):
        ctx = ssl.create_default_context(cafile=self.cert)
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx

    def https(self):
        c = http.client.HTTPSConnection("localhost", self.port, timeout=5, context=self.context())
        self.addCleanup(c.close)
        return c

    def tls_socket(self, ctx=None):
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s = (ctx or self.context()).wrap_socket(raw, server_hostname="localhost")
        self.addCleanup(s.close)
        return s

    def test_handshake_verifies_and_negotiates(self):
        s = self.tls_socket()
        self.assertIn(s.version(), ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(s.selected_alpn_protocol(), "http/1.1")

    def test_tls_1_2_takes_only_forward_secret_aead_ciphers(self):
        # OpenSSL's default list let a TLS 1.2 client settle on CBC with HMAC SHA1 or SHA256.
        for cipher in ("ECDHE-ECDSA-AES128-SHA", "ECDHE-ECDSA-AES256-SHA", "ECDHE-ECDSA-AES128-SHA256",
                       "ECDHE-ECDSA-AES256-SHA384"):
            ctx = self.context()
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers(cipher + ":@SECLEVEL=0")
            with self.assertRaises(ssl.SSLError, msg=cipher):
                self.tls_socket(ctx)
        for cipher in ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
                       "ECDHE-ECDSA-CHACHA20-POLY1305"):
            ctx = self.context()
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers(cipher)
            s = self.tls_socket(ctx)
            self.assertEqual((s.version(), s.cipher()[0]), ("TLSv1.2", cipher))
            s.sendall(get(self.port))
            data = b""
            while b"hello world\n" not in data:
                chunk = s.recv(65536)
                self.assertTrue(chunk, "closed early")
                data += chunk

    def test_keep_alive_over_tls(self):
        c = self.https()
        for _ in range(100):
            c.request("GET", "/hello.txt")
            r = c.getresponse()
            self.assertEqual((r.status, r.read()), (200, b"hello world\n"))

    def test_pipelining_over_tls(self):
        s = self.tls_socket()
        s.sendall(get(self.port) * 3)
        data = b""
        while data.count(b"hello world\n") < 3:
            chunk = s.recv(65536)
            self.assertTrue(chunk, "closed early")
            data += chunk
        self.assertEqual(data.count(b"HTTP/1.1 200 OK"), 3)

    def test_error_that_closes_reaches_a_client_still_sending_over_tls(self):
        # Over plain HTTP the server drains a client still sending before it closes; over TLS it just
        # closed, with the client's records unread, so the kernel sent a reset and the client got
        # EPIPE or ECONNRESET on its send instead of the 405 or 431.
        body = b"x" * (4 * 1024 * 1024)
        for request, expected in [
                (b"POST /hello.txt HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body) + body, 405),
                (b"GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + body + b"\r\n\r\n", 431)]:
            s = self.tls_socket()
            s.sendall(request)
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
            self.assertTrue(data.startswith(b"HTTP/1.1 %d " % expected), data[:40])
            self.assertIn(b"Connection: close\r\n", data)

    def test_large_file_integrity_over_tls(self):
        c = self.https()
        c.request("GET", "/big.bin")
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        self.assertEqual(hashlib.sha256(r.read()).digest(), hashlib.sha256(self.big).digest())

    def test_range_over_tls(self):
        # The TLS path reads the file itself in record sized chunks, so it must start at the range.
        a, b = 16383, 5_000_000
        c = self.https()
        c.request("GET", "/big.bin", headers={"Range": "bytes=%d-%d" % (a, b)})
        r = c.getresponse()
        self.assertEqual((r.status, r.read()), (206, self.big[a:b + 1]))

    def test_range_stops_at_its_last_byte_over_tls(self):
        # The TLS path reads the file itself, a record at a time, and each read must stop at the range's last
        # byte. A client reads exactly Content-Length bytes, so a range that went on to the end of its record
        # still read correctly on its own: only the next answer on the connection shows it, with file bytes
        # where its status line should be. Neither range ends on a record boundary.
        c = self.https()
        for a, b in [(100, 20_000), (16_384, 5_000_000)]:
            c.request("GET", "/big.bin", headers={"Range": "bytes=%d-%d" % (a, b)})
            r = c.getresponse()
            self.assertEqual((r.status, r.read()), (206, self.big[a:b + 1]))
            c.request("GET", "/hello.txt")
            r = c.getresponse()
            self.assertEqual((r.status, r.read()), (200, b"hello world\n"))

    def test_file_cut_short_mid_download_closes_the_connection_over_tls(self):
        # Over TLS the file is read with pread, which returns 0 once the file is shorter than the response
        # says. That must close the connection just the same, not wait for the socket to drain: no later
        # read can bring the bytes the response still owes.
        root = tempfile.mkdtemp(dir=self.tmp.name)
        path = os.path.join(root, "shrinking.bin")
        with open(path, "wb") as f:
            f.write(self.big)
        port, proc = start_server(root, ["-c", self.cert, "-k", self.key, "-t", "1", "-i", "30"])
        self.addCleanup(stop_server, proc)
        raw = socket.socket()
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)  # so the server is still sending
        raw.connect(("127.0.0.1", port))
        raw.settimeout(5)
        s = self.context().wrap_socket(raw, server_hostname="localhost")
        self.addCleanup(s.close)
        s.sendall(get(port, "/shrinking.bin"))
        data = b""
        while b"\r\n\r\n" not in data:
            data += s.recv(16384)
        self.assertTrue(data.startswith(b"HTTP/1.1 200 "), data[:40])
        os.truncate(path, 0)
        got = len(data)
        try:
            while chunk := s.recv(65536):
                got += len(chunk)
        except socket.timeout:
            self.fail("still open 5 s after the file was cut short, %d bytes in" % got)
        except (ssl.SSLEOFError, ConnectionResetError):
            pass  # closed with records still queued, so no close_notify after them
        self.assertLess(got, len(self.big))
        with open(path, "wb") as f:
            f.write(b"back")
        c = http.client.HTTPSConnection("localhost", port, timeout=5, context=self.context())
        self.addCleanup(c.close)
        c.request("GET", "/shrinking.bin")  # and the worker carries on
        r = c.getresponse()
        self.assertEqual((r.status, r.read()), (200, b"back"))

    def test_slow_reader_over_tls(self):
        # Partial and would-block TLS writes must resume with exactly the bytes that were pending.
        s = self.tls_socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.sendall(get(self.port, "/big.bin"))
        data = b""
        while b"\r\n\r\n" not in data:
            data += s.recv(4096)
        head, body = data.split(b"\r\n\r\n", 1)
        while len(body) < 768 * 1024:
            chunk = s.recv(4096)
            self.assertTrue(chunk)
            body += chunk
        self.assertEqual(body, self.big[:len(body)])

    def test_concurrent_tls_clients(self):
        errors = []

        def worker():
            try:
                c = http.client.HTTPSConnection("localhost", self.port, timeout=10, context=self.context())
                for _ in range(10):
                    c.request("GET", "/hello.txt")
                    r = c.getresponse()
                    if (r.status, r.read()) != (200, b"hello world\n"):
                        errors.append("bad response")
                c.close()
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))

        threads = [threading.Thread(target=worker) for _ in range(32)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_plaintext_client_is_dropped(self):
        conn = RawConn(self.port)
        self.addCleanup(conn.close)
        conn.send(get(self.port))
        self.assertTrue(conn.is_closed(wait=3.0))

    def test_client_that_offers_only_http_1_0_is_served(self):
        # "http/1.0" is a registered ALPN ID and HTTP/1.0 is served, but only "http/1.1" was accepted, so
        # such a client was refused the handshake. One offering both still gets http/1.1.
        for offered, chosen in [(["http/1.0"], "http/1.0"), (["http/1.0", "http/1.1"], "http/1.1")]:
            ctx = ssl.create_default_context(cafile=self.cert)
            ctx.set_alpn_protocols(offered)
            s = self.tls_socket(ctx)
            self.assertEqual(s.selected_alpn_protocol(), chosen, offered)
            s.sendall(b"GET /hello.txt HTTP/1.0\r\n\r\n")
            data = b""
            while chunk := s.recv(65536):
                data += chunk
            self.assertTrue(data.startswith(b"HTTP/1.1 200 "), data[:40])
            self.assertTrue(data.endswith(b"\r\n\r\nhello world\n"), data[-40:])

    def test_client_that_only_speaks_h2_is_refused(self):
        ctx = ssl.create_default_context(cafile=self.cert)
        ctx.set_alpn_protocols(["h2"])
        with self.assertRaises(ssl.SSLError):
            self.tls_socket(ctx)

    def test_stalled_handshake_is_reaped(self):
        conn = RawConn(self.port)  # TCP connects, then never sends a ClientHello
        self.addCleanup(conn.close)
        self.assertTrue(conn.is_closed(wait=5.0))  # server runs with -i 2

    def test_head_that_runs_out_of_time_gets_its_408_over_tls(self):
        # The 408 for a head that missed its deadline is written by the idle sweep, outside the connection's
        # state machine, so over TLS it has to go through the session like every other answer. Only plain
        # HTTP 408s were checked: one written raw to the socket, which the client reads as a broken record,
        # or none at all, passed every test. Here the deadline (-H 1) comes long before the idle timeout.
        port, proc = start_server(os.path.join(self.tmp.name, "www"),
                                  ["-c", self.cert, "-k", self.key, "-H", "1", "-i", "30"])
        try:
            s = self.context().wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5),
                                           server_hostname="localhost")
            s.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: a\r\n")
            data = b""
            while chunk := s.recv(65536):
                data += chunk
            s.close()
        finally:
            stop_server(proc)
        self.assertTrue(data.startswith(b"HTTP/1.1 408 Request Timeout\r\n"), data[:80])
        self.assertIn(b"Connection: close\r\n", data)

    def test_record_trickled_on_a_kept_connection_runs_out_of_time(self):
        # On plain HTTP the first byte of a later request starts its head deadline. Over TLS a request only
        # reaches the parser once its whole record has arrived, so a client that trickled the bytes of a
        # record on a kept connection never started the deadline, and since every byte was an event, it
        # reset the idle timeout too: one byte now and then held the connection forever (Slowloris).
        port, proc = start_server(os.path.join(self.tmp.name, "www"),
                                  ["-c", self.cert, "-k", self.key, "-H", "1", "-i", "30"])
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            self.addCleanup(sock.close)
            inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = self.context().wrap_bio(inc, out, server_hostname="localhost")

            def pump():
                data = sock.recv(65536)
                if data:
                    inc.write(data)
                else:
                    inc.write_eof()
                return data

            def read_all():
                got = b""
                while True:
                    try:
                        chunk = tls.read(65536)
                        if not chunk:
                            return got
                        got += chunk
                    except ssl.SSLWantReadError:
                        if not pump():
                            return got
                    except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                        return got

            while True:
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    sock.sendall(out.read())
                    pump()
            sock.sendall(out.read())
            tls.write(get(port))
            sock.sendall(out.read())
            resp = b""
            while not resp.endswith(b"hello world\n"):
                try:
                    resp += tls.read(65536)
                except ssl.SSLWantReadError:
                    pump()
            self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK\r\n"), resp[:80])

            # The next request, one byte of its record every 0.25 s, never the whole record.
            tls.write(get(port))
            record = out.read()
            start = time.time()
            for b in record[:16]:
                if select.select([sock], [], [], 0.25)[0]:
                    break  # the server has answered or closed
                sock.send(bytes([b]))
            self.assertLess(time.time() - start, 3.0, "trickled record kept the connection past its deadline")
            data = read_all()
        finally:
            stop_server(proc)
        self.assertTrue(data.startswith(b"HTTP/1.1 408 Request Timeout\r\n"), data[:80])

    def test_session_freed_when_a_connection_cannot_be_registered(self):
        # epoll_ctl can refuse a new socket (ENOSPC past fs.epoll.max_user_watches). The connection was
        # closed but its TLS session was not freed, a leak per refused client. A preloaded shim makes
        # every client registration fail; LeakSanitizer then fails the server's exit at stop_server.
        shim_c, shim = os.path.join(self.tmp.name, "epoll_shim.c"), os.path.join(self.tmp.name, "epoll_shim.so")
        with open(shim_c, "w") as f:
            f.write("#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <errno.h>\n#include <sys/epoll.h>\n"
                    "int epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev) {\n"
                    "    static int (*real)(int, int, int, struct epoll_event *);\n"
                    "    if (!real) real = (int (*)(int, int, int, struct epoll_event *))dlsym(RTLD_NEXT, \"epoll_ctl\");\n"
                    "    if (op == EPOLL_CTL_ADD && ev && (ev->events & EPOLLET)) { errno = ENOSPC; return -1; }\n"
                    "    return real(epfd, op, fd, ev);\n}\n")
        subprocess.run([os.environ.get("CC", "cc"), "-shared", "-fPIC", "-o", shim, shim_c, "-ldl"],
                       check=True, capture_output=True)
        env = {"LD_PRELOAD": shim, "ASAN_OPTIONS": "verify_asan_link_order=0"}
        port, proc = start_server(os.path.join(self.tmp.name, "www"), ["-c", self.cert, "-k", self.key], env=env)
        for _ in range(5):
            conn = RawConn(port)
            self.assertTrue(conn.is_closed())
            conn.close()
        stop_server(proc)


class OptionsTest(unittest.TestCase):
    def run_binary(self, args):
        try:
            return subprocess.run([BINARY, "-q"] + args, capture_output=True, timeout=3)
        except subprocess.TimeoutExpired:
            self.fail(f"{args} started a server instead of being refused")

    def test_malformed_numbers_are_refused(self):
        for args in (["-p", "80x"], ["-p", "0"], ["-t", "2threads"], ["-i", "99999999999"],
                     ["-H", ""], ["-m", "-5"], ["-p", "65536"]):
            r = self.run_binary(args + ["-r", "/nonexistent"])
            self.assertEqual(r.returncode, 2, args)
            self.assertIn(b"usage", r.stderr, args)

    def test_a_refused_option_is_named_with_its_value(self):
        # Only the usage text was printed, so "-t 2000" left the user to guess which option was wrong.
        for args, opt in ((["-p", "65536"], b"-p wants a port"), (["-t", "2000"], b"-t wants a number of threads"),
                          (["-i", "0"], b"-i wants a whole number of seconds"), (["-m", "lots"], b"-m wants")):
            r = self.run_binary(args + ["-r", "/nonexistent"])
            self.assertEqual(r.returncode, 2, args)
            self.assertIn(opt, r.stderr, args)
            self.assertIn(("'" + args[1] + "'").encode(), r.stderr, args)
        r = self.run_binary(["-c", "cert.pem", "-r", "/nonexistent"])
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"-c and -k go together", r.stderr)

    def test_help_goes_to_stdout_and_succeeds(self):
        # Asked for, the usage is the answer, not an error: it went to stderr, so "cserve -h | less" showed nothing.
        r = self.run_binary(["-h"])
        self.assertEqual((r.returncode, r.stderr), (0, b""))
        self.assertIn(b"usage", r.stdout)
        self.assertIn(b"-r  directory to serve", r.stdout)
        r = self.run_binary(["-x", "-r", "/nonexistent"])
        self.assertEqual((r.returncode, r.stdout), (2, b""))
        self.assertIn(b"usage", r.stderr)

    def test_stray_arguments_are_refused(self):
        # A root given without -r used to be ignored, and ./www served in its place.
        for args in (["/srv/site"], ["-p", "8080", "extra"], ["-q", "-t", "2", "www", "-i", "5"]):
            r = self.run_binary(args + ["-r", "/nonexistent"])
            self.assertEqual(r.returncode, 2, args)
            self.assertIn(b"usage", r.stderr, args)

    def test_a_port_already_served_is_refused(self):
        # Every listener sets SO_REUSEPORT, so a second instance on the same port used to start without
        # a word and take about half of the new connections, answering them from its own root.
        with tempfile.TemporaryDirectory() as root:
            port, proc = start_server(root, [])
            try:
                r = self.run_binary(["-p", str(port), "-r", root])
            finally:
                stop_server(proc)
            self.assertEqual(r.returncode, 1)
            self.assertIn(b"cannot listen on port %d" % port, r.stderr)
            # Once the first one has stopped, the port can be served again, TIME_WAIT left by its
            # connections and all.
            proc = subprocess.Popen([BINARY, "-p", str(port), "-r", root, "-q"], stderr=subprocess.PIPE)
            try:
                for _ in range(100):
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                        break
                    except OSError:
                        time.sleep(0.05)
                self.assertIsNone(proc.poll())
            finally:
                stop_server(proc)

    def test_a_worker_thread_that_cannot_start_is_reported(self):
        # Every worker's listener joins the SO_REUSEPORT group before its thread starts, so a worker whose
        # thread failed to start was still handed its share of connections, which then hung with nobody to
        # accept them. pthread_create was not checked: the server said it was listening and crashed at
        # shutdown joining a thread that never existed. A stack limit of 64 TiB makes every thread's stack
        # an allocation the kernel refuses, so thread creation fails the way it does at a resource limit.
        stack = 1 << 46
        hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
        if hard != resource.RLIM_INFINITY and hard < stack:
            self.skipTest("the hard stack limit is too low")
        with tempfile.TemporaryDirectory() as root:
            r = subprocess.run([BINARY, "-p", str(free_port()), "-r", root, "-t", "4"], capture_output=True,
                               timeout=10,
                               preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_STACK, (stack, hard)))
        self.assertEqual(r.returncode, 1, r.stderr[-400:])
        self.assertIn(b"cannot start worker thread", r.stderr)
        self.assertNotIn(b"listening", r.stdout)

    def test_largest_connection_cap_does_not_overflow(self):
        # The per worker share used to be computed as (max + threads - 1) / threads.
        with tempfile.TemporaryDirectory() as root:
            port, proc = start_server(root, ["-m", "2147483647"])
            conn = RawConn(port)
            conn.send(get(port, "/"))
            self.assertEqual(conn.response()[0], 404)
            conn.close()
            stop_server(proc)

    def test_connection_cap_holds_across_workers(self):
        # Each worker's share was rounded up, so "-m 2 -t 4" gave four workers one slot each and held
        # four connections. Busy ones (mid request head) cannot be evicted, so the extras are refused.
        with tempfile.TemporaryDirectory() as root:
            port, proc = start_server(root, ["-t", "4", "-m", "2", "-H", "10"])
            time.sleep(0.2)  # let the server drop start_server's probe connection
            conns = []
            for _ in range(16):
                conn = RawConn(port)
                conns.append(conn)
                try:
                    conn.send(b"GET / HTTP/1.1\r\n")
                except OSError:
                    pass
            time.sleep(0.3)
            alive = sum(not c.is_closed(wait=0.2) for c in conns)
            for c in conns:
                c.close()
            stop_server(proc)
            self.assertEqual(alive, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
