#!/usr/bin/env python3
"""Integration tests. Usage: tests/run_tests.py path/to/sockets_app_binary"""
import filecmp, os, queue, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile
import threading, time

BIN = os.path.abspath(sys.argv[1])
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "correct-horse-1"
(HELLO, AUTH, AUTH_OK, AUTH_FAIL, TEXT, USERS_REQ, USERS, OFFER, PENDING, ACCEPT, REJECT,
 DATA, COMPLETE, RESULT, CANCEL, PING, PONG, DISCONNECT, ERROR) = range(1, 20)

def s(x):
    b = x.encode()
    return struct.pack(">H", len(b)) + b

def free_port():
    with socket.socket() as k:
        k.bind(("127.0.0.1", 0))
        return k.getsockname()[1]

class Proc:
    """The real program, driven through its menus."""
    def __init__(self, work, conf):
        self.p = subprocess.Popen([BIN, "-c", conf], cwd=work, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.out, self.q = "", queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
    def _read(self):
        while chunk := os.read(self.p.stdout.fileno(), 4096):
            self.q.put(chunk.decode(errors="replace"))
    def say(self, *lines):
        for line in lines:
            self.p.stdin.write((line + "\n").encode())
        self.p.stdin.flush()
    def expect(self, text, timeout=15):
        end = time.time() + timeout
        while text not in self.out:
            try:
                self.out += self.q.get(timeout=max(0.01, end - time.time()))
            except queue.Empty:
                raise AssertionError(f"never saw {text!r}; output:\n{self.out[-1500:]}")
        self.out = self.out.split(text, 1)[1]
    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()

class Raw:
    """A hand-rolled protocol client, able to misbehave."""
    def __init__(self, env, host="127.0.0.1"):
        ctx = ssl.create_default_context(cafile=env.ca)
        self.s = ctx.wrap_socket(socket.create_connection((host, env.port), 5),
                                 server_hostname=host)
        self.s.settimeout(10)
        self.sid = bytes(16)
        self.buf = b""
    def send(self, t, payload=b"", sid=None):
        self.s.sendall(struct.pack(">HBBI16s", 0x534B, 1, t, len(payload),
                                   sid or self.sid) + payload)
    def recv(self):
        """Next frame as (type, payload), or None once the server closes."""
        while True:
            if len(self.buf) >= 24:
                n = struct.unpack(">I", self.buf[4:8])[0]
                if len(self.buf) >= 24 + n:
                    t, sid, body = self.buf[3], self.buf[8:24], self.buf[24:24 + n]
                    self.buf = self.buf[24 + n:]
                    if t == AUTH_OK:
                        self.sid = sid
                    return t, body
            try:
                d = self.s.recv(65536)
            except (ConnectionError, ssl.SSLError):
                d = b""
            if not d:
                return None
            self.buf += d
    def until(self, t):
        while f := self.recv():
            if f[0] == t:
                return f[1]
        raise AssertionError(f"closed while waiting for type {t}")
    def login(self, user, pw=PW):
        self.send(HELLO)
        self.until(HELLO)
        self.send(AUTH, s(user) + s(pw))
        return self.recv()
    def closed(self):
        while self.recv():
            pass
        return True
    def close(self):
        self.s.close()

class Env:
    def __init__(self, bind="127.0.0.1", extra="", names=()):
        self.work = tempfile.mkdtemp()
        self.port = free_port()
        shutil.copytree(os.path.join(ROOT, "scripts"), f"{self.work}/scripts")
        subprocess.run(["sh", f"{self.work}/scripts/gen_certs.sh", *names],
                       check=True, capture_output=True)
        self.ca = f"{self.work}/certs/ca.crt"
        os.mkdir(f"{self.work}/config")
        self.conf = f"{self.work}/config/test.conf"
        with open(self.conf, "w") as f:
            f.write(f"port={self.port}\nconn_per_10s=1000\nmax_unauth=20\n"
                    f"auth_fail_per_min=100\n{extra}")
        admin = Proc(self.work, self.conf)
        for u in ("alice", "bob", "carol"):
            admin.say("3", u, PW, PW)
            admin.expect(f"User '{u}' added")
        admin.stop()
        self.server = Proc(self.work, self.conf)
        self.server.say("1", "3", bind, "")
        self.server.expect("Server listening")
        self.procs = [self.server]
    def user(self, name, host="127.0.0.1"):
        c = Raw(self, host)
        assert c.login(name)[0] == AUTH_OK
        return c
    def client(self, name, host="127.0.0.1", ca=None, pw=PW):
        p = Proc(self.work, self.conf)
        self.procs.append(p)
        p.say("2", "3", host, "", ca or self.ca, f"recv_{name}", name, pw)
        return p
    def close(self):
        for p in self.procs:
            p.stop()
        shutil.rmtree(self.work)

def send_file(sender, path, to):
    sender.say("2", path, to, "y")

def test_text_and_multiple_clients(e):
    a, b, c = e.client("alice"), e.client("bob", "localhost"), e.client("carol")
    for p in (a, b, c):
        p.expect("Selection:")
    a.say("1", "", "hello all")
    b.expect("[alice] hello all")
    c.expect("[alice] hello all")
    b.say("1", "alice", "just you")
    a.expect("[bob, private] just you")
    a.say("1", "", "second message")
    b.expect("second message")
    c.say("5")
    c.expect("Disconnected.")
    a.say("4")
    a.expect("Online:")
    a.expect("\n")

def test_file_transfer(e):
    a, b = e.client("alice"), e.client("bob")
    a.expect("Selection:"); b.expect("Selection:")
    src = f"{e.work}/report.bin"
    with open(src, "wb") as f:
        f.write(os.urandom(24 * 1024 * 1024 + 123))
    send_file(a, src, "bob")
    b.expect("Do you want to accept")
    b.say("y")
    b.expect("SHA-256 verified", 60)
    a.expect("delivered and verified")
    assert filecmp.cmp(src, f"{e.work}/recv_bob/report.bin", shallow=False)
    # second copy: keep both, then overwrite
    for answer, name in (("n", "report (1).bin"), ("y", "report.bin")):
        with open(src, "wb") as f:
            f.write(os.urandom(70000))
        send_file(a, src, "bob")
        b.expect("Do you want to accept"); b.say("y")
        b.expect("Overwrite it?"); b.say(answer)
        a.expect("delivered and verified")
        assert filecmp.cmp(src, f"{e.work}/recv_bob/{name}", shallow=False)
    open(f"{e.work}/empty.txt", "w").close()
    send_file(a, f"{e.work}/empty.txt", "bob")
    b.expect("Do you want to accept"); b.say("y")
    a.expect("delivered and verified")
    assert not [n for n in os.listdir(f"{e.work}/recv_bob") if n.startswith(".part")]

def test_file_rejection(e):
    a, b = e.client("alice"), e.client("bob")
    a.expect("Selection:"); b.expect("Selection:")
    open(f"{e.work}/no.txt", "w").write("x" * 100)
    send_file(a, f"{e.work}/no.txt", "bob")
    b.expect("Do you want to accept"); b.say("n")
    a.expect("was rejected: declined by recipient")
    a.say("1", "bob", "still here")
    b.expect("still here")
    assert not os.path.exists(f"{e.work}/recv_bob/no.txt")

def test_disconnect_mid_transfer(e):
    a, b = e.user("alice"), e.client("bob")
    b.expect("Selection:")
    a.send(OFFER, struct.pack(">I", 1) + s("bob") + struct.pack(">Q", 100000) + s("cut.bin"))
    tid = a.until(PENDING)[4:8]
    b.expect("Do you want to accept"); b.say("y")
    a.until(ACCEPT)
    a.send(DATA, tid + b"z" * 1000)
    a.close()
    b.expect("cancelled: the other user disconnected")
    time.sleep(0.5)
    assert os.listdir(f"{e.work}/recv_bob") == []      # partial file removed
    e.user("carol").close()

def test_bad_metadata(e):
    a, b = e.user("alice"), e.user("bob")
    for name, size in (("../evil", 1), ("/etc/passwd", 1), (".bashrc", 1), ("big", 1 << 40)):
        a.send(OFFER, struct.pack(">I", 7) + s("bob") + struct.pack(">Q", size) + s(name))
        assert a.until(PENDING)[4:8] == bytes(4), name
    a.send(OFFER, struct.pack(">I", 8) + s("bob") + struct.pack(">Q", 10) + s("ok"))
    tid = a.until(PENDING)[4:8]
    b.until(OFFER)
    b.send(ACCEPT, tid)
    a.until(ACCEPT)
    a.send(DATA, tid + b"x" * 11)          # more than declared
    a.until(CANCEL)
    b.until(CANCEL)

def test_stray_flood(e):
    a = e.user("alice")
    try:
        for _ in range(400):
            a.send(DATA, struct.pack(">I", 999) + b"x")
    except OSError:
        pass
    assert b"stray" in a.until(DISCONNECT)

def test_auth(e):
    c = Raw(e)
    assert c.login("alice", "wrong-password")[0] == AUTH_FAIL
    c.send(AUTH, s("nobody") + s(PW))
    assert c.recv()[0] == AUTH_FAIL
    c = Raw(e)
    c.send(TEXT, s("") + s("sneaky"))
    assert c.closed()
    a = e.user("alice")
    assert Raw(e).login("alice")[0] == AUTH_FAIL          # duplicate login
    a.send(TEXT, s("") + s("x"), sid=b"1" * 16)           # forged session
    assert a.closed()
    p = e.client("bob", pw="not-the-password")
    p.expect("Login failed")

def test_certificate_checks(e):
    other = Env()
    try:
        p = e.client("alice", ca=other.ca)
        p.expect("Server certificate rejected")
    finally:
        other.close()

def test_invalid_packets(e):
    def raw(data):
        c = Raw(e)
        c.s.sendall(data)
        assert c.closed()
    raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    raw(struct.pack(">HBBI16s", 0x534B, 9, HELLO, 0, bytes(16)))          # version
    raw(struct.pack(">HBBI16s", 0x534B, 1, HELLO, 0xFFFFFFFF, bytes(16)))  # oversize
    a = e.user("alice")
    for _ in range(3):
        a.send(200)
    assert a.closed()
    # plaintext instead of TLS
    with socket.create_connection(("127.0.0.1", e.port), 5) as k:
        k.sendall(b"hello\n" * 10)
        k.settimeout(5)
        try:
            while k.recv(100):
                pass
        except ConnectionError:
            pass
    e.user("bob").close()

def test_fragmented_and_coalesced(e):
    a, b = e.user("alice"), e.user("bob")
    def frame(text):
        p = s("bob") + s(text)
        return struct.pack(">HBBI16s", 0x534B, 1, TEXT, len(p), a.sid) + p
    for byte in frame("split"):
        a.s.sendall(bytes([byte]))
    a.s.sendall(frame("one") + frame("two"))
    for want in (b"split", b"one", b"two"):
        assert b.until(TEXT).endswith(want)

def test_rate_limit(e):
    a = e.user("alice")
    for _ in range(100):
        try:
            a.send(PING)
        except OSError:
            break
    assert b"rate limit" in a.until(DISCONNECT)

def test_timeouts(_):
    e = Env(extra="idle_timeout=3\nauth_timeout=2\nheartbeat_timeout=30\n")
    try:
        quiet, stranger = e.user("alice"), Raw(e)
        assert stranger.closed()
        assert b"idle timeout" in quiet.until(DISCONNECT)
    finally:
        e.close()
    e = Env(extra="heartbeat_timeout=2\n")
    try:
        assert b"heartbeat" in e.user("alice").until(DISCONNECT)
    finally:
        e.close()

def test_connection_limits(_):
    e = Env(extra="max_clients=2\n")
    try:
        a, b = e.user("alice"), e.user("bob")
        try:
            Raw(e)
            raise AssertionError("third connection was accepted")
        except (OSError, ssl.SSLError):
            pass
    finally:
        e.close()

def test_lan_bind(_):
    """LAN mode, reached through this machine's non-loopback address (no second host)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as k:
        try:
            k.connect(("192.0.2.1", 9))
            ip = k.getsockname()[0]
        except OSError:
            print("    (skipped: no network interface)")
            return
    e = Env(bind="0.0.0.0", names=(ip,))
    try:
        a = e.client("alice", ip)
        a.expect("Connected securely")
    finally:
        e.close()

def test_shutdown(e):
    a = e.client("alice")
    a.expect("Selection:")
    e.server.p.send_signal(signal.SIGINT)
    a.expect("server is shutting down")
    a.expect("Disconnected.")
    e.server.expect("Shutting down")
    e.server.p.stdin.close()
    assert e.server.p.wait(10) == 0

failed = 0
for name, fn in [(n, f) for n, f in list(globals().items()) if n.startswith("test_")]:
    env = Env()
    try:
        fn(env)
        env.server.p.send_signal(signal.SIGINT)
        env.server.p.stdin.close()
        rc = env.server.p.wait(15)
        time.sleep(0.1)
        while not env.server.q.empty():
            env.server.out += env.server.q.get()
        assert rc == 0 and "Sanitizer" not in env.server.out and "runtime error" not in env.server.out, \
            f"server exit {rc}:\n{env.server.out[-3000:]}"
        for p in env.procs[1:]:           # clients must quit cleanly (leak checks)
            if p.p.poll() is None:
                p.p.stdin.close()
            p.p.wait(15)
            time.sleep(0.05)
            while not p.q.empty():
                p.out += p.q.get()
            assert "Sanitizer" not in p.out and "runtime error" not in p.out, p.out[-3000:]
        print(f"PASS {name}")
    except Exception as ex:
        failed += 1
        print(f"FAIL {name}: {type(ex).__name__}: {ex}")
    finally:
        env.close()
print("All tests passed" if not failed else f"{failed} test(s) failed")
sys.exit(bool(failed))
