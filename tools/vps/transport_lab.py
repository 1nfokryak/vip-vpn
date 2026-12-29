"""Локальная проверка таймеров gRPC и совместимости REALITY. Настройки ПК не меняет."""
import argparse
import base64
import contextlib
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import uuid


LOCAL = "127.0.0.1"


def port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def listener(handle):
    class Receiver(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                self.request.settimeout(8)
                handle(self.request)
            except OSError:
                pass

    with socketserver.ThreadingTCPServer((LOCAL, 0), Receiver) as server:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()


@contextlib.contextmanager
def engine(exe, config, listen, xray=False):
    with tempfile.TemporaryDirectory(prefix="vip-test-") as work:
        Path(work, "test.json").write_text(json.dumps(config), encoding="utf-8")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        cmd = [str(exe), "run", "-c", "test.json"]
        check = cmd + ["-test"] if xray else [cmd[0], "check", *cmd[2:]]
        opts = dict(cwd=work, creationflags=flags, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if subprocess.run(check, timeout=10, **opts).returncode:
            raise RuntimeError(f"{exe.name}: конфигурация отвергнута")
        with subprocess.Popen(cmd, **opts) as process:
            try:
                end = time.monotonic() + 8
                while process.poll() is None and time.monotonic() < end:
                    try:
                        with socket.create_connection((LOCAL, listen), timeout=0.1):
                            pass
                        break
                    except OSError:
                        time.sleep(0.03)
                else:
                    raise RuntimeError(f"{exe.name}: запуск не удался")
                yield
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)


def echo(sock):
    sock.settimeout(420)
    while data := sock.recv(65536):
        sock.sendall(data)


def forward(peer, target, first=b"", inspect=None):
    with socket.create_connection((LOCAL, target), timeout=5) as upstream:
        upstream.sendall(first)
        while True:
            ready, _, _ = select.select([peer, upstream], [], [], 420)
            if not ready:
                return
            for src in ready:
                data = src.recv(65536)
                if not data:
                    return
                if inspect and inspect(src is upstream, data) is False:
                    continue
                (peer if src is upstream else upstream).sendall(data)


def inbound(listen, user, network="grpc", reality=None):
    client = {"id": user}
    stream = {"network": network}
    if network == "grpc":
        stream["grpcSettings"] = {"serviceName": "test"}
    else:
        client["flow"] = "xtls-rprx-vision"
    if reality:
        stream.update(security="reality", realitySettings=reality)
    return {"listen": LOCAL, "port": listen, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [client]}, "streamSettings": stream}


def server(ins, target):
    # Даже тестовые входы на loopback имеют доступ только к эхо-серверу стенда.
    match = {"network": "tcp", "ip": [LOCAL + "/32"], "port": str(target)}
    return {"log": {"loglevel": "none"}, "inbounds": ins,
            "outbounds": [{"protocol": "blackhole", "tag": "reject"},
                          {"protocol": "freedom", "tag": "local", "settings": {"firewall": [
                              {"action": "allow", **match}, {"action": "block"}]}}],
            "routing": {"rules": [{"type": "field", **match, "outboundTag": "local"}]}}


def client(listen, user, target, idle="15s", tls=None, vision=False):
    out = {"type": "vless", "server": LOCAL, "server_port": target, "uuid": user}
    if tls:
        out["tls"] = tls
    if vision:
        out["flow"] = "xtls-rprx-vision"
    else:
        out["transport"] = {"type": "grpc", "service_name": "test", "idle_timeout": idle,
                            "ping_timeout": "10s", "permit_without_stream": False}
        if idle != "15s":
            out.update(tcp_keep_alive="15s", tcp_keep_alive_interval="2s")
    return {"log": {"disabled": True}, "inbounds": [{"type": "socks", "listen": LOCAL,
                                                    "listen_port": listen}], "outbounds": [out]}


def read(sock, n):
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError("Соединение закрыто")
        data += part
    return data


def exchange(sock):
    payload = os.urandom(96)
    sock.sendall(payload)
    if read(sock, len(payload)) != payload:
        raise RuntimeError("Искажён ответ")


@contextlib.contextmanager
def connect(socks, target, timeout=6):
    with socket.create_connection((LOCAL, socks), timeout=timeout) as sock:
        sock.sendall(b"\x05\x01\x00")
        if read(sock, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS: отказ")
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOCAL) + struct.pack("!H", target))
        response = read(sock, 4)
        if response[1]:
            raise RuntimeError(f"SOCKS: код {response[1]}")
        read(sock, {1: 4, 4: 16}[response[3]] + 2)
        exchange(sock)
        yield sock


def timers(args):
    user = str(uuid.uuid4())
    with contextlib.ExitStack() as stack:
        use = stack.enter_context
        target = use(listener(echo))
        grpc = port()
        use(engine(args.xray, server([inbound(grpc, user)], target), grpc, xray=True))
        # Открытый HTTP/2 существует только на loopback с одноразовым UUID.
        channels = {}
        events = {}

        def watch(key):
            recent = b""

            def observe(server_side, data):
                nonlocal recent
                if server_side:
                    recent = recent[-13:] + data
                    if b"too_many_pings" in recent:
                        events[key] = round(time.monotonic() - started, 1)

            return lambda s: forward(s, grpc, inspect=observe)

        started = time.monotonic()
        for idle in ("15s", "5m15s"):
            relay = use(listener(watch(idle)))
            socks = port()
            use(engine(args.sing_box, client(socks, user, relay, idle), socks))
            channels[idle] = use(connect(socks, target))
        started = time.monotonic()
        time.sleep(args.seconds)
        alive = {}
        for idle, channel in channels.items():
            try:
                exchange(channel)
                alive[idle] = True
            except (OSError, EOFError):
                alive[idle] = False
        print(f"Простой {args.seconds} с. Живые потоки {alive}, GOAWAY too_many_pings на {events} с.")
        if not alive["5m15s"] or "5m15s" in events or (
                args.seconds >= 65 and (alive["15s"] or "15s" not in events)):
            raise RuntimeError("Результат не соответствует гипотезе")


def stall(args):
    # Моделируем отдельно ситуацию, когда TCP подтверждает байты, но сервис перестал отвечать.
    # Этим опытом невозможно проверить потерю NAT и таймеры TCP операционной системы.
    blocked = threading.Event()
    user = str(uuid.uuid4())
    with contextlib.ExitStack() as stack:
        use = stack.enter_context
        target = use(listener(echo))
        grpc = port()
        use(engine(args.xray, server([inbound(grpc, user)], target), grpc, xray=True))
        relay = use(listener(lambda s: forward(s, grpc, inspect=lambda *_: not blocked.is_set())))
        def channel(endpoint):
            socks = port()
            use(engine(args.sing_box, client(socks, user, endpoint, "5m15s"), socks))
            return socks

        main = channel(relay)
        spare = channel(grpc)
        active = use(connect(main, target))
        blocked.set()
        start = time.monotonic()
        time.sleep(15)
        try:
            with connect(main, target, timeout=4):
                raise RuntimeError("Стенд не воспроизвёл зависание")
        except TimeoutError:
            pass
        with connect(spare, target, timeout=4):
            elapsed = time.monotonic() - start
            print(f"Отдельная проба установила, что второй канал работает, через {elapsed:.1f} с.")
        ready, _, _ = select.select([active], [], [], max(0, 43 - elapsed))
        print(f"Исходный поток по-прежнему ожидает ответ через 43 с: {not ready}")


def tls_context(names):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, names[0])])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
            .sign(key, hashes.SHA256()))
    with tempfile.TemporaryDirectory(prefix="vip-test-") as work:
        path = Path(work, "test.pem")
        path.write_bytes(cert.public_bytes(ser.Encoding.PEM) + key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        ctx.load_cert_chain(path)
    return ctx


def sni_switch(sock, targets):
    # Модель входа по SNI. Не завершает TLS и не передаёт ответ SSLObject клиенту.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    names = []
    ctx.sni_callback = lambda obj, name, ctx: names.append(name)
    buf = ssl.MemoryBIO()
    probe = ctx.wrap_bio(buf, ssl.MemoryBIO(), server_side=True)
    hello = b""
    while not names and len(hello) < 65536:
        data = sock.recv(16384)
        if not data:
            return
        hello += data
        buf.write(data)
        try:
            probe.do_handshake()
        except ssl.SSLWantReadError:
            continue
        except ssl.SSLError:
            break
    if names and names[0] in targets:
        forward(sock, targets[names[0]], hello)


def reality(args):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    old, new = "legacy.test", "vision.test"
    ctx = tls_context((old, new))

    def destination(sock):
        with ctx.wrap_socket(sock, server_side=True) as tls:
            tls.recv(1)

    def encode(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    bindings = {}

    def backend(name, target, dest):
        secret = X25519PrivateKey.generate()
        user = str(uuid.uuid4())
        sid = os.urandom(8).hex()
        bindings[name] = (user, encode(secret.public_key().public_bytes_raw()), sid)
        settings = {"dest": f"{LOCAL}:{dest}", "serverNames": [name], "shortIds": [sid],
                    "privateKey": encode(secret.private_bytes_raw())}
        listen = port()
        entry = inbound(listen, user, "grpc" if name == old else "tcp", settings)
        return listen, engine(args.xray, server([entry], target), listen, xray=True)

    @contextlib.contextmanager
    def channel(name, fp, remote):
        socks = port()
        user, public, sid = bindings[name]
        tls = {"enabled": True, "server_name": name, "utls": {"enabled": True, "fingerprint": fp},
               "reality": {"enabled": True, "public_key": public, "short_id": sid}}
        conf = client(socks, user, remote, "5m15s", tls, name == new)
        with engine(args.sing_box, conf, socks), connect(socks, target) as stream:
            yield stream

    with listener(echo) as target, listener(destination) as dest:
        grpc, legacy_server = backend(old, target, dest)
        with legacy_server, channel(old, "chrome", grpc) as active:
            vision, vision_server = backend(new, target, dest)
            routes = {old: grpc, new: vision}
            with vision_server, listener(lambda sock: sni_switch(sock, routes)) as front:
                for name in (old, new):
                    for fp in ("chrome", "firefox"):
                        with channel(name, fp, front) as stream:
                            exchange(stream)
                        exchange(active)
                        print(f"{name}, {fp}: обмен данными успешен")
            exchange(active)
            with channel(old, "chrome", grpc):
                print("После отката доступны и исходный поток, и новое подключение gRPC.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", required=True, type=Path)
    parser.add_argument("--sing-box", default=Path(__file__).resolve().parents[2] / "core/sing-box.exe", type=Path)
    parser.add_argument("--seconds", type=int, default=67, choices=range(1, 281), metavar="N")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--reality", action="store_true", help="вместо таймеров проверить SNI и откат")
    modes.add_argument("--stall", action="store_true", help="проверить зависание при живом TCP")
    options = parser.parse_args()
    options.xray = options.xray.resolve(strict=True)
    options.sing_box = options.sing_box.resolve(strict=True)
    if options.reality:
        reality(options)
    elif options.stall:
        stall(options)
    else:
        timers(options)
