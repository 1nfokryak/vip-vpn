"""VLESS TCP Vision с настоящим TLS и переключением внутри одного профиля."""

import datetime as dt
import http.client
import json
import random
import secrets
import socket
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from _local import HOST, check, free_port, local_route, receiver, running, save, temporary_core

NAME = "vision.example.org"
ROUNDS, SEED = 8, 310


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, NAME)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=False)
            .sign(key, hashes.SHA256()))
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode(),
    )


def server_config(port, dest, account, cert, key):
    return {
        "inbounds": [{
            "type": "vless", "listen": HOST, "listen_port": port,
            "users": [account], "tls": {"enabled": True, "certificate": cert, "key": key},
        }],
        "outbounds": [{"type": "direct", "tag": "sink"}],
        "route": local_route(dest),
    }


def client_config(port, api, secret, server, account, cert, reserve, soft):
    tls = {"enabled": True, "server_name": NAME, "min_version": "1.2", "certificate": cert,
           "utls": {"enabled": True, "fingerprint": "chrome"}}
    primary = {"type": "vless", "server": HOST, "server_port": server, **account}
    outbounds = [
        {**primary, "tag": "link-0", "tls": tls},
        {**primary, "tag": "link-1", "tls": {**tls, "record_fragment": True}},
    ]
    group = {"type": "selector", "tag": "vip", "outbounds": ["link-0", "link-1"],
             "default": "link-0", "interrupt_exist_connections": not soft}
    if reserve:
        # Отдельная метка только для проверки вложенного выбора. Внешних серверов нет.
        outbounds.append({**primary, "tag": "link-2", "tls": tls})
        if soft:
            outbounds.append({**group, "tag": "vip-primary"})
            group = {"type": "selector", "tag": "vip", "outbounds": ["vip-primary", "link-2"],
                     "default": "vip-primary", "interrupt_exist_connections": True}
        else:
            group["outbounds"].append("link-2")
    return {
        "experimental": {"clash_api": {"external_controller": f"{HOST}:{api}", "secret": secret}},
        "inbounds": [{"type": "mixed", "listen": HOST, "listen_port": port}],
        "outbounds": [*outbounds, group],
        "route": {"final": "vip"},
    }


def selector(api, secret, group, new=None):
    conn = http.client.HTTPConnection(HOST, api, timeout=3)
    headers = {"Authorization": f"Bearer {secret}", "Content-Type": "application/json"}
    try:
        path = "/proxies/" + group
        if new:
            conn.request("PUT", path, json.dumps({"name": new}), headers)
            check(conn.getresponse().status == 204, "Не прошёл выбор кандидата")
        else:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            check(response.status == 200, "Не удалось проверить селектор")
            return json.load(response)["now"]
    finally:
        conn.close()


def connect(port, listener):
    sock = socket.create_connection((HOST, port), timeout=3)
    dest = f"{HOST}:{listener.getsockname()[1]}"
    try:
        sock.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\nA".encode())
        peer = listener.accept()[0]
        peer.settimeout(3)
        try:
            check(peer.recv(1) == b"A", "Не доставлен первый байт")
        except Exception:
            peer.close()
            raise
        return sock, peer
    except Exception:
        sock.close()
        raise


def measure(exe, listener, server, account, cert, reserve, soft):
    port, api, secret = free_port(), free_port(), secrets.token_hex(24)
    config = client_config(port, api, secret, server, account, cert, reserve, soft)
    group = "vip-primary" if reserve and soft else "vip"
    with running(exe, config, api):
        check(selector(api, secret, group) == "link-0", "Неверный стартовый путь")
        original, peer = connect(port, listener)
        with original, peer:
            selector(api, secret, group, "link-1")
            check(selector(api, secret, group) == "link-1", "Не подтверждён новый путь")
            if group != "vip":
                check(selector(api, secret, "vip") == group, "Изменился внешний селектор")
            second, new_peer = connect(port, listener)
            with second, new_peer:
                try:
                    original.sendall(b"B")
                    retained = peer.recv(1)
                except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                    return False
                check(retained in (b"", b"B"), "Повреждены данные")
                return retained == b"B"


def main():
    rng = random.Random(SEED)
    cert, key = certificate()
    account = {"uuid": str(uuid.uuid4()), "flow": "xtls-rprx-vision"}
    blocks = []
    with temporary_core() as exe, receiver() as listener:
        port = free_port()
        config = server_config(port, listener.getsockname()[1], account, cert, key)
        with running(exe, config, port):
            for reserve in (False, True):
                for _ in range(ROUNDS):
                    block = {"reserve": reserve}
                    for soft in rng.sample([False, True], 2):
                        block["candidate" if soft else "baseline"] = measure(
                            exe, listener, port, account, cert, reserve, soft,
                        )
                    blocks.append(block)
    counts = {arm: sum(block[arm] for block in blocks) for arm in ("baseline", "candidate")}
    save("selector", {"seed": SEED, "pairs": len(blocks), "retained": counts, "blocks": blocks})
    print("Сохранено подключений из", len(blocks), counts)
    check(counts["candidate"] == len(blocks), "Потерян активный поток TLS Vision")
    check(counts["baseline"] < counts["candidate"], "Преимущество не воспроизведено")


if __name__ == "__main__":
    main()
