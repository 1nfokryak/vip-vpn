"""Парные пробы DoT с проверкой имени и ответа. Профили и настройки системы не нужны."""
import json
import math
import random
import socket
import ssl
import statistics
import struct
import time
from contextlib import closing

HOST = "dns.quad9.net"
ENDPOINT = ("9.9.9.9", 853)
NAMES = ("example.com", "example.net", "www.iana.org", "www.rfc-editor.org")
N = 20


def connect(ctx):
    tcp = socket.create_connection(ENDPOINT, timeout=3)
    try:
        return ctx.wrap_socket(tcp, server_hostname=HOST)
    except BaseException:
        tcp.close()
        raise


def read_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError("DoT connection closed")
        data.extend(part)
    return bytes(data)


def ask(sock, name, ident):
    question = b"".join(bytes([len(c)]) + c.encode("ascii") for c in name.split("."))
    question += b"\x00\x00\x01\x00\x01"
    msg = struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + question
    sock.sendall(struct.pack("!H", len(msg)) + msg)
    size = int.from_bytes(read_exact(sock, 2), "big")
    resp = read_exact(sock, size)
    tag, flags, qd, an, _, _ = struct.unpack_from("!6H", resp)
    if (tag != ident or flags & 0xFA0F != 0x8000 or qd != 1 or not an
            or resp[12:12 + len(question)] != question):
        raise ValueError("Invalid DNS answer")


def summarize(rows):
    if not rows or any(None in r for r in rows):
        return {"complete": False}
    cold, warm = zip(*rows)
    diffs = [b - a for a, b in rows]
    rng = random.Random(310)
    boot = sorted(statistics.median(rng.choices(diffs, k=len(rows))) for _ in range(10000))
    n = sum(x != 0 for x in diffs)
    k = min(sum(x < 0 for x in diffs), sum(x > 0 for x in diffs))
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n))
    med_a, med_b = map(statistics.median, (cold, warm))
    idx = math.ceil(.95 * len(rows)) - 1
    return dict(complete=True, n=len(rows), p50_ms=[med_a, med_b],
                p95_ms=[sorted(cold)[idx], sorted(warm)[idx]],
                delta_ms=med_b - med_a, delta_pct=100 * (med_b / med_a - 1),
                paired_median_ms=statistics.median(diffs),
                ci95_ms=[boot[249], boot[9749]], sign_p=p)


def main():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    rng = random.Random(310)
    rows, order, errors = [], [], []
    with closing(connect(context)) as reused:
        ask(reused, NAMES[0], 1)
        for i in range(N):
            row = [None, None]
            name = NAMES[i % len(NAMES)]
            first = rng.randrange(2)
            order.append(first)
            for mode in [first, 1 - first]:
                try:
                    ident = 2 + i * 2 + mode
                    started = time.perf_counter_ns()
                    if mode:
                        ask(reused, name, ident)
                        elapsed = time.perf_counter_ns() - started
                    else:
                        with closing(connect(context)) as new:
                            if new.session_reused:
                                raise ValueError("TLS resumed")
                            ask(new, name, ident)
                            elapsed = time.perf_counter_ns() - started
                    row[mode] = round(elapsed / 1e6, 4)
                except (OSError, EOFError, ValueError, struct.error) as error:
                    errors.append([i, mode, type(error).__name__])
                time.sleep(.1)
            rows.append(row)
    print(json.dumps(dict(summary=summarize(rows), errors=errors,
                          first_column=order, new_reused_ms=rows)))


if __name__ == "__main__":
    main()
