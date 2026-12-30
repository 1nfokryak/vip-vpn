"""Парное сравнение приоритетов на новых локальных соединениях."""

import math
import random
import socket
import subprocess
import time
from statistics import median

from _local import HOST, check, free_port, local_route, receiver, running, save, temporary_core

SEED = 310
ROUNDS, SAMPLES, WARMUP = 24, 40, 5
ARMS = {"below": subprocess.BELOW_NORMAL_PRIORITY_CLASS, "normal": subprocess.NORMAL_PRIORITY_CLASS}


def sample(listener, port):
    with socket.socket() as sock:
        sock.settimeout(3)
        start = time.perf_counter_ns()
        sock.connect((HOST, port))
        connected = time.perf_counter_ns()
        sock.sendall(b"A")
        with listener.accept()[0] as peer:
            peer.settimeout(3)
            check(peer.recv(1) == b"A", "Потерян байт на локальном стенде")
            delivered = time.perf_counter_ns()
    return (connected - start) / 1e6, (delivered - start) / 1e6


def measure(exe, listener, priority):
    dest = listener.getsockname()[1]
    port = free_port()
    config = {
        "inbounds": [{
            "type": "direct", "network": "tcp", "listen": HOST, "listen_port": port,
            "override_address": HOST, "override_port": dest,
        }],
        "outbounds": [{"type": "direct", "tag": "sink"}],
        "route": local_route(dest),
    }
    with running(exe, config, port, priority):
        for _ in range(WARMUP):
            sample(listener, port)
        rows = [sample(listener, port) for _ in range(SAMPLES)]
    result = {}
    for metric, series in zip(("connect", "delivery"), zip(*rows)):
        result[metric + "_p50"] = median(series)
        result[metric + "_p95"] = sorted(series)[math.ceil(len(series) * .95) - 1]
    return result


def compare(blocks, key, baseline="below", candidate="normal"):
    before = [block[baseline][key] for block in blocks]
    after = [block[candidate][key] for block in blocks]
    shifts = sorted(b - a for a, b in zip(before, after))
    # Двусторонний знаковый тест исключает нулевые разности только из n.
    pos, neg = sum(d > 0 for d in shifts), sum(d < 0 for d in shifts)
    n = pos + neg
    p = min(1.0, 2 * sum(math.comb(n, k) for k in range(min(pos, neg) + 1)) / 2**n)
    # Непараметрический интервал для медианы по порядковым статистикам.
    n = len(shifts)
    index = 0
    while 2 * sum(math.comb(n, k) for k in range(index + 1)) / 2**n <= .05:
        index += 1
    return {
        baseline: median(before), candidate: median(after),
        "paired_delta": median(shifts), "ci95": [shifts[index], shifts[-index - 1]],
        "relative_pct": 100 * (median(after) / median(before) - 1), "p": p,
    }


def main():
    rng = random.Random(SEED)
    blocks = []
    with temporary_core() as exe, receiver() as listener:
        for _ in range(ROUNDS):
            order = rng.sample(list(ARMS), len(ARMS))
            block = {arm: measure(exe, listener, ARMS[arm]) for arm in order}
            blocks.append(block)
    comparison = {key: compare(blocks, key) for key in blocks[0]["normal"]}
    p50, p95 = comparison["connect_p50"], comparison["connect_p95"]
    first, second = sorted([p50, p95], key=lambda x: x["p"])
    first["holm_p"] = min(1.0, 2 * first["p"])
    second["holm_p"] = max(first["holm_p"], second["p"])
    meets_threshold = (
        p50["ci95"][1] < -.1 and p50["holm_p"] < .05 and p95["ci95"][1] <= .1
    )
    save("priority", {
        "seed": SEED, "pairs": ROUNDS, "samples_per_block": SAMPLES, "warmup": WARMUP,
        "errors": 0, "ms": comparison, "local_threshold": meets_threshold, "blocks_ms": blocks,
    })
    print("p50/p95 connect, сдвиг в мс:", round(p50["paired_delta"], 6),
          round(p95["paired_delta"], 6), "порог:", meets_threshold)


if __name__ == "__main__":
    main()
