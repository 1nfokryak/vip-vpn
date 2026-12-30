"""Контроль хвоста connect на двух сокетах Python без запуска VPN-ядра."""

import math
import random
import socket
import time
from statistics import median

from _local import check, receiver, save
from priority import ROUNDS, SAMPLES, SEED, WARMUP, compare


def sample(listener, mode):
    dest = listener.getsockname()
    with socket.socket() as sock:
        if mode == "timeout":
            sock.settimeout(3)
        start = time.perf_counter_ns()
        sock.connect(dest)
        elapsed = (time.perf_counter_ns() - start) / 1e6
        sock.sendall(b"A")
        with listener.accept()[0] as peer:
            peer.settimeout(3)
            check(peer.recv(1) == b"A", "Потерян байт на локальном стенде")
    return elapsed


def main():
    rng = random.Random(SEED)
    modes = ["timeout", "blocking"]
    blocks = []
    with receiver() as listener:
        for _ in range(ROUNDS):
            block = {}
            for mode in rng.sample(modes, 2):
                for _ in range(WARMUP):
                    sample(listener, mode)
                series = sorted(sample(listener, mode) for _ in range(SAMPLES))
                block[mode] = {
                    "p50": median(series), "p95": series[math.ceil(.95 * SAMPLES) - 1],
                    "slow": sum(ms >= 10 for ms in series),
                }
            blocks.append(block)
    metrics = {key: compare(blocks, key, *modes) for key in ("p50", "p95")}
    slow = {mode: sum(block[mode]["slow"] for block in blocks) for mode in modes}
    save("socket-control", {
        "seed": SEED, "pairs": ROUNDS, "samples_per_block": SAMPLES, "warmup": WARMUP,
        "errors": 0, "ms": metrics, "at_least_10ms": slow, "blocks": blocks,
    }, with_core=False)
    print("Число подключений от 10 мс:", slow)


if __name__ == "__main__":
    main()
