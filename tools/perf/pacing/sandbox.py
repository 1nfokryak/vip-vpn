"""Тест классификации HTB внутри одноразового сетевого пространства Linux."""

import argparse
import ctypes
import json
import os
import socket
import subprocess
import sys
import time

DEV = "lab-pacer"
PEER = "lab-sink"
TARGET = "192.0.2.2"
CONTROL = "192.0.2.3"


def plan():
    return [
        ["ip", "link", "add", DEV, "type", "veth", "peer", "name", PEER],
        ["ip", "link", "set", PEER, "address", "02:00:00:00:00:01"],
        ["ip", "addr", "add", "192.0.2.1/24", "dev", DEV],
        ["ip", "link", "set", PEER, "up"],
        ["ip", "link", "set", DEV, "up"],
        *[["ip", "neigh", "add", addr, "lladdr", "02:00:00:00:00:01",
           "nud", "permanent", "dev", DEV] for addr in (TARGET, CONTROL)],
        ["tc", "qdisc", "add", "dev", DEV, "root", "handle", "1:",
         "htb", "default", "0", "r2q", "100"],
        ["tc", "class", "add", "dev", DEV, "parent", "1:", "classid", "1:10",
         "htb", "rate", "115mbit", "ceil", "115mbit", "burst", "32kb", "cburst", "32kb"],
        ["tc", "qdisc", "add", "dev", DEV, "parent", "1:10", "handle", "10:",
         "fq", "quantum", "3028", "initial_quantum", "15140"],
        ["tc", "filter", "add", "dev", DEV, "protocol", "ip", "parent", "1:",
         "prio", "1", "u32", "match", "ip", "dst", TARGET + "/32", "flowid", "1:10"],
    ]


def isolate():
    if sys.platform != "linux":
        raise RuntimeError("Нужно отдельное ядро Linux с поддержкой сетевых пространств")
    path = "/proc/self/ns/net"
    old = os.stat(path).st_ino
    newnet = getattr(os, "CLONE_NEWNET", 0x40000000)
    if ctypes.CDLL(None, use_errno=True).unshare(newnet):
        raise OSError("Не удалось создать изолированное сетевое пространство")
    if os.stat(path).st_ino == old or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise RuntimeError("Изоляция сети не подтверждена")


def counter(rows, kind, handle):
    selected, = (r for r in rows if r["kind"] == kind and r["handle"] == handle)
    # Отсутствие счётчика — ошибка. Никогда не подставляем ноль.
    return selected["bytes"], selected["drops"]


def run():
    isolate()

    def command(argv):
        return subprocess.check_output(argv, timeout=5)

    def counters():
        rows = json.loads(command(["tc", "-s", "-j", "qdisc", "show", "dev", DEV]))
        return counter(rows, "htb", "1:"), counter(rows, "fq", "10:")

    for argv in plan():
        command(argv)
    before = counters()
    results = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.settimeout(1)
        for label, destination in (("selected", TARGET), ("control", CONTROL)):
            for _ in range(32):
                probe.sendto(bytes(1000), (destination, 19091))
            time.sleep(0.1)
            after = counters()
            total = after[0][0] - before[0][0]
            fq = after[1][0] - before[1][0]
            if total < 32000 or (fq < 32000 if destination == TARGET else fq != 0):
                raise RuntimeError("Классификация пакетов не подтверждена")
            if after[0][1] or after[1][1]:
                raise RuntimeError("При проверке обнаружены потери в очереди")
            results[label] = {"root_bytes": total, "fq_bytes": fq}
            before = after
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-in-netns", action="store_true",
                        help="Только внутри отдельной лабораторной машины Linux")
    if parser.parse_args().run_in_netns:
        try:
            print(json.dumps(run(), ensure_ascii=False))
        except (RuntimeError, OSError, subprocess.SubprocessError, KeyError, ValueError) as error:
            parser.exit(1, f"Проверка остановлена. {error}\n")
    else:
        print("План без запуска. Число команд", len(plan()))
