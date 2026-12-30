"""Временные экземпляры sing-box. Только локальные TCP-соединения."""

import contextlib
import ctypes
import hashlib
import json
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXPECTED_SHA256 = "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6"
HOST = "127.0.0.1"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextlib.contextmanager
def temporary_core():
    with tempfile.TemporaryDirectory(prefix="vip-perf-") as directory:
        exe = Path(directory) / "sing-box.exe"
        shutil.copyfile(ROOT / "core" / exe.name, exe)
        with exe.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        check(digest == EXPECTED_SHA256, "Контрольная сумма ядра не совпадает")
        yield exe


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def receiver():
    sock = socket.socket()
    sock.bind((HOST, 0))
    sock.settimeout(3)
    sock.listen()
    return sock


def local_route(port):
    return {
        "rules": [
            {"ip_cidr": [HOST + "/32"], "port": port, "action": "route", "outbound": "sink"},
            {"action": "reject", "no_drop": True},
        ],
    }


@contextlib.contextmanager
def running(exe, config, port, priority=subprocess.NORMAL_PRIORITY_CLASS):
    check(all(inbound.get("listen") == HOST for inbound in config["inbounds"]),
          "Все приёмники должны быть на loopback")
    flags = subprocess.CREATE_NO_WINDOW | priority
    with subprocess.Popen(
        [str(exe), "run", "-c", "stdin"], cwd=exe.parent,
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=flags,
    ) as process:
        try:
            process.stdin.write(json.dumps({"log": {"disabled": True}, **config}).encode())
            process.stdin.close()
            get_priority = ctypes.windll.kernel32.GetPriorityClass
            get_priority.argtypes = [ctypes.c_void_p]
            get_priority.restype = ctypes.c_uint32
            check(get_priority(int(process._handle)) == priority, "Неверный приоритет ядра")
            for _ in range(250):
                check(process.poll() is None, "Временное ядро завершилось")
                with socket.socket() as probe:
                    try:
                        probe.bind((HOST, port))
                    except OSError as error:
                        if error.winerror not in (10013, 10048):
                            raise
                        break
                time.sleep(0.02)
            else:
                raise TimeoutError("Не открылся порт тестового экземпляра")
            yield
            check(process.poll() is None, "Ядро неожиданно завершилось")
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)


def save(name, report, *, with_core=True):
    directory = ROOT / "target" / "audit310"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"windows-{name}.json"
    if with_core:
        report["sing_box_sha256"] = EXPECTED_SHA256
    report["elevated"] = bool(ctypes.windll.shell32.IsUserAnAdmin())
    report["scope"] = "IPv4 loopback, без TUN и WFP"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(path.relative_to(ROOT))
