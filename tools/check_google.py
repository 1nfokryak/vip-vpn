"""Проверка установленного на этом ПК маршрута Gemini. Не меняет настройки Windows."""
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import runpy
import subprocess as sp
import sys
import winreg

SCRIPTS = Path(r"C:\VPN issues\scripts")
PAC = "http://127.0.0.1:31984/vip.pac"


class AutoProxyOptions(c.Structure):
    _fields_ = [
        ("flags", w.DWORD), ("detect", w.DWORD), ("url", w.LPCWSTR),
        ("reserved", c.c_void_p), ("unused", w.DWORD), ("logon", w.BOOL),
    ]


class ProxyInfo(c.Structure):
    _fields_ = [("access", w.DWORD), ("proxy", c.c_void_p), ("bypass", c.c_void_p)]


def read_reg_value(settings, name, default=None):
    try:
        return winreg.QueryValueEx(settings, name)[0]
    except FileNotFoundError:
        return default


def check_pac(port):
    """Проверяем фактический выбор WinHTTP. Запрещены автообнаружение и вход по запросу PAC."""
    key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as settings:
        if read_reg_value(settings, "AutoConfigURL") != PAC:
            raise ValueError("Другой сценарий прокси Windows")
        if read_reg_value(settings, "ProxyEnable", 0):
            raise ValueError("Включён дополнительный системный прокси")
    http = c.WinDLL("winhttp", use_last_error=True)
    free = c.WinDLL("kernel32", use_last_error=True).GlobalFree
    free.argtypes, free.restype = [w.HGLOBAL], w.HGLOBAL
    http.WinHttpOpen.argtypes = [w.LPCWSTR, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD]
    http.WinHttpOpen.restype = w.HANDLE
    http.WinHttpGetProxyForUrl.argtypes = [
        w.HANDLE, w.LPCWSTR, c.POINTER(AutoProxyOptions), c.POINTER(ProxyInfo),
    ]
    http.WinHttpGetProxyForUrl.restype = w.BOOL
    http.WinHttpCloseHandle.argtypes = [w.HANDLE]
    http.WinHttpCloseHandle.restype = w.BOOL
    handle = http.WinHttpOpen("VIP route check", 1, None, None, 0)
    if not handle:
        raise c.WinError(c.get_last_error())
    options = AutoProxyOptions(2, 0, PAC, None, 0, False)
    via = ["gemini.google.com", "geminiweb-pa.googleapis.com",
           "geminiweb-pa.clients6.google.com", "bard.google.com",
           "generativelanguage.googleapis.com", "telegram.org"]
    other = ["localhost", "example.com", "gemini.google.com.example.org", "badgemini.google.com"]
    try:
        for host in via + other:
            info = ProxyInfo()
            try:
                if not http.WinHttpGetProxyForUrl(
                    handle, f"https://{host}/", c.byref(options), c.byref(info)
                ):
                    raise c.WinError(c.get_last_error())
                if host in via:
                    expected = f"127.0.0.1:{port}"
                    if info.access != 3 or not info.proxy or c.wstring_at(info.proxy) != expected:
                        raise ValueError(f"{host} не направлен на порт VIP VPN")
                elif info.access != 1 or info.proxy:
                    raise ValueError(f"Неожиданное правило для {host}")
            finally:
                for ptr in (info.proxy, info.bypass):
                    if ptr:
                        free(ptr)
    finally:
        http.WinHttpCloseHandle(handle)
    print(f"WinHTTP проверил {len(via) + len(other)} адресов. Порт VIP VPN {port}.")


def main():
    if not (SCRIPTS / "vip_local.py").is_file():
        raise ValueError("Личный сценарий VIP VPN не установлен")
    vip = runpy.run_path(str(SCRIPTS / "vip_local.py"))
    port = vip["verified_port"]()
    check_pac(port)
    launcher = runpy.run_path(str(SCRIPTS / "antigravity-vps.py"))
    proxy = f"http://127.0.0.1:{port}"
    for host in launcher["hosts"]:
        if not launcher["probe"](host, proxy):
            raise ValueError(f"Не удалось подтвердить HTTPS для {host}")
        print(f"HTTPS доступен для {host}")
    curl = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe"
    test = sp.run([str(curl), "-q", "-s", "-L", "--max-redirs", "5", "--noproxy", "", "-x", proxy, "-m", "15",
                   "-o", "NUL", "-w", "%{http_code}", "https://gemini.google.com/"],
                  capture_output=True, timeout=18, creationflags=sp.CREATE_NO_WINDOW)
    code = test.stdout.decode("ascii", errors="replace").strip()
    if test.returncode or code not in ("200", "302"):
        raise ValueError(f"Страница Gemini вернула неожиданный ответ HTTP {code or 'none'}")
    print(f"Gemini открылся через локальный прокси. HTTP {code}.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, sp.SubprocessError) as error:
        # Не печатаем команды, случайные ответы серверов или содержимое профиля.
        detail = str(error) if isinstance(error, ValueError) and not isinstance(error, UnicodeError) else (
            type(error).__name__ + " " + str(getattr(error, "winerror", ""))
        )
        print("Проверка не прошла.", detail)
        sys.exit(1)
