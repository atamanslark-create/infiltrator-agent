import ctypes
import platform
import socket
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import psutil

from infiltrator.agent.diagnostics import diagnostics as collect_diagnostics


def probe(host, port=443):
    durations = []
    for _ in range(3):
        start = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=2):
                durations.append((time.monotonic() - start) * 1000)
        except OSError:
            pass
    return {
        "host": host,
        "method": "tcp_connect",
        "reachable": bool(durations),
        "latency_ms": round(sum(durations) / len(durations), 1) if durations else None,
        "failed_probes_percent": round((3 - len(durations)) / 3 * 100, 1),
    }


def icmp_probe(host):
    from ctypes import wintypes

    class Options(ctypes.Structure):
        _fields_ = [
            ("ttl", ctypes.c_ubyte),
            ("tos", ctypes.c_ubyte),
            ("flags", ctypes.c_ubyte),
            ("size", ctypes.c_ubyte),
            ("data", ctypes.c_void_p),
        ]

    class Reply(ctypes.Structure):
        _fields_ = [
            ("address", wintypes.DWORD),
            ("status", wintypes.DWORD),
            ("rtt", wintypes.DWORD),
            ("size", wintypes.WORD),
            ("reserved", wintypes.WORD),
            ("data", ctypes.c_void_p),
            ("options", Options),
        ]

    library = ctypes.WinDLL("iphlpapi")
    library.IcmpCreateFile.restype = wintypes.HANDLE
    library.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    library.IcmpSendEcho.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.WORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    library.IcmpSendEcho.restype = wintypes.DWORD
    handle = library.IcmpCreateFile()
    if handle == ctypes.c_void_p(-1).value:
        return {"available": False}
    try:
        address = int.from_bytes(socket.inet_aton(socket.gethostbyname(host)), "little")
        request = ctypes.create_string_buffer(b"infiltrator")
        replies = []
        for _ in range(3):
            buffer = ctypes.create_string_buffer(ctypes.sizeof(Reply) + 128)
            count = library.IcmpSendEcho(handle, address, request, 11, None, buffer, len(buffer), 1000)
            reply = ctypes.cast(buffer, ctypes.POINTER(Reply)).contents
            if count and reply.status == 0:
                replies.append(reply.rtt)
        return {
            "available": True,
            "samples": 3,
            "packet_loss_percent": round((3 - len(replies)) * 100 / 3, 1),
            "latency_ms": round(sum(replies) / len(replies), 1) if replies else None,
            "jitter_ms": (
                round(sum(abs(b - a) for a, b in zip(replies, replies[1:])) / (len(replies) - 1), 1)
                if len(replies) > 1
                else None
            ),
        }
    except OSError:
        return {"available": False}
    finally:
        library.IcmpCloseHandle(handle)


def wifi():
    if platform.system() != "Windows":
        return None
    try:
        result = subprocess.run(
            ["netsh.exe", "wlan", "show", "interfaces"],
            capture_output=True,
            timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        text = result.stdout.decode(f"cp{ctypes.windll.kernel32.GetOEMCP()}", errors="replace")
        signals = []
        for line in text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                if key.strip().lower() in {"signal", "сигнал"}:
                    signals.append(value.strip())
        return {"signal": signals, "available": result.returncode == 0}
    except (OSError, subprocess.TimeoutExpired):
        return {"signal": [], "available": False}


class Telemetry:
    def __init__(self, server):
        self.server = urlparse(server)
        self._diagnostics = {}
        self._diagnostics_time = 0
        self._disk_previous = None
        psutil.cpu_percent()
        psutil.cpu_percent(percpu=True)

    def sample(self):
        memory = psutil.virtual_memory()
        interfaces = psutil.net_if_stats()
        addresses = psutil.net_if_addrs()
        with ThreadPoolExecutor(max_workers=6) as pool:
            server = pool.submit(probe, self.server.hostname, self.server.port or 443)
            internet = pool.submit(probe, "1.1.1.1", 443)
            wireless = pool.submit(wifi)
            server_ping = pool.submit(icmp_probe, self.server.hostname)
            internet_ping = pool.submit(icmp_probe, "1.1.1.1")
            diagnostic_job = pool.submit(collect_diagnostics) if time.time() - self._diagnostics_time >= 300 else None
            network = {
                "server": {**server.result(), "icmp": server_ping.result()},
                "internet": {**internet.result(), "icmp": internet_ping.result()},
                "wifi": wireless.result(),
            }
            if diagnostic_job:
                try:
                    self._diagnostics = diagnostic_job.result()
                    self._diagnostics_time = time.time()
                except Exception:
                    self._diagnostics = {"available": False}
                    self._diagnostics_time = time.time()
        return {
            "cpu_percent": psutil.cpu_percent(),
            "cpu_per_core": psutil.cpu_percent(percpu=True),
            "cpu_logical": psutil.cpu_count(logical=True),
            "cpu_physical": psutil.cpu_count(logical=False),
            "ram_percent": memory.percent,
            "ram_total_mb": round(memory.total / 1048576),
            "ram_used_mb": round(memory.used / 1048576),
            "process_count": len(psutil.pids()),
            "uptime_seconds": int(time.time() - psutil.boot_time()),
            "os": platform.platform(),
            "temperature_cpu": None,
            "connections": self.connection_counts(),
            "interfaces": [
                {
                    "name": name,
                    "up": stats.isup,
                    "speed_mbps": stats.speed,
                    "ipv4": [a.address for a in addresses.get(name, []) if a.family == socket.AF_INET],
                }
                for name, stats in interfaces.items()
            ],
            "network": network,
            "disks": self.disks(),
            "disk_io": self.disk_io(),
            "diagnostics": self._diagnostics,
        }

    def disk_io(self):
        try:
            current = psutil.disk_io_counters()
            now = time.monotonic()
            if not current:
                return {"available": False}
            previous = self._disk_previous
            self._disk_previous = (now, current.read_bytes, current.write_bytes)
            if not previous or now <= previous[0]:
                return {"available": True, "read_mb_s": 0.0, "write_mb_s": 0.0}
            elapsed = now - previous[0]
            return {
                "available": True,
                "read_mb_s": round(max(0, current.read_bytes - previous[1]) / 1048576 / elapsed, 2),
                "write_mb_s": round(max(0, current.write_bytes - previous[2]) / 1048576 / elapsed, 2),
            }
        except (OSError, AttributeError):
            return {"available": False}

    @staticmethod
    def connection_counts():
        counts = Counter()
        try:
            for connection in psutil.net_connections(kind="inet"):
                if connection.status == psutil.CONN_ESTABLISHED:
                    counts["established"] += 1
                elif connection.status == psutil.CONN_TIME_WAIT:
                    counts["time_wait"] += 1
                elif connection.status == psutil.CONN_LISTEN:
                    counts["listening"] += 1
                counts["total"] += 1
        except (psutil.AccessDenied, OSError):
            return {"available": False}
        return {"available": True, **dict(counts)}

    @staticmethod
    def quick_ping(host="1.1.1.1"):
        return icmp_probe(host)

    @staticmethod
    def disks():
        result = []
        for partition in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(partition.mountpoint)
                result.append(
                    {
                        "mount": partition.mountpoint,
                        "used_percent": usage.percent,
                        "free_gb": round(usage.free / 1073741824, 1),
                    }
                )
            except OSError:
                continue
        return result
