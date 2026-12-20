# -*- coding: utf-8 -*-
"""sing-box client lifecycle plus per-node measurements."""

import json
import os
import socket
import subprocess
import time

import requests

# Ignore system proxy env vars; all traffic must go through the node under test.
SESSION = requests.Session()
SESSION.trust_env = False

CLIENT_DIR = os.path.join("clients", "sing-box")


def core_executable():
    name = "sing-box.exe" if os.name == "nt" else "sing-box"
    return os.path.join(CLIENT_DIR, name)


class SingBoxClient:
    def __init__(self, local_address, local_port):
        self.local_address = local_address
        self.local_port = local_port
        self.process = None

    def start(self, node):
        config = {
            "log": {"level": "error"},
            "inbounds": [{
                "type": "socks", "tag": "socks-in",
                "listen": self.local_address,
                "listen_port": self.local_port,
            }],
            "outbounds": [node["outbound"], {"type": "direct", "tag": "direct"}],
            "dns": {"servers": [{"type": "local", "tag": "local"}]},
            "route": {"final": "proxy", "default_domain_resolver": "local"},
        }
        with open("config.json", "w", encoding="utf-8") as f:
            json.dump(config, f)
        self.process = subprocess.Popen(
            [core_executable(), "run", "-c", os.path.abspath("config.json")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.process.poll() is not None:
                return False
            try:
                with socket.create_connection((self.local_address, self.local_port), 0.5):
                    return True
            except OSError:
                time.sleep(0.2)
        return False

    def stop(self):
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None


def proxies(local_address, local_port):
    url = "socks5h://{}:{}".format(local_address, local_port)
    return {"http": url, "https": url}


def tcp_ping(server, port, count=4):
    times = []
    for _ in range(count):
        start = time.time()
        try:
            with socket.create_connection((server, int(port)), 3):
                times.append(time.time() - start)
        except OSError:
            pass
    loss = 1 - len(times) / count
    return loss, (sum(times) / len(times) if times else 0)


def google_ping(local_address, local_port, count=4):
    times = []
    for _ in range(count):
        start = time.time()
        try:
            SESSION.get(
                "https://www.gstatic.com/generate_204",
                proxies=proxies(local_address, local_port), timeout=8,
            )
            times.append(time.time() - start)
        except requests.RequestException:
            pass
    loss = 1 - len(times) / count
    return loss, (sum(times) / len(times) if times else 0)


DOWNLOAD_URLS = [
    "https://speed.cloudflare.com/__down?bytes=100000000",
    "http://cachefly.cachefly.net/100mb.test",
    "https://proof.ovh.net/files/100Mb.dat",
    "http://speedtest.tele2.net/100MB.zip",
]


def _download_once(local_address, local_port, url, seconds):
    start = time.time()
    received = 0
    samples = []
    last_mark = start
    last_bytes = 0
    try:
        with SESSION.get(
            url, proxies=proxies(local_address, local_port),
            timeout=seconds + 10, stream=True,
            headers={"User-Agent": "Mozilla/5.0"},
        ) as response:
            if response.status_code != 200:
                return 0, 0, 0
            for chunk in response.iter_content(65536):
                received += len(chunk)
                now = time.time()
                if now - last_mark >= 1:
                    samples.append((received - last_bytes) / (now - last_mark))
                    last_mark, last_bytes = now, received
                if now - start >= seconds:
                    break
    except requests.RequestException:
        pass
    elapsed = max(time.time() - start, 0.001)
    avg = received / elapsed if received else 0
    return avg, (max(samples) if samples else avg), received


def download_speed(local_address, local_port, url, seconds=10):
    """Return (avg bytes/s, max bytes/s, bytes used), trying fallback mirrors."""
    urls = [url] + [u for u in DOWNLOAD_URLS if u != url] if url else DOWNLOAD_URLS
    for candidate in urls:
        result = _download_once(local_address, local_port, candidate, seconds)
        if result[2] > 0:
            return result
    return 0, 0, 0


UNLOCK_CHECKS = {
    "Ntype": ("https://www.netflix.com/title/81215567", (200,)),
    "Dtype": ("https://www.disneyplus.com/", (200,)),
    "Htype": ("https://www.max.com/", (200,)),
    "Ytype": ("https://www.youtube.com/premium", (200,)),
    "Ctype": ("https://chatgpt.com/", (200, 403)),
    "Btype": ("https://www.bilibili.com/", (200,)),
    "Atype": ("https://abema.tv/", (200,)),
    "Ttype": ("https://www.mytvsuper.com/", (200,)),
    "BahamutType": ("https://ani.gamer.com.tw/", (200,)),
}


def unlock_checks(local_address, local_port, enabled):
    result = {}
    for key, (url, ok_codes) in UNLOCK_CHECKS.items():
        if key not in enabled:
            result[key] = "N/A" if key == "Ntype" else False
            continue
        try:
            response = SESSION.get(
                url, proxies=proxies(local_address, local_port),
                timeout=10, allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0"},
            )
            ok = response.status_code in ok_codes
        except requests.RequestException:
            ok = False
        if key == "Ntype":
            result[key] = "Full" if ok else "None"
        else:
            result[key] = ok
    return result


def geo_info(ip):
    if not ip or ip == "N/A":
        return "N/A"
    try:
        data = SESSION.get("http://ip-api.com/json/" + ip, timeout=8).json()
        if data.get("status") == "success":
            return "{}, {}".format(data.get("city", ""), data.get("org", ""))
    except requests.RequestException:
        pass
    return "N/A"


def outbound_ip(local_address, local_port):
    try:
        return SESSION.get(
            "https://api.ipify.org",
            proxies=proxies(local_address, local_port), timeout=10,
        ).text.strip()
    except requests.RequestException:
        return "N/A"


def resolve(server):
    try:
        return socket.gethostbyname(server)
    except OSError:
        return "N/A"


def nat_type(local_address, local_port):
    """UDP NAT type via STUN through the SOCKS5 UDP relay."""
    import struct
    try:
        tcp = socket.create_connection((local_address, local_port), 5)
        tcp.sendall(b"\x05\x01\x00")
        if tcp.recv(2) != b"\x05\x00":
            return "Unknown"
        tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = tcp.recv(10)
        if len(reply) < 10 or reply[1] != 0:
            return "Unknown"
        relay = (socket.inet_ntoa(reply[4:8]), struct.unpack(">H", reply[8:10])[0])
        if relay[0] == "0.0.0.0":
            relay = (local_address, relay[1])
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(5)
        stun_ip = socket.gethostbyname("stun.l.google.com")
        header = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + os.urandom(12)
        packet = b"\x00\x00\x00\x01" + socket.inet_aton(stun_ip) + struct.pack(">H", 19302) + header
        udp.sendto(packet, relay)
        data, _ = udp.recvfrom(2048)
        # XOR-MAPPED-ADDRESS (0x0020) present means UDP works end to end.
        if b"\x00\x20" in data[20:] or b"\x00\x01" in data[20:]:
            return "FullCone"
        return "Unknown"
    except OSError:
        return "Unknown"
