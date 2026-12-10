
import base64
import concurrent.futures
import json
import socket
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, unquote

ROOT = Path(__file__).parent
OUT = ROOT / "output"
OUT.mkdir(exist_ok=True)

ALLOWED = {
    "vless", "vmess", "trojan", "ss",
    "ssr", "hysteria2", "hy2", "tuic"
}

def fetch(url):
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "FREE-CONNECT/1.0"}
        )
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read(8_000_000).decode("utf-8", "ignore")
        try:
            decoded = base64.b64decode(
                data + "=" * (-len(data) % 4),
                validate=False
            ).decode("utf-8", "ignore")
            if "://" in decoded:
                data = decoded
        except Exception:
            pass
        return data.splitlines()
    except Exception as e:
        print("Source error:", url, str(e))
        return []

def endpoint(line):
    try:
        p = urlsplit(line.strip())
        if p.scheme.lower() not in ALLOWED:
            return None
        if p.scheme.lower() == "vmess":
            raw = line.split("://", 1)[1].split("#")[0]
            raw += "=" * (-len(raw) % 4)
            obj = json.loads(base64.b64decode(raw))
            return obj.get("add"), int(obj.get("port", 0))
        host = p.hostname
        port = p.port
        if p.scheme.lower() == "ss":
            if not port:
                raw = line.split("://", 1)[1].split("@")[0]
                raw += "=" * (-len(raw) % 4)
                decoded = base64.urlsafe_b64decode(raw).decode()
                port = int(decoded.rsplit(":", 1)[1])
        return host, port
    except Exception:
        return None

def test(line):
    ep = endpoint(line)
    if not ep:
        return None
    host, port = ep
    if not host or not port or not (1 <= port <= 65535):
        return None
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=3):
            latency = round((time.monotonic() - start) * 1000)
        return line, latency
    except Exception:
        return None

sources = [
    x.strip() for x in
    (ROOT / "sources.txt").read_text().splitlines()
    if x.strip() and not x.startswith("#")
]

candidates = []
for source in sources:
    candidates.extend(fetch(source))

unique = {}
for line in candidates:
    line = line.strip()
    if "://" in line:
        unique[line] = True

print("Unique candidates:", len(unique))

working = []
with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
    for result in pool.map(test, unique.keys()):
        if result:
            working.append(result)

working.sort(key=lambda x: x[1])

(OUT / "subscription.txt").write_text(
    "\n".join(x[0] for x in working) + "\n"
)

(OUT / "report.txt").write_text(
    "FREE CONNECT\n"
    f"Candidates: {len(unique)}\n"
    f"TCP reachable: {len(working)}\n"
    f"Last update: {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}\n\n"
    + "\n".join(
        f"{latency} ms | {line}"
        for line, latency in working
    )
)

print("Working endpoints:", len(working))
print("FREE CONNECT completed.")
