
import base64
import concurrent.futures
import csv
import json
import re
import socket
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).parent
OUT = ROOT / "output"
OUT.mkdir(exist_ok=True)

MAX_OUTPUT = 30
MAX_TEST = 600
TIMEOUT = 3
TEST_ROUNDS = 2
WORKERS = 30

ALLOWED = {
    "vless", "vmess", "trojan", "ss",
    "ssr", "hysteria2", "hy2", "tuic"
}

def fetch(url):
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "FREE-CONNECT-V3"}
        )
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read(8_000_000).decode("utf-8", "ignore")

        if "://" not in data:
            try:
                decoded = base64.b64decode(
                    data + "=" * (-len(data) % 4)
                ).decode("utf-8", "ignore")
                if "://" in decoded:
                    data = decoded
            except Exception:
                pass

        return re.findall(
            r'(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic)://[^\s<>"\']+',
            data
        )
    except Exception as e:
        print("Source error:", str(e))
        return []

def endpoint(line):
    try:
        scheme = line.split("://", 1)[0].lower()

        if scheme not in ALLOWED:
            return None

        if scheme == "vmess":
            raw = line.split("://", 1)[1].split("#")[0]
            raw += "=" * (-len(raw) % 4)
            obj = json.loads(base64.b64decode(raw))
            return obj.get("add"), int(obj.get("port", 0))

        p = urlsplit(line)
        host = p.hostname
        port = p.port

        if scheme == "ss" and not port:
            raw = line.split("://", 1)[1].split("#")[0]
            raw = raw.split("@")[0]
            raw += "=" * (-len(raw) % 4)
            decoded = base64.urlsafe_b64decode(raw).decode()
            port = int(decoded.rsplit(":", 1)[1])

        if host and port:
            return host, port

    except Exception:
        pass

    return None

def test_once(host, port):
    start = time.monotonic()
    try:
        with socket.create_connection(
            (host, port), timeout=TIMEOUT
        ):
            return round((time.monotonic() - start) * 1000)
    except Exception:
        return None

def test_config(line):
    ep = endpoint(line)

    if not ep:
        return None

    host, port = ep

    if not host or not (1 <= port <= 65535):
        return None

    results = []

    for _ in range(TEST_ROUNDS):
        latency = test_once(host, port)
        if latency is not None:
            results.append(latency)

    if not results:
        return None

    average = round(sum(results) / len(results))
    success = len(results)

    return {
        "line": line,
        "success": success,
        "average": average,
        "best": min(results)
    }

# Read sources
source_file = ROOT / "sources.txt"

sources = [
    x.strip()
    for x in source_file.read_text().splitlines()
    if x.strip() and not x.strip().startswith("#")
]

candidates = []

for source in sources:
    candidates.extend(fetch(source))

# Remove duplicates
unique = list(dict.fromkeys(
    x.strip() for x in candidates if "://" in x
))

print("Unique candidates:", len(unique))

# Limit initial testing workload
unique = unique[:MAX_TEST]

# Test endpoints
working = []

with concurrent.futures.ThreadPoolExecutor(
    max_workers=WORKERS
) as pool:
    results = pool.map(test_config, unique)

    for result in results:
        if result:
            working.append(result)

# Rank by success rate, then latency
working.sort(
    key=lambda x: (
        -x["success"],
        x["average"],
        x["best"]
    )
)

selected = working[:MAX_OUTPUT]

# Hiddify subscription
(OUT / "subscription.txt").write_text(
    "\n".join(x["line"] for x in selected) +
    ("\n" if selected else ""),
    encoding="utf-8"
)

# Full test report
with open(OUT / "report.txt", "w", encoding="utf-8") as f:
    f.write("FREE CONNECT V3\n")
    f.write("====================\n")
    f.write(f"Candidates: {len(candidates)}\n")
    f.write(f"Unique tested: {len(unique)}\n")
    f.write(f"TCP reachable: {len(working)}\n")
    f.write(f"Selected: {len(selected)}\n")
    f.write("Test rounds: 2\n")
    f.write("Note: GitHub runner test, not SIM/Wi-Fi test.\n\n")

    for i, item in enumerate(selected, 1):
        f.write(
            f"{i}. {item['average']} ms | "
            f"{item['success']}/{TEST_ROUNDS} success | "
            f"{item['line']}\n"
        )

# CSV results for further analysis
with open(
    OUT / "ranked_candidates.csv",
    "w",
    newline="",
    encoding="utf-8"
) as f:
    writer = csv.writer(f)
    writer.writerow([
        "Rank", "Average ms", "Best ms",
        "Successful tests", "Configuration"
    ])

    for i, item in enumerate(working, 1):
        writer.writerow([
            i,
            item["average"],
            item["best"],
            item["success"],
            item["line"]
        ])

print("Selected:", len(selected))
print("FREE CONNECT V3 completed.")
