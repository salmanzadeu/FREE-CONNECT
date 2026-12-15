import base64
import concurrent.futures
import csv
import json
import random
import re
import socket
import time
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).parent
OUT = ROOT / "output"
OUT.mkdir(exist_ok=True)

MAX_OUTPUT = 30
MAX_TEST = 600
TIMEOUT = 3
FETCH_TIMEOUT = 15
TEST_ROUNDS = 2
WORKERS = 30
SHUFFLE_CANDIDATES = True

ALLOWED = {
    "vless", "vmess", "trojan", "ss",
    "ssr", "hysteria2", "hy2", "tuic"
}

CONFIG_PATTERN = re.compile(
    r'(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic)://[^\s<>"\']+'
)


def decode_base64_smart(text: str) -> str:
    cleaned = re.sub(r"\s+", "", text.strip())
    if not cleaned:
        return ""
    padded = cleaned + "=" * (-len(cleaned) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw_bytes = decoder(padded)
            decoded = raw_bytes.decode("utf-8", errors="ignore")
            if decoded:
                return decoded
        except Exception:
            continue
    return ""


def fetch(url: str) -> list[str]:
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "FREE-CONNECT-V3/1.1",
                "Accept": "*/*",
            },
        )
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
            data = r.read(8_000_000).decode("utf-8", errors="ignore")

        if "://" not in data:
            decoded = decode_base64_smart(data)
            if "://" in decoded:
                data = decoded

        return CONFIG_PATTERN.findall(data)
    except Exception as e:
        print(f"Source error ({url}): {e}")
        return []


def endpoint(line: str) -> tuple[str, int] | None:
    try:
        if "://" not in line:
            return None

        scheme = line.split("://", 1)[0].lower()
        if scheme not in ALLOWED:
            return None

        if scheme == "vmess":
            payload = line.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            decoded_json = decode_base64_smart(payload)
            if not decoded_json:
                return None
            obj = json.loads(decoded_json)
            if not isinstance(obj, dict):
                return None
            host = str(obj.get("add", "")).strip()
            port = int(obj.get("port", 0))
            return (host, port) if host and 1 <= port <= 65535 else None

        try:
            p = urlsplit(line)
            host = p.hostname
            port = p.port
        except ValueError:
            host, port = None, None

        if not host or not port:
            body = line.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            auth_part = body.split("@", 1)[0]
            decoded_part = decode_base64_smart(auth_part)
            if "@" in decoded_part:
                server_part = decoded_part.rsplit("@", 1)[1]
                if ":" in server_part:
                    h, p_str = server_part.rsplit(":", 1)
                    host = h.strip("[]")
                    port = int(p_str.split("/", 1)[0])
            elif ":" in decoded_part and not host:
                h, p_str = decoded_part.rsplit(":", 1)
                host = h.strip("[]")
                port = int(p_str.split("/", 1)[0])

        if host and port and 1 <= port <= 65535:
            return host.strip("[]"), int(port)

    except Exception:
        return None

    return None


def test_once(host: str, port: int) -> int | None:
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return max(1, round((time.monotonic() - start) * 1000))
    except OSError:
        return None


def test_config(line: str) -> dict | None:
    ep = endpoint(line)
    if not ep:
        return None

    host, port = ep
    results = []

    for _ in range(TEST_ROUNDS):
        latency = test_once(host, port)
        if latency is not None:
            results.append(latency)

    if not results:
        return None

    scheme = line.split("://", 1)[0].lower()
    average = round(sum(results) / len(results))
    success = len(results)

    return {
        "line": line,
        "protocol": scheme,
        "host": host,
        "port": port,
        "success": success,
        "average": average,
        "best": min(results),
    }


def load_sources(source_file: Path) -> list[str]:
    if not source_file.exists():
        print(f"Warning: {source_file} not found.")
        return []
    return [
        x.strip()
        for x in source_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        if x.strip() and not x.strip().startswith("#")
    ]


def main() -> None:
    started_at = time.monotonic()
    source_file = ROOT / "sources.txt"
    sources = load_sources(source_file)

    candidates: list[str] = []
    if sources:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(WORKERS, len(sources))
        ) as pool:
            for items in pool.map(fetch, sources):
                candidates.extend(items)

    unique = list(dict.fromkeys(x.strip() for x in candidates if "://" in x))
    print("Unique candidates:", len(unique))

    if SHUFFLE_CANDIDATES:
        random.shuffle(unique)

    tested = unique[:MAX_TEST]

    working: list[dict] = []
    if tested:
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for result in pool.map(test_config, tested):
                if result:
                    working.append(result)

    working.sort(
        key=lambda x: (
            -x["success"],
            x["average"],
            x["best"],
        )
    )

    selected = working[:MAX_OUTPUT]
    elapsed = round(time.monotonic() - started_at, 2)
    proto_counts = Counter(item["protocol"] for item in selected)

    # Hiddify / client subscription
    (OUT / "subscription.txt").write_text(
        "\n".join(x["line"] for x in selected) + ("\n" if selected else ""),
        encoding="utf-8",
    )

    # Full test report
    with open(OUT / "report.txt", "w", encoding="utf-8") as f:
        f.write("FREE CONNECT V3\n")
        f.write("====================\n")
        f.write(f"Sources loaded: {len(sources)}\n")
        f.write(f"Candidates: {len(candidates)}\n")
        f.write(f"Unique found: {len(unique)}\n")
        f.write(f"Unique tested: {len(tested)}\n")
        f.write(f"TCP reachable: {len(working)}\n")
        f.write(f"Selected: {len(selected)}\n")
        f.write(f"Test rounds: {TEST_ROUNDS}\n")
        f.write(f"Elapsed: {elapsed}s\n")
        if proto_counts:
            summary_p = ", ".join(f"{k}: {v}" for k, v in sorted(proto_counts.items()))
            f.write(f"Selected protocols: {summary_p}\n")
        f.write("Note: GitHub runner test, not SIM/Wi-Fi test.\n\n")

        for i, item in enumerate(selected, 1):
            f.write(
                f"{i}. [{item['protocol']}] {item['average']} ms | "
                f"{item['success']}/{TEST_ROUNDS} success | "
                f"{item['line']}\n"
            )

    # CSV results for further analysis
    with open(
        OUT / "ranked_candidates.csv",
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.writer(f)
        writer.writerow([
            "Rank", "Protocol", "Host", "Port",
            "Average ms", "Best ms", "Successful tests", "Configuration"
        ])

        for i, item in enumerate(working, 1):
            writer.writerow([
                i,
                item["protocol"],
                item["host"],
                item["port"],
                item["average"],
                item["best"],
                item["success"],
                item["line"],
            ])

    print("Selected:", len(selected))
    print(f"FREE CONNECT V3 completed in {elapsed}s.")


if __name__ == "__main__":
    main()
