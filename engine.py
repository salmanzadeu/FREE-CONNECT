import base64
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import time
import urllib.error
import urllib.request
import zipfile
from urllib.parse import parse_qs, unquote, urlparse

# ============================================================
# FREE CONNECT V5
# Subscription collector, Xray tester, ranking and exporters
# ============================================================

SOURCES_FILE = "sources.txt"
OUTPUT_DIR = "output"

MAX_TEST = 200
MAX_OUTPUT = 30
TIMEOUT = 4
TEST_ROUNDS = 1
MAX_WORKERS = 8
FETCH_RETRIES = 2

XRAY_URL = (
    "https://github.com/XTLS/Xray-core/"
    "releases/latest/download/Xray-linux-64.zip"
)

TEST_TARGETS = [
    ("Google", "https://www.google.com/generate_204"),
    ("Telegram", "https://telegram.org/"),
]

SUPPORTED_SCHEMES = ("vless", "vmess", "trojan", "ss")

os.makedirs(OUTPUT_DIR, exist_ok=True)


# ------------------------- General helpers ------------------

def log(message):
    print(message, flush=True)


def safe_unlink(path):
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def fetch(url):
    last_error = None

    for attempt in range(FETCH_RETRIES + 1):
        try:
            request = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "FREE-CONNECT-V5",
                    "Accept": "*/*",
                },
            )
            with urllib.request.urlopen(request, timeout=35) as response:
                return response.read().decode("utf-8", errors="replace")
        except Exception as error:
            last_error = error
            if attempt < FETCH_RETRIES:
                time.sleep(1.5 * (attempt + 1))

    raise RuntimeError(str(last_error))


def decode_base64_text(value):
    compact = "".join(value.split())
    if not compact:
        return None

    try:
        padded = compact + "=" * (-len(compact) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        decoded = raw.decode("utf-8", errors="strict")
        if "://" in decoded:
            return decoded
    except Exception:
        return None

    return None


def decode_sources(content):
    content = content.strip()
    if not content:
        return ""

    # Already a plain-text subscription.
    if re.search(
        r"(?im)^\s*(vless|vmess|trojan|ss)://",
        content,
    ):
        return content

    # A common subscription format: one Base64 blob.
    decoded = decode_base64_text(content)
    if decoded:
        return decoded

    # Some feeds put one Base64 URI per line.
    decoded_lines = []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue

        if re.match(r"^(vless|vmess|trojan|ss)://", line, re.I):
            decoded_lines.append(line)
            continue

        candidate = decode_base64_text(line)
        if candidate:
            decoded_lines.extend(candidate.splitlines())

    if decoded_lines:
        return "\n".join(decoded_lines)

    return content


def extract_uris(content):
    results = []
    for line in content.splitlines():
        line = line.strip().strip("\ufeff")
        if not line:
            continue

        # A few feeds wrap links in quotes.
        line = line.strip("\"'")

        if re.match(
            r"^(vless|vmess|trojan|ss)://",
            line,
            re.IGNORECASE,
        ):
            results.append(line)

    return results


# ------------------------- Xray installation ----------------

def download_xray():
    if os.path.isfile("./xray") and os.access("./xray", os.X_OK):
        log("Xray executable already exists.")
        return

    log("Downloading Xray-core...")
    request = urllib.request.Request(
        XRAY_URL,
        headers={"User-Agent": "FREE-CONNECT-V5"},
    )

    with urllib.request.urlopen(request, timeout=180) as response:
        archive_data = response.read()

    archive_path = "xray_release.zip"
    with open(archive_path, "wb") as file:
        file.write(archive_data)

    try:
        with zipfile.ZipFile(archive_path) as archive:
            names = archive.namelist()
            executable = next(
                (name for name in names if name == "xray" or name.endswith("/xray")),
                None,
            )
            if not executable:
                raise RuntimeError("Xray executable not found in release ZIP")

            with archive.open(executable) as source:
                with open("xray", "wb") as target:
                    shutil.copyfileobj(source, target)

        os.chmod("xray", 0o755)
    finally:
        safe_unlink(archive_path)

    log("Xray is ready.")


# ------------------------- Source collection -----------------

def collect_configs():
    if not os.path.isfile(SOURCES_FILE):
        raise FileNotFoundError(f"{SOURCES_FILE} not found")

    with open(SOURCES_FILE, "r", encoding="utf-8-sig") as file:
        sources = [
            line.strip()
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        ]

    found = []
    source_errors = []

    for number, source in enumerate(sources, 1):
        log(f"Reading source {number}/{len(sources)}")
        try:
            content = decode_sources(fetch(source))
            found.extend(extract_uris(content))
        except Exception as error:
            message = f"Source {number}: {str(error)[:220]}"
            source_errors.append(message)
            log("SOURCE ERROR: " + message)

    # Exact duplicate removal while preserving source order.
    unique = list(dict.fromkeys(found))

    return unique, source_errors


# ------------------------- URI parsing -----------------------

def parse_vmess(uri):
    encoded = uri[len("vmess://"):].strip()
    encoded += "=" * (-len(encoded) % 4)

    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except Exception as error:
        raise ValueError(f"Invalid VMess Base64/JSON: {error}")

    address = data.get("add") or data.get("address")
    port = data.get("port")
    user_id = data.get("id")

    if not address or not port or not user_id:
        raise ValueError("VMess is missing address, port or UUID")

    network = str(data.get("net") or "tcp").lower()
    security_value = str(data.get("tls") or "none").lower()
    security = "tls" if security_value in ("tls", "true", "1") else "none"

    try:
        port = int(port)
        alter_id = int(data.get("aid") or 0)
    except (TypeError, ValueError):
        raise ValueError("Invalid VMess port or alterId")

    stream = {
        "network": network,
        "security": security,
    }

    host = data.get("host") or ""
    path = unquote(str(data.get("path") or "/"))

    if network == "ws":
        stream["wsSettings"] = {
            "path": path,
            "headers": {"Host": host} if host else {},
        }
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": str(data.get("path") or ""),
        }
    elif network in ("tcp", "raw"):
        stream["network"] = "tcp"
    else:
        raise ValueError(f"Unsupported VMess network: {network}")

    if security == "tls":
        tls_settings = {
            "serverName": data.get("sni") or host or address,
            "allowInsecure": str(data.get("allowInsecure", "0")).lower()
            in ("1", "true", "yes"),
        }
        alpn = data.get("alpn")
        if alpn:
            tls_settings["alpn"] = (
                alpn if isinstance(alpn, list) else str(alpn).split(",")
            )
        stream["tlsSettings"] = tls_settings

    return {
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [{
                    "id": user_id,
                    "alterId": alter_id,
                    "security": data.get("scy") or "auto",
                }],
            }],
        },
        "streamSettings": stream,
    }


def parse_shadowsocks(uri):
    parsed = urlparse(uri)
    netloc = parsed.netloc

    if parsed.query:
        # SIP002 plugin options are not silently ignored.
        query = parse_qs(parsed.query)
        if query.get("plugin"):
            raise ValueError(
                "Shadowsocks plugin URI is not supported by this Xray profile"
            )

    try:
        if "@" in netloc:
            user_info, server_part = netloc.rsplit("@", 1)
            user_info = unquote(user_info)

            if ":" not in user_info:
                decoded = base64.urlsafe_b64decode(
                    user_info + "=" * (-len(user_info) % 4)
                ).decode("utf-8")
                user_info = decoded
        else:
            decoded = base64.urlsafe_b64decode(
                netloc + "=" * (-len(netloc) % 4)
            ).decode("utf-8")
            if "@" not in decoded:
                raise ValueError("Missing @ separator")
            user_info, server_part = decoded.rsplit("@", 1)

        method, password = user_info.split(":", 1)
        server = urlparse("//" + server_part)
        address = server.hostname
        port = server.port

        if not address or not port or not method or not password:
            raise ValueError("Missing Shadowsocks parameters")

        return {
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": address,
                    "port": port,
                    "method": method,
                    "password": password,
                }],
            },
        }
    except Exception as error:
        raise ValueError(f"Invalid Shadowsocks URI: {error}")


def parse_vless_or_trojan(uri):
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    query = parse_qs(parsed.query)

    address = parsed.hostname
    port = parsed.port
    if not address or not port:
        raise ValueError("Missing address or port")

    network = (query.get("type") or ["tcp"])[0].lower()
    security = (
        query.get("security")
        or (["tls"] if scheme == "trojan" else ["none"])
    )[0].lower()

    if network in ("raw",):
        network = "tcp"

    if network not in ("tcp", "ws", "grpc"):
        raise ValueError(f"Unsupported {scheme.upper()} network: {network}")

    if security not in ("none", "tls", "reality"):
        raise ValueError(f"Unsupported security type: {security}")

    stream = {
        "network": network,
        "security": security,
    }

    if security == "tls":
        tls_settings = {
            "serverName": (query.get("sni") or [address])[0],
            "allowInsecure": (
                (query.get("allowInsecure") or ["0"])[0].lower()
                in ("1", "true", "yes")
            ),
        }
        alpn = query.get("alpn")
        if alpn:
            tls_settings["alpn"] = [
                part for value in alpn for part in value.split(",") if part
            ]
        stream["tlsSettings"] = tls_settings

    elif security == "reality":
        public_key = (query.get("pbk") or [""])[0]
        if not public_key:
            raise ValueError("VLESS REALITY URI is missing pbk")

        stream["realitySettings"] = {
            "serverName": (query.get("sni") or [address])[0],
            "fingerprint": (query.get("fp") or ["chrome"])[0],
            "publicKey": public_key,
            "shortId": (query.get("sid") or [""])[0],
            "spiderX": unquote((query.get("spx") or ["/"])[0]),
        }

    if network == "ws":
        headers = {}
        host = (query.get("host") or [""])[0]
        if host:
            headers["Host"] = host
        stream["wsSettings"] = {
            "path": unquote((query.get("path") or ["/"])[0]),
            "headers": headers,
        }

    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": unquote(
                (query.get("serviceName") or query.get("path") or [""])[0]
            ),
            "multiMode": (
                (query.get("mode") or [""])[0].lower() == "multi"
            ),
        }

    username = unquote(parsed.username or "")
    if not username:
        raise ValueError(f"{scheme.upper()} URI is missing user/password")

    if scheme == "vless":
        user = {
            "id": username,
            "encryption": (query.get("encryption") or ["none"])[0],
        }
        flow = (query.get("flow") or [""])[0]
        if flow:
            user["flow"] = flow

        return {
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [user],
                }],
            },
            "streamSettings": stream,
        }

    return {
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "password": username,
            }],
        },
        "streamSettings": stream,
    }


def uri_to_outbound(uri):
    scheme = urlparse(uri).scheme.lower()

    if scheme == "vmess":
        outbound = parse_vmess(uri)
    elif scheme == "ss":
        outbound = parse_shadowsocks(uri)
    elif scheme in ("vless", "trojan"):
        outbound = parse_vless_or_trojan(uri)
    else:
        raise ValueError(f"Unsupported protocol: {scheme or 'unknown'}")

    outbound["tag"] = "proxy"
    return outbound


# ------------------------- Xray test helpers -----------------

def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_xray_config(outbound, local_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [
            outbound,
            {"protocol": "freedom", "tag": "direct"},
        ],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["socks-in"],
                "outboundTag": "proxy",
            }],
        },
    }


def wait_for_socks(process, port):
    for _ in range(30):
        if process.poll() is not None:
            raise RuntimeError("Xray stopped during startup")

        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.35)

    raise RuntimeError("Local SOCKS proxy did not become ready")


def curl_test(port, url):
    command = [
        "curl",
        "-sS",
        "-L",
        "-o", "/dev/null",
        "-w", "%{http_code}",
        "--connect-timeout", "4",
        "--max-time", str(TIMEOUT),
        "--proxy", f"socks5h://127.0.0.1:{port}",
        url,
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=TIMEOUT + 3,
        )
        code = result.stdout.strip()
        success = (
            code.isdigit()
            and 200 <= int(code) < 400
        )
        detail = (
            f"HTTP {code}" if code else
            (result.stderr.strip()[:180] or "No HTTP response")
        )
        return success, detail
    except subprocess.TimeoutExpired:
        return False, "curl timeout"
    except Exception as error:
        return False, str(error)[:180]


def test_config(uri, index):
    process = None
    config_path = f"/tmp/fcv5_{index}.json"
    log_path = f"/tmp/fcv5_{index}.log"
    port = get_free_port()
    checks = []
    parse_error = ""

    try:
        outbound = uri_to_outbound(uri)
        config = make_xray_config(outbound, port)

        with open(config_path, "w", encoding="utf-8") as file:
            json.dump(config, file, ensure_ascii=False)

        with open(log_path, "w", encoding="utf-8") as xray_log:
            process = subprocess.Popen(
                ["./xray", "run", "-c", config_path],
                stdout=subprocess.DEVNULL,
                stderr=xray_log,
            )

            wait_for_socks(process, port)

            for round_number in range(1, TEST_ROUNDS + 1):
                for target_name, url in TEST_TARGETS:
                    start = time.monotonic()
                    success, detail = curl_test(port, url)
                    elapsed_ms = round((time.monotonic() - start) * 1000)

                    checks.append({
                        "round": round_number,
                        "target": target_name,
                        "success": success,
                        "latency_ms": elapsed_ms,
                        "detail": detail,
                    })

        successful = [item for item in checks if item["success"]]
        total = len(checks)
        success_rate = (len(successful) / total * 100) if total else 0

        if not successful:
            return {
                "working": False,
                "score": 0,
                "success_rate": 0,
                "avg_ms": 0,
                "stability_ms": 0,
                "checks": checks,
                "error": "All target tests failed",
            }

        latencies = [item["latency_ms"] for item in successful]
        avg_ms = statistics.mean(latencies)
        stability_ms = (
            statistics.pstdev(latencies) if len(latencies) > 1 else 0
        )

        speed_score = max(0, 1 - avg_ms / (TIMEOUT * 1000))
        stability_score = max(
            0, 1 - stability_ms / (TIMEOUT * 1000)
        )
        score = (
            (success_rate / 100) * 50
            + speed_score * 30
            + stability_score * 20
        )

        return {
            "working": True,
            "score": round(score, 2),
            "success_rate": round(success_rate, 1),
            "avg_ms": round(avg_ms),
            "stability_ms": round(stability_ms),
            "checks": checks,
            "error": "",
        }

    except Exception as error:
        parse_error = str(error)[:240]
        return {
            "working": False,
            "score": 0,
            "success_rate": 0,
            "avg_ms": 0,
            "stability_ms": 0,
            "checks": checks,
            "error": parse_error,
        }

    finally:
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            except Exception:
                pass

        safe_unlink(config_path)
        safe_unlink(log_path)


# ------------------------- Output generation -----------------

def write_csv(rows):
    path = os.path.join(OUTPUT_DIR, "ranked_candidates.csv")
    fields = [
        "rank",
        "status",
        "protocol",
        "score",
        "success_rate",
        "avg_ms",
        "stability_ms",
        "successful_checks",
        "total_checks",
        "error",
        "uri",
    ]

    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for row in rows:
            checks = row.get("checks", [])
            writer.writerow({
                "rank": row.get("rank", ""),
                "status": "WORKING" if row.get("working") else "FAILED",
                "protocol": row.get("protocol", ""),
                "score": row.get("score", 0),
                "success_rate": row.get("success_rate", 0),
                "avg_ms": row.get("avg_ms", 0),
                "stability_ms": row.get("stability_ms", 0),
                "successful_checks": sum(1 for c in checks if c["success"]),
                "total_checks": len(checks),
                "error": row.get("error", ""),
                "uri": row.get("uri", ""),
            })


def write_subscription(selected):
    uris = [item["uri"] for item in selected]
    text_data = "\n".join(uris)
    if text_data:
        text_data += "\n"

    plain_path = os.path.join(OUTPUT_DIR, "subscription.txt")
    base64_path = os.path.join(OUTPUT_DIR, "subscription_base64.txt")

    with open(plain_path, "w", encoding="utf-8") as file:
        file.write(text_data)

    encoded = base64.b64encode(text_data.encode("utf-8")).decode("ascii")
    with open(base64_path, "w", encoding="ascii") as file:
        file.write(encoded + ("\n" if encoded else ""))


def write_report(configs, rows, selected, source_errors):
    report_path = os.path.join(OUTPUT_DIR, "report.txt")
    working = [row for row in rows if row.get("working")]
    failed = [row for row in rows if not row.get("working")]

    protocol_counts = {}
    for row in rows:
        protocol = row.get("protocol") or "unknown"
        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1

    with open(report_path, "w", encoding="utf-8") as file:
        file.write("FREE CONNECT V5 - FINAL TEST REPORT\n")
        file.write("===================================\n")
        file.write(f"Unique candidates collected: {len(configs)}\n")
        file.write(f"Candidates tested: {len(rows)}\n")
        file.write(f"Working tunnels: {len(working)}\n")
        file.write(f"Failed candidates: {len(failed)}\n")
        file.write(f"Selected tunnels: {len(selected)}\n")
        file.write(f"Test rounds: {TEST_ROUNDS}\n")
        file.write(
            "Targets: " + ", ".join(name for name, _ in TEST_TARGETS) + "\n"
        )

        file.write("\nPROTOCOL COUNTS\n")
        file.write("---------------\n")
        for protocol, count in sorted(protocol_counts.items()):
            file.write(f"{protocol}: {count}\n")

        file.write("\nTOP CONFIGURATIONS\n")
        file.write("------------------\n")

        if not selected:
            file.write("No configuration passed at least one target test.\n")

        for rank, item in enumerate(selected, 1):
            file.write(
                f"\nRank: {rank}\n"
                f"Protocol: {item.get('protocol', 'unknown')}\n"
                f"Score: {item['score']}\n"
                f"Success rate: {item['success_rate']}%\n"
                f"Average latency: {item['avg_ms']} ms\n"
                f"Stability: {item['stability_ms']} ms\n"
                f"Config: {item['uri']}\n"
            )

        file.write("\nSOURCE ERRORS\n")
        file.write("-------------\n")
        if source_errors:
            for error in source_errors:
                file.write(error + "\n")
        else:
            file.write("None\n")

        file.write("\nFAILED CANDIDATES (first 50)\n")
        file.write("----------------------------\n")
        for item in failed[:50]:
            file.write(
                f"{item.get('protocol', 'unknown')} | "
                f"{item.get('error', 'Test failed')} | "
                f"{item.get('uri', '')}\n"
            )


def detect_protocol(uri):
    return urlparse(uri).scheme.lower() or "unknown"


# ------------------------- Main workflow --------------------

def main():
    start_time = time.time()

    log("===================================")
    log("       FREE CONNECT V5")
    log("===================================")

    if shutil.which("curl") is None:
        raise RuntimeError("curl is not installed on this runner")

    download_xray()

    configs, source_errors = collect_configs()
    log(f"Unique candidates collected: {len(configs)}")

    if not configs:
        write_subscription([])
        write_csv([])
        write_report([], [], [], source_errors)
        raise RuntimeError(
            "No supported proxy links were collected. Check sources.txt."
        )

    configs_to_test = configs[:MAX_TEST]
    log(f"Candidates to test: {len(configs_to_test)}")

    rows = []
    log(f"Parallel test workers: {MAX_WORKERS}")

    def run_one(item):
        index, uri = item
        protocol = detect_protocol(uri)
        result = test_config(uri, index)
        return {
            "uri": uri,
            "protocol": protocol,
            **result,
        }

    indexed_configs = list(enumerate(configs_to_test, 1))
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(run_one, item): item[0]
            for item in indexed_configs
        }

        completed = 0
        for future in as_completed(futures):
            completed += 1
            index = futures[future]
            try:
                row = future.result()
            except Exception as error:
                uri = configs_to_test[index - 1]
                row = {
                    "uri": uri,
                    "protocol": detect_protocol(uri),
                    "working": False,
                    "score": 0,
                    "success_rate": 0,
                    "avg_ms": 0,
                    "stability_ms": 0,
                    "checks": [],
                    "error": str(error)[:240],
                }

            rows.append(row)
            protocol = row.get("protocol", "unknown")

            if row["working"]:
                log(
                    f"[{completed}/{len(configs_to_test)}] "
                    f"WORKING [{protocol}] | Score {row['score']} | "
                    f"Success {row['success_rate']}% | "
                    f"Average {row['avg_ms']} ms"
                )
            else:
                log(
                    f"[{completed}/{len(configs_to_test)}] "
                    f"FAILED [{protocol}] | "
                    f"{row.get('error', 'Unknown error')}"
                )

    working = [row for row in rows if row.get("working")]
    working.sort(
        key=lambda item: (
            -item["score"],
            -item["success_rate"],
            item["avg_ms"],
            item["stability_ms"],
        )
    )

    for rank, item in enumerate(working, 1):
        item["rank"] = rank

    selected = working[:MAX_OUTPUT]

    write_subscription(selected)
    write_csv(rows)
    write_report(configs, rows, selected, source_errors)

    elapsed = round(time.time() - start_time)
    log("")
    log("===================================")
    log("       FREE CONNECT V5 DONE")
    log("===================================")
    log(f"Collected: {len(configs)}")
    log(f"Tested: {len(configs_to_test)}")
    log(f"Working: {len(working)}")
    log(f"Selected: {len(selected)}")
    log(f"Elapsed seconds: {elapsed}")
    log("Output files:")
    log(" - output/subscription.txt")
    log(" - output/subscription_base64.txt")
    log(" - output/ranked_candidates.csv")
    log(" - output/report.txt")

    if not selected:
        log("WARNING: No working configurations were selected.")


if __name__ == "__main__":
    main()
