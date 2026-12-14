import os
import re
import json
import time
import base64
import zipfile
import urllib.request
import subprocess
import tempfile
import socket
from urllib.parse import urlparse, parse_qs, unquote

REPO_API = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
SOURCES_FILE = "sources.txt"
OUTPUT_DIR = "output"

MAX_TEST = 150
MAX_OUTPUT = 30
TIMEOUT = 6
SOCKS_PORT = 10808

TEST_ROUNDS = 2
TARGET_TIMEOUT = 6

TEST_TARGETS = [
    {
        "name": "Google",
        "url": "https://www.gstatic.com/generate_204",
        "expected_status": "204",
        "min_size": 0
    },
    {
        "name": "Cloudflare",
        "url": "https://cp.cloudflare.com/generate_204",
        "expected_status": "204",
        "min_size": 0
    },
    {
        "name": "Cloudflare Download",
        "url": "https://speed.cloudflare.com/__down?bytes=262144",
        "expected_status": "200",
        "min_size": 235930
    }
]



os.makedirs(OUTPUT_DIR, exist_ok=True)


def fetch(url):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "FREE-CONNECT-V4"}
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", errors="ignore")


def download_xray():
    print("Downloading Xray...")

    url = (
        "https://github.com/XTLS/Xray-core/"
        "releases/latest/download/Xray-linux-64.zip"
    )

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "FREE-CONNECT-V4"}
    )

    with urllib.request.urlopen(req, timeout=120) as r:
        zip_data = r.read()

    with open("xray.zip", "wb") as f:
        f.write(zip_data)

    with zipfile.ZipFile("xray.zip") as z:
        if "xray" not in z.namelist():
            raise Exception("Xray executable not found in ZIP file")

        z.extract("xray", ".")

    os.chmod("xray", 0o755)

    print("Xray ready")


def decode_sources(text):
    text = text.strip()
    if not text:
        return ""

    try:
        padded = text + "=" * (-len(text) % 4)
        decoded = base64.b64decode(padded).decode(
            "utf-8", errors="ignore"
        )
        if "://" in decoded:
            return decoded
    except Exception:
        pass

    return text


def collect_configs():
    with open(SOURCES_FILE, encoding="utf-8") as f:
        sources = [
            x.strip() for x in f
            if x.strip() and not x.startswith("#")
        ]

    found = []

    for source in sources:
        try:
            content = fetch(source)
            content = decode_sources(content)

            for line in content.splitlines():
                line = line.strip()
                if re.match(
                    r"^(vless|vmess|trojan|ss)://",
                    line,
                    re.I
                ):
                    found.append(line)
        except Exception as e:
            print("Source error:", source, str(e)[:100])

    return list(dict.fromkeys(found))


def vmess_config(uri):
    raw = uri[8:]
    raw += "=" * (-len(raw) % 4)
    data = json.loads(base64.b64decode(raw))

    address = data.get("add")
    port = int(data.get("port"))
    user_id = data.get("id")

    stream = {
        "network": data.get("net", "tcp"),
        "security": data.get("tls", "none")
    }

    network = stream["network"]

    if network == "ws":
        stream["wsSettings"] = {
            "path": data.get("path", "/"),
            "headers": {"Host": data.get("host", "")}
        }

    if network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": data.get("path", "")
        }

    if stream["security"] == "tls":
        stream["tlsSettings"] = {
            "serverName": data.get("sni") or data.get("host") or address,
            "allowInsecure": False
        }

    return {
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [{
                    "id": user_id,
                    "alterId": int(data.get("aid", 0)),
                    "security": data.get("scy", "auto")
                }]
            }]
        },
        "streamSettings": stream
    }


def uri_config(uri):
    if uri.startswith("vmess://"):
        return vmess_config(uri)

    p = urlparse(uri)
    scheme = p.scheme.lower()
    query = parse_qs(p.query)
    if scheme == "ss":
        address = None
        port = None
    else:
        address = p.hostname
        port = p.port

        if not address or not port:
            raise ValueError("Missing address or port")

    security = query.get(
    "security",
    ["tls" if scheme == "trojan" else "none"]
)[0]
    
    network = query.get("type", ["tcp"])[0]

    stream = {"network": network, "security": security}

    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": query.get("sni", [address])[0],
            "allowInsecure": False,
            "alpn": query.get("alpn", [])
        }

    if security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": query.get("sni", [address])[0],
            "fingerprint": query.get("fp", ["chrome"])[0],
            "publicKey": query.get("pbk", [""])[0],
            "shortId": query.get("sid", [""])[0],
            "spiderX": query.get("spx", ["/"])[0]
        }

    if network == "ws":
        stream["wsSettings"] = {
            "path": unquote(query.get("path", ["/"])[0]),
            "headers": {
                "Host": query.get("host", [""])[0]
            }
        }

    if network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": query.get("serviceName", [""])[0]
        }

    if scheme == "vless":
        return {
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [{
                        "id": unquote(p.username or ""),
                        "encryption": query.get("encryption", ["none"])[0],
                        "flow": query.get("flow", [""])[0]
                    }]
                }]
            },
            "streamSettings": stream
        }

    if scheme == "trojan":
        return {
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": address,
                    "port": port,
                    "password": unquote(p.username or "")
                }]
            },
            "streamSettings": stream
        }

          if scheme == "ss":
        netloc = p.netloc

        try:
            if "@" in netloc:
                # SIP002 format
                userinfo, server_part = netloc.rsplit("@", 1)

                # Decode Base64 userinfo if needed
                userinfo = unquote(userinfo)

                if ":" not in userinfo:
                    decoded = base64.urlsafe_b64decode(
                        userinfo + "=" * (-len(userinfo) % 4)
                    ).decode("utf-8")

                    userinfo = decoded

            else:
                # Legacy Base64 format
                decoded = base64.urlsafe_b64decode(
                    netloc + "=" * (-len(netloc) % 4)
                ).decode("utf-8")

                if "@" not in decoded:
                    raise ValueError("Invalid Shadowsocks format")

                userinfo, server_part = decoded.rsplit("@", 1)

            method, password = userinfo.split(":", 1)

            server = urlparse("//" + server_part)

            address = server.hostname
            port = server.port

            if not address or not port:
                raise ValueError("Missing server address or port")

            if not method or not password:
                raise ValueError("Missing method or password")

        except Exception as e:
            raise ValueError(
                f"Invalid Shadowsocks URI: {e}"
            )

        return {
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": address,
                    "port": port,
                    "method": method,
                    "password": password
                }]
            }
        }


def make_config(outbound):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": SOCKS_PORT,
            "protocol": "socks",
            "settings": {"udp": False}
        }],
        "outbounds": [
            outbound,
            {"protocol": "freedom", "tag": "direct"}
        ]
    }







def test_config(uri, index):
    process = None
    results = []
    config_file = f"/tmp/fcv5_{index}.json"
    success_count = 0
    check_count = 0

    try:
        # ساخت تنظیمات Xray برای کانفیگ
        outbound = uri_config(uri)
        outbound["tag"] = "proxy"
        config = make_config(outbound)

        with open(config_file, "w", encoding="utf-8") as f:
            json.dump(config, f)

        process = subprocess.Popen(
            ["./xray", "run", "-c", config_file],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        # انتظار برای آماده‌شدن SOCKS
        ready = False
        for _ in range(20):
            if process.poll() is not None:
                raise Exception("Xray stopped unexpectedly")

            try:
                with socket.create_connection(
                    ("127.0.0.1", SOCKS_PORT), timeout=1
                ):
                    ready = True
                    break
            except OSError:
                time.sleep(0.5)

        if not ready:
            raise Exception("SOCKS proxy not ready")

        # آزمایش مقصدها در دو دور
        for round_number in range(1, TEST_ROUNDS + 1):
            round_successes = 0

            for target in TEST_TARGETS:
                check_count += 1
                output_file = (
                    f"/tmp/fcv5_{index}_{round_number}_"
                    f"{check_count}.bin"
                )

                start = time.monotonic()
                status = ""
                size = 0
                error = ""

                try:
                    result = subprocess.run(
                        [
                            "curl", "-sS", "-L",
                            "-o", output_file,
                            "-w", "%{http_code}",
                            "--connect-timeout", str(TARGET_TIMEOUT),
                            "--max-time", str(TARGET_TIMEOUT),
                            "--socks5-hostname",
                            f"127.0.0.1:{SOCKS_PORT}",
                            target["url"]
                        ],
                        capture_output=True,
                        text=True,
                        timeout=TARGET_TIMEOUT + 3
                    )

                    status = result.stdout.strip()

                    if os.path.exists(output_file):
                        size = os.path.getsize(output_file)

                    elapsed = round(
                        (time.monotonic() - start) * 1000
                    )

                    success = (
                        result.returncode == 0
                        and status == target["expected_status"]
                        and size >= target["min_size"]
                    )

                except Exception as e:
                    elapsed = round(
                        (time.monotonic() - start) * 1000
                    )
                    success = False
                    error = str(e)[:120]

                finally:
                    if os.path.exists(output_file):
                        os.remove(output_file)

                if success:
                    success_count += 1
                    round_successes += 1

                results.append({
                    "round": round_number,
                    "target": target["name"],
                    "success": success,
                    "elapsed_ms": elapsed,
                    "http_status": status,
                    "size": size,
                    "error": error
                })

            # اگر در دور اول هیچ مقصدی پاسخ نداد،
            # ادامه آزمایش این کانفیگ را متوقف می‌کنیم.
            if round_number == 1 and round_successes == 0:
                break

        successful_times = [
            item["elapsed_ms"]
            for item in results
            if item["success"]
        ]

        average_ms = (
            round(sum(successful_times) / len(successful_times))
            if successful_times else None
        )

        return {
            "uri": uri,
            "checks": check_count,
            "successes": success_count,
            "success_ratio": (
                success_count / check_count
                if check_count else 0
            ),
            "average_ms": average_ms,
            "results": results
        }

    except Exception as e:
        return {
            "uri": uri,
            "checks": check_count,
            "successes": success_count,
            "success_ratio": 0,
            "average_ms": None,
            "results": results,
            "error": str(e)[:150]
        }

    finally:
        if process:
            process.terminate()
            try:
                process.wait(timeout=3)
            except Exception:
                process.kill()

        if os.path.exists(config_file):
            os.remove(config_file)


def main():
    download_xray()

    configs = collect_configs()
    total_candidates = len(configs)
    print("Candidates found:", total_candidates)

    configs = configs[:MAX_TEST]
    tested = []

    for i, uri in enumerate(configs):
        print(f"Testing {i + 1}/{len(configs)}")

        result = test_config(uri, i)

      
        tested.append(result)

        if result["successes"] > 0:
            print(
                "WORKING:",
                result["successes"],
                "/",
                result["checks"],
                "| Average:",
                result["average_ms"],
                "ms"
            )
        else:
            print("FAILED")



    # فقط کانفیگ‌هایی که حداقل یک آزمایش موفق دارند
    working = [
        item for item in tested
        if item["average_ms"] is not None
    ]

    if working:
        fastest = min(item["average_ms"] for item in working)

        for item in working:
            times = [
                r["elapsed_ms"]
                for r in item["results"]
                if r["success"]
            ]

            avg = item["average_ms"]

            # پایداری بر اساس پراکندگی زمان پاسخ‌ها
            # پایداری بر اساس پراکندگی زمان پاسخ‌ها
            if len(times) >= 2 and avg > 0:
                variance = sum(
                    (t - avg) ** 2 for t in times
                ) / len(times)

                std_dev = variance ** 0.5
                cv = std_dev / avg
                stability = 1 / (1 + cv)

            elif len(times) == 1:
                stability = 0.5

            else:
                stability = 0.0
            success_score = (
                item["success_ratio"] * 50
            )

            speed_score = (
                (fastest / avg) * 30
                if avg > 0 else 0
            )

            stability_score = stability * 20

            item["score"] = round(
                success_score
                + speed_score
                + stability_score,
                2
            )

        working.sort(
            key=lambda item: item["score"],
            reverse=True
        )

    selected = working[:MAX_OUTPUT]

    # خروجی کانفیگ‌های برتر
    with open(
        f"{OUTPUT_DIR}/subscription.txt",
        "w",
        encoding="utf-8"
    ) as f:
        f.write(
            "\n".join(item["uri"] for item in selected)
        )

    # محاسبات گزارش
    all_checks = sum(
        item["checks"] for item in tested
    )

    all_successes = sum(
        item["successes"] for item in tested
    )

    success_percent = (
        all_successes / all_checks * 100
        if all_checks else 0
    )

    averages = sorted(
        item["average_ms"] for item in working
    )

    average_speed = (
        round(sum(averages) / len(averages))
        if averages else 0
    )

    median_speed = 0
    if averages:
        middle = len(averages) // 2
        if len(averages) % 2:
            median_speed = averages[middle]
        else:
            median_speed = round(
                (averages[middle - 1] + averages[middle]) / 2
            )

    # تولید گزارش
    with open(
        f"{OUTPUT_DIR}/report.txt",
        "w",
        encoding="utf-8"
    ) as f:
        f.write("FREE CONNECT V5 - TEST REPORT\n")
        f.write("=============================\n\n")

        f.write(f"Candidates found: {total_candidates}\n")
        f.write(f"Candidates tested: {len(configs)}\n")
        f.write(f"Working configs: {len(working)}\n")
        f.write(f"Selected configs: {len(selected)}\n")
        f.write(f"Total checks: {all_checks}\n")
        f.write(f"Successful checks: {all_successes}\n")
        f.write(
            f"Success rate: {success_percent:.1f}%\n"
        )
        f.write(f"Average speed: {average_speed} ms\n")
        f.write(f"Median speed: {median_speed} ms\n\n")

        f.write("RANKED CONFIGURATIONS\n")
        f.write("---------------------\n")

        for rank, item in enumerate(selected, 1):
            f.write(
                f"{rank}. Score: {item['score']} | "
                f"Average: {item['average_ms']} ms | "
                f"Success: {item['successes']}/"
                f"{item['checks']}\n"
            )

        f.write("\nALL TESTED CONFIGURATIONS\n")
        f.write("------------------------\n")

        for item in tested:
            f.write(
                f"Checks: {item['checks']} | "
                f"Successes: {item['successes']} | "
                f"Average: {item['average_ms']} ms | "
                f"URI: {item['uri'][:100]}\n"
            )

    print("FREE CONNECT V5 completed")
    print("Selected:", len(selected))


if __name__ == "__main__":
    main()
