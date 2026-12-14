import os
import re
import json
import time
import base64
import zipfile
import urllib.request
import subprocess
import socket
import statistics
from urllib.parse import urlparse, parse_qs, unquote

SOURCES_FILE = "sources.txt"
OUTPUT_DIR = "output"
MAX_TEST = 150
MAX_OUTPUT = 30
TIMEOUT = 6
SOCKS_PORT = 10808

os.makedirs(OUTPUT_DIR, exist_ok=True)


def fetch(url):
    request = urllib.request.Request(
        url, headers={"User-Agent": "FREE-CONNECT-V5"}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8", errors="ignore")


def download_xray():
    print("Downloading Xray...")
    url = (
        "https://github.com/XTLS/Xray-core/"
        "releases/latest/download/Xray-linux-64.zip"
    )
    request = urllib.request.Request(
        url, headers={"User-Agent": "FREE-CONNECT-V5"}
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        archive_data = response.read()

    with open("xray.zip", "wb") as file:
        file.write(archive_data)

    with zipfile.ZipFile("xray.zip") as archive:
        if "xray" not in archive.namelist():
            raise RuntimeError("Xray executable not found in release ZIP")
        archive.extract("xray", ".")

    os.chmod("xray", 0o755)
    print("Xray ready")


def decode_sources(content):
    content = content.strip()
    if not content:
        return ""

    # Subscription sources are commonly Base64-encoded.
    compact = "".join(content.split())
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.b64decode(padded).decode(
            "utf-8", errors="ignore"
        )
        if "://" in decoded:
            return decoded
    except Exception:
        pass

    return content


def collect_configs():
    if not os.path.exists(SOURCES_FILE):
        raise FileNotFoundError(f"{SOURCES_FILE} not found")

    with open(SOURCES_FILE, encoding="utf-8") as file:
        sources = [
            line.strip()
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        ]

    found = []
    for source in sources:
        try:
            content = decode_sources(fetch(source))
            for line in content.splitlines():
                line = line.strip()
                if re.match(
                    r"^(vless|vmess|trojan|ss)://", line, re.IGNORECASE
                ):
                    found.append(line)
        except Exception as error:
            print("Source error:", source, str(error)[:160])

    # Preserve order and remove duplicates.
    return list(dict.fromkeys(found))


def vmess_config(uri):
    encoded = uri[len("vmess://"):]
    encoded += "=" * (-len(encoded) % 4)
    data = json.loads(
        base64.urlsafe_b64decode(encoded).decode("utf-8")
    )

    address = data.get("add")
    port = int(data.get("port"))
    user_id = data.get("id")
    if not address or not user_id:
        raise ValueError("Invalid VMess address or ID")

    network = data.get("net", "tcp")
    security = data.get("tls", "none")
    stream = {"network": network, "security": security}

    if network == "ws":
        stream["wsSettings"] = {
            "path": data.get("path", "/"),
            "headers": {"Host": data.get("host", "")}
        }
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": data.get("path", "")
        }

    if security == "tls":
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


def shadowsocks_config(uri):
    parsed = urlparse(uri)
    netloc = parsed.netloc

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
                    "password": password
                }]
            }
        }
    except Exception as error:
        raise ValueError(f"Invalid Shadowsocks URI: {error}")


def uri_config(uri):
    if uri.startswith("vmess://"):
        return vmess_config(uri)

    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()

    if scheme == "ss":
        return shadowsocks_config(uri)

    if scheme not in ("vless", "trojan"):
        raise ValueError("Unsupported protocol")

    address = parsed.hostname
    port = parsed.port
    if not address or not port:
        raise ValueError("Missing address or port")

    query = parse_qs(parsed.query)
    security = query.get(
        "security", ["tls" if scheme == "trojan" else "none"]
    )[0]
    network = query.get("type", ["tcp"])[0]

    stream = {"network": network, "security": security}

    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": query.get("sni", [address])[0],
            "allowInsecure": False,
            "alpn": query.get("alpn", [])
        }
    elif security == "reality":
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
            "headers": {"Host": query.get("host", [""])[0]}
        }
    elif network == "grpc":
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
                        "id": unquote(parsed.username or ""),
                        "encryption": query.get("encryption", ["none"])[0],
                        "flow": query.get("flow", [""])[0]
                    }]
                }]
            },
            "streamSettings": stream
        }

    return {
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "password": unquote(parsed.username or "")
            }]
        },
        "streamSettings": stream
    }


def make_config(outbound, port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"udp": False}
        }],
        "outbounds": [
            outbound,
            {"protocol": "freedom", "tag": "direct"}
        ]
    }


def wait_for_socks(process, port):
    for _ in range(20):
        if process.poll() is not None:
            raise RuntimeError("Xray stopped during startup")
        try:
            with socket.create_connection(
                ("127.0.0.1", port), timeout=1
            ):
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("SOCKS proxy did not become ready")


def test_config(uri, index):
    process = None
    filename = None
    results = []

    # A separate local port avoids collisions if a previous process exits slowly.
    port = SOCKS_PORT + (index % 1000)

    targets = [
        ("Google", "https://www.google.com/generate_204"),
        ("YouTube", "https://www.youtube.com/generate_204"),
        ("Telegram", "https://telegram.org/")
    ]

    try:
        outbound = uri_config(uri)
        outbound["tag"] = "proxy"
        config = make_config(outbound, port)

        filename = f"/tmp/fcv5_{index}.json"
        with open(filename, "w", encoding="utf-8") as file:
            json.dump(config, file)

        process = subprocess.Popen(
            ["./xray", "run", "-c", filename],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        wait_for_socks(process, port)

        for _ in range(2):
            for name, url in targets:
                start = time.time()
                success = False
                try:
                    result = subprocess.run(
                        [
                            "curl", "-sS", "-L",
                            "-o", "/dev/null",
                            "-w", "%{http_code}",
                            "--connect-timeout", "5",
                            "--max-time", str(TIMEOUT),
                            "--socks5-hostname",
                            f"127.0.0.1:{port}",
                            url
                        ],
                        capture_output=True,
                        text=True,
                        timeout=TIMEOUT + 3
                    )
                    code = result.stdout.strip()
                    if name in ("Google", "YouTube"):
                        success = code == "204"
                    else:
                        success = (
                            code.isdigit()
                            and 200 <= int(code) < 400
                        )
                except Exception:
                    pass

                results.append({
                    "target": name,
                    "success": success,
                    "time": time.time() - start
                })

        successful = [item for item in results if item["success"]]
        if not successful:
            return None

        success_rate = len(successful) / len(results)
        avg_time = statistics.mean(item["time"] for item in successful)
        stability = (
            statistics.pstdev(item["time"] for item in successful)
            if len(successful) > 1 else 0
        )

        speed_score = max(0, 1 - avg_time / TIMEOUT)
        stability_score = max(0, 1 - stability / TIMEOUT)
        score = (
            success_rate * 50
            + speed_score * 30
            + stability_score * 20
        )

        return {
            "score": round(score, 2),
            "success_rate": round(success_rate * 100, 1),
            "avg_ms": round(avg_time * 1000),
            "stability": round(stability * 1000)
        }

    except Exception as error:
        print("Test error:", str(error)[:160])
        return None

    finally:
        if process:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if filename and os.path.exists(filename):
            os.remove(filename)


def write_outputs(configs, working, selected):
    subscription_path = os.path.join(OUTPUT_DIR, "subscription.txt")
    report_path = os.path.join(OUTPUT_DIR, "report.txt")

    with open(subscription_path, "w", encoding="utf-8") as file:
        if selected:
            file.write("\n".join(item["uri"] for item in selected) + "\n")

    with open(report_path, "w", encoding="utf-8") as file:
        file.write("FREE CONNECT V5 - MULTI TARGET TEST\n")
        file.write("===================================\n")
        file.write(f"Total candidates: {len(configs)}\n")
        file.write(f"Working tunnels: {len(working)}\n")
        file.write(f"Selected tunnels: {len(selected)}\n\n")
        file.write("TOP CONFIGURATIONS\n")
        file.write("------------------\n")

        for rank, item in enumerate(selected, 1):
            file.write(
                f"\nRank: {rank}\n"
                f"Score: {item['score']}\n"
                f"Success rate: {item['success_rate']}%\n"
                f"Average latency: {item['avg_ms']} ms\n"
                f"Stability: {item['stability']} ms\n"
                f"Config: {item['uri']}\n"
            )


def main():
    print("FREE CONNECT V5")
    print("================")

    download_xray()
    configs = collect_configs()

    print("Total unique candidates:", len(configs))
    configs = configs[:MAX_TEST]
    print("Candidates to test:", len(configs))

    working = []
    for index, uri in enumerate(configs):
        print(f"\nTesting {index + 1}/{len(configs)}")
        result = test_config(uri, index)

        if result is None:
            print("FAILED")
            continue

        working.append({
            "uri": uri,
            "score": result["score"],
            "success_rate": result["success_rate"],
            "avg_ms": result["avg_ms"],
            "stability": result["stability"]
        })
        print(
            f"WORKING | Score: {result['score']} "
            f"| Success: {result['success_rate']}% "
            f"| Average: {result['avg_ms']} ms"
        )

    working.sort(key=lambda item: (-item["score"], item["avg_ms"]))
    selected = working[:MAX_OUTPUT]
    write_outputs(configs, working, selected)

    print("\n==============================")
    print("FREE CONNECT V5 COMPLETED")
    print("==============================")
    print("Candidates:", len(configs))
    print("Working:", len(working))
    print("Selected:", len(selected))
    print("Output:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
