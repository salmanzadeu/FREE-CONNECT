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
    address = p.hostname
    port = p.port

    if not address or not port:
        raise ValueError("Missing address or port")

    security = query.get("security", ["none"])[0]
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
        userinfo = unquote(p.netloc.split("@")[0])
        if ":" not in userinfo:
            decoded = base64.b64decode(
                userinfo + "=" * (-len(userinfo) % 4)
            ).decode()
            userinfo = decoded

        method, password = userinfo.split(":", 1)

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

    raise ValueError("Unsupported protocol")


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
    timings = []

    test_url = "https://speed.cloudflare.com/__down?bytes=262144"
    expected_size = 262144

    try:
        outbound = uri_config(uri)
        outbound["tag"] = "proxy"

        config = make_config(outbound)

        filename = f"/tmp/fc4_{index}.json"

        with open(filename, "w") as f:
            json.dump(config, f)

        process = subprocess.Popen(
            ["./xray", "run", "-c", filename],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        # Wait for the local SOCKS port
        ready = False

        for _ in range(20):
            if process.poll() is not None:
                raise Exception("Xray stopped unexpectedly")

            try:
                with socket.create_connection(
                    ("127.0.0.1", SOCKS_PORT),
                    timeout=1
                ):
                    ready = True
                    break
            except OSError:
                time.sleep(0.5)

        if not ready:
            raise Exception("SOCKS proxy not ready")

        # Three real download tests
        for attempt in range(3):
            output_file = f"/tmp/fc4_{index}_{attempt}.bin"

            start = time.time()

            result = subprocess.run(
                [
                    "curl",
                    "-sS",
                    "-L",
                    "-o", output_file,
                    "-w", "%{http_code}",
                    "--connect-timeout", "8",
                    "--max-time", str(TIMEOUT),
                    "--socks5-hostname",
                    f"127.0.0.1:{SOCKS_PORT}",
                    test_url
                ],
                capture_output=True,
                text=True,
                timeout=TIMEOUT + 5
            )

            elapsed = round((time.time() - start) * 1000)

            size = (
                os.path.getsize(output_file)
                if os.path.exists(output_file)
                else 0
            )

            if os.path.exists(output_file):
                os.remove(output_file)

            if (
                result.returncode != 0
                or result.stdout.strip() != "200"
                or size < expected_size
            ):
                print(
                    f"FAILED download test {attempt + 1}: "
                    f"HTTP={result.stdout.strip()}, SIZE={size}"
                )
                return None

            timings.append(elapsed)

        # Average time for three successful downloads
        return round(sum(timings) / len(timings))

    except Exception as e:
        print("Test error:", str(e)[:100])

    finally:
        if process:
            process.terminate()
            try:
                process.wait(timeout=2)
            except Exception:
                process.kill()

    return None



def main():
    download_xray()

    configs = collect_configs()
    print("Candidates:", len(configs))

    configs = configs[:MAX_TEST]
    working = []

    for i, uri in enumerate(configs):
        print(f"Testing {i + 1}/{len(configs)}")
        latency = test_config(uri, i)

        if latency is not None:
            working.append((latency, uri))
            print("WORKING:", latency, "ms")

    working.sort(key=lambda x: x[0])
    selected = working[:MAX_OUTPUT]

    with open(
        f"{OUTPUT_DIR}/subscription.txt", "w", encoding="utf-8"
    ) as f:
        f.write("\n".join(uri for _, uri in selected))

    with open(
        f"{OUTPUT_DIR}/report.txt", "w", encoding="utf-8"
    ) as f:
        f.write("FREE CONNECT V4 - REAL TEST\n")
        f.write("===========================\n")
        f.write(f"Candidates: {len(configs)}\n")
        f.write(f"Working tunnels: {len(working)}\n")
        f.write(f"Selected: {len(selected)}\n\n")
        f.write("Successful proxy requests:\n")

        for latency, uri in selected:
            f.write(f"{latency} ms | {uri[:90]}\n")

    print("V4 completed")


if __name__ == "__main__":
    main()

