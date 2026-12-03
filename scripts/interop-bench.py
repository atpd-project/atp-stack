#!/usr/bin/env python3
"""Cross-repo full-Rust E2E interop & throughput suite: honk (+ atpd) <-> shoes.

Topology (isolated Linux netns):
  ns_client (10.202.1.2) <-> ns_proxy (10.202.1.1 / 10.202.2.1) <-> ns_upstream (10.202.2.2 + 203.0.113.10)

Scenarios:
  - snell-v6:       honk Clash subscription (Snell v6 default) -> shoes Snell server
  - vless-reality:  honk VLESS+REALITY+Vision -> shoes TLS reality_targets (dest 203.0.113.10:443)
  - vless-tls:      honk VLESS+TLS -> shoes TLS sni_targets
  - ss-aead:        honk Shadowsocks aes-128-gcm -> shoes Shadowsocks server
  - optional atpd:  atpd check/start/status/stop lifecycle supervising honk-core (mock mode if requested)
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent

CLIENT_IP = "10.202.1.2"
PROXY_LAN_IP = "10.202.1.1"
PROXY_WAN_IP = "10.202.2.1"
UPSTREAM_IP = "10.202.2.2"
TARGET_IP = "203.0.113.10"

SNELL_PORT = 15555
REALITY_PORT = 15443
VLESS_TLS_PORT = 15444
SS_PORT = 15388

PAYLOAD_SMALL = b"atp-stack-honk-shoes-interop-ok\n" * 4


def load_pair_module() -> Any:
    spec = importlib.util.spec_from_file_location("pair", SCRIPT_DIR / "pair.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_cmd(cmd: list[str], *, check: bool = True, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check, timeout=timeout)


def ns_cmd(ns: str, cmd: list[str]) -> list[str]:
    return ["ip", "netns", "exec", ns, *cmd]


def cleanup_namespaces() -> None:
    for ns in ("ns_client", "ns_proxy", "ns_upstream"):
        subprocess.run(["ip", "netns", "del", ns], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def setup_namespaces() -> None:
    cleanup_namespaces()
    for ns in ("ns_client", "ns_proxy", "ns_upstream"):
        run_cmd(["ip", "netns", "add", ns])
        run_cmd(ns_cmd(ns, ["ip", "link", "set", "lo", "up"]))

    run_cmd(["ip", "link", "add", "c_lan0", "type", "veth", "peer", "name", "p_lan0"])
    run_cmd(["ip", "link", "set", "c_lan0", "netns", "ns_client"])
    run_cmd(["ip", "link", "set", "p_lan0", "netns", "ns_proxy"])
    run_cmd(ns_cmd("ns_client", ["ip", "addr", "add", f"{CLIENT_IP}/24", "dev", "c_lan0"]))
    run_cmd(ns_cmd("ns_client", ["ip", "link", "set", "c_lan0", "up"]))
    run_cmd(ns_cmd("ns_client", ["ip", "route", "add", "default", "via", PROXY_LAN_IP]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "addr", "add", f"{PROXY_LAN_IP}/24", "dev", "p_lan0"]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "link", "set", "p_lan0", "up"]))

    run_cmd(["ip", "link", "add", "p_wan0", "type", "veth", "peer", "name", "u_wan0"])
    run_cmd(["ip", "link", "set", "p_wan0", "netns", "ns_proxy"])
    run_cmd(["ip", "link", "set", "u_wan0", "netns", "ns_upstream"])
    run_cmd(ns_cmd("ns_proxy", ["ip", "addr", "add", f"{PROXY_WAN_IP}/24", "dev", "p_wan0"]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "link", "set", "p_wan0", "up"]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "route", "add", "default", "via", UPSTREAM_IP]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.ip_forward=1"]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0"]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.conf.p_lan0.rp_filter=0"]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.conf.p_wan0.rp_filter=0"]))

    run_cmd(ns_cmd("ns_upstream", ["ip", "addr", "add", f"{UPSTREAM_IP}/24", "dev", "u_wan0"]))
    run_cmd(ns_cmd("ns_upstream", ["ip", "addr", "add", f"{TARGET_IP}/32", "dev", "lo"]))
    run_cmd(ns_cmd("ns_upstream", ["ip", "link", "set", "u_wan0", "up"]))
    run_cmd(ns_cmd("ns_upstream", ["ip", "route", "add", "10.202.1.0/24", "via", PROXY_WAN_IP]))
    run_cmd(ns_cmd("ns_upstream", ["sysctl", "-qw", "net.ipv4.ip_forward=1"]))


def generate_tls_cert(workdir: Path) -> tuple[Path, Path]:
    cert = workdir / "bench.crt"
    key = workdir / "bench.key"
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "7", "-subj", "/CN=bench.internal",
        "-addext", f"subjectAltName=IP:{UPSTREAM_IP},IP:{TARGET_IP},DNS:bench.internal",
        "-keyout", str(key), "-out", str(cert),
    ])
    os.chmod(cert, 0o644)
    os.chmod(key, 0o644)
    return cert, key


def start_upstream(
    workdir: Path,
    shoes_bin: str,
    pair_mod: Any,
) -> tuple[list[subprocess.Popen[str]], dict[str, Any]]:
    procs: list[subprocess.Popen[str]] = []
    os.chmod(workdir, 0o755)
    web_root = workdir / "www"
    web_root.mkdir(parents=True, exist_ok=True)
    os.chmod(web_root, 0o755)

    psk = "atp-stack-snell-v6-bench-psk"
    vless_uuid = str(uuid.uuid4())
    ss_password = secrets.token_urlsafe(16)
    ss_method = "aes-128-gcm"
    reality_sid = secrets.token_hex(4)
    priv_key, pub_key = pair_mod.generate_x25519_keypair(shoes_bin)

    (web_root / "healthz").write_text("ok\n")
    (web_root / "small.bin").write_bytes(PAYLOAD_SMALL)
    (web_root / "1m.bin").write_bytes(os.urandom(1024 * 1024))
    (web_root / "snell_sub.yaml").write_text(
        pair_mod.render_clash_subscription(
            server_host=UPSTREAM_IP,
            protocols=["snell-v6"],
            snell_port=SNELL_PORT,
            snell_psk=psk,
        )
    )
    for asset in ("healthz", "small.bin", "1m.bin", "snell_sub.yaml"):
        os.chmod(web_root / asset, 0o644)

    cert, key = generate_tls_cert(workdir)
    nginx_conf = workdir / "nginx.conf"
    nginx_conf.write_text(f"""
worker_processes 4;
worker_rlimit_nofile 65535;
pid {workdir}/nginx.pid;
error_log {workdir}/nginx_err.log warn;
events {{ worker_connections 4096; }}
http {{
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    server {{
        listen {TARGET_IP}:80 reuseport backlog=4096;
        listen {TARGET_IP}:443 ssl reuseport backlog=4096;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.3;
        root {web_root};
        location /healthz {{ return 200 "ok\\n"; }}
    }}
}}
""")
    procs.append(subprocess.Popen(
        ns_cmd("ns_upstream", ["nginx", "-g", "daemon off;", "-c", str(nginx_conf)]),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
    ))
    procs.append(subprocess.Popen(
        ns_cmd("ns_upstream", ["iperf3", "-s", "-B", TARGET_IP, "-p", "5201"]),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
    ))

    # Build shoes multi-listener YAML covering Snell v6, VLESS REALITY Vision, VLESS+TLS, and SS-AEAD.
    base_yaml = pair_mod.render_shoes_yaml(
        listen_ip=UPSTREAM_IP,
        protocols=["snell-v6", "vless-reality", "ss-aead"],
        snell_port=SNELL_PORT,
        snell_psk=psk,
        reality_port=REALITY_PORT,
        reality_sni="bench.internal",
        reality_dest="bench.internal:443",
        reality_priv_key=priv_key,
        reality_sid=reality_sid,
        vless_uuid=vless_uuid,
        ss_port=SS_PORT,
        ss_method=ss_method,
        ss_password=ss_password,
    ).replace(
        "  protocol:\n    type: tls\n    reality_targets:",
        "  dns:\n    servers: bench-dns\n  protocol:\n    type: tls\n    reality_targets:",
        1,
    )
    dns_group_cfg = f"""
- dns_group: bench-dns
  hosts:
    bench.internal:
      - "{TARGET_IP}"
  dns_servers: system
"""
    tls_extra = f"""
- address: "{UPSTREAM_IP}:{VLESS_TLS_PORT}"
  protocol:
    type: tls
    sni_targets:
      "bench.internal":
        cert: "{cert}"
        key: "{key}"
        protocol:
          type: vless
          user_id: "{vless_uuid}"
          udp_enabled: true
  rules:
    - conditions: {{any_destination: true}}
      action: allow
      client_chain: direct
"""
    # Note: inside ns_upstream, target IP is 203.0.113.10 (routable RFC5737); rewrite SSRF block list
    # only keeps loopback/link-local blocked, so 203.0.113.10:80/5201 is allowed cleanly.
    shoes_cfg = workdir / "shoes_upstream.yaml"
    shoes_cfg.write_text(base_yaml + dns_group_cfg + tls_extra)
    run_cmd([shoes_bin, "check", str(shoes_cfg)])

    shoes_log = open(workdir / "shoes_upstream.log", "w")
    shoes_env = os.environ.copy()
    shoes_env.setdefault("RUST_LOG", "info,shoes::reality=debug")
    procs.append(subprocess.Popen(
        ns_cmd("ns_upstream", [shoes_bin, "--no-reload", str(shoes_cfg)]),
        stdout=shoes_log, stderr=subprocess.STDOUT, text=True, env=shoes_env,
    ))

    deadline = time.monotonic() + 10.0
    ports = [
        (TARGET_IP, 80),
        (TARGET_IP, 443),
        (TARGET_IP, 5201),
        (UPSTREAM_IP, SNELL_PORT),
        (UPSTREAM_IP, REALITY_PORT),
        (UPSTREAM_IP, VLESS_TLS_PORT),
        (UPSTREAM_IP, SS_PORT),
    ]
    while time.monotonic() < deadline:
        check_expr = ", ".join(f"socket.create_connection(('{h}', {p}), 0.5).close()" for h, p in ports)
        res = run_cmd(ns_cmd("ns_client", ["python3", "-c", f"import socket; [{check_expr}]"]), check=False)
        if res.returncode == 0:
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("Upstream nginx/iperf3/shoes listeners failed to become ready")

    creds = {
        "psk": psk,
        "vless_uuid": vless_uuid,
        "ss_method": ss_method,
        "ss_password": ss_password,
        "reality_pub_key": pub_key,
        "reality_sid": reality_sid,
    }
    return procs, creds


def write_honk_scenario_dae(path: Path, data_dir: Path, scenario: str, creds: dict[str, Any]) -> None:
    if scenario == "snell-v6":
        node_part = f"""subscription {{
    shoes_snell: 'http://{TARGET_IP}/snell_sub.yaml' {{
        cache: false
        route: direct
    }}
}}
"""
    elif scenario == "vless-reality":
        node_part = (
            "node {\n"
            f"    shoes_node: 'vless://{creds['vless_uuid']}@{UPSTREAM_IP}:{REALITY_PORT}"
            f"?security=reality&sni=bench.internal&pbk={creds['reality_pub_key']}&sid={creds['reality_sid']}"
            "&spx=%2F&flow=xtls-rprx-vision#shoes_node'\n"
            "}\n"
        )
    elif scenario == "vless-tls":
        node_part = (
            "node {\n"
            f"    shoes_node: 'vless://{creds['vless_uuid']}@{UPSTREAM_IP}:{VLESS_TLS_PORT}"
            "?security=tls&sni=bench.internal&allowInsecure=1#shoes_node'\n"
            "}\n"
        )
    elif scenario == "ss-aead":
        cred = base64.b64encode(f"{creds['ss_method']}:{creds['ss_password']}".encode()).decode()
        node_part = f"node {{\n    shoes_node: 'ss://{cred}@{UPSTREAM_IP}:{SS_PORT}#shoes_node'\n}}\n"
    else:
        raise ValueError(scenario)

    path.write_text(f"""global {{
    wan_interface: p_wan0
    lan_interface: p_lan0
    log_level: info
    data_dir: '{data_dir}'
    dial_mode: ip
    tls_implementation: utls
    allow_insecure: true
    auto_config_kernel_parameter: true
    nfqueue_enable: true
    udp_warm_node_count: 0
    preconnect_node_count: 0
    tcp_check_url: 'http://{TARGET_IP}/healthz'
    tcp_check_http_method: HEAD
    check_interval: 300s
}}

{node_part}
group {{
    proxy {{
        policy: fixed(0)
    }}
}}

dns {{
    upstream {{
        bench_dns: 'udp://{TARGET_IP}:53'
    }}
    routing {{
        request {{
            fallback: bench_dns
        }}
        response {{
            fallback: accept
        }}
    }}
}}

routing {{
    dip({UPSTREAM_IP}/32) -> direct(must)
    dip(10.202.1.0/24) -> direct(must)
    dip({TARGET_IP}/32) -> proxy
    fallback: direct
}}

experimental {{
    clash_api {{
        external_controller: '127.0.0.1:19090'
        secret: ''
        default_mode: 'Rule'
    }}
}}
""")


def wait_honk_ready(proc: subprocess.Popen[str], log_path: Path) -> float:
    t0 = time.monotonic()
    deadline = t0 + 20.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"honk-core exited early ({proc.returncode}):\n{log_path.read_text()[-2000:]}")
        api_chk = run_cmd(ns_cmd("ns_proxy", [
            "python3", "-c",
            "import urllib.request; urllib.request.urlopen('http://127.0.0.1:19090/version', timeout=0.5).read()",
        ]), check=False)
        if api_chk.returncode == 0:
            data_chk = run_cmd(ns_cmd("ns_client", [
                "python3", "-c",
                f"import urllib.request, sys; d=urllib.request.urlopen('http://{TARGET_IP}/small.bin', timeout=1.0).read(); sys.exit(0 if d == {PAYLOAD_SMALL!r} else 1)",
            ]), check=False)
            if data_chk.returncode == 0:
                return (time.monotonic() - t0) * 1000.0
        time.sleep(0.2)
    raise RuntimeError(f"honk-core readiness timed out:\n{log_path.read_text()[-2000:]}")


def read_hwm_mib(pid: int) -> float:
    try:
        txt = Path(f"/proc/{pid}/status").read_text()
        m = re.search(r"^VmHWM:\s+(\d+)\s+kB", txt, re.M)
        return round(int(m.group(1)) / 1024.0, 2) if m else 0.0
    except OSError:
        return 0.0


def run_iperf_tcp(duration: int, streams: int) -> dict[str, Any]:
    res = run_cmd(
        ns_cmd("ns_client", ["iperf3", "-c", TARGET_IP, "-p", "5201", "-t", str(duration), "-P", str(streams), "-J"]),
        timeout=duration + 30,
    )
    data = json.loads(res.stdout)
    end = data["end"]
    bps = end["sum_received"]["bits_per_second"]
    return {
        "gbps": round(bps / 1e9, 3),
        "retransmits": end.get("sum_sent", {}).get("retransmits", 0),
    }


def run_wrk(duration: int, concurrency: int) -> dict[str, Any]:
    res = run_cmd(
        ns_cmd("ns_client", ["wrk", "-t", "4", "-c", str(concurrency), "-d", f"{duration}s", "--latency", f"http://{TARGET_IP}/small.bin"]),
        timeout=duration + 30,
    )
    out = res.stdout
    rps_m = re.search(r"Requests/sec:\s+([\d.]+)", out)
    p99_m = re.search(r"99%\s+([\d.]+)(us|ms|s)", out)
    p99_ms = 0.0
    if p99_m:
        val, unit = float(p99_m.group(1)), p99_m.group(2)
        p99_ms = round(val / 1000.0 if unit == "us" else (val * 1000.0 if unit == "s" else val), 2)
    return {
        "rps": round(float(rps_m.group(1)), 1) if rps_m else 0.0,
        "p99_ms": p99_ms,
    }


def run_atpd_lifecycle_smoke(workdir: Path, atpd_bin: str, honk_bin: str) -> dict[str, Any]:
    atp_dir = workdir / "atpd_smoke"
    (atp_dir / "bin").mkdir(parents=True, exist_ok=True)
    (atp_dir / "run").mkdir(parents=True, exist_ok=True)
    shutil.copy2(atpd_bin, atp_dir / "atpd")
    shutil.copy2(honk_bin, atp_dir / "bin" / "honk-core")
    os.chmod(atp_dir / "atpd", 0o755)
    os.chmod(atp_dir / "bin" / "honk-core", 0o755)
    (atp_dir / "config.dae").write_text("""global {
    wan_interface: p_wan0
    lan_interface: p_lan0
    log_level: info
    nfqueue_enable: false
}
node {
    n1: 'socks5://127.0.0.1:1'
}
group {
    proxy {
        policy: fixed(0)
    }
}
routing {
    fallback: direct
}
experimental {
    clash_api {
        external_controller: '127.0.0.1:19095'
        secret: 'atp-smoke'
    }
}
""")
    pin_dir = Path("/sys/fs/bpf/atp_smoke")
    check_res = run_cmd(ns_cmd("ns_proxy", [str(atp_dir / "atpd"), "check"]))
    if check_res.returncode != 0:
        raise RuntimeError(f"atpd check failed: {check_res.stderr}")
    run_cmd(ns_cmd("ns_proxy", [
        "sh", "-c",
        f"set -e; mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
        f"mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
        f"mkdir -p '{pin_dir}'; "
        f"exec '{atp_dir / 'atpd'}' start",
    ]))
    try:
        deadline = time.monotonic() + 15.0
        healthy = False
        status_out = ""
        while time.monotonic() < deadline:
            st = run_cmd(ns_cmd("ns_proxy", [str(atp_dir / "atpd"), "-n", "status"]), check=False)
            status_out = st.stdout + st.stderr
            if "RUNNING / healthy" in status_out and "19095" in status_out:
                healthy = True
                break
            time.sleep(0.3)
        if not healthy:
            raise RuntimeError(f"atpd + honk-core did not become healthy:\n{status_out}")
        return {"passed": True, "status_excerpt": "RUNNING / healthy (Clash API 19095)"}
    finally:
        run_cmd(ns_cmd("ns_proxy", [str(atp_dir / "atpd"), "stop"]), check=False)
        shutil.rmtree(pin_dir, ignore_errors=True)


def render_summary(report: dict[str, Any]) -> str:
    lines = [
        "# `honk <-> shoes` Cross-Repo E2E Interop & Stress Report",
        "",
        "| Protocol | Readiness (ms) | E2E Verified | Peak HWM (MiB) | TCP 1-Stream (Gbps) | TCP 8-Stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) |",
        "|---|---:|:---:|---:|---:|---:|---:|",
    ]
    for r in report["scenarios"]:
        t1 = r.get("tcp_1stream", {}).get("gbps", "-")
        t8 = r.get("tcp_8stream", {}).get("gbps", "-")
        http = r.get("http_keepalive", {})
        http_s = f"{http.get('rps', '-')} / {http.get('p99_ms', '-')}" if http else "-"
        lines.append(
            f"| `{r['protocol']}` | {r['ready_ms']} | PASS | {r['peak_hwm_mib']} | {t1} | {t8} | {http_s} |"
        )
    if report.get("atpd_lifecycle"):
        lines.extend(["", f"- **atpd + honk lifecycle**: {report['atpd_lifecycle']['status_excerpt']}"])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated honk <-> shoes E2E & throughput suite")
    parser.add_argument("--honk-bin", required=True)
    parser.add_argument("--shoes-bin", required=True)
    parser.add_argument("--atpd-bin", default="")
    parser.add_argument("--protocols", default="snell-v6,vless-reality,vless-tls,ss-aead")
    parser.add_argument("--duration", type=int, default=8)
    parser.add_argument("--concurrency", type=int, default=128)
    parser.add_argument("--smoke-only", action="store_true")
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("This benchmark requires root (CAP_NET_ADMIN / CAP_BPF) for netns + eBPF.", file=sys.stderr)
        return 2

    pair_mod = load_pair_module()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="atp-interop-"))
    upstream_procs: list[subprocess.Popen[str]] = []
    results: list[dict[str, Any]] = []

    try:
        setup_namespaces()
        upstream_procs, creds = start_upstream(workdir, args.shoes_bin, pair_mod)

        # Fail-closed forward guard: force proxied client traffic through honk-core -> shoes.
        run_cmd(ns_cmd("ns_proxy", ["sh", "-c", (
            "set -e; "
            "nft delete table inet interop_guard 2>/dev/null || true; "
            "nft add table inet interop_guard; "
            "nft 'add chain inet interop_guard forward { type filter hook forward priority 0 ; policy accept ; }'; "
            f"nft add rule inet interop_guard forward iifname p_lan0 oifname p_wan0 ip daddr {TARGET_IP} counter drop"
        )]))

        atpd_res = None
        if args.atpd_bin:
            atpd_res = run_atpd_lifecycle_smoke(workdir, args.atpd_bin, args.honk_bin)

        for proto in [p.strip() for p in args.protocols.split(",") if p.strip()]:
            cfg_path = workdir / f"honk_{proto}.dae"
            data_dir = workdir / f"data_{proto}"
            pin_dir = Path("/sys/fs/bpf") / f"interop_{proto}"
            data_dir.mkdir(parents=True, exist_ok=True)
            write_honk_scenario_dae(cfg_path, data_dir, proto, creds)

            log_path = args.out_dir / f"honk_{proto}.log"
            with open(log_path, "w") as log_fh:
                proc = subprocess.Popen(
                    ns_cmd("ns_proxy", ["sh", "-c", (
                        "set -e; "
                        "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
                        "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
                        f"rm -rf '{pin_dir}' && mkdir -p '{pin_dir}'; "
                        f"exec '{args.honk_bin}' -c '{cfg_path}' --data-dir '{data_dir}' --bpf-pin-root '{pin_dir}'"
                    )]),
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                try:
                    ready_ms = round(wait_honk_ready(proc, log_path), 1)
                    entry: dict[str, Any] = {"protocol": proto, "ready_ms": ready_ms}
                    if not args.smoke_only:
                        entry["tcp_1stream"] = run_iperf_tcp(args.duration, 1)
                        entry["tcp_8stream"] = run_iperf_tcp(args.duration, 8)
                        entry["http_keepalive"] = run_wrk(args.duration, args.concurrency)
                    entry["peak_hwm_mib"] = read_hwm_mib(proc.pid)
                    results.append(entry)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    shutil.rmtree(pin_dir, ignore_errors=True)

        report = {
            "atpd_lifecycle": atpd_res,
            "scenarios": results,
        }
        summary = render_summary(report)
        (args.out_dir / "interop-report.json").write_text(json.dumps(report, indent=2) + "\n")
        (args.out_dir / "interop-summary.md").write_text(summary)
        print(summary)
        return 0
    finally:
        for fname in ("shoes_upstream.log", "nginx_err.log"):
            src = workdir / fname
            if src.is_file():
                shutil.copy2(src, args.out_dir / fname)
        for p in upstream_procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        cleanup_namespaces()
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
