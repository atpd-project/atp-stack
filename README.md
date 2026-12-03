# atp-stack

Unified orchestration, paired configuration, packaging, and cross-repo E2E verification for the pure-Rust transparent proxy stack under **`atpd-project`**:

| Layer | Component | Role | License |
|---|---|---|---|
| Device Control Plane | [`atpd`](https://github.com/atpd-project/atpd) | Android arm64 / KernelSU supervisor, VPN sensing, BBRv3/`fq`, UDS IPC (`CORE_TYPE=honk`) | GPL-3.0 |
| Device Datapath | [`honk`](https://github.com/atpd-project/honk) | eBPF (`sk_assign`) + NFQUEUE 320 transparent proxy client (`Snell v6`, `VLESS+REALITY`, `SS`, `Tailscale`) | GPL-3.0 |
| Cloud Server Core | [`shoes`](https://github.com/atpd-project/shoes) | Multi-protocol Rust proxy server (`Snell v3-v6` auto-detect, `VLESS+REALITY+Vision`, `SS-2022`/`AEAD`) | MIT |

All three source repositories stay independent (preserving license boundaries and mutually exclusive `[patch.crates-io]` trees) while `atp-stack` locks release versions, generates matched client/server configurations, assembles Android & VPS bundles, and runs real `honk <-> shoes` netns interop benchmarks.

## Repository Layout

```text
atp-stack/
├── manifest.json                         # Pinned release tags & checksum asset names
├── scripts/
│   ├── pair.py                           # Single-source client/server config + X25519 REALITY generator
│   ├── assemble.py                       # Release verifier & Android KernelSU ZIP + VPS tarball builder
│   └── interop-bench.py                  # Isolated 3-netns honk <-> shoes E2E & throughput suite
└── .github/workflows/
    ├── assemble-release.yml              # Paired release packaging pipeline
    └── e2e-interop.yml                   # Cross-repo Rust-to-Rust interop & stress gate
```

## Quick Start

### 1. Generate paired server + client configs

```bash
python3 scripts/pair.py \
  --server-host edge.example.com \
  --sub-url https://sub.example.com/snell.yaml \
  --out-dir output/prod
```

Generated artifacts under `output/prod/`:
- `server/shoes.yaml` + `server/shoes.service` (Snell v6 + VLESS REALITY Vision + SS-AEAD with SSRF block rules)
- `client/config.dae` + `client/sub/snell.yaml` + `client/atp.conf` (`CORE_TYPE="honk"`, matching Clash API port/secret)

### 2. Assemble release bundles

```bash
# Download & verify checksums from atpd-project releases declared in manifest.json
python3 scripts/assemble.py --pair-dir output/prod --out-dir dist
```

### 3. Run local `honk <-> shoes` E2E interop & throughput test (Linux root / netns)

```bash
sudo python3 scripts/interop-bench.py \
  --honk-bin /path/to/honk-core \
  --shoes-bin /path/to/shoes \
  --atpd-bin /path/to/atpd \
  --out-dir dist/interop
```
