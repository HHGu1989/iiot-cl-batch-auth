# iiot-cl-batch-auth

Verification models, unified C/OpenSSL 3 and PBC 0.5.14 benchmarks, invalid-request generators, raw timing datasets, and plotting scripts for:

> **A Privacy-Preserving Certificateless Batch Authentication Scheme with Secure Registration for Industrial IoT**  
> Huanhuan Gu, Tianyi Sang, Jingfeng Mi, and Qianmu Li

## Repository Structure

```text
iiot-cl-batch-auth/
├── tamarin_scripts/               # Tamarin Prover 1.12.0 symbolic verification models
│   ├── README.md                  # Detailed Tamarin usage and lemma descriptions
│   ├── run_lemmas.sh              # Batch verification script (17 security + 4 executability checks)
│   ├── models/                    # Modular .spthyinc protocol & adversary rules
│   └── lemmas/                    # Modular .spthy trace and diff-equivalence files
└── benchmark/                     # Unified C/OpenSSL 3 & PBC 0.5.14 benchmark suite
    ├── Makefile                   # Builds all three C benchmark binaries (Linux / macOS)
    ├── bench_device_all.c         # Device-side benchmarks across all 6 schemes (Raspberry Pi 5)
    ├── bench_gateway_all.c        # Gateway-side unified benchmarks across all 6 schemes (Apple M4 / Linux)
    ├── bench_r2_experiments.c     # Fair PPT-CLAMA (Opt./Plain), per-phase breakdown, & invalid-request generator
    ├── generate_figures.py        # Reproduces Figures 4 and 5 (pgfplots PDFs) from ./data/
    └── data/                      # Raw CSV timing datasets used in Tables 6–10 and Figures 4–5
        ├── pi5_c_device_raw.csv
        ├── gw_reg_raw.csv
        ├── gw_verif_latency_raw.csv
        ├── gw_response_raw.csv
        ├── gw_invalid_goodput_raw.csv
        ├── r2_fair_verif_raw.csv
        ├── r2_fair_resp_raw.csv
        ├── r2_phases_raw.csv
        └── r2_invalid_patterns_raw.csv
└── demo/                          # End-to-end TCP LAN demo (Raspberry Pi 5 <-> Gateway)
    ├── README.md                  # Hardware/LAN setup (192.168.50.1 <-> 192.168.50.2) & run guide
    ├── Makefile                   # Builds demo_gateway and demo_device (OpenSSL 3 only)
    ├── proto_common.h             # Shared P-256 primitives & TCP framing
    ├── demo_gateway.c             # Gateway server (RA + KGC + EG, single & MSM batch verification)
    └── demo_device.c              # IIoT device client (Registration -> Auth -> Key Agreement)
```

## 1. Symbolic Verification (Tamarin Prover)

Tested with **Tamarin Prover 1.12.0** and **Maude 3.5.1**.

```bash
cd tamarin_scripts
./run_lemmas.sh
```

See `tamarin_scripts/README.md` for individual lemma commands and modeling abstractions.

## 2. Cryptographic Benchmarks (C / OpenSSL 3 / PBC 0.5.14)

### 2.1 Device-Side Benchmark on Raspberry Pi 5 (Linux ARM64)

`bench_device_all.c` measures device-side registration, authentication request generation, and response verification/key confirmation across all six schemes (`Ours`, `BAEC`, `BAME`, `PPT-CLAMA`, `ECroA`, `TPPA`) at 80-, 112-, and 128-bit security levels.

1. **Install OpenSSL 3, GMP, and build tools** (Raspberry Pi OS / Debian):
   ```bash
   sudo apt update
   sudo apt install -y build-essential libssl-dev libgmp-dev flex bison wget
   ```

2. **Build and install PBC 0.5.14** (required for pairing-based baselines `ECroA` and `TPPA`):
   ```bash
   wget https://crypto.stanford.edu/pbc/files/pbc-0.5.14.tar.gz
   tar xzf pbc-0.5.14.tar.gz && cd pbc-0.5.14
   ./configure --prefix=/usr/local
   make -j$(nproc)
   sudo make install
   sudo ldconfig
   ```

3. **Build and run `bench_device_all`**:
   ```bash
   cd benchmark
   make bench_device_all
   ./bench_device_all              # defaults: 50 runs -> ./pi5_c_device_raw.csv
   # Optional: pin to a single CPU core and specify runs/output path
   taskset -c 0 ./bench_device_all 50 data/pi5_c_device_raw.csv
   ```

### 2.2 Gateway-Side Benchmarks on Apple M4 (macOS) / Linux Server

`bench_gateway_all.c` and `bench_r2_experiments.c` measure server-side registration, batch verification latency ($n \in \{1,\dots,128\}$), per-phase gateway microbenchmarks, and end-to-end goodput under uniform, clustered, and oscillating invalid-request streams.

1. **Install dependencies on macOS (Homebrew)**:
   ```bash
   brew install openssl@3 gmp pbc
   ```
   (On Linux, follow steps 1–2 in Section 2.1.)

2. **Build and run**:
   ```bash
   cd benchmark
   make bench_gateway_all bench_r2_experiments

   # Unified 6-scheme gateway benchmarks -> gw_reg_raw.csv, gw_verif_latency_raw.csv,
   # gw_response_raw.csv, gw_invalid_goodput_raw.csv
   ./bench_gateway_all

   # Fair PPT-CLAMA (Opt./Plain), per-phase breakdown (Table 10), and uniform/clustered/oscillating
   # invalid-request benchmarks (Table 8) -> r2_fair_verif_raw.csv, r2_fair_resp_raw.csv,
   # r2_phases_raw.csv, r2_invalid_patterns_raw.csv
   ./bench_r2_experiments
   ```

   To build all three binaries at once, run `make` inside `benchmark/`.

## 3. Reproducing Figures 4 and 5

Requires Python 3 and a LaTeX distribution with `pdflatex` and `pgfplots`:

```bash
cd benchmark
python3 generate_figures.py
```

Generated vector PDFs (`fig4_verification_latency.pdf` and `fig5_invalid_goodput.pdf`) are written to `benchmark/figs/`.

## 4. End-to-End LAN Protocol Demo (Raspberry Pi 5 ↔ Gateway)

To run the complete protocol (Setup → Secure Registration → Single/Batch Authentication → Mutual Key Agreement) over TCP between a Gateway (`192.168.50.1`) and a Raspberry Pi 5 (`192.168.50.2`), see [`demo/README.md`](demo/README.md).

## License

This project is released under the [MIT License](LICENSE).
