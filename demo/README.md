# End-to-End LAN Protocol Demo (Raspberry Pi 5 ↔ Gateway)

This directory contains a live TCP client/server demonstration of our **certificateless batch authentication and key agreement protocol** (NIST P-256 / 128-bit security, OpenSSL 3) running across two physical machines over a local area network (LAN):

- **Gateway (`demo_gateway`)** — runs on the host machine (macOS / Linux) at `192.168.50.1`, hosting the Registration Authority (RA), Key Generation Center (KGC), and Edge Gateway (EG).
- **IIoT Device (`demo_device`)** — runs on the Raspberry Pi 5 (Linux ARM64) at `192.168.50.2`, executing the full protocol lifecycle:
  1. **Setup**: Fetch public system parameters (`P_kgc`, `P_ra`, `P_eg`, `R_eg`, `Y_eg`, `PID_eg`).
  2. **Secure Registration**: Mask real identity `RID`, authenticate with pre-provisioned `k_boot`, receive encrypted partial private key `(R, d)`, verify `d * G == R + mu * P_kgc`, and record the credential digest in the gateway's `L_cred` registry.
  3. **Authentication Request**: Encrypt credential under ephemeral ECDH key `e * Y_eg` and compute certificateless signature `S = a + (x + d) * nu mod q` (supports single device `n = 1` or batch mode `n = 2..128`).
  4. **Verification & Mutual Key Agreement**: Gateway decrypts credentials, checks `L_cred`, runs single or MSM (`EC_POINTs_mul`) batch verification, derives the 256-bit session key `K_sess` and confirmation tag `eta`, and the device verifies `eta` and confirms an identical `K_sess`.

> **Note on clock synchronization**: Both registration and authentication requests enforce a 5-minute timestamp freshness window (`MAX_SKEW_SEC = 300`). Ensure the system clocks on the Gateway and Raspberry Pi are within a few minutes of each other.

---

## 1. Hardware & Network Setup

Connect the Raspberry Pi 5 and the Gateway host either **directly with an Ethernet cable** (modern NICs support Auto-MDIX, no crossover cable needed) or through the **same LAN switch / router**.

Assign static IPv4 addresses on the `192.168.50.0/24` subnet:

| Role | Host | Static IPv4 | Subnet Mask | Default Port |
| --- | --- | --- | --- | --- |
| Gateway (RA + KGC + EG) | macOS / Linux host | `192.168.50.1` | `255.255.255.0` (`/24`) | `9000` (TCP) |
| IIoT Device | Raspberry Pi 5 | `192.168.50.2` | `255.255.255.0` (`/24`) | — |

### 1.1 Configure Static IP on the Gateway (macOS)

1. Open **System Settings → Network**, select your Ethernet (or USB-Ethernet) interface, click **Details… → TCP/IP**.
2. Set **Configure IPv4** to **Manually**:
   - **IP address**: `192.168.50.1`
   - **Subnet mask**: `255.255.255.0`
   - **Router**: leave blank (for direct cable connection)
3. Click **OK** to apply.

*(Alternatively, via terminal for interface `en7` — check your interface name with `ifconfig`)*:
```bash
sudo ifconfig en7 inet 192.168.50.1 netmask 255.255.255.0 up
```

If the macOS Application Firewall is enabled, allow incoming connections for `demo_gateway` when prompted (or allow TCP port `9000`).

### 1.2 Configure Static IP on the Raspberry Pi 5 (Raspberry Pi OS Bookworm / NetworkManager)

Find the wired Ethernet connection name (typically `"Wired connection 1"`):
```bash
nmcli con show
```

Assign `192.168.50.2/24` to `eth0`:
```bash
sudo nmcli con mod "Wired connection 1" ipv4.addresses 192.168.50.2/24 ipv4.method manual
sudo nmcli con up "Wired connection 1"
```

*(For older Raspberry Pi OS releases using `dhcpcd`, add `interface eth0` / `static ip_address=192.168.50.2/24` to `/etc/dhcpcd.conf` and restart `dhcpcd`.)*

### 1.3 Verify LAN Connectivity

From the Raspberry Pi (`192.168.50.2`), ping the Gateway (`192.168.50.1`):
```bash
ping -c 3 192.168.50.1
```

You should see sub-millisecond replies (`0% packet loss`).

---

## 2. Build Instructions

The demo requires only **OpenSSL 3** (`libcrypto`) and a C11 compiler (PBC is not needed).

### 2.1 On the Gateway (macOS)

```bash
brew install openssl@3
cd demo
make demo_gateway
```

*(On a Linux gateway, install `build-essential libssl-dev` via `apt` and run `make demo_gateway`.)*

### 2.2 On the Raspberry Pi 5 (Linux ARM64)

```bash
sudo apt update
sudo apt install -y build-essential libssl-dev
cd demo
make demo_device
```

To build both binaries on either machine, simply run `make`.

---

## 3. Running the Complete Protocol

### Step 1: Start the Gateway Server (on `192.168.50.1`)

```bash
cd demo
./demo_gateway 9000
```

Expected startup output:
```text
============================================================
 IIoT Certificateless Batch Auth - Gateway Server (RA+KGC+EG)
 Listening on 0.0.0.0:9000  (NIST P-256 / OpenSSL 3)
 Waiting for Raspberry Pi device connections...
============================================================
```

### Step 2: Run the Device Client (on Raspberry Pi `192.168.50.2`)

**Single-device full handshake** (default `gateway_ip=192.168.50.1`, `port=9000`, `batch_size=1`):
```bash
cd demo
./demo_device 192.168.50.1 9000 1
```

**Batch authentication demo** (e.g., `n = 16` or `n = 64` devices verified in one MSM batch on the gateway):
```bash
./demo_device 192.168.50.1 9000 16
```

### Step 3: Verify Matching Session Keys

On the **Raspberry Pi (`demo_device`)**, you will see:
```text
[1/4 Setup] Received gateway public parameters.
[2/4 Registration] 1 device(s) registered & partial key verified (crypto=... ms, E2E=... ms).
                   Assigned PID[0] = <32-hex-char PID>
[3/4 Auth Request] Built 1 request(s) (crypto=... ms), sending to gateway...
[4/4 Key Confirm] Confirmed 1/1 session key(s) (crypto=... ms, Auth E2E=... ms).
                  Session key K_sess[0] = <64-hex-char 256-bit key>
============================================================
 RESULT: MUTUAL AUTHENTICATION & KEY AGREEMENT SUCCEEDED
============================================================
```

On the **Gateway (`demo_gateway`)**, you will see the matching log and identical 256-bit `Session key K_sess[0]`:
```text
[Gateway] Device connected from 192.168.50.2
[Gateway] Sent public system parameters (P-256, 128-bit).
[RA+KGC] Registered device (... ms, L_cred entries=1) -> PID=<matching PID>
[Gateway] Auth batch n=1 (single): accepted 1/1 | recover=... ms, verify=... ms, resp=... ms
          Session key K_sess[0] = <identical 64-hex-char 256-bit key>
[Gateway] Device 192.168.50.2 disconnected.
```

---

## 4. Single-Machine Loopback Test (Optional)

To test without a second machine, open two terminals on the same host:
```bash
# Terminal 1
./demo_gateway 9000

# Terminal 2
./demo_device 127.0.0.1 9000 1
./demo_device 127.0.0.1 9000 16
```
