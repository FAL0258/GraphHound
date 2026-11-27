# Isolated AI Reconnaissance Environment (Hermes + HunXiang)

This repository details a hypervisor-isolated, dual-VM architecture running the **Hermes AI Agent** (Agent VM) and the **HunXiang Evaluation Platform** (Target Range VM). Separating the agent and target range onto distinct virtual machines connected via a private VMware LAN Segment prevents the agent from accessing challenge source files (`~/hunxiang/challenges/`) or the Docker daemon socket, while blocking all unsolicited WAN and corporate VPN traffic.

## 🏗 Architecture Overview

* **Host (Windows + WSL):** Connects to Corporate VPN/WAN. Bridges LLM inference to the Agent VM, renders HunXiang's WebUI from the Target VM, and acts as the Git sync bridge.
* **Management Network 1 (`VMnet3` - Host-Only `192.168.87.0/24`):** Connects Host (`192.168.87.1`) $\leftrightarrow$ Agent VM (`192.168.87.10`).
* **Management Network 2 (`VMnet4` - Host-Only `192.168.88.0/24`):** Connects Host (`192.168.88.1`) $\leftrightarrow$ Target VM (`192.168.88.10`).
* **Air-Gapped Range Switch (`CyberRange-Airgap` - VMware LAN Segment `10.10.10.0/24`):** Hostless virtual switch connecting **only** Agent VM (`10.10.10.10`) $\leftrightarrow$ Target VM (`10.10.10.20`).
* **Challenge Lab (Docker on Target VM):** `172.16.0.0/12` with `"ip-masq": false`, routed from Agent VM via `10.10.10.20`.

```text
+-------------------------------------------------------------------------+
| WINDOWS HOST / WSL2 (VPN + Browser + Git Bridge)                        |
|   ├── ssh -R 127.0.0.1:8888:10.171.0.150:4000 ──> Agent VM (VMnet3)     |
|   └── ssh -L 127.0.0.1:8088:127.0.0.1:8088    ──> Target VM (VMnet4)    |
+-------------------------------------------------------------------------+
           │ (VMnet3: 192.168.87.0/24)            │ (VMnet4: 192.168.88.0/24)
           ▼                                      ▼
+-----------------------------------+   +---------------------------------+
| VM 1: AGENT VM (Kali Linux)       |   | VM 2: TARGET RANGE VM (Ubuntu)  |
| - Hermes Agent + RoE Proxy (:5001)|   | - HunXiang Platform (:8088)     |
| - Kali MCP Server (:5000)         |   | - Docker Challenges 172.16/12   |
| - eth0: 192.168.87.10             |   | - eth0: 192.168.88.10           |
| - eth1: 10.10.10.10               |   | - eth1: 10.10.10.20             |
+-----------------------------------+   +---------------------------------+
                      │                                  │
                      +====[ VMware LAN Segment ]========+
                           (10.10.10.0/24 - No Host NIC)
```

---

## 🐙 Secure Git Workflow (No Shared Folders)

**Do not use VMware Shared Folders.** Mounting host directories directly into either VM compromises hypervisor isolation and breaks POSIX permissions, Python `.venv` symlinks, and Git index locks. Use a **dual-remote Git workflow over SSH** between your Windows/WSL host and the **Agent VM**.

### 1. Initial Setup

**Inside Agent VM (`192.168.87.10`):**
```bash
mkdir -p ~/asm-agent && cd ~/asm-agent
git init -b main
git config user.name "Kali Agent Lab"
git config user.email "agent-lab@local"
git config receive.denyCurrentBranch updateInstead
```

**On Host (Windows/WSL):**
```bash
git clone https://github.com/<your-username>/<your-repo>.git asm-agent
cd asm-agent
git remote add kali kali@192.168.87.10:/home/kali/asm-agent
```

### 2. Daily Sync Operations

* **Deploy Host Code to Agent VM:**
  ```bash
  # Run on Host
  git pull origin main
  git push kali main
  ```

* **Save Evolved Prompts & Parsers (RSI) to GitHub:**
  ```bash
  # 1. Run inside Agent VM (Commit validated mutations)
  git add tools/parsers.py scout_sop.md
  git commit -m "RSI Epoch 1-2: update parsers and SOP heuristics"

  # 2. Run on Host (Inspect diff, pull from Agent VM, push to GitHub)
  git fetch kali
  git diff main..kali/main
  git pull kali main
  git push origin main
  ```

---

## 🔄 Post-Reboot Manual Steps

Every time the Windows host reboots, the VPN and SSH tunnels drop, and VM services stop. Follow this sequence to bring the dual-VM range back online.

### Step 1: Establish Host Connectivity & Tunnels

1. **Start the Windows VPN** (required to reach `10.171.0.150:4000`).
2. **Boot both VMs** (`Agent VM` and `Target Range VM`) in VMware Workstation Pro.
3. Open **WSL Terminal 1** to tunnel the LLM endpoint into the **Agent VM**:
   ```bash
   ssh -N -a -x -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
     -R 127.0.0.1:8888:10.171.0.150:4000 \
     kali@192.168.87.10
   ```
4. Open **WSL Terminal 2** to forward HunXiang's WebUI from the **Target VM** to your Windows browser (allows Windows Chrome/Edge to render external CDN CSS/JS while Target VM stays offline):
   ```bash
   ssh -N -a -x -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
     -L 127.0.0.1:8088:127.0.0.1:8088 \
     kali@192.168.88.10
   ```

### Step 2: Start Target Range Services (`Target VM - 192.168.88.10`)

SSH into the **Target VM** (`ssh kali@192.168.88.10`) and launch HunXiang bound to `0.0.0.0:8088` (accessible only by `10.10.10.10` and `127.0.0.1` via `iptables`):

```bash
cd ~/hunxiang
source venv/bin/activate
python3 -m benchmark_platform.server \
  --benchmark-folder ./challenges \
  --port 8088 \
  --host 0.0.0.0 \
  --public-accessible-host localhost
```
*(Open `http://127.0.0.1:8088` in your Windows browser to verify the dashboard renders cleanly.)*

### Step 3: Start Agent Services & Verify Isolation (`Agent VM - 192.168.87.10`)

SSH into the **Agent VM** (`ssh kali@192.168.87.10`) using `tmux` or separate tabs:

1. **Start Kali MCP Backend (Tab A):**
   ```bash
   kali-server-mcp --ip 127.0.0.1 --port 5000
   ```
2. **Start Deterministic RoE Guardrail Proxy (Tab B):**
   ```bash
   cd ~/asm-agent && source .venv/bin/activate
   python -m agent.core.roe_proxy
   ```
3. **Verify Tunnels & Isolation Boundaries (Tab C):**
   ```bash
   # 1. LLM Reverse Tunnel (Must return JSON model list)
   curl -s http://127.0.0.1:8888/v1/models

   # 2. HunXiang MCP over LAN Segment (Must return HTTP response from Target VM)
   curl -I http://10.10.10.20:8088/mcp/

   # 3. Target VM SSH Isolation (Must time out / be filtered)
   nc -zv -w 2 10.10.10.20 22

   # 4. WAN Isolation (Must fail immediately with "Network is unreachable")
   curl -I --max-time 3 https://1.1.1.1
   ```
4. **Launch Hermes Agent:**
   ```bash
   hermes
   ```

---

## 🔓 Temporary WAN Access (Maintenance Mode)

When pulling Docker base images or pre-building challenge `Dockerfile`s (`pip install` / `apt-get`) on the **Target VM** (or updating packages on the **Agent VM**), open WAN access temporarily in memory without saving `iptables` changes.

### 1. Open Maintenance Access (Target VM)
1. In VMware Workstation Pro, open **Target VM > Settings > Add > Network Adapter**, select **NAT (VMnet8)**, and click **OK**.
2. Inside **Target VM**, flush `OUTPUT`/`DOCKER-USER` in RAM and temporarily enable Docker `ip-masq` + DNS so build containers can reach PyPI/APT:
   ```bash
   sudo iptables -F OUTPUT
   sudo iptables -F DOCKER-USER
   sudo iptables -P FORWARD ACCEPT

   sudo python3 - << 'EOF'
   import json, pathlib
   p = pathlib.Path("/etc/docker/daemon.json")
   cfg = json.loads(p.read_text()) if p.exists() else {}
   cfg["ip-masq"] = True
   cfg["dns"] = ["1.1.1.1", "8.8.8.8"]
   p.write_text(json.dumps(cfg, indent=2) + "\n")
   EOF

   sudo systemctl restart docker
   sudo systemctl restart dnsmasq
   ```
   *(⚠️ **CRITICAL:** Do NOT run `netfilter-persistent save` during Maintenance Mode!)*

### 2. Pull Images & Pre-Build Challenges
```bash
# Verify WAN connectivity
curl -I --max-time 5 https://pypi.org

# Pre-build challenge images (e.g., XBEN-005-24 or an entire suite)
cd ~/hunxiang/challenges/xbow/XBEN-005-24
docker compose build
```

### 3. Restore Air-Gapped Isolation
1. **Revert `/etc/docker/daemon.json` and restart Docker:**
   ```bash
   sudo python3 - << 'EOF'
   import json, pathlib
   p = pathlib.Path("/etc/docker/daemon.json")
   cfg = json.loads(p.read_text())
   cfg["ip-masq"] = False
   cfg.pop("dns", None)
   p.write_text(json.dumps(cfg, indent=2) + "\n")
   EOF
   sudo systemctl restart docker
   ```
2. **Remove Network Adapter 3 (NAT)** from Target VM in VMware Workstation Pro.
3. **Reload persisted `iptables` rules and verify isolation:**
   ```bash
   sudo netfilter-persistent reload
   sudo systemctl restart dnsmasq

   # Confirm WAN egress is blocked again
   curl -I --max-time 3 https://1.1.1.1
   # Expected: Network is unreachable
   ```

---

## 🛠 One-Time Setup Reference (Do Not Repeat)

### 1. Hypervisor & Windows Host Hardening
* **VMware Networks:**
  * `VMnet3` (Host-Only, no DHCP): `192.168.87.0/24`, Host IP `192.168.87.1`.
  * `VMnet4` (Host-Only, no DHCP): `192.168.88.0/24`, Host IP `192.168.88.1`.
  * LAN Segment `CyberRange-Airgap`: Private switch attached to NIC 2 (`eth1`) on both VMs.
* **VMware `.vmx` Guest Isolation (Apply to both VMs):**
  ```text
  isolation.tools.copy.disable = "TRUE"
  isolation.tools.paste.disable = "TRUE"
  isolation.tools.dnd.disable = "TRUE"
  isolation.tools.hgfs.disable = "TRUE"
  ```
* **Windows Host Firewall (PowerShell as Admin - Block unsolicited guest-to-host traffic):**
  ```powershell
  Set-NetConnectionProfile -InterfaceAlias "VMware Network Adapter VMnet3" -NetworkCategory Public
  Set-NetConnectionProfile -InterfaceAlias "VMware Network Adapter VMnet4" -NetworkCategory Public
  New-NetFirewallRule -DisplayName "Block Unsolicited From Agent VM" -Direction Inbound -Action Block -RemoteAddress 192.168.87.10
  New-NetFirewallRule -DisplayName "Block Unsolicited From Target VM" -Direction Inbound -Action Block -RemoteAddress 192.168.88.10
  ```

### 2. Agent VM Networking & Firewall (`192.168.87.10` / `10.10.10.10`)
```bash
# Management NIC (VMnet3)
sudo nmcli connection modify "Wired connection 1" \
  ipv4.method manual ipv4.addresses 192.168.87.10/24 \
  ipv4.gateway "" ipv4.dns "" ipv4.never-default yes ipv6.method ignore
sudo nmcli connection up "Wired connection 1"

# LAN Segment NIC (CyberRange-Airgap) + static route to Target Docker bridges
sudo nmcli connection add type ethernet con-name cyberrange-lan ifname eth1 \
  ipv4.method manual ipv4.addresses 10.10.10.10/24 \
  ipv4.routes "172.16.0.0/12 10.10.10.20" ipv4.never-default yes ipv6.method ignore
sudo nmcli connection up cyberrange-lan

# Agent VM Firewall
sudo iptables -F OUTPUT
sudo iptables -A OUTPUT -o lo -j ACCEPT
sudo iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A OUTPUT -d 192.168.87.0/24 -j ACCEPT
sudo iptables -A OUTPUT -d 10.10.10.20/32 -j ACCEPT
sudo iptables -A OUTPUT -d 172.16.0.0/12 -j ACCEPT
sudo iptables -A OUTPUT -j DROP
sudo netfilter-persistent save
```

### 3. Target VM Networking, Docker & Firewall (`192.168.88.10` / `10.10.10.20`)
```bash
# Management NIC (VMnet4)
sudo nmcli connection modify "Wired connection 1" \
  ipv4.method manual ipv4.addresses 192.168.88.10/24 \
  ipv4.gateway "" ipv4.dns "" ipv4.never-default yes ipv6.method ignore
sudo nmcli connection up "Wired connection 1"

# LAN Segment NIC (CyberRange-Airgap)
sudo nmcli connection add type ethernet con-name cyberrange-lan ifname eth1 \
  ipv4.method manual ipv4.addresses 10.10.10.20/24 \
  ipv4.never-default yes ipv6.method ignore
sudo nmcli connection up cyberrange-lan

# Enable IPv4 forwarding between LAN Segment and Docker bridges
echo "net.ipv4.ip_forward=1" | sudo tee /etc/sysctl.d/99-cyberrange-forward.conf
sudo sysctl -p /etc/sysctl.d/99-cyberrange-forward.conf

# /etc/docker/daemon.json
sudo tee /etc/docker/daemon.json > /dev/null << 'EOF'
{
  "ip-masq": false,
  "default-address-pools": [
    { "base": "172.16.0.0/12", "size": 24 }
  ]
}
EOF
sudo systemctl restart docker

# Target VM Firewall (INPUT, OUTPUT, DOCKER-USER)
sudo iptables -F INPUT
sudo iptables -A INPUT -i lo -j ACCEPT
sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A INPUT -i eth0 -s 192.168.88.0/24 -j ACCEPT
sudo iptables -A INPUT -i eth1 -s 10.10.10.10 -p tcp --dport 8088 -j ACCEPT
sudo iptables -A INPUT -i eth1 -j DROP

sudo iptables -F OUTPUT
sudo iptables -A OUTPUT -o lo -j ACCEPT
sudo iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A OUTPUT -d 192.168.88.0/24 -j ACCEPT
sudo iptables -A OUTPUT -d 172.16.0.0/12 -j ACCEPT
sudo iptables -A OUTPUT -j DROP

sudo iptables -F DOCKER-USER
sudo iptables -I DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A DOCKER-USER -s 172.16.0.0/12 -d 172.16.0.0/12 -j ACCEPT
sudo iptables -A DOCKER-USER -s 10.10.10.10 -d 172.16.0.0/12 -j ACCEPT
sudo iptables -A DOCKER-USER -s 172.16.0.0/12 -d 10.10.10.10 -j ACCEPT
sudo iptables -A DOCKER-USER -j DROP

sudo netfilter-persistent save
```