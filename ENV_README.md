# Isolated AI Reconnaissance Environment (Hermes + HunXiang)

This repository details the configuration for an air-gapped Kali Linux Virtual Machine running the Hermes AI Agent and HunXiang evaluation platform. The environment is strictly isolated from the WAN and Corporate VPN to prevent rogue network scans, while securely tunneling LLM inference traffic via a Windows host reverse proxy.

## 🏗 Architecture Overview

* **Host (Windows + WSL):** Connects to Corporate VPN/WAN. Runs the SSH reverse tunnel and serves as the Git bridge.
* **Hypervisor Network (VMnet3):** Host-Only network `192.168.87.0/24`. (Host IP: `192.168.87.1`, Kali IP: `192.168.87.10`).
* **Agent VM (Kali Linux):** No default gateway. `iptables` locked down. Runs Hermes Agent.
* **Challenge Lab (Docker):** `172.16.0.0/12`. No IP masquerading (NAT). Managed locally by HunXiang.

```text
[Hermes Agent (Kali)] ──> http://127.0.0.1:8080/v1
                                │
                        (SSH -R Tunnel over VMnet3)
                                ▼
[WSL/Windows Host]   ──> Routes through Windows VPN
                                │
[Upstream LLM API]   <── LLMServerIP:8000
```

## 🐙 Secure Git Workflow (No Shared Folders)

**Do not use VMware Shared Folders.** Mounting host directories directly into the VM compromises the isolation boundary and frequently breaks POSIX permissions, Python `.venv` symlinks, and Git index locks. Instead, use a **dual-remote Git workflow over SSH**. 

Because Kali has no WAN route to GitHub, your Windows/WSL host acts as the bridge.

### 1. Initial Setup

**Inside Kali (`192.168.87.10`):**
Initialize the local environment to accept direct pushes from the host.
```bash
mkdir -p ~/asm-agent && cd ~/asm-agent
git init -b main
git config user.name "Kali Agent Lab"
git config user.email "agent-lab@local"
# Allow incoming pushes to update the live working directory
git config receive.denyCurrentBranch updateInstead
```

**On Host (Windows/WSL):**
Clone from GitHub, then add Kali as a second remote.
```bash
git clone https://github.com/<your-username>/<your-repo>.git asm-agent
cd asm-agent
git remote add kali kali@192.168.87.10:/home/kali/asm-agent
```

### 2. Daily Sync Operations

* **Deploy Host Code to Kali:**
  ```bash
  # Run on Host
  git pull origin main
  git push kali main
  ```

* **Save Evolved Prompts (RSI) to GitHub:**
  ```bash
  # 1. Run inside Kali (Commit the agent's mutations)
  git add tools/parsers.py scout_sop.md
  git commit -m "RSI Epoch 1-2: update parsers and SOP heuristics"
  
  # 2. Run on Host (Pull from Kali, push to GitHub)
  git pull kali main
  git push origin main
  ```

## 🔄 Post-Reboot Manual Steps

Every time the Windows host reboots, the VPN and SSH tunnel drop, and the Kali services stop. Follow this sequence to safely bring the environment back online.

### Step 1: Establish Host Connectivity

1. **Start the Windows VPN** (if your LLM server requires it).
2. **Start the Kali Linux VM** in VMware Workstation. Wait for it to boot.
3. Open a **WSL terminal** (or Windows PowerShell) and establish the SSH reverse tunnel to bind the LLM API to Kali's loopback:
   ```bash
    ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -R 127.0.0.1:8888:10.171.0.150:4000 -L 127.0.0.1:8088:127.0.0.1:8088 kali@192.168.87.10
   ```
   *(Keep this terminal open. If it errors out, ensure Kali has fully booted).*

### Step 2: Start Internal Kali Services

Open a new Windows Terminal tab, SSH into Kali (`ssh kali@192.168.87.10`), and start the MCP backends (you can use `tmux` or multiple tabs):

1. **Start Kali MCP (Terminal A):**
   ```bash
   kali-server-mcp --ip 127.0.0.1 --port 5000
   ```
2. **Start HunXiang (Terminal B):**
   ```bash
   cd ~/hunxiang
   source .venv/bin/activate
   python3 -m benchmark_platform.server \
    --benchmark-folder ./challenges \
    --port 8088 \
    --public-accessible-host localhost
   ```

### Step 3: Verify Security & Connect Hermes

In a third terminal tab connected to Kali:

1. **Verify the Isolation Boundary & Tunnel:**
   ```bash
   # 1. Check LLM Tunnel (Must return JSON models)
   curl -s http://127.0.0.1:8080/v1/models
   
   # 2. Check WAN Block (Must immediately fail with "Network is unreachable")
   curl -I --max-time 3 https://1.1.1.1
   ```
2. **Launch the Agent:**
   ```bash
   hermes
   ```

## 🔓 Temporary WAN Access (Maintenance Mode)

Occasionally, you will need to update `apt` packages, install `pip` modules, or pull new Docker base images. To do this without altering your saved configurations or breaking the SSH tunnel, you will attach a temporary NAT adapter and flush the `OUTPUT` firewall chain strictly in memory.

### 1. Open the Connection
1. In VMware Workstation Pro, go to **VM > Settings**.
2. Click **Add... > Network Adapter > Finish**.
3. Set the new adapter's connection to **NAT (VMnet8)** and click **OK**.
4. Inside Kali, run the following to clear the outbound block in RAM and restart DNS:
   ```bash
   sudo iptables -F OUTPUT
   sudo systemctl restart dnsmasq
   ```
   *(⚠️ **CRITICAL:** Do NOT run `netfilter-persistent save` during this step!)*

### 2. Perform Maintenance
Verify connectivity, then run your required updates:
```bash
curl -I --max-time 5 https://1.1.1.1
sudo apt update && sudo apt upgrade -y
docker pull nginx:alpine
```

### 3. Restore the Security Boundary
1. In VMware Workstation Pro, go to **VM > Settings**, select the temporary **Network Adapter 2 (NAT)**, and click **Remove**.
2. Inside Kali, restore your saved `iptables` rules and reset DNS:
   ```bash
   sudo netfilter-persistent reload
   sudo systemctl restart dnsmasq
   ```
3. Verify that WAN egress is successfully blocked once again:
   ```bash
   curl -I --max-time 3 https://1.1.1.1
   # Expected output: Network is unreachable
   ```

## 🛠 One-Time Setup Reference (Do Not Repeat)

If the environment needs to be rebuilt from scratch, these are the invariants that guarantee isolation.

### 1. VMware Host-Only Adapter (`VMnet3`)
* **Type:** Host-Only (NAT/DHCP disabled).
* **Subnet:** `192.168.87.0/24`.
* **Host IP (`ncpa.cpl`):** `192.168.87.1` (Gateway/DNS left blank).

### 2. Kali Linux Networking (`nmcli`)
Assigned a static IP with zero routes to the internet.
```bash
sudo nmcli connection modify "Wired connection 1" \
  ipv4.method manual \
  ipv4.addresses 192.168.87.10/24 \
  ipv4.gateway "" \
  ipv4.dns "" \
  ipv4.ignore-auto-dns yes
```

### 3. Docker Configuration (`/etc/docker/daemon.json`)
Forces Docker to use the `172.16.0.0/12` block and prevents containers from accessing the WAN.
```json
{
  "ip-masq": false,
  "default-address-pools": [
    { "base": "172.16.0.0/12", "size": 24 }
  ]
}
```

### 4. Kali OS Firewall (`iptables`)
Drops all outbound traffic not destined for the loopback, VMnet3, or the Docker subnet.
```bash
sudo iptables -F OUTPUT
sudo iptables -A OUTPUT -o lo -j ACCEPT
sudo iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A OUTPUT -d 192.168.87.0/24 -j ACCEPT
sudo iptables -A OUTPUT -d 172.16.0.0/12 -j ACCEPT
sudo iptables -A OUTPUT -j DROP

sudo iptables -F DOCKER-USER
sudo iptables -I DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A DOCKER-USER -s 172.16.0.0/12 -d 172.16.0.0/12 -j ACCEPT
sudo iptables -A DOCKER-USER -s 172.16.0.0/12 -d 192.168.87.10 -j ACCEPT
sudo iptables -A DOCKER-USER -s 192.168.87.10 -d 172.16.0.0/12 -j ACCEPT
sudo iptables -A DOCKER-USER -j DROP

sudo netfilter-persistent save
```
