# Installation & Deployment Guide

This guide provides the exact steps to deploy `ycrypt` to a production Virtual Private Server (VPS). 

## 1. Prerequisites
- **A Linux VPS**: Ubuntu 22.04 or Debian 12 is highly recommended. (An Indian server like LeapSwitch or E2E Networks will provide the lowest latency).
- **A Domain Name**: You can use a free domain from DuckDNS (e.g., `ycrypt.duckdns.org`).
- **Open Ports**: Ensure the following ports are open on your VPS firewall (UFW, AWS Security Groups, Oracle Cloud Ingress rules, etc.):
  - `TCP/UDP 53`: Plain DNS
  - `TCP 443`: DNS-over-HTTPS (DoH) and the Web Dashboard
  - `TCP 853`: DNS-over-TLS (DoT)

## 2. Environment Setup

Connect to your VPS and install the required tooling:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y python3-pip python3-venv certbot curl git build-essential pkg-config libssl-dev

# Install the Rust Compiler
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

Clone the repository to your VPS:
```bash
git clone https://github.com/yourusername/ycrypt.git
cd ycrypt
```

Set up the Python Control Plane environment:
```bash
python3 -m venv ~/.envs/ydns
source ~/.envs/ydns/bin/activate
pip install -r control-plane/requirements.txt
```

## 3. SSL Certificates (Wildcard)

Because `ycrypt` supports SNI Routing (e.g., `w1r06z.ycrypt.duckdns.org`), you **must** obtain a Wildcard certificate.

Run Certbot:
```bash
sudo certbot certonly --manual --preferred-challenges dns -d "*.yourdomain.duckdns.org" -d "yourdomain.duckdns.org"
```
Follow the prompts to add the `TXT` record to your DNS provider. 

Once Certbot succeeds, copy the certificates into the `ycrypt` config directory:
```bash
mkdir -p config
sudo cp /etc/letsencrypt/live/yourdomain.duckdns.org/fullchain.pem config/ycrypt-root-ca.crt
sudo cp /etc/letsencrypt/live/yourdomain.duckdns.org/privkey.pem config/ycrypt-root-ca.key
sudo chown $USER:$USER config/ycrypt-root-ca.*
```

## 4. Hyper-Optimized Compilation

Navigate to the data plane and compile the Rust engine. We use the `--release` flag to trigger LLVM's `lto="fat"` optimizations and embed the `mimalloc` allocator.

```bash
cd data-plane
cargo build --release
cd ..
```
*Note: This may take several minutes as the compiler analyzes the entire dependency tree as a single block.*

## 5. Running the Platform

To start the platform interactively (for testing):
```bash
source ~/.envs/ydns/bin/activate
sudo python3 run.py
```
*(Sudo is required to bind to privileged ports `53`, `443`, and `853`)*

### Running as a Daemon (Systemd)

To keep `ycrypt` running forever in the background, create a Systemd service:

```bash
sudo nano /etc/systemd/system/ycrypt.service
```

Add the following (replace `username` with your VPS username):
```ini
[Unit]
Description=ycrypt High-Performance DNS Platform
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/home/username/ycrypt
ExecStart=/home/username/.envs/ydns/bin/python3 run.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable ycrypt
sudo systemctl start ycrypt
sudo systemctl status ycrypt
```

## 6. Access the Dashboard
Open your browser and navigate to `https://yourdomain.duckdns.org`.
You will be greeted by the `ycrypt` landing page. Create your Admin account and start filtering!
