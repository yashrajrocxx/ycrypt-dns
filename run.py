import os
import subprocess
import sys
import time
import signal
import socket
import urllib.request

DUCKDNS_DOMAIN = "ycrypt"
DUCKDNS_TOKEN = "33b01ac1-51bc-4291-ad5a-e6d70320be09"

def print_step(msg):
    print(f"\n[\033[92m*\033[0m] {msg}")

def print_warning(msg):
    print(f"[\033[93m!\033[0m] {msg}")

def print_info(msg):
    print(f"[\033[96mℹ\033[0m] {msg}")

def ensure_named_pipe():
    pipe_path = os.path.join(os.path.dirname(__file__), "storage", "ycrypt_sync.fifo")
    if not os.path.exists(pipe_path):
        print_step("Creating POSIX named pipe at storage/ycrypt_sync.fifo...")
        try:
            os.mkfifo(pipe_path)
        except OSError as e:
            print_warning(f"Failed to create named pipe: {e}")
    else:
        print_step("POSIX named pipe already exists.")

def build_rust_data_plane():
    rust_dir = os.path.join(os.path.dirname(__file__), "data-plane")
    target_bin = os.path.join(os.path.dirname(__file__), "target", "release", "data-plane")
    
    cargo_bin = os.path.expanduser("~/.cargo/bin/cargo")
    if not os.path.exists(cargo_bin):
        cargo_bin = "cargo"
    
    cargo_found = False
    try:
        subprocess.run([cargo_bin, "--version"], check=True, capture_output=True)
        cargo_found = True
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass

    if cargo_found:
        print_step("Building Rust Data Plane with Cargo (release mode)...")
        try:
            subprocess.run([cargo_bin, "build", "--release"], cwd=rust_dir, check=True)
            print_step("Rust Data Plane built successfully!")
            return True
        except subprocess.CalledProcessError:
            print_warning("Cargo build failed, checking for existing binary...")

    if os.path.exists(target_bin):
        try:
            os.chmod(target_bin, 0o755)
        except Exception:
            pass
        print_step(f"Using pre-compiled Rust Data Plane binary at {target_bin}")
        return True

    print_warning("Rust data-plane binary not found and Cargo is unavailable.")
    return False

def update_duckdns(domain=DUCKDNS_DOMAIN, token=DUCKDNS_TOKEN, ipv6=None):
    """Automatically synchronizes DuckDNS with current Public IPv4 and IPv6."""
    try:
        url = f"https://www.duckdns.org/update?domains={domain}&token={token}"
        if ipv6:
            url += f"&ipv6={ipv6}"
        req = urllib.request.Request(url, headers={'User-Agent': 'ycrypt-updater'})
        with urllib.request.urlopen(req, timeout=6) as response:
            resp = response.read().decode('utf-8').strip()
            if resp == "OK":
                return True, f"DuckDNS synchronized: {domain}.duckdns.org (IPv4 auto-detected" + (f", IPv6: {ipv6})" if ipv6 else ")")
            return False, f"DuckDNS response: {resp}"
    except Exception as e:
        return False, f"Could not sync DuckDNS: {e}"

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def get_public_ips():
    pub_ipv4 = None
    pub_ipv6 = None
    try:
        pub_ipv4 = subprocess.check_output(["curl", "-s", "-4", "--max-time", "3", "https://ifconfig.me"], text=True).strip()
    except Exception:
        pass
    try:
        v6 = subprocess.check_output(["curl", "-s", "-6", "--max-time", "3", "https://ifconfig.me"], text=True).strip()
        if ":" in v6:
            pub_ipv6 = v6
    except Exception:
        pass
    return pub_ipv4, pub_ipv6

def get_cert_domain():
    try:
        cert_path = os.path.join(os.path.dirname(__file__), "config", "ycrypt-root-ca.crt")
        out = subprocess.check_output(["openssl", "x509", "-noout", "-ext", "subjectAltName", "-in", cert_path], text=True)
        if "DNS:" in out:
            parts = out.split("DNS:")
            domain = parts[1].split(",")[0].strip()
            if domain.startswith("*."):
                return domain[2:]
            return domain
    except Exception:
        pass
    return None

def main():
    print("==========================================")
    print("      ycrypt Platform Initialization      ")
    print("==========================================\n")
    
    print_step("Requesting sudo privileges for binding ports 53/443/853...")
    try:
        subprocess.run(["sudo", "-v"], check=True)
    except subprocess.CalledProcessError:
        print_warning("Sudo authentication failed. Exiting.")
        sys.exit(1)
    
    ensure_named_pipe()
    if not build_rust_data_plane():
        sys.exit(1)
        
    print_step("Freeing ports 8000, 53, 443, 853...")
    subprocess.run(["sudo", "fuser", "-k", "8000/tcp"], capture_output=True)
    subprocess.run(["sudo", "fuser", "-k", "53/udp", "53/tcp", "443/tcp", "853/tcp"], capture_output=True)
    time.sleep(1)
        
    print("\n==========================================")
    print("               NETWORK SYNC               ")
    print("==========================================")
    
    local_ip = get_local_ip()
    pub_ipv4, pub_ipv6 = get_public_ips()
    cert_domain = get_cert_domain()
    display_host = cert_domain if cert_domain else f"{DUCKDNS_DOMAIN}.duckdns.org"
    
    # Save tunnel URL for web UI
    tunnel_file = os.path.join(os.path.dirname(__file__), "storage", "tunnel_url.txt")
    try:
        with open(tunnel_file, "w") as f:
            f.write(display_host)
    except Exception:
        pass
    
    print_info(f"Local Server LAN IP:  \033[1m{local_ip}\033[0m")
    if pub_ipv4:
        print_info(f"Public IPv4 (WAN):    \033[1m{pub_ipv4}\033[0m")
    if pub_ipv6:
        print_info(f"Public IPv6 (WAN):    \033[1m{pub_ipv6}\033[0m")
        
    # Sync DuckDNS
    print_step("Updating DuckDNS dynamic DNS records...")
    ok, msg = update_duckdns(DUCKDNS_DOMAIN, DUCKDNS_TOKEN, pub_ipv6)
    if ok:
        print(f"  \033[92m✓\033[0m {msg}")
    else:
        print_warning(msg)
        
    print("\n==========================================")
    print("               STARTING APPS              ")
    print("==========================================")
    
    control_plane_dir = os.path.join(os.path.dirname(__file__), "control-plane")
    rust_bin = os.path.join(os.path.dirname(__file__), "target", "release", "data-plane")
    
    # Try multiple virtualenv locations
    python_candidates = [
        os.path.expanduser("~/.envs/ydns/bin/python"),
        os.path.expanduser("~/.virtualenvs/web/bin/python"),
        os.path.join(os.path.dirname(__file__), "venv", "bin", "python"),
        sys.executable
    ]
    python_exe = sys.executable
    for cand in python_candidates:
        if os.path.exists(cand):
            python_exe = cand
            break

    # 1. Start Control Plane (Python FastAPI)
    print_step(f"Starting Control Plane (FastAPI) on HTTPS port 443 with {python_exe}...")
    fastapi_proc = subprocess.Popen(
        ["sudo", "-E", python_exe, "-m", "uvicorn", "main:app", 
         "--host", "0.0.0.0", "--port", "443", "--workers", "1", 
         "--ssl-keyfile", "../config/ycrypt-root-ca.key", 
         "--ssl-certfile", "../config/ycrypt-root-ca.crt", 
         "--log-level", "warning"],
        cwd=control_plane_dir
    )
    
    time.sleep(1.5) # Give FastAPI a moment to bind its port
    
    print(f"\n\033[96m📱 Android/Router Connection Endpoints (All Wi-Fis & Cellular):\033[0m")
    print(f"  \033[1mAndroid Private DNS (DoT 853):\033[0m <profile-id>.{display_host}  \033[90m(e.g. w1r06z.{display_host})\033[0m")
    print(f"  \033[1mDefault Profile DNS (DoT 853):\033[0m {display_host}")
    print(f"  \033[1mDNS-over-HTTPS (DoH 443):\033[0m      https://{display_host}/<profile-id>")
    print(f"  \033[1mPlain DNS (UDP/TCP 53):\033[0m        {pub_ipv4 if pub_ipv4 else local_ip} (Outside) / {local_ip} (Local Wi-Fi)")
    
    print(f"\n\033[96m🌐 Web Dashboards:\033[0m")
    print(f"  \033[1mLanding Page:\033[0m      https://{display_host}/")
    print(f"  \033[1mUser Login/Signup:\033[0m https://{display_host}/login")
    print(f"  \033[1mAdmin Panel:\033[0m       https://{display_host}/static/admin.html")
    
    print(f"\n\033[93m⚡ ROUTER PORT FORWARDING SETUP (Required for other Wi-Fis/Cellular):\033[0m")
    print(f"  Log in to your Wi-Fi Router admin page and forward these ports to \033[1m{local_ip}\033[0m:")
    print(f"    • Port \033[1m853 (TCP)\033[0m -> {local_ip}:853  \033[90m(Android Private DNS)\033[0m")
    print(f"    • Port \033[1m443 (TCP)\033[0m -> {local_ip}:443  \033[90m(Web Dashboard & DoH)\033[0m")
    print(f"    • Port \033[1m53 (UDP/TCP)\033[0m -> {local_ip}:53 \033[90m(Plain DNS)\033[0m\n")
    print("==========================================\n")

    # 2. Start Data Plane (Rust)
    print_step("Starting Data Plane (Rust)...")
    
    # Get the default profile ID from the database for Plain DNS requests
    default_profile = "1"
    db_path = os.path.join(os.path.dirname(__file__), "storage", "ycrypt.db")
    if os.path.exists(db_path):
        import sqlite3
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM profiles ORDER BY ROWID ASC LIMIT 1")
            row = cursor.fetchone()
            if row:
                default_profile = row[0]
            conn.close()
        except Exception:
            pass
            
    env = os.environ.copy()
    env["LAN_IP"] = local_ip
    env["DEFAULT_PROFILE"] = default_profile
    if pub_ipv6:
        env["PUBLIC_IPV6"] = pub_ipv6
        
    rust_proc = subprocess.Popen(["sudo", "-E", rust_bin], cwd=os.path.dirname(__file__), env=env)
    
    # Setup graceful shutdown
    def cleanup(signum, frame):
        print("\n\n[\033[93m!\033[0m] Shutting down ycrypt platform...")
        fastapi_proc.terminate()
        rust_proc.terminate()
            
        try:
            fastapi_proc.wait(timeout=3)
            rust_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            fastapi_proc.kill()
            rust_proc.kill()
            
        print_step("Shutdown complete.")
        sys.exit(0)
        
    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)
    
    print("\n\033[92mPlatform is successfully running! Press Ctrl+C to stop both servers.\033[0m\n")
    
    try:
        fastapi_proc.wait()
        rust_proc.wait()
    except KeyboardInterrupt:
        cleanup(None, None)

if __name__ == "__main__":
    main()
