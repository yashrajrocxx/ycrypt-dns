import os
import aiohttp
import asyncio
import time
import json
import hashlib

# Read upstream URLs from config
ROOT_DIR = os.path.dirname(os.path.dirname(__file__))
CONFIG_FILE = os.path.join(ROOT_DIR, "config", "blocklists.json")

try:
    with open(CONFIG_FILE, "r") as f:
        config_data = json.load(f)
        categories_dict = config_data.get("categories", {})
        
        BLOCKLIST_SOURCES = []
        for cat, urls in categories_dict.items():
            for url in urls:
                BLOCKLIST_SOURCES.append({"url": url, "category": cat})
                
        if not BLOCKLIST_SOURCES:
            raise ValueError()
except Exception:
    BLOCKLIST_SOURCES = [
        {"url": "https://big.oisd.nl/domainswild", "category": "ads"},
        {"url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "category": "ads"},
        {"url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt", "category": "ads"},
        {"url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts", "category": "adult"}
    ]

# Use storage directory for persistent blocklists
BLOCKLIST_DIR = os.path.join(ROOT_DIR, "storage", "blocklist")
SOURCES_DIR = os.path.join(BLOCKLIST_DIR, "sources")
CATEGORIES_DIR = os.path.join(BLOCKLIST_DIR, "categories")
MANIFEST_FILE = os.path.join(BLOCKLIST_DIR, "manifest.json")

def load_manifest():
    if os.path.exists(MANIFEST_FILE):
        try:
            with open(MANIFEST_FILE, "r") as f:
                return json.load(f)
        except:
            pass
    return {}

def save_manifest(manifest):
    with open(MANIFEST_FILE, "w") as f:
        json.dump(manifest, f)

# Terminal colors
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

def log(level, message):
    prefix = f"\r{Colors.OKCYAN}{Colors.BOLD}[Blocklist Engine]{Colors.ENDC}"
    if level == "info":
        print(f"{prefix} ℹ️  {message}")
    elif level == "success":
        print(f"{prefix} ✅ {Colors.OKGREEN}{message}{Colors.ENDC}")
    elif level == "warning":
        print(f"{prefix} ⚠️  {Colors.WARNING}{message}{Colors.ENDC}")
    elif level == "error":
        print(f"{prefix} ❌ {Colors.FAIL}{message}{Colors.ENDC}")
    else:
        print(f"{prefix} {message}")

async def fetch_blocklists():
    log("info", "Starting Global Threat Intelligence Sync...")
    os.makedirs(SOURCES_DIR, exist_ok=True)
    
    manifest = load_manifest()
    has_updates = False
    
    async with aiohttp.ClientSession() as session:
        for source in BLOCKLIST_SOURCES:
            url = source["url"]
            url_hash = hashlib.md5(url.encode()).hexdigest()
            local_cache_file = os.path.join(SOURCES_DIR, f"raw_{url_hash}.txt")
            
            headers = {}
            if url in manifest and os.path.exists(local_cache_file):
                etag = manifest[url].get("etag")
                last_modified = manifest[url].get("last-modified")
                
                if etag:
                    headers["If-None-Match"] = etag
                if last_modified:
                    headers["If-Modified-Since"] = last_modified
            
            try:
                start_time = time.time()
                async with session.get(url, headers=headers, timeout=30) as response:
                    if response.status == 304:
                        pass # Silently skip 304
                    elif response.status == 200:
                        text = await response.text()
                        
                        # Save raw text to cache
                        with open(local_cache_file, "w") as f:
                            f.write(text)
                            
                        # Update manifest safely
                        manifest[url] = {
                            "etag": response.headers.get("ETag"),
                            "last-modified": response.headers.get("Last-Modified")
                        }
                        has_updates = True
                        log("info", f"Downloaded fresh threat list ({len(text)} bytes) in {time.time() - start_time:.2f}s")
                    else:
                        log("error", f"Unexpected HTTP {response.status} from {url}")
            except Exception as e:
                error_msg = str(e) if str(e).strip() else type(e).__name__
                log("error", f"Network failure reaching {url}: {error_msg}")
                if os.path.exists(local_cache_file):
                    log("warning", f"Falling back to local cache for {url}")

    # If nothing changed, we still check if the categories directory exists and is populated
    if not has_updates and os.path.exists(CATEGORIES_DIR) and len(os.listdir(CATEGORIES_DIR)) > 0:
        log("success", "No upstream changes detected. Sync sequence completed perfectly.")
        return

    log("info", "Compiling local intelligence files into Global DashMap Engine format...")
    os.makedirs(CATEGORIES_DIR, exist_ok=True)
    
    # We maintain unique domains PER category
    category_domains = {}
    
    for source in BLOCKLIST_SOURCES:
        url = source["url"]
        category = source["category"]
        url_hash = hashlib.md5(url.encode()).hexdigest()
        local_cache_file = os.path.join(SOURCES_DIR, f"raw_{url_hash}.txt")
        
        if not os.path.exists(local_cache_file):
            continue
            
        if category not in category_domains:
            category_domains[category] = set()
            
        with open(local_cache_file, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#') or line.startswith('!'):
                    continue
                
                # Parse standard hosts format
                if line.startswith('0.0.0.0 '):
                    domain = line[8:].strip()
                elif line.startswith('127.0.0.1 '):
                    domain = line[10:].strip()
                # Parse adblock / wildcard format
                elif line.startswith('||') and line.endswith('^'):
                    domain = line[2:-1]
                elif line.startswith('*.'):
                    domain = line[2:]
                else:
                    domain = line
                    
                # Drop paths and comments
                if '/' in domain:
                    domain = domain.split('/')[0]
                if ' ' in domain:
                    domain = domain.split(' ')[0]
                    
                if '.' in domain:
                    category_domains[category].add(domain.lower())

    # Merge local custom categories
    CUSTOM_CATEGORIES_DIR = os.path.join(BLOCKLIST_DIR, "custom_categories")
    if os.path.exists(CUSTOM_CATEGORIES_DIR):
        for filename in os.listdir(CUSTOM_CATEGORIES_DIR):
            if filename.endswith(".txt"):
                cat = filename[:-4]
                if cat not in category_domains:
                    category_domains[cat] = set()
                with open(os.path.join(CUSTOM_CATEGORIES_DIR, filename), "r") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            category_domains[cat].add(line.lower())

    compiled_summary = []
    for cat, domains in category_domains.items():
        if len(domains) == 0:
            continue
        compiled_summary.append(f"{cat}: {len(domains)}")
            
        try:
            cat_file = os.path.join(CATEGORIES_DIR, f"{cat}.txt")
            temp_path = cat_file + ".tmp"
            with open(temp_path, "w") as f:
                for domain in domains:
                    f.write(f"{domain}\n")
            
            # Atomic rename ensures Rust never reads a partial file
            os.rename(temp_path, cat_file)
        except Exception as e:
            log("error", f"Failure writing '{cat}' to disk: {e}")
            
    if compiled_summary:
        log("success", f"Engine securely built: " + ", ".join(compiled_summary))
            
    try:
        save_manifest(manifest)
        
        # Trigger Rust reload with retry logic
        from main import notify_sync
        
        max_retries = 10
        for attempt in range(max_retries):
            if notify_sync("RELOAD_GLOBAL"):
                log("success", "Notified Rust Data Plane to hot-reload POSIX memory.")
                break
            else:
                log("warning", f"Rust Data Plane unreachable over IPC. Retrying... ({attempt + 1}/{max_retries})")
                await asyncio.sleep(1)
                
    except Exception as e:
        log("error", f"Catastrophic failure writing blocklists to disk: {e}")

def start_background_sync():
    # Run the fetch blocklists asynchronously in the background
    asyncio.create_task(fetch_blocklists())
