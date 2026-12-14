# ycrypt: Comprehensive Product & Technical Specification

## 1. Executive Summary
**ycrypt** is a brutally fast, privacy-first, natively-compiled DNS sinkhole and network-level security appliance. It is engineered to terminate advertisements, trackers, telemetry, and malware at the network layer—before they ever reach the host device. 

Unlike traditional browser extensions that consume local system resources (RAM/CPU), or legacy network sinkholes (like Pi-hole/AdGuard Home) that struggle with modern cellular routing, ycrypt employs advanced TLS/SNI interception and a hyper-optimized Rust data plane to provide absolute network control with true zero client overhead.

---

## 2. Deep Core Architecture: The Dual-Engine System

ycrypt strictly isolates packet processing from management orchestration using a Dual-Engine architecture.

### 2.1. The Data Plane (Rust)
The Data Plane handles 100% of the live network traffic. It is engineered for absolute maximum throughput and minimal latency.
- **Languages & Toolchain**: Written entirely in Rust. Compiled utilizing **Fat LTO** (Link-Time Optimization) which aggressively inlines functions across the entire dependency graph, and `codegen-units=1` for maximum execution speed optimization.
- **Memory Management**: Replaces the default system allocator with **`mimalloc`** (Microsoft's high-performance drop-in allocator). This completely eliminates memory fragmentation and accelerates allocation/deallocation during massive, concurrent packet bursts.
- **Data Structures**: Utilizes lock-free `DashMaps`. This allows concurrent reads and writes across thousands of threads with zero blocking, ensuring O(1) time-complexity lookups against blocklists containing millions of domains.
- **Protocols Supported**: 
  - Standard DNS (UDP/TCP Port 53)
  - DNS-over-TLS / Private DNS (TCP Port 853)
  - HTTPS Interception (TCP Port 443)
- **Performance Threshold**: Designed to resolve queries in sub-millisecond ranges.

### 2.2. The Control Plane (Python FastAPI)
The Control Plane acts as the brain for orchestration, state management, and the user interface.
- **Framework**: Python FastAPI (Asynchronous, ASGI-compatible).
- **Datastore**: Utilizes optimized SQLite databases with WAL (Write-Ahead Logging) enabled for handling concurrent telemetry writes.
- **Core Responsibilities**: 
  - **Dashboard**: Serves the administrative web UI for rule management.
  - **Database Management**: Handles CRUD operations for blocklists, allowlists, custom regex rules, and device profiles.
  - **Certificate Authority (CA)**: Executes the cryptographic logic required to sign and provision dynamic TLS certificates for HTTPS interception.
  - **Real-Time Telemetry**: Streams blocked query logs and network analytics to the frontend via WebSockets/Server-Sent Events (SSE).

---

## 3. Micro-Detailed Advanced Features

### 3.1. Native SNI Routing & 5G Cellular Profiling
Legacy blockers (like Pi-hole) rely entirely on IP-address profiling. When a mobile device leaves the local Wi-Fi and connects to a 5G/LTE cellular network, its IP address becomes dynamic and NAT'd by the carrier, completely breaking IP-based rulesets.

**ycrypt's Solution:**
- ycrypt intercepts **Android Private DNS (DNS-over-TLS)** handshakes.
- During the TLS ClientHello phase, ycrypt dynamically parses the **SNI (Server Name Indication)** payload before the connection is fully encrypted.
- The SNI contains the custom ycrypt subdomain assigned to the specific device (e.g., `device-a.ycrypt.duckdns.org`).
- ycrypt uses this SNI to identify the device and instantly route its traffic through its specific, customized blocklist profile.
- **Result**: Seamless, native ad-blocking across all 5G, LTE, and public Wi-Fi networks without ever requiring a battery-draining VPN application on the mobile device.

### 3.2. Dynamic On-the-Fly HTTPS Interception (The "Block Page" Problem)
When a standard DNS sinkhole blocks an HTTPS ad domain, the device's browser expects a valid, signed TLS certificate from the ad server. Because the sinkhole provides an invalid or mismatched certificate, the browser halts rendering and throws a massive `ERR_CERT_AUTHORITY_INVALID` security warning, ruining the user experience.

**ycrypt's Solution:**
- ycrypt is configured as a local, trusted Certificate Authority (CA) on the host device.
- When an HTTPS request reaches ycrypt for a blocked domain (e.g., `ads.google.com`), the Rust Data Plane triggers the Python Control Plane.
- The Control Plane *dynamically generates and signs* a valid TLS certificate specifically for `ads.google.com` in real-time (sub-100ms).
- ycrypt securely intercepts the connection using this generated certificate and serves a localized, clean "Blocked by ycrypt" payload (or an empty 204 No Content response).
- **Result**: Zero browser warnings. Ad slots seamlessly collapse.

### 3.3. Zero Client Overhead 
Because the execution logic happens at the network edge:
- The host device never attempts to resolve the IP of the tracker.
- The host device never establishes the TCP handshake with the ad network.
- The host device never downloads the advertisement image or video payload.
- The host device's browser engine never parses or executes heavy JavaScript trackers.
- **Result**: Drastically increased device battery life, massive bandwidth conservation, and instantaneous web page rendering.

---

## 4. Competitive Analysis & Industry Comparison

This table outlines exactly how ycrypt outperforms current industry standards, including traditional browser extensions.

| Feature / Metric | ycrypt DNS | uBlock Origin (Browser Ext.) | Pi-hole (Local DNS) | NextDNS (Cloud DNS) |
| :--- | :--- | :--- | :--- | :--- |
| **Execution Layer** | **Network Edge** | Client Browser | Local Network | Cloud Network |
| **System Overhead** | **Zero (Saves Battery)** | High (Consumes RAM/CPU) | Zero | Zero |
| **App/OS Wide Blocking** | **Yes (Whole Device)** | No (Browser Only) | Yes (Whole Network) | Yes (Whole Device) |
| **Data Plane Architecture**| **Rust** (Fat LTO, mimalloc)| JavaScript | C (dnsmasq fork) | Go (Closed Source) |
| **Memory Lookup Strategy** | **Lock-free DashMaps O(1)** | Browser Engine dependent | Standard malloc trees | Unknown |
| **5G/Cellular Support** | **Native via SNI Inspection**| Works (Browser only) | Breaks (IP-based only) | App / DoH Required |
| **HTTPS Interception** | **Dynamic TLS Generation** | N/A (DOM level access) | No (Fails with cert errors) | No (Returns IP `0.0.0.0`) |
| **Device Profiling** | **Subdomain/SNI Routing** | N/A | IP / MAC Address | Custom Endpoints |
| **Self-Hosted Privacy** | **100% On-Premises/VPS** | Local | 100% On-Premises | Third-Party SaaS Server |

---

## 5. UI/UX, Showcase, and Landing Page Engineering Rules

If tasked by a user to create or edit the ycrypt landing page, **you MUST strictly follow these aesthetic and architectural requirements**. The user demands a "highly graded showcase landing suite."

### 5.1. The Premium Light Theme Aesthetic
The site must be built with a breathtaking, modern, **Premium Light Theme** (similar to top-tier SaaS like Stripe or Vercel's light mode).
- **Canvas Colors**: Crisp white backgrounds (`#ffffff`) mixed with ultra-soft off-white surfaces (`#fafafa` or `#f9fafb`) to separate sections.
- **Typography**: High contrast, deep charcoal/ink (`#111827`, `#000000`) for headers, and sleek slates (`#4b5563`) for body copy. Avoid pure black on pure white to prevent eye strain. Use modern fonts like Inter or SF Pro.
- **Bento Box UI**: Features and technical details MUST be housed in "Bento Box" grid cards. These cards should have very soft, diffuse drop-shadows (e.g., `box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1)`) and delicate hairline borders (`#e5e7eb`).

### 5.2. Native CSS Scroll-Driven Animations
The landing page must feel alive as the user scrolls. Do not use heavy JS animation libraries.
- You **MUST** use Native CSS `animation-timeline: view()` for highly performant scroll-reveal, entry, and exit effects.
- Sections, bento cards, and the comparison table should smoothly scale up (`scale: 0.95 -> 1`) and fade in (`opacity: 0 -> 1`) as they enter the scrollport.
- **Fallback**: Provide a progressive enhancement fallback using `IntersectionObserver` for older browsers that do not support view timelines.

### 5.3. Fully Interactive Synchronized Animation Stage (The Showcase)
The hero section must contain a world-class, fully interactive visual showing EXACTLY how the DNS interception works in real-time.
- **The Setup**: Create a CSS/HTML "Visual Stage" tilted in 3D space (`transform: rotateY(...) rotateX(...)`).
- **The Phone Mockup**: Build a realistic, CSS-only phone bezel. Inside the phone, simulate a news article scrolling automatically.
- **The Server Node**: Beside the phone, render a floating "ycrypt Engine" node.
- **The Synchronized Loop (JS + SVG)**: 
  1. An ad banner scrolls into view inside the phone mockup.
  2. The phone fires an SVG-animated data packet (representing a DNS request) along a dashed line toward the ycrypt server.
  3. The ycrypt server violently flashes, destroying the packet in an explosion of SVG particles.
  4. In perfect synchronization, the ad banner inside the phone screen instantly collapses, and the article seamlessly compresses and continues scrolling.
- This creates an incredibly powerful visual demonstration of the product that will instantly hook the user.

### 5.4. Deep Technical Copy
Never use generic marketing fluff. The site must read like engineering documentation presented beautifully. Include the full Comparison Table above, and explicitly mention Fat LTO, mimalloc, SNI Inspection, and DashMaps in the feature sections.
