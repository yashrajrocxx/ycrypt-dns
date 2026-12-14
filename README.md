# ycrypt: The Unapologetically Private DNS

![ycrypt UI Overview](https://img.shields.io/badge/Status-Production_Ready-success?style=for-the-badge) ![Rust](https://img.shields.io/badge/Data_Plane-Rust-orange?style=for-the-badge&logo=rust) ![Python](https://img.shields.io/badge/Control_Plane-Python-blue?style=for-the-badge&logo=python)

**ycrypt** is an ultra-fast, natively compiled DNS sinkhole and HTTPS interception proxy designed to aggressively eradicate ads, trackers, and malware at the network root. By intercepting connections *before* they ever reach your browser or mobile apps, ycrypt delivers absolute network control with zero rendering overhead.

### ⚡ Why ycrypt destroys browser extensions
Traditional adblockers parse the DOM, run thousands of Regex rules, and block the browser's main thread—costing you battery and severely delaying page loads. **ycrypt operates in O(1) time at the DNS layer.** When an ad server is requested, it is dropped in microseconds. Pages snap into existence instantly.

---

## 🏗️ Core Architecture

ycrypt fundamentally separates high-speed network routing from state management using a split-plane architecture:

### 1. The Data Plane (Rust)
Built on `tokio` and `hickory-dns`, the Data Plane handles raw packet ingestion and filtering.
- **O(1) Resolution:** Compiles over 1.4 million blocklist rules into concurrent memory using `DashMap`.
- **Protocol Agnostic:** Natively terminates standard DNS (UDP 53 / TCP 53), DNS-over-TLS (DoT 853), and dynamically routes DoH to the Control Plane.
- **Microsecond Latency:** Bypasses heavy regex parsing, intercepting ad-domains before the TCP handshake is even attempted.
- **DNSSEC Scrubber:** Intelligently strips the `DO` (DNSSEC OK) bit from intercepted packets to prevent browser HSTS/DNSSEC errors during secure block-page injection.

### 2. The Control Plane (Python / FastAPI)
Handles user state, profile routing, and dynamic cryptographic interception.
- **Multi-Tenant Profiles:** Create infinite profiles. Turn off Adult filters for your personal laptop while enforcing strict blocking on the living room TV.
- **Dynamic Certificate Authority:** When a secure HTTPS ad domain is intercepted, ycrypt automatically generates and signs a native TLS certificate on-the-fly, allowing it to gracefully serve a localized block page without breaking your browser's SSL engine.
- **Beautiful UI:** A fully responsive, dark-mode inspired premium web dashboard for real-time analytics, custom overrides, and toggle management.

---

## 🚀 Quick Navigation

- **[Installation Guide](INSTALLATION.md)**: Full setup instructions for the Rust compiler, Python virtual environments, and systemd bindings.
- **[Feature Deep Dive](FEATURES.md)**: A comprehensive look at the security filters, DNS manipulation, and cryptographic features.

---

## 🎯 The Philosophy
ycrypt isn't just an adblocker. It is a full network firewall built on brutalist, minimalist design principles. No bloated graphics, no confusing telemetry logs. Just raw, unrelenting network filtering that gives you your bandwidth back.
