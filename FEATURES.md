# Features & Capabilities

`ycrypt` isn't just another DNS sinkhole. It is a highly advanced, multi-tenant DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) resolver engineered for speed, privacy, and brutalist elegance. 

Here are the features that set it apart.

---

## 🏎️ Extreme Performance
- **O(1) Domain Resolution**: 3.5+ million blocklist rules are loaded directly into RAM using a highly concurrent, lock-free `DashMap`. Queries are resolved instantly, regardless of list size.
- **`mimalloc` Integrations**: Built with Microsoft's `mimalloc` global memory allocator, completely eliminating thread contention under heavy network load.
- **LLVM "Fat" Optimization**: The backend is compiled using `codegen-units = 1` and Fat Link-Time Optimization, resulting in hyper-optimized machine code.

## 📱 Native SNI Profiling (Android)
- **Profile Routing**: Like NextDNS, `ycrypt` supports profile routing via Server Name Indication (SNI).
- **Dynamic IP Survival**: By configuring Android Private DNS to `w1r06z.ycrypt.duckdns.org`, the Rust engine intercepts the TLS handshake and pulls the `w1r06z` profile ID natively. It works flawlessly across 5G and Wi-Fi networks without ever needing to update your IP address!

## 🔒 State-of-the-Art Encryption
- **DNS-over-HTTPS (DoH)**: Full support for DoH via Port `443`, complete with URL-based profile routing (`https://ycrypt.duckdns.org/w1r06z`). Perfect for browsers and advanced routers.
- **DNS-over-TLS (DoT)**: Native Port `853` support for seamless Android and Apple device integration.
- **Let's Encrypt Native**: Out-of-the-box compatibility with Let's Encrypt Wildcard certificates.

## 🛡️ Multi-Tenant Categorical Filtering
- **Independent Profiles**: Create unlimited profiles. Your kid's iPad can block adult content and YouTube, while your developer laptop blocks only telemetry and ads.
- **7-Tier Bitmask Filtering**:
  - `Ads & Trackers`
  - `Adult Content`
  - `Malware & Phishing`
  - `Gambling`
  - `Social Media`
  - `Shopping`
  - `Other/Misc`
- **Instant Toggles**: Flip a switch in the sleek dashboard, and the Rust engine instantly updates its behavior—no server restarts required.

## 🛠️ Deep Customization
- **Custom Rule Engine**: Override global blocklists on a per-profile basis. Whitelist a broken domain or blacklist a specific distraction instantly.
- **Admin Dashboard**: A hidden administrative view providing an overarching look at all profiles, users, and assigned endpoints.

## 🌑 Brutalist UI Design
- Engineered with a strict, monochromatic "brutalist" design language inspired by Ollama and Vercel. 
- Deep blacks (`#000000`), stark whites (`#ffffff`), and subtle `SF Pro Rounded` typography ensure the interface feels incredibly premium, minimalistic, and devoid of clutter.
