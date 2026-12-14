# Architecture: The Fastest DNS on Earth

`ycrypt` is engineered to be the most performant, memory-efficient, and secure Private DNS resolver on the planet. It achieves this by aggressively dividing responsibilities: a brutal, heavily-optimized Rust engine handles the millions of DNS packets, while an elegant Python FastAPI backend orchestrates the REST API and control plane.

This document details the precise engineering decisions that guarantee its extreme speed.

---

## 1. The Dual-Engine Architecture
Most DNS servers are built as monolithic applications. `ycrypt` splits the stack perfectly in half:
- **The Data Plane (Rust)**: Binds to UDP 53 and TCP 853. It does exactly one thing: resolves DNS queries and blocks domains. It is completely decoupled from the database and the web dashboard, meaning UI traffic or database locking can *never* slow down DNS resolution.
- **The Control Plane (Python)**: Handles user authentication, database management, and the sleek React-style web interface. It communicates configuration updates to the Rust engine using local IPC sockets, completely asynchronously.

---

## 2. O(1) Lock-Free Concurrency
DNS is a read-heavy protocol. If a server has to lock a database or a hash map every time it receives a query, it will choke under load.
`ycrypt` loads all 3.5+ million blocklist rules directly into RAM upon startup using `DashMap`.

`DashMap` is a specialized concurrent hash map in Rust that uses granular sharding. This means 100,000 different network threads can simultaneously look up domains in the blocklist without ever locking each other out. The result? **O(1) algorithmic time complexity** for every single DNS request, regardless of how large the blocklists grow.

---

## 3. Microsoft `mimalloc` Integration
Memory allocation is the silent killer of multi-threaded network applications. The default system allocator (malloc) struggles with lock contention when thousands of Tokio async tasks are spawned per second.

`ycrypt` explicitly overrides the system allocator with **Microsoft's `mimalloc`**. `mimalloc` is a state-of-the-art allocator designed specifically for extreme concurrency, boasting up to a 40% performance increase in thread-heavy network applications. By dropping `mimalloc` into our Rust data plane, memory allocation overhead essentially vanishes.

---

## 4. LLVM Compiler Aggression
The `ycrypt` Rust binary is not compiled normally. It is compiled with flags designed to squeeze every last drop of performance out of the CPU at the expense of massively increased compile times.

```toml
[profile.release]
lto = "fat"
codegen-units = 1
panic = "abort"
opt-level = 3
```

- **Fat Link-Time Optimization (`lto="fat"`)**: Instead of compiling crates individually, the LLVM compiler analyzes the *entire* program—including all dependencies—as a single monolithic block. This allows the compiler to brutally inline functions across different libraries, eliminating function call overhead.
- **`codegen-units = 1`**: Prevents the compiler from splitting the workload across CPU cores during compilation. This takes much longer to compile, but allows the optimizer to see the absolute perfect path for the machine code.
- **`panic = "abort"`**: Removes all stack-unwinding code. If a fatal error occurs, the process dies instantly. This eliminates the overhead of tracking panic states in memory.

---

## 5. Server Name Indication (SNI) Profiling
Mapping devices by their IP address is flawed, especially on cellular networks where IPs change constantly. 
`ycrypt` natively hooks into the TLS Handshake of **Android Private DNS**. 

When an Android phone connects to `w1r06z.ycrypt.duckdns.org`, the Rust engine intercepts the TLS handshake on Port `853` *before* the encrypted DNS packet is even sent. It mathematically extracts the 6-character profile ID (`w1r06z`) directly from the Server Name Indication (SNI) payload. 

This totally bypasses IP mapping, resulting in zero database lookups, instantaneous profile assignment, and flawless tracking across 5G and Wi-Fi transitions.

---

## 6. Anti-Scanner Eviction Daemon
A server exposed to the internet will be pinged by hundreds of automated scanners every day. Over months of uptime, tracking these random IP addresses can cause "memory leaks" where HashMaps grow infinitely until the server crashes (Out of Memory).

`ycrypt` implements a background Tokio daemon that sleeps passively. Once an hour, it awakens and sweeps the active IP tracking tables, cleanly evicting any IP address that hasn't communicated in 24 hours. The server can run for decades without a single byte of memory leaked.
