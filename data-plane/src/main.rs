use anyhow::Result;
use tokio::net::{TcpListener, UdpSocket};
use std::sync::Arc;
use rusqlite::Connection;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use hickory_proto::op::{Message, MessageType, ResponseCode, Query};
use hickory_proto::rr::{Record, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};

mod filter;
mod ingress;
mod sync;
mod interceptor;

use crate::filter::{BlockEngine, BlockReason};
use crate::ingress::ProxyEngine;
use crate::sync::start_sync_watcher;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper::body::{Bytes, Incoming};
use http_body_util::{BodyExt, Full};
use std::convert::Infallible;
use std::io::BufReader;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use rustls::ServerConfig;
use rustls_pemfile::{certs, private_key};

fn raise_rlimit() {
    unsafe {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            rlim.rlim_cur = 65535;
            rlim.rlim_max = 65535;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) != 0 {
                eprintln!("Warning: Failed to set RLIMIT_NOFILE to 65,535 (Requires root or CAP_SYS_RESOURCE).");
            } else {
                println!("Successfully raised RLIMIT_NOFILE to 65,535");
            }
        }
    }
}

async fn process_dns_query(
    query: &Query,
    profile_id: &str,
    block_engine: &Arc<BlockEngine>,
    proxy_engine: &Arc<ProxyEngine>,
    response: &mut Message,
    lan_ip: std::net::Ipv4Addr,
) {
    let domain = query.name().to_string();
    let clean_domain = domain.trim_end_matches('.');
    
    // Fetch user's live category bitmask (default to 0 if not found)
    let profile_layout = block_engine.profile_bitmasks.get(profile_id).map(|r| *r.value()).unwrap_or(0);
    
    let block_reason = block_engine.evaluate(profile_id, clean_domain, profile_layout);

    match block_reason {
        BlockReason::SilentDrop => {
            println!("\r[\x1b[1m\x1b[31mBLOCK (AD)\x1b[0m] {}", clean_domain);
            response.set_response_code(ResponseCode::NXDomain);
            response.add_query(query.clone());
            return;
        }
        BlockReason::Intercept => {
            println!("\r[\x1b[1m\x1b[35mINTERCEPT\x1b[0m] {}", clean_domain);
            response.set_response_code(ResponseCode::NoError);
            response.add_query(query.clone());
            if query.query_type() == hickory_proto::rr::RecordType::A {
                let mut record = Record::with(query.name().clone(), RecordType::A, 300);
                record.set_data(Some(RData::A(lan_ip.into())));
                response.add_answer(record);
            }
            return;
        }
        BlockReason::NotBlocked => {}
    }

    match proxy_engine.resolve_raw(clean_domain, query.query_type()).await {
        Ok(records) => {
            // CNAME Deep-Blocking
            for record in &records {
                if let Some(rdata) = record.data()
                    && let RData::CNAME(cname) = rdata {
                        let cname_str = cname.to_string();
                        let clean_cname = cname_str.trim_end_matches('.');
                        let deep_reason = block_engine.evaluate(profile_id, clean_cname, profile_layout);
                        
                        if deep_reason == BlockReason::SilentDrop {
                            println!("\r[\x1b[1m\x1b[31mDEEP-BLOCK (AD)\x1b[0m] {} \x1b[90m(via {})\x1b[0m", clean_domain, clean_cname);
                            response.set_response_code(ResponseCode::NXDomain);
                            response.add_query(query.clone());
                            return;
                        } else if deep_reason == BlockReason::Intercept {
                            println!("\r[\x1b[1m\x1b[35mDEEP-INTERCEPT\x1b[0m] {} \x1b[90m(via {})\x1b[0m", clean_domain, clean_cname);
                            response.set_response_code(ResponseCode::NoError);
                            response.add_query(query.clone());
                            if query.query_type() == hickory_proto::rr::RecordType::A {
                                let mut block_record = Record::with(query.name().clone(), RecordType::A, 300);
                                block_record.set_data(Some(RData::A(lan_ip.into())));
                                response.add_answer(block_record);
                            }
                            return;
                        }
                    }
            }

            println!("\r[\x1b[1m\x1b[32mALLOW\x1b[0m] {}", clean_domain);
            response.set_response_code(ResponseCode::NoError);
            response.add_query(query.clone());
            for record in records {
                response.add_answer(record);
            }
        }
        Err(_) => {
            println!("\r[\x1b[1m\x1b[90mNXDOMAIN\x1b[0m] {}", clean_domain);
            response.set_response_code(ResponseCode::NXDomain);
            response.add_query(query.clone());
        }
    }
}

async fn handle_doh_query(
    req: Request<Incoming>,
    block_engine: Arc<BlockEngine>,
    proxy_engine: Arc<ProxyEngine>,
    lan_ip_str: String,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path();
    
    if path == "/api/internal/active_ips" {
        let mut json = String::from("{");
        let mut first = true;
        for entry in block_engine.active_ips.iter() {
            if !first {
                json.push(',');
            }
            first = false;
            let ip = entry.key().to_string();
            let (prof, ts, cnt) = entry.value();
            json.push_str(&format!("\"{}\":{{\"profile_id\":\"{}\",\"last_seen\":{},\"query_count\":{}}}", ip, prof, ts, cnt));
        }
        json.push('}');
        return Ok(Response::builder()
            .status(200)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(json)))
            .unwrap());
    }
    
    let profile_id = if path.starts_with('/') && path.len() > 1 {
        path.trim_start_matches('/').to_string()
    } else {
        "1".to_string()
    };

    let mut client_ip_str = String::new();
    if let Some(x_fw) = req.headers().get("X-Forwarded-For") {
        if let Ok(ip) = x_fw.to_str() {
            client_ip_str = ip.to_string();
        }
    }

    if let Ok(ip_addr) = client_ip_str.parse::<std::net::IpAddr>() {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        // Check if there is an explicit override for this IP (even in DoH, maybe? Or keep DoH profile priority)
        // Let's keep DoH profile priority if it's explicitly passed in URL, but we still track it!
        block_engine.active_ips.entry(ip_addr)
            .and_modify(|entry| {
                entry.0 = profile_id.clone();
                entry.1 = ts;
                entry.2 += 1;
            })
            .or_insert((profile_id.clone(), ts, 1));
    }

    let bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return Ok(Response::builder().status(400).body(Full::new(Bytes::from("Bad Request"))).unwrap())
    };

    let message = match Message::from_bytes(&bytes) {
        Ok(msg) => msg,
        Err(_) => return Ok(Response::builder().status(400).body(Full::new(Bytes::from("Invalid DNS Message"))).unwrap())
    };

    let mut response = Message::new();
    response.set_id(message.id())
            .set_message_type(MessageType::Response)
            .set_op_code(message.op_code())
            .set_recursion_desired(message.recursion_desired())
            .set_recursion_available(true);

    #[allow(deprecated)]
    if let Some(edns) = message.edns() {
        let mut resp_edns = edns.clone();
        resp_edns.set_dnssec_ok(false);
        response.set_edns(resp_edns);
    }

    if message.queries().is_empty() {
        response.set_response_code(ResponseCode::FormErr);
        let out = response.to_bytes().unwrap_or_default();
        return Ok(Response::builder()
            .header("Content-Type", "application/dns-message")
            .body(Full::new(Bytes::from(out)))
            .unwrap());
    }

    let query = &message.queries()[0];
    let lan_ip_addr: std::net::Ipv4Addr = lan_ip_str.parse().unwrap_or(std::net::Ipv4Addr::new(0, 0, 0, 0));
    process_dns_query(query, &profile_id, &block_engine, &proxy_engine, &mut response, lan_ip_addr).await;

    let out = response.to_bytes().unwrap_or_default();
    Ok(Response::builder()
        .header("Content-Type", "application/dns-message")
        .body(Full::new(Bytes::from(out)))
        .unwrap())
}

async fn handle_udp_query(
    socket: Arc<UdpSocket>,
    buf: Vec<u8>,
    len: usize,
    addr: std::net::SocketAddr,
    block_engine: Arc<BlockEngine>,
    proxy_engine: Arc<ProxyEngine>,
    default_profile: String,
    lan_ip_str: String,
) {
    let message = match Message::from_bytes(&buf[..len]) {
        Ok(msg) => msg,
        Err(e) => {
            eprintln!("Failed to parse DNS message from {}: {}", addr, e);
            return;
        }
    };

    let mut response = Message::new();
    response.set_id(message.id())
            .set_message_type(MessageType::Response)
            .set_op_code(message.op_code())
            .set_recursion_desired(message.recursion_desired())
            .set_recursion_available(true);

    #[allow(deprecated)]
    if let Some(edns) = message.edns() {
        let mut resp_edns = edns.clone();
        resp_edns.set_dnssec_ok(false);
        response.set_edns(resp_edns);
    }

    if message.queries().is_empty() {
        response.set_response_code(ResponseCode::FormErr);
        if let Ok(bytes) = response.to_bytes() {
            let _ = socket.send_to(&bytes, addr).await;
        }
        return;
    }

    let query = &message.queries()[0];
    let lan_ip_addr: std::net::Ipv4Addr = lan_ip_str.parse().unwrap_or(std::net::Ipv4Addr::new(0, 0, 0, 0));
    
    let mut current_profile = default_profile.clone();
    let ip_addr = addr.ip();
    if let Some(pid) = block_engine.device_map.get(&ip_addr) {
        current_profile = pid.clone();
    }
    
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    block_engine.active_ips.entry(ip_addr)
        .and_modify(|entry| {
            entry.0 = current_profile.clone();
            entry.1 = ts;
            entry.2 += 1;
        })
        .or_insert((current_profile.clone(), ts, 1));

    process_dns_query(query, &current_profile, &block_engine, &proxy_engine, &mut response, lan_ip_addr).await;

    if let Ok(bytes) = response.to_bytes() {
        let _ = socket.send_to(&bytes, addr).await;
    }
}

async fn process_tcp_stream<S>(
    mut stream: S,
    block_engine: Arc<BlockEngine>,
    proxy_engine: Arc<ProxyEngine>,
    default_profile: String,
    lan_ip_str: String,
    addr: std::net::SocketAddr,
    sni_override: Option<String>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).await.is_err() { return; }
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        if stream.read_exact(&mut buf).await.is_err() { return; }

        let message = match Message::from_bytes(&buf) {
            Ok(msg) => msg,
            Err(_) => return,
        };

        let mut response = Message::new();
        response.set_id(message.id())
                .set_message_type(MessageType::Response)
                .set_op_code(message.op_code())
                .set_recursion_desired(message.recursion_desired())
                .set_recursion_available(true);

        #[allow(deprecated)]
        if let Some(edns) = message.edns() {
            let mut resp_edns = edns.clone();
            resp_edns.set_dnssec_ok(false);
            response.set_edns(resp_edns);
        }

        if message.queries().is_empty() {
            response.set_response_code(ResponseCode::FormErr);
        } else {
            let query = &message.queries()[0];
            let lan_ip_addr: std::net::Ipv4Addr = lan_ip_str.parse().unwrap_or(std::net::Ipv4Addr::new(0, 0, 0, 0));
            
            let mut current_profile = default_profile.clone();
            let ip_addr = addr.ip();
            if let Some(sni) = &sni_override {
                current_profile = sni.clone();
            } else if let Some(pid) = block_engine.device_map.get(&ip_addr) {
                current_profile = pid.clone();
            }
            
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            block_engine.active_ips.entry(ip_addr)
                .and_modify(|entry| {
                    entry.0 = current_profile.clone();
                    entry.1 = ts;
                    entry.2 += 1;
                })
                .or_insert((current_profile.clone(), ts, 1));
                
            process_dns_query(query, &current_profile, &block_engine, &proxy_engine, &mut response, lan_ip_addr).await;
        }

        if let Ok(bytes) = response.to_bytes() {
            let out_len = (bytes.len() as u16).to_be_bytes();
            if stream.write_all(&out_len).await.is_err() { return; }
            if stream.write_all(&bytes).await.is_err() { return; }
        }
    }
}

async fn handle_dot_connection(
    stream: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    block_engine: Arc<BlockEngine>,
    proxy_engine: Arc<ProxyEngine>,
    default_profile: String,
    lan_ip_str: String,
    addr: std::net::SocketAddr,
) {
    if let Ok(tls_stream) = acceptor.accept(stream).await {
        let mut sni_override = None;
        if let Some(sni) = tls_stream.get_ref().1.server_name() {
            if let Some(first_part) = sni.split('.').next() {
                if first_part.len() == 6 && first_part != "ycrypt" {
                    sni_override = Some(first_part.to_string());
                }
            }
        }
        process_tcp_stream(tls_stream, block_engine, proxy_engine, default_profile, lan_ip_str, addr, sni_override).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    println!("\n\x1b[1m\x1b[36m[Data Plane Core]\x1b[0m Initializing Engines...");
    
    // 1. Socket Starvation Defense
    raise_rlimit();

    // 2. Initialize Engines
    let block_engine = Arc::new(BlockEngine::new());
    let proxy_engine = Arc::new(ProxyEngine::new());

    // Load TLS Config for DoT
    let tls_config = std::fs::File::open("config/ycrypt-root-ca.crt").ok().and_then(|cert_file| {
        let mut cert_reader = BufReader::new(cert_file);
        let certs_vec: Vec<_> = certs(&mut cert_reader).filter_map(|r| r.ok()).collect();
        let key_file = std::fs::File::open("config/ycrypt-root-ca.key").ok()?;
        let mut key_reader = BufReader::new(key_file);
        let key = private_key(&mut key_reader).ok().flatten()?;
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs_vec, key.into())
            .ok()
    });
    
    let tls_acceptor = tls_config.map(|c| TlsAcceptor::from(Arc::new(c)));
    
    // Load categorized blocklists from disk
    let categories = vec![
        ("ads.txt", 1),
        ("adult.txt", 2),
        ("malware.txt", 4),
        ("gambling.txt", 8),
        ("social.txt", 16),
        ("shopping.txt", 32),
        ("other.txt", 64),
    ];
    
    for (filename, bitmask) in categories {
        let path = format!("storage/blocklist/categories/{}", filename);
        if let Ok(count) = block_engine.load_from_disk(&path, bitmask) {
            println!("  \x1b[32m✓\x1b[0m Loaded {} domains into {}", count, filename);
        }
    }


    
    let db_path = "storage/ycrypt.db".to_string();
    
    match Connection::open(&db_path) {
        Ok(conn) => {
            let _ = conn.pragma_update(None, "journal_mode", "WAL");
            
            // Load custom overrides
            match conn.prepare("SELECT profile_id, domain, action FROM custom_overrides") {
                Ok(mut stmt) => {
                    if let Ok(override_iter) = stmt.query_map([], |row| {
                        let profile_id: String = row.get(0)?;
                        let domain: String = row.get(1)?;
                        let action: String = row.get(2)?;
                        Ok((profile_id, domain, action))
                    }) {
                        let mut count = 0;
                        for (profile_id, domain, action) in override_iter.flatten() {
                            let mask = if action == "block" { 127 } else { 128 };
                            block_engine.ingest_record(Some(&profile_id), &domain, mask);
                            count += 1;
                        }
                        println!("  \x1b[32m✓\x1b[0m Loaded {} custom user overrides", count);
                    }
                }
                Err(_) => println!("  \x1b[33m!\x1b[0m Failed to prepare custom_overrides statement"),
            }

            // Load profile bitmasks
            match conn.prepare("SELECT id, category_bitmask FROM profiles") {
                Ok(mut stmt) => {
                    if let Ok(profile_iter) = stmt.query_map([], |row| {
                        let id: String = row.get(0)?;
                        let bitmask: u8 = row.get(1)?;
                        Ok((id, bitmask))
                    }) {
                        let mut count = 0;
                        for (id, bitmask) in profile_iter.flatten() {
                            block_engine.profile_bitmasks.insert(id, bitmask);
                            count += 1;
                        }
                        println!("  \x1b[32m✓\x1b[0m Loaded {} profile bitmasks", count);
                    }
                }
                Err(_) => println!("  \x1b[33m!\x1b[0m Failed to prepare profiles statement"),
            }
        }
        Err(_) => println!("  \x1b[31m✗\x1b[0m Failed to open SQLite db"),
    }

    // 3. Prevent Memory Leaks: Evict old IP mappings
    let evict_engine = block_engine.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(3600)).await;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            // Retain IPs seen within the last 24 hours (86400 seconds)
            evict_engine.active_ips.retain(|_, v| now - v.1 < 86400);
        }
    });

    let block_engine_clone = block_engine.clone();
    tokio::spawn(async move {
        let db_path = "storage/ycrypt.db".to_string();
        if let Err(e) = start_sync_watcher(block_engine_clone, db_path).await {
            eprintln!("Sync watcher failed: {}", e);
        }
    });

    // tokio::spawn(async move {
    //     if let Err(e) = crate::interceptor::start_interceptor().await {
    //         eprintln!("HTTPS Interceptor failed: {:?}", e);
    //     }
    // });

    let default_profile = std::env::var("DEFAULT_PROFILE").unwrap_or_else(|_| "yashraj.rocxx@gmail.com".to_string());
    let lan_ip = std::env::var("LAN_IP").unwrap_or_else(|_| "127.0.0.1".to_string());
    let public_ipv6 = std::env::var("PUBLIC_IPV6").unwrap_or_default();
    
    let mut interfaces_to_bind = vec!["127.0.0.1".to_string()];
    if lan_ip != "127.0.0.1" && !lan_ip.is_empty() {
        interfaces_to_bind.push(lan_ip.clone());
    }
    if !public_ipv6.is_empty() {
        interfaces_to_bind.push(format!("[{}]", public_ipv6));
    }
    
    for ip in interfaces_to_bind {
        let udp_bind = format!("{}:53", ip);
        let tcp_bind = format!("{}:53", ip);
        let dot_bind = format!("{}:853", ip);
        
        let be = block_engine.clone();
        let pe = proxy_engine.clone();
        let is_lan = ip != "127.0.0.1";
        let default_prof_loop = default_profile.clone();
        let lan_ip_loop = lan_ip.clone();
        
        tokio::spawn(async move {
            if let Ok(udp_socket) = UdpSocket::bind(&udp_bind).await {
                if is_lan {
                    println!("\r\x1b[1m\x1b[36m[Data Plane]\x1b[0m 🎧 Listening for Native DNS on \x1b[1m{}\x1b[0m", udp_bind);
                }
                let socket = Arc::new(udp_socket);
                
                loop {
                    let mut buf = vec![0u8; 4096];
                    if let Ok((len, addr)) = socket.recv_from(&mut buf).await {
                        let buf_clone = buf[..len].to_vec();
                        let socket_clone = socket.clone();
                        let block_clone = be.clone();
                        let proxy_clone = pe.clone();
                        let default_prof = default_prof_loop.clone();
                        let lan_ip_c = lan_ip_loop.clone();
                        
                        tokio::spawn(async move {
                            handle_udp_query(socket_clone, buf_clone, len, addr, block_clone, proxy_clone, default_prof, lan_ip_c).await;
                        });
                    }
                }
            } else {
                eprintln!("Failed to bind UDP {}. Are you root?", udp_bind);
            }
        });
        
        let tcp_be = block_engine.clone();
        let tcp_pe = proxy_engine.clone();
        let tcp_prof = default_profile.clone();
        let tcp_lan = lan_ip.clone();
        
        tokio::spawn(async move {
            if let Ok(tcp_listener) = TcpListener::bind(&tcp_bind).await {
                loop {
                    if let Ok((stream, addr)) = tcp_listener.accept().await {
                        let b = tcp_be.clone();
                        let p = tcp_pe.clone();
                        let prof = tcp_prof.clone();
                        let lan = tcp_lan.clone();
                        tokio::spawn(async move {
                            process_tcp_stream(stream, b, p, prof, lan, addr, None).await;
                        });
                    }
                }
            }
        });
        
        let dot_be = block_engine.clone();
        let dot_pe = proxy_engine.clone();
        let dot_prof = default_profile.clone();
        let dot_lan = lan_ip.clone();
        let dot_acc = tls_acceptor.clone();
        
        tokio::spawn(async move {
            if let Some(acceptor) = dot_acc {
                if let Ok(dot_listener) = TcpListener::bind(&dot_bind).await {
                    if is_lan {
                        println!("\r\x1b[1m\x1b[36m[Data Plane]\x1b[0m 🔒 Listening for Private DNS on \x1b[1m{}\x1b[0m", dot_bind);
                    }
                    loop {
                        if let Ok((stream, addr)) = dot_listener.accept().await {
                            let a = acceptor.clone();
                            let b = dot_be.clone();
                            let p = dot_pe.clone();
                            let prof = dot_prof.clone();
                            let lan = dot_lan.clone();
                            tokio::spawn(async move {
                                handle_dot_connection(stream, a, b, p, prof, lan, addr).await;
                            });
                        }
                    }
                }
            }
        });
    }

    let block_engine_doh = block_engine.clone();
    let proxy_engine_doh = proxy_engine.clone();
    let lan_ip_doh = lan_ip.clone();
    tokio::spawn(async move {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8053));
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                loop {
                    if let Ok((stream, _)) = listener.accept().await {
                        let io = hyper_util::rt::TokioIo::new(stream);
                        let be = block_engine_doh.clone();
                        let pe = proxy_engine_doh.clone();
                        let li = lan_ip_doh.clone();
                        tokio::task::spawn(async move {
                            let svc = service_fn(move |req| handle_doh_query(req, be.clone(), pe.clone(), li.clone()));
                            if let Err(err) = http1::Builder::new().serve_connection(io, svc).await {
                                eprintln!("Error serving DoH connection: {:?}", err);
                            }
                        });
                    }
                }
            }
            Err(e) => {
                eprintln!("\x1b[91m[FATAL]\x1b[0m Failed to bind internal DoH port 8053: {}", e);
                std::process::exit(1);
            }
        }
    });

    println!("  \x1b[32m✓\x1b[0m DoH Listener initialized on 443");
    println!("\x1b[1m\x1b[32mAll systems operational.\x1b[0m\n");

    // Keep alive for demo
    tokio::time::sleep(std::time::Duration::from_secs(3600 * 24 * 365)).await;

    Ok(())
}
