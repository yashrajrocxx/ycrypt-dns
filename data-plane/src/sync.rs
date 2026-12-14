use anyhow::Result;
use rusqlite::Connection;
use std::io::{BufRead, BufReader};
use tokio::task;
use crate::filter::BlockEngine;
use std::sync::Arc;

pub async fn start_sync_watcher(engine: Arc<BlockEngine>, db_path: String) -> Result<()> {
    let pipe_path = "storage/ycrypt_sync.fifo";

    // We use spawn_blocking because opening and reading from a named pipe in standard library is blocking
    task::spawn_blocking(move || {
        loop {
            // Standard open on a FIFO blocks until a writer connects.
            let file = std::fs::OpenOptions::new()
                .read(true)
                .open(pipe_path);

            match file {
                Ok(f) => {
                    let reader = BufReader::new(f);
                    for line in reader.lines().map_while(Result::ok) {
                        let profile_id = line.trim();
                        if profile_id.is_empty() { continue; }
                        
                        if profile_id == "RELOAD_GLOBAL" {
                            engine.global_map.clear();
                            
                            let categories = vec![
                                ("ads.txt", 1),
                                ("adult.txt", 2),
                                ("malware.txt", 4),
                                ("gambling.txt", 8),
                                ("social.txt", 16),
                                ("shopping.txt", 32),
                                ("other.txt", 64),
                            ];
                            
                            let mut total_reloaded = 0;
                            for (filename, bitmask) in categories {
                                let path = format!("storage/blocklist/categories/{}", filename);
                                if let Ok(count) = engine.load_from_disk(&path, bitmask) {
                                    total_reloaded += count;
                                }
                            }
                            if total_reloaded > 0 {
                                println!("[\x1b[36mData Plane\x1b[0m] \x1b[32m✓\x1b[0m Seamlessly hot-reloaded {} domains into memory", total_reloaded);
                            }
                            continue;
                        }
                        
                        if profile_id == "DEVICES_UPDATED" || profile_id == "ALL" {
                            if let Ok(conn) = Connection::open(&db_path) {
                                let _ = conn.pragma_update(None, "journal_mode", "WAL");
                                if let Ok(mut stmt) = conn.prepare("SELECT ip_address, profile_id FROM devices") {
                                    if let Ok(iter) = stmt.query_map([], |row| {
                                        let ip: String = row.get(0)?;
                                        let pid: String = row.get(1)?;
                                        Ok((ip, pid))
                                    }) {
                                        engine.device_map.clear();
                                        for (ip_str, pid) in iter.flatten() {
                                            if let Ok(ip_addr) = ip_str.parse::<std::net::IpAddr>() {
                                                engine.device_map.insert(ip_addr, pid);
                                            }
                                        }
                                        println!("[\x1b[36mData Plane\x1b[0m] \x1b[32m✓\x1b[0m Hot-reloaded Device Map");
                                    }
                                }
                            }
                            if profile_id == "DEVICES_UPDATED" {
                                continue;
                            }
                        }
                        
                        // Re-fetch profile data from SQLite in WAL mode
                        match Connection::open(&db_path) {
                            Ok(conn) => {
                                // Set WAL mode to ensure we read without locking writers
                                let _ = conn.pragma_update(None, "journal_mode", "WAL");
                                
                                // 1. Fetch category bitmask
                                // Here you'd fetch the active bitmask and cache it locally in a separate structure
                                // For simplicity, we just print the event. In full impl, you'd update a `DashMap` of `ProfileLayouts`.
                                
                                // 2. Fetch custom overrides and inject them into DashMap
                                match conn.prepare("SELECT domain, action FROM custom_overrides WHERE profile_id = ?") {
                                    Ok(mut stmt) => {
                                        if let Ok(override_iter) = stmt.query_map([profile_id], |row| {
                                            let domain: String = row.get(0)?;
                                            let action: String = row.get(1)?;
                                            Ok((domain, action))
                                        }) {
                                            for (domain, action) in override_iter.flatten() {
                                                // 128 represents ALLOW, 127 represents BLOCK (all categories except allow bit)
                                                let mask = if action == "block" { 127 } else { 128 };
                                                engine.ingest_record(Some(profile_id), &domain, mask);
                                            }
                                        }

                                        // Now fetch category_bitmask for this profile
                                        if let Ok(mut prof_stmt) = conn.prepare("SELECT category_bitmask FROM profiles WHERE id = ?")
                                            && let Ok(mut iter) = prof_stmt.query_map([profile_id], |row| {
                                                let bitmask: u8 = row.get(0)?;
                                                Ok(bitmask)
                                            })
                                                && let Some(Ok(bitmask)) = iter.next() {
                                                    engine.profile_bitmasks.insert(profile_id.to_string(), bitmask);
                                                }

                                        println!("Successfully hot-swapped configuration for profile: {}", profile_id);
                                    }
                                    Err(e) => eprintln!("Failed to prepare statement: {}", e),
                                }
                            }
                            Err(e) => {
                                eprintln!("Failed to open SQLite db: {}", e);
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Pipe open error: {}. Retrying in 1s...", e);
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
        }
    });

    Ok(())
}
