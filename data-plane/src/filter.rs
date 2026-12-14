#![allow(dead_code)]
use dashmap::DashMap;
use std::sync::Arc;
use url::Url;

pub const CAT_AD: u8 = 1;
pub const CAT_PORN: u8 = 2;
pub const CAT_MALWARE: u8 = 4;
pub const CAT_GAMBLING: u8 = 8;
pub const CAT_SOCIAL: u8 = 16;

/// The central storage for O(1) concurrent lookups.
/// Keys: "global:{domain}" or "custom:{profile_id}:{domain}"
/// Values: A u8 bitmask of categories the domain falls into.
pub struct BlockEngine {
    // The core memory structure optimized for lock-free read-heavy concurrency
    pub global_map: Arc<DashMap<String, u8>>,
    pub custom_map: Arc<DashMap<String, u8>>,
    pub profile_bitmasks: Arc<DashMap<String, u8>>,
    // Explicit IP -> Profile mapping
    pub device_map: Arc<DashMap<std::net::IpAddr, String>>,
    // Active IP Tracking: IP -> (ProfileId, LastSeenSecs, QueryCount)
    pub active_ips: Arc<DashMap<std::net::IpAddr, (String, u64, u64)>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BlockReason {
    NotBlocked,
    SilentDrop, // Ads, Malware
    Intercept,  // Custom, Adult, Social, Gambling
}

impl BlockEngine {
    pub fn new() -> Self {
        Self {
            global_map: Arc::new(DashMap::new()),
            custom_map: Arc::new(DashMap::new()),
            profile_bitmasks: Arc::new(DashMap::new()),
            device_map: Arc::new(DashMap::new()),
            active_ips: Arc::new(DashMap::new()),
        }
    }

    /// Stage 1: Syntax Normalization
    /// Cleans ad-block syntaxes, protocols, paths, query params, etc.
    pub fn normalize_domain(raw: &str) -> Option<String> {
        let mut clean = raw.trim().to_lowercase();
        
        // Remove common adblock prefixes
        if clean.starts_with("||") {
            clean = clean[2..].to_string();
        } else if clean.starts_with("@@||") {
            clean = clean[4..].to_string();
        }
        
        // Remove common adblock suffixes
        if clean.ends_with('^') {
            clean.pop();
        }
        
        // Handle full URLs
        if clean.starts_with("http://") || clean.starts_with("https://") {
            if let Ok(parsed) = Url::parse(&clean) {
                if let Some(host) = parsed.host_str() {
                    clean = host.to_string();
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        
        // Remove paths or inline comments if they exist and it wasn't a valid URL
        if let Some(idx) = clean.find('/') {
            clean.truncate(idx);
        }
        
        // Exclude empty or clearly invalid strings
        if clean.is_empty() || !clean.contains('.') {
            return None;
        }

        Some(clean)
    }

    /// Stage 2 & 3: Aggressive Deduplication, Flag Merging & Structural Preservation
    pub fn ingest_record(&self, profile_id: Option<&str>, raw_domain: &str, category: u8) {
        if let Some(clean_domain) = Self::normalize_domain(raw_domain) {
            match profile_id {
                Some(pid) => {
                    let key = format!("{}:{}", pid, clean_domain);
                    self.custom_map.entry(key)
                        .and_modify(|existing_mask| *existing_mask |= category)
                        .or_insert(category);
                },
                None => {
                    self.global_map.entry(clean_domain)
                        .and_modify(|existing_mask| *existing_mask |= category)
                        .or_insert(category);
                }
            }
        }
    }

    /// Evaluate a domain against a specific profile's bitmask layout.
    /// profile_layout is the bitmask of categories the profile wants to block.
    pub fn evaluate(&self, profile_id: &str, domain: &str, profile_layout: u8) -> BlockReason {
        // Deepest subdomain parts -> root
        let parts: Vec<&str> = domain.split('.').collect();
        let num_parts = parts.len();

        for i in 0..num_parts {
            let check_domain = parts[i..].join(".");
            
            // Step 1: Query custom user overrides
            let custom_key = format!("{}:{}", profile_id, check_domain);
            if let Some(mask) = self.custom_map.get(&custom_key) {
                let mask_val = *mask.value();
                if (mask_val & 128) != 0 {
                    return BlockReason::NotBlocked;
                } else if (mask_val & 127) != 0 {
                    return BlockReason::Intercept;
                }
            }
            
            // Step 2: Query Global Map
            if let Some(mask) = self.global_map.get(&check_domain) {
                let mask_val = *mask.value();
                if (mask_val & profile_layout) != 0 {
                    // Check if it's an ad/malware or an interceptable category
                    // 1 = Ad, 2 = Malware
                    if (mask_val & 1) != 0 || (mask_val & 4) != 0 {
                        return BlockReason::SilentDrop;
                    } else {
                        return BlockReason::Intercept;
                    }
                }
            }
        }

        BlockReason::NotBlocked
    }

    /// Load blocklists from disk in bulk for O(1) ingestion speed.
    pub fn load_from_disk(&self, file_path: &str, category: u8) -> std::io::Result<usize> {
        use std::fs::File;
        use std::io::{BufRead, BufReader};
        
        let file = File::open(file_path)?;
        let reader = BufReader::new(file);
        
        let mut count = 0;
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            // Skip comments and empty lines
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                continue;
            }
            
            // Usually hosts files format: 0.0.0.0 example.com
            // Or uBlock: ||example.com^
            let domain_part = if let Some(stripped) = trimmed.strip_prefix("0.0.0.0 ") {
                stripped.trim()
            } else if let Some(stripped) = trimmed.strip_prefix("127.0.0.1 ") {
                stripped.trim()
            } else {
                trimmed
            };
            
            self.ingest_record(None, domain_part, category);
            count += 1;
        }
        
        Ok(count)
    }
}
