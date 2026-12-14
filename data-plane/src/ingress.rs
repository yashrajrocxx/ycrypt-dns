use anyhow::Result;
use moka::future::Cache;
use std::time::Duration;
use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};

use hickory_proto::rr::{Record, RecordType};

pub struct ProxyEngine {
    pub lru_cache: Cache<String, Vec<Record>>,
    pub resolver: TokioAsyncResolver,
}

impl ProxyEngine {
    pub fn new() -> Self {
        let lru_cache = Cache::builder()
            .max_capacity(100_000)
            .time_to_live(Duration::from_secs(300))
            .build();

        let mut config = ResolverConfig::new();
        
        for ns in ResolverConfig::cloudflare().name_servers() {
            config.add_name_server(ns.clone());
        }
        for ns in ResolverConfig::google().name_servers() {
            config.add_name_server(ns.clone());
        }
        for ns in ResolverConfig::quad9().name_servers() {
            config.add_name_server(ns.clone());
        }

        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_millis(1500);
        opts.attempts = 2;
        opts.num_concurrent_reqs = 2; // Query 2 upstream servers at once for speed

        let resolver = TokioAsyncResolver::tokio(config, opts);

        Self {
            lru_cache,
            resolver,
        }
    }

    pub async fn resolve_raw(&self, domain: &str, record_type: RecordType) -> Result<Vec<Record>> {
        let cache_key = format!("{}:{}", domain, record_type);
        if let Some(cached) = self.lru_cache.get(&cache_key).await {
            return Ok(cached);
        }

        match self.resolver.lookup(domain.to_string(), record_type).await {
            Ok(response) => {
                let records: Vec<Record> = response.record_iter().cloned().collect();
                self.lru_cache.insert(cache_key, records.clone()).await;
                Ok(records)
            }
            Err(e) => {
                if matches!(e.kind(), hickory_resolver::error::ResolveErrorKind::NoRecordsFound { .. }) {
                    return Err(e.into());
                }
                Err(e.into())
            }
        }
    }
}
