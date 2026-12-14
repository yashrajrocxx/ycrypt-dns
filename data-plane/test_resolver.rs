use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};

#[tokio::main]
async fn main() {
    let mut opts = ResolverOpts::default();
    opts.timeout = std::time::Duration::from_secs(2);
    let resolver = TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), opts);
    let e = resolver.lookup_ip("thisdomainliterallycannotexist12345.com").await.unwrap_err();
    println!("{:?}", e.kind());
}
