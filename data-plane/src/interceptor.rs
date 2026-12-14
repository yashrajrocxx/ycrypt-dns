use anyhow::Result;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{body::Incoming as IncomingBody, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use std::sync::Arc;
use std::fs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use tokio_rustls::TlsAcceptor;
use std::collections::HashMap;
use std::sync::RwLock;
use rcgen::{CertificateParams, KeyPair};

async fn serve_block_page(req: Request<IncomingBody>) -> Result<Response<String>, hyper::http::Error> {
    let host = req.headers().get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("this domain");

    let html = format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Blocked by ycrypt DNS</title>
    <style>
        :root {{
            --ink-deep: #090909;
            --charcoal: #525252;
            --body: #737373;
            --mute: #a3a3a3;
            --canvas: #ffffff;
            --hairline: #e5e5e5;
            --hairline-strong: #d4d4d4;
            --surface-soft: #fafafa;
        }}
        body {{
            font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
            background-color: var(--surface-soft);
            color: var(--ink-deep);
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
            line-height: 1.5;
            padding: 24px;
            box-sizing: border-box;
        }}
        .brand-header {{
            font-family: "SF Pro Rounded", ui-rounded, sans-serif;
            font-size: 48px;
            font-weight: 700;
            color: var(--ink-deep);
            margin-bottom: 24px;
            letter-spacing: -2px;
            display: inline-flex;
            align-items: flex-end;
            line-height: 1;
        }}
        .brand-sub {{
            font-size: 14px;
            font-weight: 500;
            color: var(--mute);
            margin-left: 4px;
            letter-spacing: 0;
            margin-bottom: 5px;
        }}
        .container {{
            max-width: 480px;
            width: 100%;
            text-align: center;
            padding: 48px 32px;
            border: 1px solid var(--hairline);
            border-radius: 16px;
            box-shadow: 0 4px 20px -2px rgba(0, 0, 0, 0.05);
            background-color: var(--canvas);
        }}
        h1 {{
            font-size: 22px;
            font-weight: 600;
            margin-bottom: 8px;
            margin-top: 0;
            color: var(--ink-deep);
        }}
        .domain-tag {{
            display: inline-block;
            background-color: var(--surface-soft);
            border: 1px solid var(--hairline);
            color: var(--charcoal);
            padding: 6px 16px;
            border-radius: 8px;
            font-family: ui-monospace, monospace;
            font-size: 15px;
            margin: 16px 0 24px 0;
            word-break: break-all;
        }}
        p {{
            color: var(--body);
            font-size: 15px;
            margin-bottom: 0;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="brand-header">
            ycrypt<span class="brand-sub">DNS</span>
        </div>
        <h1>Connection Intercepted</h1>
        <div class="domain-tag">{}</div>
        <p>This request was securely blocked by your ycrypt network policies. The payload was dropped.</p>
    </div>
</body>
</html>"#, host);

    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("Content-Type", "text/html")
        .body(html)
}

#[derive(Debug)]
struct DynamicCertResolver {
    issuer_cert: String,
    issuer_key: String,
    cache: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl DynamicCertResolver {
    fn new(cert_path: &str, key_path: &str) -> Result<Self> {
        let issuer_cert = fs::read_to_string(cert_path)?;
        let issuer_key = fs::read_to_string(key_path)?;
        
        let cache = RwLock::new(HashMap::new());
            
        Ok(Self {
            issuer_cert,
            issuer_key,
            cache,
        })
    }

    fn generate_cert(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let key_pair = KeyPair::from_pem(&self.issuer_key).ok()?;
        let issuer = rcgen::Issuer::from_ca_cert_pem(&self.issuer_cert, key_pair).ok()?;
        
        let leaf_params = CertificateParams::new(vec![sni.to_string()]).ok()?;
        let leaf_key = KeyPair::generate().ok()?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).ok()?;
        
        let der = leaf_cert.der();
        let cert_der = CertificateDer::from_slice(der).into_owned();
        
        let key_der = leaf_key.serialize_der();
        let private_key = PrivateKeyDer::Pkcs8(key_der.into());
        let signing_key = any_supported_type(&private_key).ok()?;
        
        Some(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name().unwrap_or("localhost");
        
        if let Ok(cache) = self.cache.read()
            && let Some(cached) = cache.get(sni) {
                return Some(cached.clone());
            }
        
        if let Some(cert) = self.generate_cert(sni) {
            if let Ok(mut cache) = self.cache.write() {
                cache.insert(sni.to_string(), cert.clone());
            }
            Some(cert)
        } else {
            None
        }
    }
}

pub async fn start_interceptor() -> Result<()> {
    let resolver = DynamicCertResolver::new("config/ycrypt-root-ca.crt", "config/ycrypt-root-ca.key")?;
        
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));

    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("0.0.0.0:443").await?;
    println!("\r\x1b[1m\x1b[36m[Data Plane]\x1b[0m 🔒 HTTPS Interceptor active on \x1b[1m0.0.0.0:443\x1b[0m");

    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        
        tokio::spawn(async move {
            match acceptor.accept(stream).await {
                Ok(tls_stream) => {
                    let io = TokioIo::new(tls_stream);
                    if let Err(_err) = http1::Builder::new()
                        .serve_connection(io, service_fn(serve_block_page))
                        .await
                    {
                        // Ignore connection resets
                    }
                }
                Err(_e) => {
                    // Ignore TLS handshake errors (e.g., client doesn't trust the CA)
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{Certificate, CertificateParams, KeyPair};
    use std::fs;

    #[test]
    fn test_rcgen_api() -> Result<()> {
        let key_pem = fs::read_to_string("../../config/ycrypt-root-ca.key").unwrap();
        let cert_pem = fs::read_to_string("../../config/ycrypt-root-ca.crt").unwrap();
        
        let key_pair = KeyPair::from_pem(&key_pem).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_pem(&cert_pem, key_pair).unwrap();
        
        let leaf_params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let _leaf_pem = leaf_cert.pem();
        Ok(())
    }
}
