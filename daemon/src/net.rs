//! One DNS lookup, every answer checked, and the checked IP literal dialled.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{Error, Result};

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str) -> BoxFuture<io::Result<Vec<IpAddr>>>;
}

pub trait Dialer: Send + Sync {
    fn dial(&self, address: SocketAddr) -> BoxFuture<io::Result<TcpStream>>;
}

pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> BoxFuture<io::Result<Vec<IpAddr>>> {
        let host = host.to_string();
        Box::pin(async move {
            let found = tokio::net::lookup_host((host, 0)).await?;
            Ok(found.map(|address| address.ip()).collect())
        })
    }
}

pub struct DirectDialer;

impl Dialer for DirectDialer {
    fn dial(&self, address: SocketAddr) -> BoxFuture<io::Result<TcpStream>> {
        Box::pin(TcpStream::connect(address))
    }
}

/// Why an address may not be reached, or `None` if it is globally routable.
pub fn blocked(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(ip) => blocked_v4(ip),
        IpAddr::V6(ip) => blocked_v6(ip),
    }
}

fn blocked_v4(ip: Ipv4Addr) -> Option<&'static str> {
    Some(match ip.octets() {
        [0, ..] => "unspecified",
        [127, ..] => "loopback",
        [10, ..] | [172, 16..=31, ..] | [192, 168, ..] => "private",
        [169, 254, ..] => "link-local or cloud metadata",
        [100, 64..=127, ..] => "carrier-grade NAT",
        [192, 0, 0, _] | [198, 18..=19, ..] => "special purpose",
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => "documentation",
        // Azure's host agent answers on this public-looking address.
        [168, 63, 129, 16] => "cloud metadata",
        [224..=239, ..] => "multicast",
        [240..=255, ..] => "reserved or broadcast",
        _ => return None,
    })
}

fn blocked_v6(ip: Ipv6Addr) -> Option<&'static str> {
    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    // Only global unicast is reachable; every tunnel or mapping that could carry
    // an IPv4 address past the IPv4 rules is refused whole.
    Some(match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, ..] => "IPv4-mapped IPv6",
        [0x2002, ..] => "6to4",
        [0x2001, 0, ..] => "Teredo",
        [0x2001, 0xdb8, ..] | [0x3fff, 0..=0x0fff, ..] => "documentation",
        [0x2001, 0x0001..=0x01ff, ..] => "special purpose",
        [0xfc00..=0xfdff, ..] => "unique local",
        [0xfe80..=0xfebf, ..] => "link-local",
        [0xff00..=0xffff, ..] => "multicast",
        [0x2000..=0x3fff, ..] => return None,
        _ => "not global unicast",
    })
}

/// Plain or TLS stream.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

#[derive(Clone)]
pub struct Connector {
    resolver: Arc<dyn Resolver>,
    dialer: Arc<dyn Dialer>,
    tls: TlsConnector,
}

impl Connector {
    /// `extra_roots` adds private CAs. Verification itself cannot be turned off.
    pub fn new(
        resolver: Arc<dyn Resolver>,
        dialer: Arc<dyn Dialer>,
        extra_roots: &[rustls::pki_types::CertificateDer<'static>],
    ) -> Result<Self> {
        let tls_error = |error: rustls::Error| Error::new("TLS_CONFIG", error.to_string());
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        for root in extra_roots {
            roots.add(root.clone()).map_err(tls_error)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(tls_error)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            resolver,
            dialer,
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    pub fn system(extra_roots: &[rustls::pki_types::CertificateDer<'static>]) -> Result<Self> {
        Self::new(
            Arc::new(SystemResolver),
            Arc::new(DirectDialer),
            extra_roots,
        )
    }

    /// Resolves once and refuses the host if *any* answer is blocked.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let addresses = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => self
                .resolver
                .resolve(host)
                .await
                .map_err(|error| Error::io(&format!("DNS lookup of {host}"), error))?,
        };
        if addresses.is_empty() {
            crate::fail!("DNS_FAILED", "{host} has no addresses");
        }
        for ip in &addresses {
            if let Some(why) = blocked(*ip) {
                crate::fail!("ADDRESS_BLOCKED", "{host} resolves to {ip}, which is {why}");
            }
        }
        Ok(addresses)
    }

    /// Connects to a validated literal address. The name is used only for TLS.
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        tls: bool,
        timeout: Duration,
    ) -> Result<Box<dyn Stream>> {
        let connect = async {
            let mut last = Error::new("CONNECT_FAILED", format!("cannot connect to {host}"));
            for ip in self.resolve(host).await? {
                match self.dialer.dial(SocketAddr::new(ip, port)).await {
                    Ok(stream) => return self.secure(host, stream, tls).await,
                    Err(error) => {
                        last = Error::new("CONNECT_FAILED", format!("{host} at {ip}: {error}"));
                    }
                }
            }
            Err(last)
        };
        tokio::time::timeout(timeout, connect)
            .await
            .map_err(|_| Error::new("CONNECT_FAILED", format!("{host}: connect timed out")))?
    }

    async fn secure(&self, host: &str, stream: TcpStream, tls: bool) -> Result<Box<dyn Stream>> {
        let _ = stream.set_nodelay(true);
        if !tls {
            return Ok(Box::new(stream));
        }
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| Error::new("CONNECT_FAILED", "host is not a valid TLS name"))?;
        let stream = self
            .tls
            .connect(name, stream)
            .await
            .map_err(|error| Error::new("CONNECT_FAILED", format!("TLS to {host}: {error}")))?;
        Ok(Box::new(stream))
    }
}

/// A loopback-only connection for a local upstream the policy names explicitly.
pub async fn connect_loopback(address: SocketAddr, timeout: Duration) -> Result<Box<dyn Stream>> {
    if !address.ip().is_loopback() {
        crate::fail!("ADDRESS_BLOCKED", "{address} is not a loopback address");
    }
    let stream = tokio::time::timeout(timeout, TcpStream::connect(address))
        .await
        .map_err(|_| Error::new("CONNECT_FAILED", "connect timed out"))?
        .map_err(|error| Error::new("CONNECT_FAILED", format!("{address}: {error}")))?;
    let _ = stream.set_nodelay(true);
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_non_public_range_is_blocked() {
        for ip in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.170.2",
            "100.64.0.1",
            "100.127.255.255",
            "100.100.100.200",
            "168.63.129.16",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.1",
            "203.0.113.7",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(blocked(ip.parse().unwrap()).is_some(), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "192.167.1.1",
            "2606:4700:4700::1111",
            "2a00:1450:4009::200e",
        ] {
            assert!(blocked(ip.parse().unwrap()).is_none(), "{ip}");
        }
    }
}
