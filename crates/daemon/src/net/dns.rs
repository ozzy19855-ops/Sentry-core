//! Local DNS sinkhole on 127.0.0.1:53 (UDP + TCP).
//!
//! Blocked names (and every subdomain of a blocked name) get NXDOMAIN or a 0.0.0.0 / ::
//! answer; everything else is relayed verbatim to the configured upstream resolvers.
//! The blocklist is a single sorted string arena, so even 200k-entry lists stay compact.

use std::collections::VecDeque;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use shared_ipc::{BlockMode, DnsStats};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_INFLIGHT: usize = 256;
const RECENT: usize = 50;

#[derive(Default)]
pub struct Blocklist {
    arena: String,
    spans: Vec<(u32, u32)>,
}

impl Blocklist {
    pub fn from_domains(mut domains: Vec<String>) -> Self {
        domains.sort_unstable();
        domains.dedup();
        let mut arena = String::with_capacity(domains.iter().map(String::len).sum());
        let mut spans = Vec::with_capacity(domains.len());
        for d in &domains {
            let start = arena.len() as u32;
            arena.push_str(d);
            spans.push((start, d.len() as u32));
        }
        arena.shrink_to_fit();
        Self { arena, spans }
    }

    pub fn load_dir(dir: &Path) -> Self {
        let mut domains = Vec::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|e| e == "txt" || e == "hosts" || e == "list") {
                    if let Ok(text) = fs::read_to_string(entry.path()) {
                        domains.extend(text.lines().filter_map(parse_blocklist_line));
                    }
                }
            }
        }
        Self::from_domains(domains)
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    fn get(&self, i: usize) -> &str {
        let (s, l) = self.spans[i];
        &self.arena[s as usize..(s + l) as usize]
    }

    fn contains_exact(&self, name: &str) -> bool {
        let (mut lo, mut hi) = (0, self.spans.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.get(mid).cmp(name) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }

    /// True when `name` or any parent domain is listed.
    pub fn is_blocked(&self, name: &str) -> bool {
        let mut candidate = name;
        loop {
            if self.contains_exact(candidate) {
                return true;
            }
            match candidate.find('.') {
                Some(i) => candidate = &candidate[i + 1..],
                None => return false,
            }
        }
    }
}

/// Accepts hosts files, plain domain lists and Adblock-style `||domain^` rules.
pub fn parse_blocklist_line(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
        return None;
    }
    let line = line.split('#').next()?.trim();
    let token = if let Some(rule) = line.strip_prefix("||") {
        rule.trim_end_matches('^').split(['^', '$', '/']).next()?
    } else {
        let mut parts = line.split_whitespace();
        let first = parts.next()?;
        match parts.next() {
            Some(second) if first.parse::<std::net::IpAddr>().is_ok() => second,
            _ => first,
        }
    };
    let domain = token.trim_end_matches('.').to_ascii_lowercase();
    let valid = domain.contains('.')
        && domain.len() <= 253
        && domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
        && !matches!(domain.as_str(), "localhost" | "localhost.localdomain" | "broadcasthost" | "local");
    valid.then_some(domain)
}

#[derive(Default)]
struct Counters {
    queries: AtomicU64,
    blocked: AtomicU64,
    forwarded: AtomicU64,
    failures: AtomicU64,
    recent: Mutex<VecDeque<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Egress {
    #[default]
    Direct,
    Tunnel {
        interface: String,
        upstreams: Vec<SocketAddr>,
    },
    Blocked,
}

pub type SharedEgress = Arc<RwLock<Egress>>;

pub struct DnsSinkhole {
    listen: SocketAddr,
    counters: Arc<Counters>,
    blocklist: Arc<RwLock<Arc<Blocklist>>>,
    tasks: Vec<JoinHandle<()>>,
}

struct Shared {
    upstreams: Vec<SocketAddr>,
    mode: BlockMode,
    counters: Arc<Counters>,
    blocklist: Arc<RwLock<Arc<Blocklist>>>,
    permits: Semaphore,
    egress: SharedEgress,
}

impl DnsSinkhole {
    pub async fn start(
        listen: SocketAddr,
        upstreams: Vec<SocketAddr>,
        mode: BlockMode,
        blocklist: Blocklist,
        egress: SharedEgress,
    ) -> anyhow::Result<Self> {
        let udp = Arc::new(UdpSocket::bind(listen).await?);
        let tcp = TcpListener::bind(listen).await?;
        let counters = Arc::new(Counters::default());
        let blocklist = Arc::new(RwLock::new(Arc::new(blocklist)));
        let shared = Arc::new(Shared {
            upstreams,
            mode,
            counters: counters.clone(),
            blocklist: blocklist.clone(),
            permits: Semaphore::new(MAX_INFLIGHT),
            egress,
        });

        let udp_task = {
            let shared = shared.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let (n, peer) = match udp.recv_from(&mut buf).await {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!("dns recv: {e}");
                            continue;
                        }
                    };
                    let query = buf[..n].to_vec();
                    let (shared, udp) = (shared.clone(), udp.clone());
                    tokio::spawn(async move {
                        let Ok(_permit) = shared.permits.try_acquire() else { return };
                        if let Some(reply) = shared.resolve(&query, false).await {
                            let _ = udp.send_to(&reply, peer).await;
                        }
                    });
                }
            })
        };

        let tcp_task = {
            let shared = shared.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = tcp.accept().await else { continue };
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(10), serve_tcp(shared, stream)).await;
                    });
                }
            })
        };

        tracing::info!(%listen, "DNS sinkhole listening");
        Ok(Self { listen, counters, blocklist, tasks: vec![udp_task, tcp_task] })
    }

    pub fn reload(&self, blocklist: Blocklist) {
        if let Ok(mut b) = self.blocklist.write() {
            *b = Arc::new(blocklist);
        }
    }

    pub fn stats(&self) -> DnsStats {
        let c = &self.counters;
        DnsStats {
            running: true,
            listen: self.listen.to_string(),
            queries: c.queries.load(Ordering::Relaxed),
            blocked: c.blocked.load(Ordering::Relaxed),
            forwarded: c.forwarded.load(Ordering::Relaxed),
            failures: c.failures.load(Ordering::Relaxed),
            blocklist_size: self.blocklist.read().map(|b| b.len() as u64).unwrap_or(0),
            recent_blocked: c.recent.lock().map(|r| r.iter().cloned().collect()).unwrap_or_default(),
        }
    }

    pub fn stop(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

async fn serve_tcp(shared: Arc<Shared>, mut stream: TcpStream) -> std::io::Result<()> {
    loop {
        let len = match stream.read_u16().await {
            Ok(l) => l as usize,
            Err(_) => return Ok(()),
        };
        let mut query = vec![0u8; len];
        stream.read_exact(&mut query).await?;
        let Some(reply) = shared.resolve(&query, true).await else { return Ok(()) };
        stream.write_u16(reply.len() as u16).await?;
        stream.write_all(&reply).await?;
    }
}

impl Shared {
    async fn resolve(&self, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
        self.counters.queries.fetch_add(1, Ordering::Relaxed);
        let question = parse_question(query)?;
        let blocked = self.blocklist.read().map(|b| b.is_blocked(&question.name)).unwrap_or(false);
        if blocked {
            self.counters.blocked.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut r) = self.counters.recent.lock() {
                if r.len() >= RECENT {
                    r.pop_front();
                }
                r.push_back(question.name.clone());
            }
            return Some(blocked_response(query, &question, self.mode));
        }
        let egress = match self.egress.read() {
            Ok(e) => e.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        let (upstreams, interface): (&[SocketAddr], Option<&str>) = match &egress {
            Egress::Direct => (&self.upstreams, None),
            Egress::Tunnel { interface, upstreams } => (upstreams, Some(interface)),
            Egress::Blocked => (&[], None),
        };
        for upstream in upstreams {
            let result = if tcp {
                forward_tcp(*upstream, interface, query).await
            } else {
                forward_udp(*upstream, interface, query).await
            };
            match result {
                Ok(reply) => {
                    self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                    return Some(reply);
                }
                Err(e) => tracing::debug!("upstream {upstream} failed: {e}"),
            }
        }
        self.counters.failures.fetch_add(1, Ordering::Relaxed);
        Some(servfail(query, &question))
    }
}

fn pinned_interface(upstream: SocketAddr, interface: Option<&str>) -> Option<&str> {
    interface.filter(|_| !upstream.ip().is_loopback())
}

async fn forward_udp(upstream: SocketAddr, interface: Option<&str>, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let bind: SocketAddr =
        if upstream.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    let sock = UdpSocket::bind(bind).await?;
    if let Some(interface) = pinned_interface(upstream, interface) {
        platform_os::bind_to_interface(&sock, interface, upstream.is_ipv6()).map_err(std::io::Error::other)?;
    }
    sock.connect(upstream).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(UPSTREAM_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream timeout"))??;
    // The reply must answer our query id.
    if n < 12 || buf[..2] != query[..2] {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "mismatched reply"));
    }
    buf.truncate(n);
    Ok(buf)
}

async fn forward_tcp(upstream: SocketAddr, interface: Option<&str>, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let fut = async {
        let socket = if upstream.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if let Some(interface) = pinned_interface(upstream, interface) {
            platform_os::bind_to_interface(&socket, interface, upstream.is_ipv6()).map_err(std::io::Error::other)?;
        }
        let mut s = socket.connect(upstream).await?;
        s.write_u16(query.len() as u16).await?;
        s.write_all(query).await?;
        let len = s.read_u16().await? as usize;
        let mut reply = vec![0u8; len];
        s.read_exact(&mut reply).await?;
        Ok::<_, std::io::Error>(reply)
    };
    tokio::time::timeout(UPSTREAM_TIMEOUT, fut)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream timeout"))?
}

#[derive(Debug, PartialEq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    /// Byte offset just past the first question (QNAME + QTYPE + QCLASS).
    pub end: usize,
}

pub fn parse_question(msg: &[u8]) -> Option<Question> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if flags & 0x8000 != 0 || qdcount == 0 {
        return None;
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let label = msg.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
        if pos > 12 + 255 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
    msg.get(pos + 3)?;
    Some(Question { name: labels.join("."), qtype, end: pos + 4 })
}

fn header_reply(query: &[u8], rcode: u8, ancount: u16) -> Vec<u8> {
    let rd = query[2] & 0x01;
    let opcode = query[2] & 0x78;
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&query[..2]);
    out.push(0x80 | opcode | rd);
    out.push(0x80 | (rcode & 0x0f));
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

pub fn blocked_response(query: &[u8], q: &Question, mode: BlockMode) -> Vec<u8> {
    const A: u16 = 1;
    const AAAA: u16 = 28;
    let answer: Option<&[u8]> = match (mode, q.qtype) {
        (BlockMode::ZeroIp, A) => Some(&[0, 0, 0, 0]),
        (BlockMode::ZeroIp, AAAA) => Some(&[0u8; 16]),
        _ => None,
    };
    let rcode = if mode == BlockMode::NxDomain { 3 } else { 0 };
    let mut out = header_reply(query, rcode, u16::from(answer.is_some()));
    out.extend_from_slice(&query[12..q.end]);
    if let Some(rdata) = answer {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

fn servfail(query: &[u8], q: &Question) -> Vec<u8> {
    let mut out = header_reply(query, 2, 0);
    out.extend_from_slice(&query[12..q.end]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn parses_blocklist_formats() {
        assert_eq!(parse_blocklist_line("0.0.0.0 ads.example.com"), Some("ads.example.com".into()));
        assert_eq!(parse_blocklist_line("||tracker.example.net^"), Some("tracker.example.net".into()));
        assert_eq!(parse_blocklist_line("Metrics.Example.org # note"), Some("metrics.example.org".into()));
        assert_eq!(parse_blocklist_line("127.0.0.1 localhost"), None);
        assert_eq!(parse_blocklist_line("# comment"), None);
    }

    #[test]
    fn suffix_matching() {
        let bl = Blocklist::from_domains(vec!["doubleclick.net".into(), "ads.example.com".into()]);
        assert!(bl.is_blocked("doubleclick.net"));
        assert!(bl.is_blocked("stats.g.doubleclick.net"));
        assert!(bl.is_blocked("x.ads.example.com"));
        assert!(!bl.is_blocked("example.com"));
        assert!(!bl.is_blocked("notdoubleclick.net"));
    }

    #[test]
    fn builds_nxdomain_and_zero_answers() {
        let q = query("ads.example.com", 1);
        let parsed = parse_question(&q).unwrap();
        assert_eq!(parsed.name, "ads.example.com");
        let nx = blocked_response(&q, &parsed, BlockMode::NxDomain);
        assert_eq!(&nx[..2], &[0xAB, 0xCD]);
        assert_eq!(nx[3] & 0x0f, 3);
        assert_eq!(u16::from_be_bytes([nx[6], nx[7]]), 0);
        let zero = blocked_response(&q, &parsed, BlockMode::ZeroIp);
        assert_eq!(u16::from_be_bytes([zero[6], zero[7]]), 1);
        assert_eq!(&zero[zero.len() - 4..], &[0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn serves_blocked_query_over_udp() {
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let listen: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let bl = Blocklist::from_domains(vec!["blocked.test".into()]);
        let sink = DnsSinkhole::start(listen, vec![], BlockMode::NxDomain, bl, SharedEgress::default()).await.unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&query("cdn.blocked.test", 1), listen).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await.unwrap().unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, 3);
        let stats = sink.stats();
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.recent_blocked, vec!["cdn.blocked.test".to_string()]);
        sink.stop();
    }

    async fn ask(listen: SocketAddr, name: &str) -> u8 {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&query(name, 1), listen).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await.unwrap().unwrap();
        assert!(n >= 12);
        buf[3] & 0x0f
    }

    #[tokio::test]
    async fn follows_the_egress_policy() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                buf[2] |= 0x80;
                let _ = upstream.send_to(&buf[..n], peer).await;
            }
        });
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let listen: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let egress = SharedEgress::default();
        let sink =
            DnsSinkhole::start(listen, vec![upstream_addr], BlockMode::NxDomain, Blocklist::default(), egress.clone())
                .await
                .unwrap();

        assert_eq!(ask(listen, "example.test").await, 0);
        *egress.write().unwrap() = Egress::Blocked;
        assert_eq!(ask(listen, "example.test").await, 2);
        *egress.write().unwrap() =
            Egress::Tunnel { interface: "no-such-link".into(), upstreams: vec!["192.0.2.1:53".parse().unwrap()] };
        assert_eq!(ask(listen, "example.test").await, 2);
        *egress.write().unwrap() = Egress::Tunnel { interface: "no-such-link".into(), upstreams: vec![upstream_addr] };
        assert_eq!(ask(listen, "example.test").await, 0);
        assert_eq!(sink.stats().forwarded, 2);
        sink.stop();
    }
}
