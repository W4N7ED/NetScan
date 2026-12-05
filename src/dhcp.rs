//! Petit serveur DHCP : distribue les adresses d'une plage aux appareils branchés sur une
//! carte en IP fixe (PC relié directement à un appareil, ou switch sans autre serveur DHCP).

use crate::{netcfg, scanner};
use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Durée des baux : les appareils gardent leur adresse un jour, même serveur arrêté.
const LEASE: Duration = Duration::from_secs(24 * 3600);
/// Une adresse proposée reste réservée le temps que l'appareil la demande.
const OFFER_HOLD: Duration = Duration::from_secs(60);
const MAGIC: [u8; 4] = [99, 130, 83, 99];

// Types de message (option 53).
const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const DECLINE: u8 = 4;
const ACK: u8 = 5;
const NAK: u8 = 6;
const RELEASE: u8 = 7;

pub struct Config {
    /// Adresse de ce PC sur le réseau servi (celle de la carte).
    pub server: Ipv4Addr,
    pub prefix: u8,
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

/// Adresse attribuée à un appareil.
pub struct Lease {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub name: Option<String>,
    /// Heure de l'attribution (« 14:31:20 »).
    pub at: String,
}

pub enum Event {
    Lease(Lease),
    /// L'appareil a rendu son adresse.
    Released([u8; 6]),
    /// Un autre serveur DHCP répond sur ce réseau.
    OtherServer(Ipv4Addr),
}

/// Serveur en marche ; il s'arrête quand on le lâche.
pub struct Server {
    stop: Arc<AtomicBool>,
    rx: Receiver<Event>,
}

impl Server {
    pub fn try_recv(&self) -> Option<Event> {
        self.rx.try_recv().ok()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Démarre le serveur sur l'adresse de la carte. `notify` est appelé à chaque événement.
pub fn start(cfg: Config, notify: impl Fn() + Send + 'static) -> Result<Server, String> {
    let sock = UdpSocket::bind((cfg.server, 67)).map_err(|e| format!("port 67 indisponible ({e})"))?;
    sock.set_broadcast(true)
        .and_then(|()| sock.set_read_timeout(Some(Duration::from_millis(300))))
        .map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let halt = stop.clone();
    std::thread::spawn(move || {
        let mut leases = HashMap::new();
        let mut buf = [0u8; 1500];
        while !halt.load(Ordering::Relaxed) {
            let Ok(n) = sock.recv(&mut buf) else { continue };
            let Some(req) = Request::parse(&buf[..n]) else { continue };
            let (answer, event) = handle(&cfg, &mut leases, &req);
            // Diffusion : l'appareil n'a pas encore d'adresse.
            if let Some(p) = answer {
                let _ = sock.send_to(&p, (Ipv4Addr::BROADCAST, 68));
            }
            if let Some(e) = event {
                let _ = tx.send(e);
                notify();
            }
        }
    });
    Ok(Server { stop, rx })
}

/// Adresses réservées : adresse → (MAC, fin de validité).
type Leases = HashMap<Ipv4Addr, ([u8; 6], Instant)>;

fn handle(cfg: &Config, leases: &mut Leases, r: &Request) -> (Option<Vec<u8>>, Option<Event>) {
    let now = Instant::now();
    let in_pool = |ip: Ipv4Addr| {
        (u32::from(cfg.first)..=u32::from(cfg.last)).contains(&u32::from(ip))
            && ip != cfg.server
            && Some(ip) != cfg.gateway
    };
    let free = |leases: &Leases, ip: Ipv4Addr| leases.get(&ip).is_none_or(|l| l.0 == r.mac || l.1 < now);
    match r.kind {
        DISCOVER => {
            // Même adresse qu'avant pour cet appareil, sinon celle qu'il demande, sinon la
            // première libre qui ne répond pas au ping (appareil en IP fixe).
            let ip = leases
                .iter()
                .find(|(_, l)| l.0 == r.mac)
                .map(|(ip, _)| *ip)
                .or(r.requested.filter(|ip| in_pool(*ip) && free(leases, *ip)))
                .or_else(|| {
                    (u32::from(cfg.first)..=u32::from(cfg.last)).map(Ipv4Addr::from).find(|ip| {
                        in_pool(*ip)
                            && free(leases, *ip)
                            && scanner::sys::ping(*ip, Duration::from_millis(300)).is_none()
                    })
                });
            let Some(ip) = ip else { return (None, None) }; // plage pleine
            leases.insert(ip, (r.mac, now + OFFER_HOLD));
            (Some(reply(cfg, r, OFFER, ip)), None)
        }
        REQUEST => {
            // L'appareil a choisi la proposition d'un autre serveur.
            if let Some(other) = r.server_id.filter(|s| *s != cfg.server) {
                return (None, Some(Event::OtherServer(other)));
            }
            let ip = r.requested.unwrap_or(r.ciaddr);
            // Adresse de ce réseau hors de la plage (sauf celle du PC ou de la passerelle, à
            // refuser) : appareil inconnu, on se tait (RFC 2131).
            let net = |a: Ipv4Addr| u32::from(a) & u32::from(netcfg::mask_of(cfg.prefix));
            if !in_pool(ip) && ip != cfg.server && Some(ip) != cfg.gateway && net(ip) == net(cfg.server) {
                return (None, None);
            }
            // Autre réseau, ou adresse prise par un autre appareil : refus.
            if !in_pool(ip) || !free(leases, ip) {
                return (Some(reply(cfg, r, NAK, Ipv4Addr::UNSPECIFIED)), None);
            }
            leases.retain(|_, l| l.0 != r.mac);
            leases.insert(ip, (r.mac, now + LEASE));
            let at = chrono::Local::now().format("%H:%M:%S").to_string();
            let lease = Lease { mac: r.mac, ip, name: r.name.clone(), at };
            (Some(reply(cfg, r, ACK, ip)), Some(Event::Lease(lease)))
        }
        RELEASE => {
            leases.retain(|_, l| l.0 != r.mac);
            (None, Some(Event::Released(r.mac)))
        }
        DECLINE => {
            // Adresse déjà prise par un appareil en IP fixe : mise de côté.
            if let Some(ip) = r.requested {
                leases.insert(ip, ([0; 6], now + LEASE));
            }
            (None, None)
        }
        _ => (None, None),
    }
}

/// Demande d'un appareil (champs utiles du paquet).
struct Request {
    xid: [u8; 4],
    flags: [u8; 2],
    ciaddr: Ipv4Addr,
    chaddr: [u8; 16],
    mac: [u8; 6],
    kind: u8,
    requested: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    name: Option<String>,
}

impl Request {
    fn parse(p: &[u8]) -> Option<Self> {
        if p.len() < 240 || p[..3] != [1, 1, 6] || p[236..240] != MAGIC {
            return None;
        }
        let ip = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
        let mut r = Request {
            xid: p[4..8].try_into().ok()?,
            flags: p[10..12].try_into().ok()?,
            ciaddr: ip(&p[12..16]),
            chaddr: p[28..44].try_into().ok()?,
            mac: p[28..34].try_into().ok()?,
            kind: 0,
            requested: None,
            server_id: None,
            name: None,
        };
        let mut i = 240;
        while let Some(&code) = p.get(i) {
            if code == 0 {
                i += 1;
                continue;
            }
            if code == 255 {
                break;
            }
            let len = *p.get(i + 1)? as usize;
            let v = p.get(i + 2..i + 2 + len)?;
            match (code, len) {
                (53, 1) => r.kind = v[0],
                (50, 4) => r.requested = Some(ip(v)),
                (54, 4) => r.server_id = Some(ip(v)),
                (12, _) => r.name = Some(String::from_utf8_lossy(v).into_owned()),
                _ => {}
            }
            i += 2 + len;
        }
        Some(r)
    }
}

fn reply(cfg: &Config, r: &Request, kind: u8, yiaddr: Ipv4Addr) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[..3].copy_from_slice(&[2, 1, 6]);
    p[4..8].copy_from_slice(&r.xid);
    p[10..12].copy_from_slice(&r.flags);
    if kind == ACK {
        p[12..16].copy_from_slice(&r.ciaddr.octets());
    }
    p[16..20].copy_from_slice(&yiaddr.octets());
    p[28..44].copy_from_slice(&r.chaddr);
    p[236..240].copy_from_slice(&MAGIC);
    let mut opt = |code: u8, v: &[u8]| {
        p.push(code);
        p.push(v.len() as u8);
        p.extend_from_slice(v);
    };
    opt(53, &[kind]);
    opt(54, &cfg.server.octets());
    if kind != NAK {
        opt(51, &(LEASE.as_secs() as u32).to_be_bytes());
        opt(1, &netcfg::mask_of(cfg.prefix).octets());
        if let Some(g) = cfg.gateway {
            opt(3, &g.octets());
        }
        if !cfg.dns.is_empty() {
            opt(6, &cfg.dns.iter().flat_map(|d| d.octets()).collect::<Vec<u8>>());
        }
    }
    p.push(255);
    p.resize(p.len().max(300), 0); // taille minimale d'un paquet BOOTP
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// Paquet envoyé par un appareil : type, MAC, adresse demandée.
    fn packet(kind: u8, mac: u8, requested: Option<&str>) -> Request {
        let mut p = vec![0u8; 240];
        p[..3].copy_from_slice(&[1, 1, 6]);
        p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
        p[236..240].copy_from_slice(&MAGIC);
        p.extend_from_slice(&[53, 1, kind]);
        if let Some(r) = requested {
            p.extend_from_slice(&[50, 4]);
            p.extend_from_slice(&ip(r).octets());
        }
        p.extend_from_slice(&[12, 3, b'c', b'a', b'm', 255]);
        Request::parse(&p).unwrap()
    }

    #[test]
    fn exchange() {
        let cfg = Config {
            server: ip("192.168.10.1"),
            prefix: 24,
            first: ip("192.168.10.100"),
            last: ip("192.168.10.200"),
            gateway: None,
            dns: vec![ip("1.1.1.1")],
        };
        let mut leases = Leases::new();
        // Proposition puis attribution de l'adresse demandée.
        let (offer, _) = handle(&cfg, &mut leases, &packet(DISCOVER, 1, Some("192.168.10.150")));
        let offer = offer.unwrap();
        assert_eq!((offer[0], &offer[16..20]), (2, &[192, 168, 10, 150][..]));
        assert_eq!(&offer[240..243], &[53, 1, OFFER]);
        let (ack, event) = handle(&cfg, &mut leases, &packet(REQUEST, 1, Some("192.168.10.150")));
        assert_eq!(&ack.unwrap()[240..243], &[53, 1, ACK]);
        let Some(Event::Lease(l)) = event else { panic!() };
        assert_eq!((l.ip, l.name.as_deref()), (ip("192.168.10.150"), Some("cam")));
        // Adresse déjà prise par un autre appareil, ou hors plage : refus.
        let (nak, _) = handle(&cfg, &mut leases, &packet(REQUEST, 2, Some("192.168.10.150")));
        assert_eq!(&nak.unwrap()[240..243], &[53, 1, NAK]);
        let (nak, _) = handle(&cfg, &mut leases, &packet(REQUEST, 3, Some("192.168.1.28")));
        assert_eq!(&nak.unwrap()[240..243], &[53, 1, NAK]);
        assert!(handle(&cfg, &mut leases, &packet(REQUEST, 3, Some("192.168.10.20"))).0.is_none());
        // Adresse rendue : de nouveau libre.
        handle(&cfg, &mut leases, &packet(RELEASE, 1, None));
        let (ack, _) = handle(&cfg, &mut leases, &packet(REQUEST, 2, Some("192.168.10.150")));
        assert_eq!(&ack.unwrap()[240..243], &[53, 1, ACK]);
    }
}
