//! Cartes réseau de ce PC : lecture de leur configuration (IPv4, passerelle, DNS, IPv6)
//! et modification. NetScan tourne sans droits : chaque modification passe par un script
//! PowerShell lancé en administrateur, après confirmation dans la fenêtre Windows (UAC).

use crate::scanner;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED, IP_ADAPTER_IPV6_ENABLED,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

/// Une carte réseau et sa configuration actuelle.
#[derive(Clone, Debug)]
pub struct Adapter {
    /// Index de l'interface : c'est lui qui désigne la carte dans les commandes.
    pub index: u32,
    /// Nom donné par Windows (« Ethernet », « Wi-Fi »).
    pub name: String,
    /// Modèle de la carte.
    pub description: String,
    pub mac: Option<[u8; 6]>,
    /// Câble branché ou Wi-Fi connecté.
    pub up: bool,
    /// Carte physique (ni Hyper-V, ni WSL, ni VPN…).
    pub physical: bool,
    pub dhcp: bool,
    pub ipv6: bool,
    /// Adresses IPv4 utilisables, avec la longueur du masque.
    pub addrs: Vec<(Ipv4Addr, u8)>,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

/// Configuration IPv4 à appliquer.
#[derive(Debug, PartialEq)]
pub enum Ipv4Cfg {
    Dhcp,
    Static { ip: Ipv4Addr, prefix: u8, gateway: Option<Ipv4Addr>, dns: Vec<Ipv4Addr> },
}

// ---------------------------------------------------------------------------
// Lecture
// ---------------------------------------------------------------------------

/// Cartes réseau (hors boucle locale et tunnels) : connectées, physiques et filaires en premier.
pub fn adapters() -> Vec<Adapter> {
    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_WIFI: u32 = 71;
    const IF_TYPE_LOOPBACK: u32 = 24;
    const IF_TYPE_TUNNEL: u32 = 131;
    const OPER_UP: i32 = 1;
    const DAD_PREFERRED: i32 = 4;

    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64>;
    loop {
        buf = vec![0; size as usize / 8 + 1];
        let rc = unsafe {
            GetAdaptersAddresses(AF_INET as u32, flags, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size)
        };
        match rc {
            0 => break,
            111 => continue, // ERROR_BUFFER_OVERFLOW : `size` donne la taille nécessaire
            _ => return Vec::new(),
        }
    }

    let mut list = Vec::new();
    let mut next = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while let Some(a) = unsafe { next.as_ref() } {
        next = a.Next;
        if a.IfType == IF_TYPE_LOOPBACK || a.IfType == IF_TYPE_TUNNEL {
            continue;
        }
        let mut addrs = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while let Some(x) = unsafe { u.as_ref() } {
            if x.DadState == DAD_PREFERRED {
                addrs.extend(ipv4(&x.Address).map(|ip| (ip, x.OnLinkPrefixLength)));
            }
            u = x.Next;
        }
        let mut dns = Vec::new();
        let mut d = a.FirstDnsServerAddress;
        while let Some(x) = unsafe { d.as_ref() } {
            dns.extend(ipv4(&x.Address));
            d = x.Next;
        }
        let (name, description) = (wide_str(a.FriendlyName), wide_str(a.Description));
        let physical = matches!(a.IfType, IF_TYPE_ETHERNET | IF_TYPE_WIFI)
            && !scanner::is_virtual(&name)
            && !scanner::is_virtual(&description);
        let up = a.OperStatus == OPER_UP;
        let flags = unsafe { a.Anonymous2.Flags };
        let m = a.PhysicalAddress;
        list.push((
            (!up, !physical, a.IfType != IF_TYPE_ETHERNET),
            Adapter {
                index: unsafe { a.Anonymous1.Anonymous.IfIndex },
                name,
                description,
                mac: (a.PhysicalAddressLength == 6).then_some([m[0], m[1], m[2], m[3], m[4], m[5]]),
                up,
                physical,
                dhcp: flags & IP_ADAPTER_DHCP_ENABLED != 0,
                ipv6: flags & IP_ADAPTER_IPV6_ENABLED != 0,
                addrs,
                gateway: unsafe { a.FirstGatewayAddress.as_ref() }.and_then(|g| ipv4(&g.Address)),
                dns,
            },
        ));
    }
    list.sort_by_key(|(key, _)| *key);
    list.into_iter().map(|(_, a)| a).collect()
}

fn ipv4(sa: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    let sa = unsafe { sa.lpSockaddr.as_ref() }?;
    if sa.sa_family != AF_INET {
        return None;
    }
    let sin = unsafe { &*(sa as *const _ as *const SOCKADDR_IN) };
    Some(Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes()))
}

fn wide_str(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

// ---------------------------------------------------------------------------
// Modification (droits administrateur)
// ---------------------------------------------------------------------------

/// Applique une nouvelle configuration à la carte `index` (attend la fin des commandes).
pub fn configure(index: u32, ipv4: Option<&Ipv4Cfg>, ipv6: Option<bool>) -> Result<(), String> {
    Elevated::start(&configure_script(index, ipv4, ipv6))?
        .wait(u32::MAX)
        .unwrap_or_else(|| Err("attente des commandes impossible".into()))
}

fn configure_script(index: u32, ipv4: Option<&Ipv4Cfg>, ipv6: Option<bool>) -> String {
    let mut cmds = Vec::new();
    match ipv4 {
        Some(Ipv4Cfg::Dhcp) => {
            cmds.push(format!("N interface ipv4 set address name={index} source=dhcp"));
            cmds.push(format!("N interface ipv4 set dnsservers name={index} source=dhcp"));
        }
        Some(Ipv4Cfg::Static { ip, prefix, gateway, dns }) => {
            let gw = gateway.map_or("none".to_string(), |g| g.to_string());
            cmds.push(format!("N interface ipv4 set address name={index} source=static address={ip}/{prefix} gateway={gw}"));
            if dns.is_empty() {
                cmds.push(format!("N interface ipv4 set dnsservers name={index} source=static address=none"));
            }
            for (k, d) in dns.iter().enumerate() {
                cmds.push(if k == 0 {
                    format!("N interface ipv4 set dnsservers name={index} source=static address={d} register=primary validate=no")
                } else {
                    format!("N interface ipv4 add dnsservers name={index} address={d} index={} validate=no", k + 1)
                });
            }
        }
        None => {}
    }
    if let Some(on) = ipv6 {
        cmds.push(format!("Get-NetAdapter -InterfaceIndex {index} | Set-NetAdapterBinding -ComponentID ms_tcpip6 -Enabled ${on}"));
    }
    cmds.join("; ")
}

/// IP temporaire pour joindre les adresses `lo` à `hi` : l'avant-dernière adresse utilisable du
/// réseau qui les contient (/24 au plus), ex. 192.168.0.253/24. `None` au-delà d'un /16.
pub fn temp_subnet(lo: Ipv4Addr, hi: Ipv4Addr) -> Option<(Ipv4Addr, u8)> {
    let (lo, hi) = (u32::from(lo), u32::from(hi));
    let prefix = (lo ^ hi).leading_zeros().min(24);
    if prefix < 16 {
        return None;
    }
    let mask = u32::MAX << (32 - prefix);
    Some((Ipv4Addr::from((lo | !mask) - 2), prefix as u8))
}

/// Ajoute `ip/prefix` à la carte, sans l'enregistrer (un redémarrage l'efface), et rend la main
/// dès que l'adresse est utilisable. Le script administrateur la retire tout seul quand le
/// fichier `flag` disparaît ou que NetScan se ferme.
pub fn add_temp_address(a: &Adapter, ip: Ipv4Addr, prefix: u8, flag: &Path) -> Result<(), String> {
    let i = a.index;
    let present = || adapters().iter().any(|x| x.index == i && x.addrs.iter().any(|y| y.0 == ip));
    // Même adresse laissée par le scan précédent : on attend que son script la retire.
    for _ in 0..20 {
        if !present() {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    if present() {
        return Err(format!("l'adresse {ip} du scan précédent n'est pas encore retirée, réessayez"));
    }
    // Sans ce réglage, Windows refuse une adresse fixe sur une carte en DHCP. Rien n'est
    // enregistré (store=active) et il est remis à la fin.
    let coexistence = |on| format!("N interface ipv4 set interface interface={i} dhcpstaticipcoexistence={on} store=active");
    let mut cmds = Vec::new();
    if a.dhcp {
        cmds.push(coexistence("enabled"));
    }
    cmds.push(format!("N interface ipv4 add address name={i} address={ip}/{prefix} store=active"));
    cmds.push(format!(
        "while ((Test-Path -LiteralPath {}) -and (Get-Process -Id {} -ErrorAction SilentlyContinue)) {{ Start-Sleep -Milliseconds 300 }}",
        ps_quote(flag),
        std::process::id()
    ));
    cmds.push(format!("N interface ipv4 delete address name={i} address={ip} store=active"));
    if a.dhcp {
        cmds.push(coexistence("disabled"));
    }

    let script = Elevated::start(&cmds.join("; "))?;
    for _ in 0..60 {
        if let Some(r) = script.wait(150) {
            r?;
            break;
        }
        if present() {
            return Ok(());
        }
    }
    Err(format!("l'adresse {ip} n'a pas pu être activée : elle est peut-être déjà utilisée sur ce réseau"))
}

/// Fichier temporaire propre à ce lancement de NetScan.
pub fn temp_file(ext: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("netscan-{}-{n}.{ext}", std::process::id()))
}

/// Chemin entre apostrophes pour PowerShell.
fn ps_quote(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', "''"))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Script PowerShell lancé en administrateur. `N …` y exécute `netsh …` et s'arrête à la
/// première erreur, dont le message est recopié dans un fichier pour l'afficher.
struct Elevated {
    process: HANDLE,
    err: PathBuf,
}

impl Elevated {
    fn start(body: &str) -> Result<Self, String> {
        let err = temp_file("err");
        let script = format!(
            "$ErrorActionPreference='Stop'; function N {{ $o = netsh @args | Out-String; if ($LASTEXITCODE) {{ throw $o.Trim() }} }}; \
             try {{ {body} }} catch {{ Set-Content -LiteralPath {} -Value $_.Exception.Message -Encoding UTF8; exit 1 }}",
            ps_quote(&err)
        );
        let params = wide(&format!(
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"{script}\""
        ));
        let (verb, file) = (wide("runas"), wide("powershell.exe"));
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = 0; // SW_HIDE
        if unsafe { ShellExecuteExW(&mut info) } == 0 || info.hProcess.is_null() {
            let e = std::io::Error::last_os_error();
            return Err(match e.raw_os_error() {
                Some(1223) => "autorisation refusée dans la fenêtre Windows".into(), // ERROR_CANCELLED
                _ => format!("lancement impossible ({e})"),
            });
        }
        Ok(Self { process: info.hProcess, err })
    }

    /// Résultat du script s'il s'est terminé dans les `ms` millisecondes, sinon `None`.
    fn wait(&self, ms: u32) -> Option<Result<(), String>> {
        if unsafe { WaitForSingleObject(self.process, ms) } != 0 {
            return None;
        }
        let mut code = 1;
        unsafe { GetExitCodeProcess(self.process, &mut code) };
        if code == 0 {
            return Some(Ok(()));
        }
        let msg = std::fs::read_to_string(&self.err).unwrap_or_default();
        let _ = std::fs::remove_file(&self.err);
        let msg = msg.trim_start_matches('\u{feff}').trim();
        Some(Err(if msg.is_empty() { format!("la commande a échoué (code {code})") } else { msg.to_string() }))
    }
}

impl Drop for Elevated {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.process) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(temp_subnet(ip("192.168.0.1"), ip("192.168.0.254")), Some((ip("192.168.0.253"), 24)));
        assert_eq!(temp_subnet(ip("10.1.2.3"), ip("10.1.2.3")), Some((ip("10.1.2.253"), 24)));
        assert_eq!(temp_subnet(ip("172.16.0.1"), ip("172.16.3.254")), Some((ip("172.16.3.253"), 22)));
        assert_eq!(temp_subnet(ip("10.0.0.1"), ip("10.1.0.1")), None);
    }

    #[test]
    fn script() {
        let s = Ipv4Cfg::Static {
            ip: "192.168.1.50".parse().unwrap(),
            prefix: 24,
            gateway: None,
            dns: vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
        };
        assert_eq!(
            configure_script(8, Some(&s), Some(false)),
            "N interface ipv4 set address name=8 source=static address=192.168.1.50/24 gateway=none; \
             N interface ipv4 set dnsservers name=8 source=static address=1.1.1.1 register=primary validate=no; \
             N interface ipv4 add dnsservers name=8 address=8.8.8.8 index=2 validate=no; \
             Get-NetAdapter -InterfaceIndex 8 | Set-NetAdapterBinding -ComponentID ms_tcpip6 -Enabled $false"
        );
        assert_eq!(
            configure_script(3, Some(&Ipv4Cfg::Dhcp), None),
            "N interface ipv4 set address name=3 source=dhcp; N interface ipv4 set dnsservers name=3 source=dhcp"
        );
    }

    /// Lecture réelle des cartes (non lancée par défaut) : `cargo test adapters_live -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn adapters_live() {
        for a in adapters() {
            println!(
                "{:>3} {:<28} up={} phys={} dhcp={} ipv6={} {:?} gw={:?} dns={:?}",
                a.index, a.name, a.up, a.physical, a.dhcp, a.ipv6, a.addrs, a.gateway, a.dns
            );
        }
    }
}
