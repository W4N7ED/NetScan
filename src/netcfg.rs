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
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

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
    run_elevated(&configure_script(index, ipv4, ipv6))
}

/// Fichier hosts de Windows.
pub fn hosts_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\drivers\etc\hosts")
}

/// Enregistre le fichier hosts en administrateur, puis vide le cache DNS pour que les noms
/// modifiés servent tout de suite.
pub fn write_hosts(text: &str) -> Result<(), String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    // Le contenu passe dans la ligne de commande, limitée à 32 767 caractères.
    let data = STANDARD.encode(text);
    if data.len() > 30_000 {
        return Err("fichier trop gros pour être enregistré d'ici : ouvrez-le dans le Bloc-notes (admin)".into());
    }
    run_elevated(&format!(
        "[IO.File]::WriteAllBytes({}, [Convert]::FromBase64String('{data}')); Clear-DnsClientCache",
        ps_quote(&hosts_path())
    ))
}

/// Exécute des commandes en administrateur et attend leur fin.
fn run_elevated(body: &str) -> Result<(), String> {
    Elevated::start(body)?.wait(u32::MAX).unwrap_or_else(|| Err("attente des commandes impossible".into()))
}

fn configure_script(index: u32, ipv4: Option<&Ipv4Cfg>, ipv6: Option<bool>) -> String {
    let mut cmds = Vec::new();
    if let Some(v4) = ipv4 {
        let (address, dns) = match v4 {
            Ipv4Cfg::Dhcp => ("source=dhcp".to_string(), &[][..]),
            Ipv4Cfg::Static { ip, prefix, gateway, dns } => {
                let gw = gateway.map_or("none".to_string(), |g| g.to_string());
                (format!("source=static address={ip}/{prefix} gateway={gw}"), &dns[..])
            }
        };
        cmds.push(format!("N interface ipv4 set address name={index} {address}"));
        // Liste vide : DNS donnés par le DHCP (aucun en IP fixe).
        cmds.push(if dns.is_empty() {
            format!("Set-DnsClientServerAddress -InterfaceIndex {index} -ResetServerAddresses")
        } else {
            let list: Vec<String> = dns.iter().map(|d| format!("'{d}'")).collect();
            format!("Set-DnsClientServerAddress -InterfaceIndex {index} -ServerAddresses {}", list.join(","))
        });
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
    let mut setup = Vec::new();
    let mut cleanup = vec![format!("N interface ipv4 delete address name={i} address={ip} store=active")];
    if a.dhcp {
        setup.push(coexistence("enabled"));
        cleanup.push(coexistence("disabled"));
    }
    setup.push(format!("N interface ipv4 add address name={i} address={ip}/{prefix} store=active"));
    hold(&setup, &cleanup, flag)?;
    // Windows vérifie d'abord qu'aucun appareil n'utilise déjà l'adresse.
    for _ in 0..60 {
        if present() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err(format!("l'adresse {ip} n'a pas pu être activée : elle est peut-être déjà utilisée sur ce réseau"))
}

/// Ouvre le port du serveur DHCP de NetScan (UDP 67 entrant) dans le pare-feu Windows, jusqu'à
/// ce que le fichier `flag` disparaisse ou que NetScan se ferme.
pub fn allow_dhcp(flag: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let remove = "Remove-NetFirewallRule -DisplayName 'NetScan - serveur DHCP' -ErrorAction SilentlyContinue".to_string();
    let add = format!(
        "New-NetFirewallRule -DisplayName 'NetScan - serveur DHCP' -Direction Inbound -Protocol UDP -LocalPort 67 -Program {} -Action Allow -Profile Any | Out-Null",
        ps_quote(&exe)
    );
    hold(&[remove.clone(), add], &[remove], flag)
}

/// Exécute `setup` en administrateur et rend la main dès que c'est fait ; le même script
/// exécute ensuite `cleanup` quand le fichier `flag` disparaît ou que NetScan se ferme.
fn hold(setup: &[String], cleanup: &[String], flag: &Path) -> Result<(), String> {
    let ready = temp_file("ready");
    // Chaque commande de nettoyage s'exécute même si la précédente échoue ; une mise en place
    // interrompue est défaite de la même façon avant de signaler l'erreur.
    let cleanup = cleanup.iter().map(|c| format!("try {{ {c} }} catch {{}}")).collect::<Vec<_>>().join("; ");
    let script = Elevated::start(&format!(
        "try {{ {} }} catch {{ $e = $_; {cleanup}; throw $e }}; Set-Content -LiteralPath {} -Value ok; \
         while ((Test-Path -LiteralPath {}) -and (Get-Process -Id {} -ErrorAction SilentlyContinue)) {{ Start-Sleep -Milliseconds 300 }}; {cleanup}",
        setup.join("; "),
        ps_quote(&ready),
        ps_quote(flag),
        std::process::id(),
    ))?;
    loop {
        if std::fs::remove_file(&ready).is_ok() {
            return Ok(());
        }
        if let Some(r) = script.wait(100) {
            r?;
            return Err("le script administrateur s'est arrêté trop tôt".into());
        }
    }
}

/// 24 → 255.255.255.0
pub fn mask_of(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0))
}

/// Fichier temporaire propre à ce lancement de NetScan.
pub fn temp_file(ext: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("netscan-{}-{n}.{ext}", std::process::id()))
}

/// Supprime les fichiers temporaires de NetScan, ceux des lancements précédents compris.
pub fn remove_temp_files() {
    let Ok(dir) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("netscan-") && [".flag", ".ready", ".err"].iter().any(|e| name.ends_with(e)) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Chemin entre apostrophes pour PowerShell.
fn ps_quote(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', "''"))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Lance `file` en administrateur, après confirmation dans la fenêtre Windows ; renvoie le processus.
fn runas(file: &str, params: &str, show: i32) -> Result<HANDLE, String> {
    let (verb, file, params) = (wide("runas"), wide(file), wide(params));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = show;
    if unsafe { ShellExecuteExW(&mut info) } == 0 || info.hProcess.is_null() {
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(1223) => "autorisation refusée dans la fenêtre Windows".into(), // ERROR_CANCELLED
            _ => format!("lancement impossible ({e})"),
        });
    }
    Ok(info.hProcess)
}

/// Ouvre `file` en administrateur, dans sa propre fenêtre (CMD, ou NetScan relancé).
pub fn run_as_admin(file: &str, params: &str) -> Result<(), String> {
    let process = runas(file, params, 1)?; // SW_SHOWNORMAL
    unsafe { CloseHandle(process) };
    Ok(())
}

/// NetScan tourne-t-il en administrateur ?
pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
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
            "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; function N {{ $o = netsh @args | Out-String; if ($LASTEXITCODE) {{ throw $o.Trim() }} }}; \
             try {{ {body} }} catch {{ Set-Content -LiteralPath {} -Value $_.Exception.Message -Encoding UTF8; exit 1 }}",
            ps_quote(&err)
        );
        let params = format!("-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"{script}\"");
        Ok(Self { process: runas("powershell.exe", &params, 0)?, err }) // SW_HIDE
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
        let msg = msg.trim_start_matches('\u{feff}').trim().trim_end_matches('.');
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
             Set-DnsClientServerAddress -InterfaceIndex 8 -ServerAddresses '1.1.1.1','8.8.8.8'; \
             Get-NetAdapter -InterfaceIndex 8 | Set-NetAdapterBinding -ComponentID ms_tcpip6 -Enabled $false"
        );
        assert_eq!(
            configure_script(3, Some(&Ipv4Cfg::Dhcp), None),
            "N interface ipv4 set address name=3 source=dhcp; Set-DnsClientServerAddress -InterfaceIndex 3 -ResetServerAddresses"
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
