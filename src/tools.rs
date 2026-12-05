//! Outils de diagnostic réseau : les commandes de Windows (ping, tracert, nslookup…), dont la
//! sortie s'affiche en direct dans NetScan, et un test de port TCP.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Globalization::{MultiByteToWideChar, WideCharToMultiByte, CP_OEMCP};

pub struct Tool {
    pub name: &'static str,
    pub about: &'static str,
    /// Programme et arguments ; la cible saisie s'ajoute à la fin. Vide : test de port TCP.
    pub cmd: &'static [&'static str],
    /// Exemple de cible ; vide si l'outil n'en demande pas.
    pub target: &'static str,
}

pub const TOOLS: &[Tool] = &[
    Tool { name: "Ping", about: "Réponse et latence d'un hôte, en continu", cmd: &["ping", "-t"], target: "192.168.1.1 ou nom" },
    Tool { name: "Traceroute", about: "Routeurs traversés jusqu'à l'hôte", cmd: &["tracert"], target: "8.8.8.8 ou nom" },
    Tool { name: "Pathping", about: "Traceroute avec les pertes à chaque routeur (plusieurs minutes)", cmd: &["pathping"], target: "8.8.8.8 ou nom" },
    Tool { name: "Résolution DNS", about: "Adresses d'un nom, ou nom d'une adresse (nslookup)", cmd: &["nslookup"], target: "exemple.fr [serveur DNS]" },
    Tool { name: "Test de port TCP", about: "Le port répond-il ? Comme un telnet", cmd: &[], target: "192.168.1.1:443" },
    Tool { name: "Table ARP", about: "Adresses MAC connues de ce PC", cmd: &["arp", "-a"], target: "" },
    Tool { name: "Configuration IP", about: "Détail de toutes les cartes (ipconfig /all)", cmd: &["ipconfig", "/all"], target: "" },
    Tool { name: "Table de routage", about: "Routes IPv4 de ce PC (route print)", cmd: &["route", "print", "-4"], target: "" },
    Tool { name: "Connexions", about: "Ports en écoute et connexions en cours (netstat)", cmd: &["netstat", "-ano"], target: "" },
];
/// Outils ouverts depuis le clic droit sur un hôte.
pub const PING: usize = 0;
pub const TRACEROUTE: usize = 1;
/// Consoles intégrées, après les outils dans la liste. Le programme lit les commandes tapées.
pub const CONSOLES: &[Tool] = &[
    Tool { name: "Invite de commandes", about: "Commandes Windows (cmd), en administrateur si NetScan l'est", cmd: &["cmd", "/q", "/k"], target: "" },
    Tool { name: "PowerShell", about: "Commandes PowerShell, en administrateur si NetScan l'est", cmd: &["powershell", "-NoLogo", "-NoProfile", "-Command", "-"], target: "" },
];

/// Appelé à chaque ligne reçue et à la fin de l'outil (rafraîchit l'affichage).
pub type Notify = Arc<dyn Fn() + Send + Sync>;

/// Outil en cours : ses lignes arrivent au fil de l'eau ; le lâcher l'arrête.
pub struct Run {
    child: Option<Child>,
    rx: Receiver<String>,
}

impl Run {
    /// Lance l'outil. La cible est découpée aux espaces, sans passer par un interpréteur :
    /// elle peut ajouter des options (`-n 4 192.168.1.1`), jamais une autre commande.
    pub fn start(tool: &Tool, target: &str, notify: Notify) -> Result<Self, String> {
        let Some((program, args)) = tool.cmd.split_first() else {
            let (tx, rx) = mpsc::channel();
            let target = target.to_string();
            std::thread::spawn(move || {
                let _ = tx.send(tcp_test(&target));
                drop(tx);
                notify();
            });
            return Ok(Self { child: None, rx });
        };
        Self::spawn(hidden(program).args(args).args(target.split_whitespace()).stdin(Stdio::null()), notify)
    }

    /// Console (cmd ou PowerShell) : chaque ligne envoyée par `send` est exécutée. L'invite de
    /// cmd (« C:\Windows> ») a sa propre ligne, pour y accoler la commande tapée.
    pub fn console(shell: &Tool, notify: Notify) -> Result<Self, String> {
        let mut cmd = hidden(shell.cmd[0]);
        cmd.args(&shell.cmd[1..]).env("PROMPT", "$P$G$_").stdin(Stdio::piped());
        if let Some(home) = std::env::var_os("USERPROFILE") {
            cmd.current_dir(home);
        }
        Self::spawn(&mut cmd, notify)
    }

    fn spawn(cmd: &mut Command, notify: Notify) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        let program = cmd.get_program().to_string_lossy().into_owned();
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{program} impossible à lancer ({e})"))?;
        read_lines(child.stdout.take(), tx.clone(), notify.clone());
        read_lines(child.stderr.take(), tx, notify);
        Ok(Self { child: Some(child), rx })
    }

    /// Envoie une ligne à la console, dans sa page de code OEM.
    pub fn send(&mut self, line: &str) {
        if let Some(stdin) = self.child.as_mut().and_then(|c| c.stdin.as_mut()) {
            let _ = stdin.write_all(&encode(&format!("{line}\r\n")));
        }
    }

    /// Ajoute à `out` les lignes arrivées ; `true` quand l'outil a fini.
    pub fn poll(&self, out: &mut Vec<String>) -> bool {
        loop {
            match self.rx.try_recv() {
                Ok(line) => out.push(line),
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => return true,
            }
        }
    }
}

/// Invite de cmd (« C:\Windows> »), à ne pas confondre avec une ligne de résultat qui finit
/// par « > » (une page HTML…).
pub fn is_prompt(line: &str) -> bool {
    line.ends_with('>') && line.get(1..3) == Some(":\\")
}

impl Drop for Run {
    fn drop(&mut self) {
        // Arborescence comprise : un « ping -t » lancé depuis l'invite s'arrête aussi.
        if let Some(c) = &mut self.child {
            if let Ok(None) = c.try_wait() {
                let _ = hidden("taskkill").args(["/T", "/F", "/PID", &c.id().to_string()]).spawn();
            }
        }
    }
}

/// Commande lancée sans fenêtre de console.
pub fn hidden(program: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

fn read_lines(pipe: Option<impl Read + Send + 'static>, tx: Sender<String>, notify: Notify) {
    let Some(pipe) = pipe else { return };
    std::thread::spawn(move || {
        for line in BufReader::new(pipe).split(b'\n').map_while(Result::ok) {
            if tx.send(decode(&line).trim_end().to_string()).is_err() {
                break;
            }
            notify();
        }
        drop(tx);
        notify();
    });
}

/// Les outils de Windows écrivent dans la page de code OEM (850 en France) quand leur sortie
/// est lue par un programme ; une ligne déjà en UTF-8 est gardée telle quelle.
fn decode(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let mut wide = vec![0u16; bytes.len()];
    let n = unsafe {
        MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, wide.as_mut_ptr(), wide.len() as i32)
    };
    String::from_utf16_lossy(&wide[..n.max(0) as usize])
}

fn encode(text: &str) -> Vec<u8> {
    let wide: Vec<u16> = text.encode_utf16().collect();
    let mut out = vec![0u8; wide.len() * 2];
    let n = unsafe {
        WideCharToMultiByte(
            CP_OEMCP,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            out.as_mut_ptr(),
            out.len() as i32,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    out.truncate(n.max(0) as usize);
    out
}

/// « hôte:port » → le port accepte-t-il une connexion, et en combien de temps.
fn tcp_test(target: &str) -> String {
    let Some((host, port)) = target.rsplit_once(':') else {
        return "Saisissez hôte:port, par exemple 192.168.1.1:443".into();
    };
    let Ok(port) = port.parse::<u16>() else {
        return format!("Port invalide : « {port} »");
    };
    let Some(addr) = (host, port).to_socket_addrs().ok().and_then(|mut a| a.find(|a| a.is_ipv4())) else {
        return format!("Hôte introuvable : « {host} »");
    };
    let t = Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(_) => format!("Port {port} ouvert sur {addr} ({} ms)", t.elapsed().as_millis()),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            format!("Port {port} : pas de réponse en 3 s sur {addr} (filtré par un pare-feu ?)")
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            format!("Port {port} fermé sur {addr} (connexion refusée)")
        }
        Err(e) => format!("Port {port} injoignable sur {addr} ({e})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oem_text() {
        // « requête » en page OEM 850 (ê = 0x88).
        assert_eq!(decode(b"requ\x88te"), "requête");
        assert_eq!(decode("déjà".as_bytes()), "déjà");
    }

    #[test]
    fn consoles() {
        for (shell, echo) in CONSOLES.iter().zip(["echo caf\u{e9}", "Write-Output 'caf\u{e9}'"]) {
            let mut run = Run::console(shell, Arc::new(|| {})).unwrap();
            run.send(echo);
            run.send("exit");
            let mut out = Vec::new();
            while !run.poll(&mut out) {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(out.iter().any(|l| l == "café"), "{} : {out:?}", shell.name);
        }
        assert_eq!(decode(&encode("déjà")), "déjà");
        assert!(is_prompt(r"C:\Windows>") && !is_prompt(r"<\html>") && !is_prompt("</html>"));
    }

    #[test]
    fn runs_a_tool() {
        let arp = TOOLS.iter().find(|t| t.name == "Table ARP").unwrap();
        let run = Run::start(arp, "", Arc::new(|| {})).unwrap();
        let mut out = Vec::new();
        while !run.poll(&mut out) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!out.is_empty());
    }

    #[test]
    fn port_test() {
        assert!(tcp_test("192.168.1.1").starts_with("Saisissez"));
        assert!(tcp_test("192.168.1.1:99999").starts_with("Port invalide"));
        // Port local fermé : refus immédiat.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(tcp_test(&format!("127.0.0.1:{free}")).contains("fermé"));
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(tcp_test(&open.local_addr().unwrap().to_string()).contains("ouvert"));
    }
}
