//! Page « Serveur DHCP » : distribuer des adresses aux appareils branchés sur une carte en IP fixe.

use super::cards::{form_field, FormError};
use super::{combo, hint_line, Job, MsgKind, NetScanApp};
use crate::dhcp;
use crate::icons;
use crate::netcfg::{self, Adapter};
use crate::scanner::{self, format_mac, mac_vendor};
use crate::theme::{mono, regular, semibold, stroke, Palette};
use crate::widgets::{self as w, Button, Kind};
use eframe::egui::{self, pos2, vec2, Frame, Margin, Rect, RichText, Sense, Ui, UiBuilder};
use std::net::Ipv4Addr;

/// Formulaire du serveur, tel que saisi.
#[derive(Default)]
pub struct DhcpForm {
    first: String,
    last: String,
    gateway: String,
    dns: String,
}

impl DhcpForm {
    /// Plage proposée pour le réseau de la carte : .100 à .200, ou tout le réseau s'il est petit.
    fn of((ip, prefix): (Ipv4Addr, u8)) -> Self {
        let m = u32::from(netcfg::mask_of(prefix));
        let (net, bcast) = (u32::from(ip) & m, u32::from(ip) | !m);
        let (first, last) = if bcast - net > 200 { (net + 100, net + 200) } else { (net + 1, bcast - 1) };
        Self { first: Ipv4Addr::from(first).to_string(), last: Ipv4Addr::from(last).to_string(), ..Default::default() }
    }

    /// Configuration du serveur pour la carte d'adresse `server/prefix`.
    fn config(&self, (server, prefix): (Ipv4Addr, u8)) -> Result<dhcp::Config, FormError> {
        if prefix > 30 {
            return Err(("", format!("Le masque de la carte (/{prefix}) ne laisse aucune adresse à distribuer")));
        }
        let m = u32::from(netcfg::mask_of(prefix));
        let net = u32::from(server) & m;
        let addr = |s: &str, field: &'static str| {
            let ip = scanner::parse_ip(s.trim()).map_err(|e| (field, e))?;
            if u32::from(ip) & m != net {
                return Err((field, format!("{ip} n'est pas dans le réseau de la carte ({}/{prefix})", Ipv4Addr::from(net))));
            }
            if u32::from(ip) == net || u32::from(ip) == net | !m {
                return Err((field, format!("{ip} est l'adresse du réseau ou de diffusion")));
            }
            Ok(ip)
        };
        let first = addr(&self.first, "Première adresse")?;
        let last = addr(&self.last, "Dernière adresse")?;
        if first > last {
            return Err(("Dernière adresse", "La dernière adresse précède la première".into()));
        }
        let gateway = match self.gateway.trim() {
            "" => None,
            s => Some(addr(s, "Passerelle annoncée")?),
        };
        let dns = self
            .dns
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| scanner::parse_ip(s).map_err(|e| ("DNS annoncés", e)))
            .collect::<Result<_, _>>()?;
        Ok(dhcp::Config { server, prefix, first, last, gateway, dns })
    }
}

impl NetScanApp {
    pub(super) fn dhcp_page(&mut self, ui: &mut Ui, p: &'static Palette) {
        let rect = ui.available_rect_before_wrap();
        let left = Rect::from_min_size(rect.min, vec2((rect.width() * 0.42).min(380.0).floor(), rect.height()));
        let right = Rect::from_min_max(pos2(left.right() + 12.0, rect.top()), rect.max);
        ui.allocate_new_ui(UiBuilder::new().max_rect(left), |ui| self.dhcp_panel(ui, p));
        ui.allocate_new_ui(UiBuilder::new().max_rect(right), |ui| self.leases_panel(ui, p));
    }

    fn dhcp_panel(&mut self, ui: &mut Ui, p: &'static Palette) {
        let rect = ui.max_rect();
        ui.painter().rect(rect.shrink(0.5), 8.0, p.surface, stroke(1.0, p.border));
        let running = self.dhcp.is_some();
        // Cartes qui peuvent servir : physiques, en IP fixe, câble branché.
        let cards: Vec<Adapter> =
            self.adapters.iter().filter(|a| a.physical && a.up && !a.dhcp && !a.addrs.is_empty()).cloned().collect();
        // Pendant le démarrage et tant que le serveur tourne, la carte servie reste celle choisie.
        if !running && self.job.is_none() && !cards.iter().any(|a| Some(a.index) == self.dhcp_card) {
            self.dhcp_card = cards.first().map(|a| a.index);
            self.dhcp_form = cards.first().map(|a| DhcpForm::of(a.addrs[0])).unwrap_or_default();
        }
        let card = cards.iter().find(|a| Some(a.index) == self.dhcp_card);
        egui::ScrollArea::vertical().id_salt("dhcp_panel").auto_shrink(false).show(ui, |ui| {
            Frame::none().inner_margin(Margin::same(16.0)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 10.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    w::label(ui, "Serveur DHCP", semibold(16.0), p.text);
                    if running {
                        w::status_pill(ui, p, "En marche");
                    }
                });
                hint_line(ui, p, None, "Distribue des adresses aux appareils branchés sur une carte en IP fixe.", p.text3);
                let width = ui.available_width();
                match card {
                    None if running => {
                        let text = "La carte servie n'a plus son adresse IP fixe (câble débranché ?).";
                        hint_line(ui, p, Some((&icons::WARNING, p.warn)), text, p.warn);
                    }
                    None => {
                        let text = "Aucune carte en IP fixe avec le câble branché. Réglez-en une dans l'onglet Cartes réseau, par exemple 192.168.10.1/24.";
                        hint_line(ui, p, Some((&icons::WARNING, p.warn)), text, p.warn);
                    }
                    Some(card) => {
                        let label = |a: &Adapter| format!("{} — {}/{}", a.name, a.addrs[0].0, a.addrs[0].1);
                        let bad = self.dhcp_form.config(card.addrs[0]).err().map(|e| e.0);
                        let mut pick = None;
                        ui.add_enabled_ui(!running && self.job.is_none(), |ui| {
                            w::field_label(ui, p, "Carte");
                            let selected = RichText::new(label(card)).font(regular(13.0)).color(p.text);
                            combo(ui, p, "dhcp_card", width - 22.0, 34.0, selected, |ui| {
                                for a in &cards {
                                    if ui.selectable_label(a.index == card.index, label(a)).clicked() {
                                        pick = Some(a);
                                    }
                                }
                            });
                            let cw = ((width - 12.0) / 2.0).floor();
                            let f = &mut self.dhcp_form;
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = 12.0;
                                form_field(ui, p, "Première adresse", &mut f.first, "192.168.10.100", cw, bad);
                                form_field(ui, p, "Dernière adresse", &mut f.last, "192.168.10.200", cw, bad);
                            });
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = 12.0;
                                form_field(ui, p, "Passerelle annoncée", &mut f.gateway, "Facultative", cw, bad);
                                form_field(ui, p, "DNS annoncés", &mut f.dns, "Facultatif", cw, bad);
                            });
                        });
                        if let Some(a) = pick {
                            self.dhcp_card = Some(a.index);
                            self.dhcp_form = DhcpForm::of(a.addrs[0]);
                        }
                    }
                }
                // Vérifié après la saisie et le choix de carte de cette image.
                let card = cards.iter().find(|a| Some(a.index) == self.dhcp_card);
                let check = card.map(|c| self.dhcp_form.config(c.addrs[0]));
                if let (Some(Err((_, e))), false) = (&check, running) {
                    hint_line(ui, p, Some((&icons::ALERT_CIRCLE, p.err)), e, p.err);
                }
                if let Some(ip) = self.dhcp_other {
                    let text = format!("Un autre serveur DHCP ({ip}) répond sur ce réseau : arrêtez celui de NetScan pour ne pas le perturber.");
                    hint_line(ui, p, Some((&icons::WARNING, p.warn)), &text, p.warn);
                }
                let button = if running {
                    Button::new(Kind::Danger, "Arrêter le serveur").icon(&icons::STOP)
                } else {
                    let ready = matches!(check, Some(Ok(_))) && self.job.is_none();
                    Button::new(Kind::Primary, "Démarrer le serveur").icon(&icons::PLAY).enabled(ready)
                };
                if button.size(width, 38.0).font(semibold(13.5)).show(ui, p).clicked() {
                    if running {
                        self.stop_dhcp();
                    } else if let (Some(card), Some(Ok(cfg))) = (card, check) {
                        self.start_dhcp(ui.ctx(), cfg, &card.name);
                    }
                }
                let text = "À utiliser sur un réseau sans autre serveur DHCP : PC relié directement à un appareil, ou switch isolé.";
                hint_line(ui, p, Some((&icons::INFO, p.text3)), text, p.text3);
                let text = "Windows demande une confirmation pour ouvrir le port DHCP du pare-feu, le temps que le serveur tourne.";
                hint_line(ui, p, Some((&icons::LOCK, p.text3)), text, p.text3);
            });
        });
    }

    /// Ouvre le port du pare-feu (confirmation Windows), puis démarre le serveur.
    fn start_dhcp(&mut self, ctx: &egui::Context, cfg: dhcp::Config, card: &str) {
        let flag = netcfg::temp_file("flag");
        if let Err(e) = std::fs::write(&flag, "") {
            self.message = Some((MsgKind::Err, format!("Serveur DHCP non démarré : {e}.")));
            return;
        }
        let text = format!("Démarrage du serveur DHCP sur {card}… Confirmez dans la fenêtre Windows (pare-feu).");
        let f = flag.clone();
        self.run_job(ctx, Job::Dhcp { cfg, flag }, text, move || netcfg::allow_dhcp(&f));
    }

    /// Arrête le serveur ; le script administrateur referme alors le port du pare-feu.
    fn stop_dhcp(&mut self) {
        if let Some((_, flag)) = self.dhcp.take() {
            let _ = std::fs::remove_file(flag);
            self.message = Some((MsgKind::Info, "Serveur DHCP arrêté.".into()));
        }
    }

    pub(super) fn poll_dhcp(&mut self) {
        let Some((server, _)) = &self.dhcp else { return };
        while let Some(e) = server.try_recv() {
            match e {
                dhcp::Event::Lease(l) => {
                    self.dhcp_leases.retain(|x| x.mac != l.mac && x.ip != l.ip);
                    self.dhcp_leases.push(l);
                }
                dhcp::Event::Released(mac) => self.dhcp_leases.retain(|x| x.mac != mac),
                dhcp::Event::OtherServer(ip) => self.dhcp_other = Some(ip),
            }
        }
    }

    /// Appareils servis : adresse, MAC, nom (ou fabricant), heure.
    fn leases_panel(&self, ui: &mut Ui, p: &'static Palette) {
        let rect = ui.max_rect();
        ui.painter().rect(rect.shrink(0.5), 8.0, p.surface, stroke(1.0, p.border));
        let x = rect.left() + 16.0;
        let xs = [x, x + 130.0, x + 280.0, rect.right() - 80.0];
        let title = format!("Appareils servis ({})", self.dhcp_leases.len());
        w::text_at(ui.painter(), w::galley(ui, title, semibold(13.0), p.text), x, rect.top() + 24.0);
        for (cx, t) in xs.iter().zip(["Adresse IP", "Adresse MAC", "Nom", "Heure"]) {
            w::text_at(ui.painter(), w::galley(ui, t, semibold(12.0), p.text2), *cx, rect.top() + 56.0);
        }
        ui.painter().hline(rect.left() + 1.0..=rect.right() - 1.0, rect.top() + 72.0, stroke(1.0, p.border));

        let body = Rect::from_min_max(pos2(rect.left() + 1.0, rect.top() + 73.0), rect.max - vec2(1.0, 1.0));
        ui.allocate_new_ui(UiBuilder::new().max_rect(body), |ui| {
            if self.dhcp_leases.is_empty() {
                let text = if self.dhcp.is_some() {
                    "En attente des appareils : ils s'affichent ici dès qu'ils reçoivent une adresse."
                } else {
                    "Aucun appareil servi."
                };
                w::text_at(ui.painter(), w::galley(ui, text, regular(12.5), p.text3), x, body.top() + 24.0);
                return;
            }
            egui::ScrollArea::vertical().id_salt("leases").auto_shrink(false).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for l in &self.dhcp_leases {
                    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::hover());
                    let cy = r.center().y;
                    let name = l.name.as_deref().or_else(|| mac_vendor(&l.mac)).unwrap_or("—");
                    let cells = [
                        (l.ip.to_string(), mono(13.0), p.text),
                        (format_mac(&l.mac), mono(12.5), p.text2),
                        (name.to_string(), regular(13.0), p.text),
                        (l.at.clone(), regular(12.0), p.text3),
                    ];
                    for (i, (t, font, color)) in cells.into_iter().enumerate() {
                        let max = xs.get(i + 1).map_or(70.0, |next| next - xs[i] - 12.0);
                        w::text_at(ui.painter(), w::galley_trunc(ui, &t, font, color, max), xs[i], cy);
                    }
                    ui.painter().hline(r.x_range(), r.bottom() - 0.5, stroke(1.0, p.row_line));
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool() {
        let card = ("192.168.10.1".parse().unwrap(), 24);
        let f = DhcpForm::of(card);
        assert_eq!((f.first.as_str(), f.last.as_str()), ("192.168.10.100", "192.168.10.200"));
        let cfg = f.config(card).unwrap();
        assert_eq!((cfg.first, cfg.last, cfg.gateway, cfg.dns.len()), (f.first.parse().unwrap(), f.last.parse().unwrap(), None, 0));
        let small = DhcpForm::of(("10.0.0.1".parse().unwrap(), 29));
        assert_eq!((small.first.as_str(), small.last.as_str()), ("10.0.0.1", "10.0.0.6"));
        let out = DhcpForm { last: "192.168.11.5".into(), ..DhcpForm::of(card) };
        assert_eq!(out.config(card).err().map(|e| e.0), Some("Dernière adresse"));
        let bcast = DhcpForm { last: "192.168.10.255".into(), ..DhcpForm::of(card) };
        assert_eq!(bcast.config(card).err().map(|e| e.0), Some("Dernière adresse"));
    }
}
