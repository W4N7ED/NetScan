//! Page « Cartes réseau » : les cartes de ce PC et la modification de leur configuration
//! (IP fixe ou DHCP, passerelle, DNS, IPv6).

use super::{field_row, hint_line, option_row, Act, Job, NetScanApp};
use crate::icons;
use crate::netcfg::{self, Adapter, Ipv4Cfg};
use crate::scanner::{self, format_mac};
use crate::theme::{mono, regular, semibold, stroke, Palette};
use crate::widgets::{self as w, Button, Input, Kind};
use eframe::egui::text::{CCursor, CCursorRange};
use eframe::egui::{self, pos2, vec2, Align, Frame, Layout, Margin, Rect, Sense, Ui, UiBuilder};
use std::net::Ipv4Addr;

/// Formulaire de modification d'une carte, tel que saisi.
#[derive(Clone, PartialEq, Default)]
pub struct CardForm {
    dhcp: bool,
    ip: String,
    mask: String,
    gateway: String,
    dns1: String,
    dns2: String,
    ipv6: bool,
}

/// Champ du formulaire en faute, et pourquoi.
pub(super) type FormError = (&'static str, String);

impl CardForm {
    /// Formulaire rempli avec la configuration actuelle de la carte.
    fn of(a: &Adapter) -> Self {
        let text = |ip: Option<&Ipv4Addr>| ip.map(|x| x.to_string()).unwrap_or_default();
        let first = a.addrs.first();
        Self {
            dhcp: a.dhcp,
            ip: text(first.map(|x| &x.0)),
            mask: first.map(|x| netcfg::mask_of(x.1).to_string()).unwrap_or_default(),
            gateway: text(a.gateway.as_ref()),
            dns1: text(a.dns.first()),
            dns2: text(a.dns.get(1)),
            ipv6: a.ipv6,
        }
    }

    fn fixed(&self) -> [&str; 5] {
        [&self.ip, &self.mask, &self.gateway, &self.dns1, &self.dns2]
    }

    /// Ce qu'il faut changer pour passer de `base` (la configuration actuelle) à ce formulaire.
    fn changes(&self, base: &Self) -> Result<(Option<Ipv4Cfg>, Option<bool>), FormError> {
        let v4 = if self.dhcp {
            (!base.dhcp).then_some(Ipv4Cfg::Dhcp)
        } else if base.dhcp || self.fixed() != base.fixed() {
            Some(self.parse()?)
        } else {
            None
        };
        Ok((v4, (self.ipv6 != base.ipv6).then_some(self.ipv6)))
    }

    fn parse(&self) -> Result<Ipv4Cfg, FormError> {
        let ip = scanner::parse_ip(self.ip.trim()).map_err(|e| ("Adresse IP", e))?;
        let prefix = parse_mask(&self.mask).map_err(|e| ("Masque", e))?;
        let mask = u32::from(netcfg::mask_of(prefix));
        let net = u32::from(ip) & mask;
        if prefix <= 30 && (u32::from(ip) == net || u32::from(ip) == net | !mask) {
            return Err(("Adresse IP", format!("{ip} est l'adresse du réseau ou de diffusion avec ce masque")));
        }
        let optional = |s: &str, field: &'static str| match s.trim() {
            "" => Ok(None),
            s => scanner::parse_ip(s).map(Some).map_err(|e| (field, e)),
        };
        let gateway = optional(&self.gateway, "Passerelle")?;
        if gateway.is_some_and(|g| u32::from(g) & mask != net) {
            return Err(("Passerelle", "La passerelle n'est pas dans le réseau de l'adresse IP".into()));
        }
        let dns = [optional(&self.dns1, "DNS préféré")?, optional(&self.dns2, "DNS auxiliaire")?];
        Ok(Ipv4Cfg::Static { ip, prefix, gateway, dns: dns.into_iter().flatten().collect() })
    }
}

/// « 255.255.255.0 », « /24 » ou « 24 » → 24.
fn parse_mask(s: &str) -> Result<u8, String> {
    let s = s.trim().trim_start_matches('/');
    let invalid = || format!("Masque invalide : « {s} »");
    let prefix = match s.parse::<u32>() {
        Ok(n) if s.len() <= 2 => n,
        _ => {
            let m = u32::from(scanner::parse_ip(s).map_err(|_| invalid())?);
            if m.leading_ones() + m.trailing_zeros() != 32 {
                return Err(invalid());
            }
            m.leading_ones()
        }
    };
    match prefix {
        1..=32 => Ok(prefix as u8),
        _ => Err(invalid()),
    }
}

fn addrs_text(a: &Adapter) -> String {
    a.addrs.iter().map(|(ip, n)| format!("{ip}/{n}")).collect::<Vec<_>>().join(", ")
}

impl NetScanApp {
    pub(super) fn card_adapter(&self) -> Option<&Adapter> {
        self.adapters.iter().find(|a| Some(a.index) == self.card)
    }

    /// Remet le formulaire sur la configuration actuelle de la carte choisie (la première par défaut).
    pub(super) fn load_form(&mut self) {
        if self.card_adapter().is_none() {
            self.card = self.adapters.first().map(|a| a.index);
        }
        self.form_base = self.card_adapter().map(CardForm::of).unwrap_or_default();
        self.form = self.form_base.clone();
    }

    pub(super) fn cards_page(&mut self, ui: &mut Ui, p: &'static Palette, acts: &mut Vec<Act>) {
        let rect = ui.available_rect_before_wrap();
        let list = Rect::from_min_size(rect.min, vec2((rect.width() * 0.42).min(340.0).floor(), rect.height()));
        let editor = Rect::from_min_max(pos2(list.right() + 12.0, rect.top()), rect.max);
        ui.allocate_new_ui(UiBuilder::new().max_rect(list), |ui| self.card_list(ui, p));
        ui.allocate_new_ui(UiBuilder::new().max_rect(editor), |ui| self.card_editor(ui, p, acts));
    }

    fn card_list(&mut self, ui: &mut Ui, p: &Palette) {
        let mut pick = None;
        egui::ScrollArea::vertical().id_salt("cards").auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 8.0;
            if self.adapters.is_empty() {
                w::label(ui, "Aucune carte réseau détectée.", regular(13.0), p.text3);
            }
            for a in &self.adapters {
                if adapter_card(ui, p, a, self.card == Some(a.index)).clicked() {
                    pick = Some(a.index);
                }
            }
        });
        if pick.is_some() && pick != self.card {
            self.card = pick;
            self.load_form();
        }
    }

    fn card_editor(&mut self, ui: &mut Ui, p: &'static Palette, acts: &mut Vec<Act>) {
        let rect = ui.max_rect();
        ui.painter().rect(rect.shrink(0.5), 8.0, p.surface, stroke(1.0, p.border));
        let Some(a) = self.card_adapter().cloned() else { return };
        egui::ScrollArea::vertical().id_salt("card_editor").auto_shrink(false).show(ui, |ui| {
            Frame::none().inner_margin(Margin::same(16.0)).show(ui, |ui| {
                ui.set_width(ui.available_width().min(640.0));
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    w::label(ui, &a.name, semibold(16.0), p.text);
                    if a.up {
                        w::status_pill(ui, p, "Connectée");
                    } else {
                        w::label(ui, "Déconnectée", regular(12.5), p.text3);
                    }
                });
                w::label(ui, &a.description, regular(12.5), p.text3);
                ui.add_space(14.0);

                w::field_label(ui, p, "Configuration actuelle");
                ui.spacing_mut().item_spacing.y = 0.0;
                let list = |v: Vec<String>| if v.is_empty() { "—".to_string() } else { v.join(", ") };
                let copy_ip = a.addrs.first().map(|(ip, _)| (ip.to_string(), format!("Adresse IP copiée : {ip}")));
                let mode = if a.dhcp { "Automatique (DHCP)" } else { "IP fixe" };
                field_row(ui, p, "Mode", mode, false, None, acts);
                let addrs = addrs_text(&a);
                field_row(ui, p, "Adresse IPv4", if addrs.is_empty() { "—" } else { &addrs }, true, copy_ip, acts);
                field_row(ui, p, "Passerelle", &list(a.gateway.iter().map(Ipv4Addr::to_string).collect()), true, None, acts);
                field_row(ui, p, "DNS", &list(a.dns.iter().map(Ipv4Addr::to_string).collect()), true, None, acts);
                field_row(ui, p, "Adresse MAC", &list(a.mac.iter().map(format_mac).collect()), true, None, acts);
                field_row(ui, p, "IPv6", if a.ipv6 { "Activé" } else { "Désactivé" }, false, None, acts);
                ui.add_space(18.0);

                w::field_label(ui, p, "Modifier la configuration");
                ui.add_space(8.0);
                self.card_form(ui, p, &a);
            });
        });
    }

    fn card_form(&mut self, ui: &mut Ui, p: &'static Palette, a: &Adapter) {
        // Pas de modification pendant un scan avec IP temporaire ou pendant que la carte sert en DHCP.
        let serving = self.dhcp.is_some() && self.dhcp_card == Some(a.index);
        let busy = self.job.is_some() || self.temp_ip.is_some() || serving;
        let bad = self.form.changes(&self.form_base).err().map(|e| e.0);
        let width = ui.available_width();
        ui.spacing_mut().item_spacing.y = 10.0;
        ui.add_enabled_ui(!busy, |ui| {
            option_row(ui, p, &mut self.form.dhcp, "Adresse automatique (DHCP)", None);
            if !self.form.dhcp {
                let cw = ((width - 12.0) / 2.0).floor();
                let f = &mut self.form;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    form_field(ui, p, "Adresse IP", &mut f.ip, "192.168.1.50", cw, bad);
                    form_field(ui, p, "Masque", &mut f.mask, "255.255.255.0 ou /24", cw, bad);
                });
                form_field(ui, p, "Passerelle", &mut f.gateway, "Facultative", cw, bad);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    form_field(ui, p, "DNS préféré", &mut f.dns1, "Facultatif", cw, bad);
                    form_field(ui, p, "DNS auxiliaire", &mut f.dns2, "Facultatif", cw, bad);
                });
            }
            option_row(ui, p, &mut self.form.ipv6, "IPv6 activé", None);
        });

        let check = self.form.changes(&self.form_base);
        if let Err((_, e)) = &check {
            hint_line(ui, p, Some((&icons::ALERT_CIRCLE, p.err)), e, p.err);
        }
        let ready = !busy && matches!(&check, Ok((v4, v6)) if v4.is_some() || v6.is_some());
        let edited = !busy && self.form != self.form_base;
        let mut apply = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            apply = Button::new(Kind::Primary, "Appliquer").icon(&icons::CHECK).size(120.0, 34.0).enabled(ready).show(ui, p).clicked();
            if Button::new(Kind::Secondary, "Annuler les modifications").size(0.0, 34.0).enabled(edited).show(ui, p).clicked() {
                self.form = self.form_base.clone();
            }
        });
        hint_line(ui, p, Some((&icons::INFO, p.text3)), "Windows demande une confirmation (droits administrateur) à chaque modification.", p.text3);
        if let (true, Ok((v4, v6))) = (apply, check) {
            let (index, name) = (a.index, a.name.clone());
            let text = format!("Modification de {name}… Confirmez dans la fenêtre Windows.");
            self.run_job(ui.ctx(), Job::Configure(name), text, move || netcfg::configure(index, v4.as_ref(), v6));
        }
    }
}

/// Une carte dans la liste : état, nom, mode, modèle, adresses.
fn adapter_card(ui: &mut Ui, p: &Palette, a: &Adapter, selected: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 74.0), Sense::click());
    let painter = ui.painter();
    let (fill, line) = match (selected, resp.hovered()) {
        (true, _) => (p.selected, p.selected_border),
        (false, true) => (p.hover, p.border),
        (false, false) => (p.surface, p.border),
    };
    painter.rect(rect.shrink(0.5), 8.0, fill, stroke(1.0, line));
    let (x, y) = (rect.left() + 14.0, rect.top());
    painter.circle_filled(pos2(x + 4.0, y + 18.0), 4.0, if a.up { p.ok } else { p.idle });

    let (badge, bg, fg) = if a.dhcp { ("DHCP", p.accent_soft, p.accent_text) } else { ("IP fixe", p.badge, p.badge_text) };
    let g = w::galley(ui, badge, semibold(11.0), fg);
    let br = Rect::from_min_size(pos2(rect.right() - 14.0 - g.size().x - 12.0, y + 9.0), vec2(g.size().x + 12.0, 18.0));
    painter.rect_filled(br, 4.0, bg);
    w::text_at(painter, g, br.left() + 6.0, br.center().y);

    let name = w::galley_trunc(ui, &a.name, semibold(13.0), p.text, br.left() - x - 22.0);
    w::text_at(painter, name, x + 14.0, y + 18.0);
    let desc = w::galley_trunc(ui, &a.description, regular(12.0), p.text3, rect.width() - 28.0);
    w::text_at(painter, desc, x, y + 38.0);
    let addrs = addrs_text(a);
    let last = match (a.up, addrs.is_empty()) {
        (false, _) => w::galley(ui, "Déconnectée", regular(12.0), p.text3),
        (true, true) => w::galley(ui, "Aucune adresse IPv4", regular(12.0), p.text3),
        (true, false) => w::galley_trunc(ui, &addrs, mono(12.0), p.text2, rect.width() - 28.0),
    };
    w::text_at(painter, last, x, y + 57.0);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Libellé et champ de saisie d'une adresse (bordure rouge si `bad` désigne ce champ).
pub(super) fn form_field(ui: &mut Ui, p: &Palette, label: &str, text: &mut String, hint: &str, width: f32, bad: Option<&str>) {
    ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        w::field_label(ui, p, label);
        let len = text.chars().count();
        let out = w::input(
            ui,
            p,
            Input {
                text,
                id: label,
                hint,
                width,
                height: 34.0,
                mono: true,
                error: bad == Some(label),
                search: false,
                clearable: false,
                highlight: false,
            },
        );
        // Champ atteint au clavier (Tab, Maj+Tab) : tout est sélectionné, curseur à la fin, pour
        // retaper l'adresse directement. Au clic, le curseur va là où l'on clique.
        let id = out.response.id;
        let by_mouse = ui.input(|i| i.pointer.any_pressed() || i.pointer.any_released());
        if out.response.gained_focus() && !by_mouse {
            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), id) {
                state.cursor.set_char_range(Some(CCursorRange::two(CCursor::new(0), CCursor::new(len))));
                state.store(ui.ctx(), id);
                ui.ctx().request_repaint();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(ip: &str, mask: &str, gw: &str) -> CardForm {
        CardForm { ip: ip.into(), mask: mask.into(), gateway: gw.into(), ..Default::default() }
    }

    #[test]
    fn masks() {
        assert_eq!(parse_mask("255.255.255.0"), Ok(24));
        assert_eq!(parse_mask("/24"), Ok(24));
        assert_eq!(parse_mask(" 16 "), Ok(16));
        assert_eq!(parse_mask("255.255.252.0"), Ok(22));
        assert!(parse_mask("255.0.255.0").is_err());
        assert!(parse_mask("33").is_err());
        assert!(parse_mask("").is_err());
        assert_eq!(netcfg::mask_of(24), Ipv4Addr::new(255, 255, 255, 0));
    }

    #[test]
    fn changes() {
        let dhcp = CardForm { dhcp: true, ..Default::default() };
        // Rien de changé : rien à appliquer.
        assert_eq!(dhcp.changes(&dhcp), Ok((None, None)));
        // DHCP → IP fixe.
        let f = form("192.168.0.10", "/24", "192.168.0.1");
        let Ok((Some(Ipv4Cfg::Static { ip, prefix, gateway, dns }), None)) = f.changes(&dhcp) else { panic!() };
        assert_eq!((ip, prefix, gateway, dns.len()), (Ipv4Addr::new(192, 168, 0, 10), 24, Some(Ipv4Addr::new(192, 168, 0, 1)), 0));
        // IP fixe → DHCP, et IPv6 seul.
        assert_eq!(dhcp.changes(&f), Ok((Some(Ipv4Cfg::Dhcp), None)));
        let v6 = CardForm { ipv6: true, ..dhcp.clone() };
        assert_eq!(v6.changes(&dhcp), Ok((None, Some(true))));
        // Erreurs, avec le champ en faute.
        assert_eq!(form("192.168.0.10", "/24", "10.0.0.1").changes(&dhcp).unwrap_err().0, "Passerelle");
        assert_eq!(form("192.168.0.0", "/24", "").changes(&dhcp).unwrap_err().0, "Adresse IP");
        assert_eq!(form("192.168.0.10", "255.0.255.0", "").changes(&dhcp).unwrap_err().0, "Masque");
    }
}
