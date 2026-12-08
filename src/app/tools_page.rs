//! Page « Outils » : consoles (cmd, PowerShell), fichier hosts, et ping, traceroute, DNS,
//! test de port… avec leur résultat en direct. Chaque outil continue quand on passe à un autre.

use super::{hint_line, Act, Job, Launch, MsgKind, NetScanApp};
use crate::icons;
use crate::netcfg;
use crate::theme::{mono, regular, semibold, stroke, Palette};
use crate::tools::{self, Run, CONSOLES, TOOLS};
use crate::widgets::{self as w, Button, Input, Kind};
use eframe::egui::{self, pos2, vec2, Label, Rect, RichText, Sense, Ui, UiBuilder};
use std::sync::Arc;

/// Lignes gardées (un ping en continu ne s'arrête jamais).
const MAX_LINES: usize = 5000;
/// Fichier hosts, après les outils et les consoles : numéro, nom, description.
pub(super) const HOSTS: usize = TOOLS.len() + CONSOLES.len();
const HOSTS_ITEM: (&str, &str) = ("Fichier hosts", "Noms → adresses IP de ce PC, enregistré en administrateur");

/// Un outil ou une console : cible saisie, exécution en cours, lignes affichées.
#[derive(Default)]
pub struct ToolState {
    pub target: String,
    pub run: Option<Run>,
    out: Vec<String>,
}

impl NetScanApp {
    pub(super) fn tools_page(&mut self, ui: &mut Ui, p: &'static Palette, acts: &mut Vec<Act>) {
        let rect = ui.available_rect_before_wrap();
        let list = Rect::from_min_size(rect.min, vec2((rect.width() * 0.3).min(280.0).floor(), rect.height()));
        let main = Rect::from_min_max(pos2(list.right() + 12.0, rect.top()), rect.max);
        ui.allocate_new_ui(UiBuilder::new().max_rect(list), |ui| self.tool_list(ui, p));
        ui.painter().rect(main.shrink(0.5), 8.0, p.surface, stroke(1.0, p.border));
        ui.allocate_new_ui(UiBuilder::new().max_rect(main.shrink(16.0)), |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            match self.tool {
                HOSTS => self.hosts_panel(ui, p),
                i if i >= TOOLS.len() => self.console_panel(ui, p, acts),
                _ => self.tool_panel(ui, p, acts),
            }
        });
    }

    fn tool_list(&mut self, ui: &mut Ui, p: &Palette) {
        let mut pick = None;
        egui::ScrollArea::vertical().id_salt("tools").auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            // Consoles et fichier hosts en tête ; chacun garde son numéro.
            let consoles = CONSOLES.iter().enumerate().map(|(i, t)| (TOOLS.len() + i, t.name, t.about));
            let tools = TOOLS.iter().enumerate().map(|(i, t)| (i, t.name, t.about));
            for (i, name, about) in consoles.chain([(HOSTS, HOSTS_ITEM.0, HOSTS_ITEM.1)]).chain(tools) {
                let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::click());
                let (fill, line) = match (i == self.tool, resp.hovered()) {
                    (true, _) => (p.selected, p.selected_border),
                    (false, true) => (p.hover, p.border),
                    (false, false) => (p.surface, p.border),
                };
                ui.painter().rect(r.shrink(0.5), 8.0, fill, stroke(1.0, line));
                let name_w = w::text_at(ui.painter(), w::galley(ui, name, semibold(13.0), p.text), r.left() + 14.0, r.top() + 17.0);
                // Pastille verte : l'outil tourne (ou la console est ouverte).
                if self.tools.get(i).is_some_and(|t| t.run.is_some()) {
                    ui.painter().circle_filled(pos2(r.left() + 14.0 + name_w + 9.0, r.top() + 17.0), 4.0, p.ok);
                }
                let short = w::galley_trunc(ui, about, regular(12.0), p.text3, r.width() - 28.0);
                w::text_at(ui.painter(), short, r.left() + 14.0, r.top() + 35.0);
                if resp.on_hover_text(about).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    pick = Some(i);
                }
            }
        });
        // Les autres outils continuent ; une console démarre au premier affichage, le fichier
        // hosts est relu s'il n'est pas en cours de modification.
        if let Some(i) = pick.filter(|i| *i != self.tool) {
            self.tool = i;
            if i == HOSTS {
                if !self.hosts_edited() {
                    self.load_hosts();
                }
            } else if i >= TOOLS.len() && self.tools[i].run.is_none() {
                self.start_console();
            }
        }
    }

    fn tool_panel(&mut self, ui: &mut Ui, p: &'static Palette, acts: &mut Vec<Act>) {
        let i = self.tool;
        let tool = &TOOLS[i];
        let running = self.tools[i].run.is_some();
        w::label(ui, tool.name, semibold(16.0), p.text);
        hint_line(ui, p, None, tool.about, p.text3);
        let mut start = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if !tool.target.is_empty() {
                let input = Input {
                    text: &mut self.tools[i].target,
                    id: tool.name,
                    hint: tool.target,
                    width: 300.0,
                    height: 34.0,
                    mono: true,
                    error: false,
                    search: false,
                    clearable: false,
                    highlight: false,
                };
                start |= ui.add_enabled_ui(!running, |ui| w::input(ui, p, input)).inner.submitted;
            }
            let button = if running {
                Button::new(Kind::Danger, "Arrêter").icon(&icons::STOP).kbd("Échap")
            } else {
                Button::new(Kind::Primary, "Lancer").icon(&icons::PLAY)
            };
            if button.size(150.0, 34.0).show(ui, p).clicked() {
                if running {
                    self.stop_tool();
                } else {
                    start = true;
                }
            }
            self.copy_button(ui, p, acts);
        });
        if start {
            self.run_tool();
        }
        self.output_view(ui, p, ui.available_rect_before_wrap());
    }

    fn console_panel(&mut self, ui: &mut Ui, p: &'static Palette, acts: &mut Vec<Act>) {
        let shell = &CONSOLES[self.tool - TOOLS.len()];
        let program = shell.cmd[0];
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            w::label(ui, shell.name, semibold(16.0), p.text);
            if self.admin {
                w::status_pill(ui, p, "Administrateur");
            } else {
                w::label(ui, "Utilisateur standard", regular(12.5), p.text3);
            }
        });
        let text = "Tapez une commande puis Entrée. Un programme qui attend une saisie (mot de passe…) ne marche pas ici : ouvrez une nouvelle fenêtre.";
        hint_line(ui, p, None, text, p.text3);
        let busy = self.job.is_some();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let tip = format!("Ouvre une vraie fenêtre {}", shell.name);
            let window = Button::new(Kind::Secondary, "Nouvelle fenêtre").icon(&icons::TERMINAL);
            if window.size(0.0, 32.0).show(ui, p).on_hover_text(&tip).clicked() {
                acts.push(Act::Launch(Launch::Shell(program)));
            }
            let admin_window = Button::new(Kind::Secondary, "Nouvelle fenêtre (admin)").icon(&icons::TERMINAL).enabled(!busy);
            if admin_window.size(0.0, 32.0).show(ui, p).on_hover_text(format!("{tip}, en administrateur")).clicked() {
                let text = format!("Ouverture de {} en administrateur… Confirmez dans la fenêtre Windows.", shell.name);
                self.run_job(ui.ctx(), Job::Admin(false), text, move || netcfg::run_as_admin(&format!("{program}.exe"), ""));
            }
            if !self.admin {
                // Un scan ou le serveur DHCP en cours s'arrêteraient avec cette fenêtre.
                let free = !busy && self.scan.is_none() && self.dhcp.is_none();
                let relaunch = Button::new(Kind::Secondary, "Relancer NetScan en admin").icon(&icons::LOCK).enabled(free);
                let tip = "La console ci-dessous sera alors en administrateur (scan et serveur DHCP arrêtés d'abord)";
                if relaunch.size(0.0, 32.0).show(ui, p).on_hover_text(tip).clicked() {
                    self.want_admin = Some(program);
                }
            }
            if self.tools[self.tool].run.is_some() {
                let stop = Button::new(Kind::Danger, "Arrêter").icon(&icons::STOP).kbd("Échap");
                if stop.size(0.0, 32.0).show(ui, p).on_hover_text("Arrête la commande en cours (et la console)").clicked() {
                    self.stop_tool();
                }
            }
            self.copy_button(ui, p, acts);
        });

        let inner = ui.max_rect();
        let line = Rect::from_min_max(pos2(inner.left(), inner.bottom() - 34.0), inner.max);
        self.output_view(ui, p, Rect::from_min_max(ui.cursor().min, pos2(inner.right(), line.top() - 10.0)));
        ui.allocate_new_ui(UiBuilder::new().max_rect(line), |ui| {
            let input = Input {
                text: &mut self.tools[self.tool].target,
                id: shell.name,
                hint: "Commande, ex. ipconfig /all",
                width: line.width(),
                height: 34.0,
                mono: true,
                error: false,
                search: false,
                clearable: false,
                highlight: false,
            };
            let out = w::input(ui, p, input);
            if out.submitted {
                self.send_command();
                out.response.request_focus();
            }
        });
    }

    fn hosts_panel(&mut self, ui: &mut Ui, p: &'static Palette) {
        w::label(ui, HOSTS_ITEM.0, semibold(16.0), p.text);
        let text = "Noms associés à une adresse IP sur ce PC, avant le DNS. Enregistrer demande une confirmation Windows (administrateur) et vide le cache DNS.";
        hint_line(ui, p, None, text, p.text3);
        let busy = self.job.is_some();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let save = Button::new(Kind::Primary, "Enregistrer").icon(&icons::CHECK).enabled(self.hosts_edited() && !busy);
            if save.size(0.0, 32.0).show(ui, p).clicked() {
                let text = self.hosts.replace('\n', "\r\n");
                let wait = "Enregistrement du fichier hosts… Confirmez dans la fenêtre Windows.".to_string();
                self.run_job(ui.ctx(), Job::Hosts, wait, move || netcfg::write_hosts(&text));
            }
            let reload = Button::new(Kind::Secondary, "Recharger").icon(&icons::REFRESH);
            if reload.size(0.0, 32.0).show(ui, p).on_hover_text("Relire le fichier (les modifications non enregistrées sont perdues)").clicked() {
                self.load_hosts();
            }
            // Un fichier trop gros pour être enregistré d'ici s'ouvre dans le Bloc-notes.
            let notepad = Button::new(Kind::Secondary, "Bloc-notes (admin)").icon(&icons::TERMINAL).enabled(!busy);
            if notepad.size(0.0, 32.0).show(ui, p).on_hover_text("Ouvrir le fichier hosts dans le Bloc-notes, en administrateur").clicked() {
                let wait = "Ouverture du Bloc-notes en administrateur… Confirmez dans la fenêtre Windows.".to_string();
                let path = netcfg::hosts_path().display().to_string();
                self.run_job(ui.ctx(), Job::Admin(false), wait, move || netcfg::run_as_admin("notepad.exe", &path));
            }
        });
        let rect = ui.available_rect_before_wrap();
        ui.painter().rect(rect, 6.0, p.surface2, stroke(1.0, p.border));
        ui.allocate_new_ui(UiBuilder::new().max_rect(rect.shrink(8.0)), |ui| {
            egui::ScrollArea::vertical().id_salt("hosts").auto_shrink(false).show(ui, |ui| {
                // Toute la hauteur du cadre : un clic n'importe où place le curseur.
                let editor = egui::TextEdit::multiline(&mut self.hosts)
                    .code_editor()
                    .font(mono(12.5))
                    .text_color(p.text)
                    .frame(false)
                    .desired_width(f32::INFINITY)
                    .min_size(vec2(0.0, rect.height() - 16.0));
                ui.add_enabled(!busy && self.hosts_disk.is_some(), editor);
            });
        });
    }

    /// Le fichier hosts a été lu, puis modifié dans l'éditeur.
    fn hosts_edited(&self) -> bool {
        self.hosts_disk.as_ref().is_some_and(|d| *d != self.hosts)
    }

    /// Relit le fichier hosts (fins de ligne ramenées à « \n » pour l'édition). Un fichier qui
    /// n'est pas en UTF-8 est refusé plutôt qu'abîmé à l'enregistrement.
    pub(super) fn load_hosts(&mut self) {
        match std::fs::read_to_string(netcfg::hosts_path()) {
            Ok(text) => {
                self.hosts = text.replace("\r\n", "\n");
                self.hosts_disk = Some(self.hosts.clone());
            }
            Err(e) => {
                self.hosts.clear();
                self.hosts_disk = None;
                self.message = Some((MsgKind::Err, format!("Fichier hosts illisible ({e}) : ouvrez-le dans le Bloc-notes (admin).")));
            }
        }
    }

    fn copy_button(&self, ui: &mut Ui, p: &Palette, acts: &mut Vec<Act>) {
        let out = &self.tools[self.tool].out;
        let copy = Button::new(Kind::Secondary, "Copier").icon(&icons::COPY).enabled(!out.is_empty());
        if copy.size(0.0, 32.0).show(ui, p).on_hover_text("Copier le résultat").clicked() {
            acts.push(Act::Copy(out.join("\n"), "Résultat copié dans le presse-papiers.".into()));
        }
    }

    /// Résultat, en police à chasse fixe comme dans une console.
    fn output_view(&self, ui: &mut Ui, p: &Palette, rect: Rect) {
        let out = &self.tools[self.tool].out;
        ui.painter().rect(rect, 6.0, p.surface2, stroke(1.0, p.border));
        ui.allocate_new_ui(UiBuilder::new().max_rect(rect.shrink(8.0)), |ui| {
            if out.is_empty() {
                w::label(ui, "Le résultat s'affiche ici.", regular(12.5), p.text3);
                return;
            }
            ui.spacing_mut().item_spacing.y = 0.0;
            let row_h = ui.fonts(|f| f.row_height(&mono(12.5)));
            // Une position de défilement par outil.
            egui::ScrollArea::both().id_salt(("tool_out", self.tool)).auto_shrink(false).stick_to_bottom(true).show_rows(
                ui,
                row_h,
                out.len(),
                |ui, range| {
                    for line in &out[range] {
                        ui.add(Label::new(RichText::new(line).font(mono(12.5)).color(p.text)).extend());
                    }
                },
            );
        });
    }

    /// Lance l'outil choisi sur sa cible ; la première ligne rappelle la commande.
    pub(super) fn run_tool(&mut self) {
        let i = self.tool;
        let tool = &TOOLS[i];
        let target = if tool.target.is_empty() { String::new() } else { self.tools[i].target.trim().to_string() };
        if !tool.target.is_empty() && target.is_empty() {
            self.tools[i].out = vec![format!("Saisissez une cible, par exemple {}.", tool.target)];
            return;
        }
        let command = tool.cmd.iter().copied().chain(target.split_whitespace()).collect::<Vec<_>>().join(" ");
        let repaint = self.repaint();
        let st = &mut self.tools[i];
        st.out = vec![format!("> {command}")];
        // Remplace l'exécution précédente de cet outil, qui s'arrête.
        st.run = Run::start(tool, &target, repaint).map_err(|e| st.out.push(e)).ok();
    }

    pub(super) fn start_console(&mut self) {
        let i = self.tool;
        let repaint = self.repaint();
        let st = &mut self.tools[i];
        st.run = Run::console(&CONSOLES[i - TOOLS.len()], repaint).map_err(|e| st.out.push(e)).ok();
    }

    /// Rafraîchit l'affichage quand un outil écrit une ligne.
    fn repaint(&self) -> tools::Notify {
        let ctx = self.ctx.clone();
        Arc::new(move || ctx.request_repaint())
    }

    /// Envoie la commande tapée ; une console arrêtée (Échap, `exit`) redémarre.
    fn send_command(&mut self) {
        let line = std::mem::take(&mut self.tools[self.tool].target);
        if self.tools[self.tool].run.is_none() {
            self.start_console();
        }
        let st = &mut self.tools[self.tool];
        // Accolée à l'invite « C:\…> » quand elle est affichée, comme dans une console.
        match st.out.last_mut().filter(|l| tools::is_prompt(l)) {
            Some(last) => last.push_str(&line),
            None => st.out.push(format!("> {line}")),
        }
        if let Some(run) = &mut st.run {
            run.send(&line);
        }
    }

    /// Arrête l'outil affiché ; les autres continuent.
    pub(super) fn stop_tool(&mut self) {
        let st = &mut self.tools[self.tool];
        if st.run.take().is_some() {
            st.out.push("— Arrêté.".into());
        }
    }

    pub(super) fn poll_tools(&mut self) {
        for st in &mut self.tools {
            let Some(run) = &st.run else { continue };
            if run.poll(&mut st.out) {
                st.run = None;
                st.out.push("— Terminé.".into());
            }
            let extra = st.out.len().saturating_sub(MAX_LINES);
            st.out.drain(..extra);
        }
    }
}
