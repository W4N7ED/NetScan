//! Page « Outils » : ping, traceroute, DNS, test de port… et une invite de commandes, avec
//! leur résultat en direct.

use super::{hint_line, Act, Job, Launch, NetScanApp};
use crate::icons;
use crate::netcfg;
use crate::theme::{mono, regular, semibold, stroke, Palette};
use crate::tools::{self, Run, CONSOLES, TOOLS};
use std::sync::Arc;
use crate::widgets::{self as w, Button, Input, Kind};
use eframe::egui::{self, pos2, vec2, Label, Rect, RichText, Sense, Ui, UiBuilder};

/// Lignes gardées (un ping en continu ne s'arrête jamais).
const MAX_LINES: usize = 5000;

impl NetScanApp {
    pub(super) fn tools_page(&mut self, ui: &mut Ui, p: &'static Palette, acts: &mut Vec<Act>) {
        let rect = ui.available_rect_before_wrap();
        let list = Rect::from_min_size(rect.min, vec2((rect.width() * 0.3).min(280.0).floor(), rect.height()));
        let main = Rect::from_min_max(pos2(list.right() + 12.0, rect.top()), rect.max);
        ui.allocate_new_ui(UiBuilder::new().max_rect(list), |ui| self.tool_list(ui, p));
        ui.painter().rect(main.shrink(0.5), 8.0, p.surface, stroke(1.0, p.border));
        ui.allocate_new_ui(UiBuilder::new().max_rect(main.shrink(16.0)), |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            if self.tool >= TOOLS.len() {
                self.console_panel(ui, p, acts);
            } else {
                self.tool_panel(ui, p, acts);
            }
        });
    }

    fn tool_list(&mut self, ui: &mut Ui, p: &Palette) {
        let mut pick = None;
        egui::ScrollArea::vertical().id_salt("tools").auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            // Consoles en tête de liste ; elles gardent leur numéro après les outils.
            let consoles = CONSOLES.iter().enumerate().map(|(i, t)| (TOOLS.len() + i, t));
            for (i, t) in consoles.chain(TOOLS.iter().enumerate()) {
                let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::click());
                let (fill, line) = match (i == self.tool, resp.hovered()) {
                    (true, _) => (p.selected, p.selected_border),
                    (false, true) => (p.hover, p.border),
                    (false, false) => (p.surface, p.border),
                };
                ui.painter().rect(r.shrink(0.5), 8.0, fill, stroke(1.0, line));
                w::text_at(ui.painter(), w::galley(ui, t.name, semibold(13.0), p.text), r.left() + 14.0, r.top() + 17.0);
                let short = w::galley_trunc(ui, t.about, regular(12.0), p.text3, r.width() - 28.0);
                w::text_at(ui.painter(), short, r.left() + 14.0, r.top() + 35.0);
                if resp.on_hover_text(t.about).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    pick = Some(i);
                }
            }
        });
        // Autre outil : celui en cours s'arrête ; une console démarre aussitôt.
        if let Some(i) = pick.filter(|i| *i != self.tool) {
            self.tool = i;
            self.tool_run = None;
            self.tool_out.clear();
            if i >= TOOLS.len() {
                self.start_console();
            }
        }
    }

    fn tool_panel(&mut self, ui: &mut Ui, p: &'static Palette, acts: &mut Vec<Act>) {
        let tool = &TOOLS[self.tool];
        let running = self.tool_run.is_some();
        w::label(ui, tool.name, semibold(16.0), p.text);
        hint_line(ui, p, None, tool.about, p.text3);
        let mut start = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if !tool.target.is_empty() {
                let input = Input {
                    text: &mut self.tool_target,
                    id: "tool_target",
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
            if self.tool_run.is_some() {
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
                text: &mut self.console_input,
                id: "console_input",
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

    fn copy_button(&self, ui: &mut Ui, p: &Palette, acts: &mut Vec<Act>) {
        let copy = Button::new(Kind::Secondary, "Copier").icon(&icons::COPY).enabled(!self.tool_out.is_empty());
        if copy.size(0.0, 32.0).show(ui, p).on_hover_text("Copier le résultat").clicked() {
            acts.push(Act::Copy(self.tool_out.join("\n"), "Résultat copié dans le presse-papiers.".into()));
        }
    }

    /// Résultat, en police à chasse fixe comme dans une console.
    fn output_view(&self, ui: &mut Ui, p: &Palette, rect: Rect) {
        ui.painter().rect(rect, 6.0, p.surface2, stroke(1.0, p.border));
        ui.allocate_new_ui(UiBuilder::new().max_rect(rect.shrink(8.0)), |ui| {
            if self.tool_out.is_empty() {
                w::label(ui, "Le résultat s'affiche ici.", regular(12.5), p.text3);
                return;
            }
            ui.spacing_mut().item_spacing.y = 0.0;
            let row_h = ui.fonts(|f| f.row_height(&mono(12.5)));
            egui::ScrollArea::both().id_salt("tool_out").auto_shrink(false).stick_to_bottom(true).show_rows(
                ui,
                row_h,
                self.tool_out.len(),
                |ui, range| {
                    for line in &self.tool_out[range] {
                        ui.add(Label::new(RichText::new(line).font(mono(12.5)).color(p.text)).extend());
                    }
                },
            );
        });
    }

    /// Lance l'outil choisi sur la cible saisie ; la première ligne rappelle la commande.
    pub(super) fn run_tool(&mut self) {
        let tool = &TOOLS[self.tool];
        let target = if tool.target.is_empty() { "" } else { self.tool_target.trim() };
        if !tool.target.is_empty() && target.is_empty() {
            self.tool_out = vec![format!("Saisissez une cible, par exemple {}.", tool.target)];
            return;
        }
        let command = tool.cmd.iter().copied().chain(target.split_whitespace()).collect::<Vec<_>>().join(" ");
        self.tool_out = vec![format!("> {command}")];
        // Remplace l'outil en cours, qui s'arrête.
        self.tool_run = Run::start(tool, target, self.repaint()).map_err(|e| self.tool_out.push(e)).ok();
    }

    pub(super) fn start_console(&mut self) {
        self.tool_run = Run::console(&CONSOLES[self.tool - TOOLS.len()], self.repaint()).map_err(|e| self.tool_out.push(e)).ok();
    }

    /// Rafraîchit l'affichage quand un outil écrit une ligne.
    fn repaint(&self) -> tools::Notify {
        let ctx = self.ctx.clone();
        Arc::new(move || ctx.request_repaint())
    }

    /// Envoie la commande tapée ; une console arrêtée (Échap, `exit`) redémarre.
    fn send_command(&mut self) {
        let line = std::mem::take(&mut self.console_input);
        if self.tool_run.is_none() {
            self.start_console();
        }
        // Accolée à l'invite « C:\…> » quand elle est affichée, comme dans une console.
        match self.tool_out.last_mut().filter(|l| tools::is_prompt(l)) {
            Some(last) => last.push_str(&line),
            None => self.tool_out.push(format!("> {line}")),
        }
        if let Some(run) = &mut self.tool_run {
            run.send(&line);
        }
    }

    pub(super) fn stop_tool(&mut self) {
        if self.tool_run.take().is_some() {
            self.tool_out.push("— Arrêté.".into());
        }
    }

    pub(super) fn poll_tool(&mut self) {
        let Some(run) = &self.tool_run else { return };
        if run.poll(&mut self.tool_out) {
            self.tool_run = None;
            self.tool_out.push("— Terminé.".into());
        }
        let extra = self.tool_out.len().saturating_sub(MAX_LINES);
        self.tool_out.drain(..extra);
    }
}
