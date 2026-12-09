// Pas de console noire derrière la fenêtre en version release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
#[cfg(debug_assertions)]
mod demo;
mod dhcp;
mod history;
mod icon;
mod icons;
mod netcfg;
mod scanner;
mod theme;
mod tools;
mod widgets;
mod win;

use eframe::egui;

/// Usage : `NetScan.exe [plage] [--start]`
/// ex. `NetScan.exe 192.168.1.0/24 --start` pré-remplit la plage et lance le scan.
fn main() -> eframe::Result<()> {
    let mut cli_range = None;
    let mut autostart = false;
    let mut console = None;
    for arg in std::env::args().skip(1) {
        match arg.to_lowercase().as_str() {
            "--start" | "-s" | "/start" => autostart = true,
            // Relancé en administrateur depuis une console intégrée.
            "--cmd" | "--powershell" => console = Some(arg[2..].to_lowercase()),
            _ => cli_range = Some(arg),
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("NetScan")
            .with_inner_size([1240.0, 728.0])
            .with_min_inner_size([960.0, 560.0])
            // Pas de barre de titre Windows : l'app dessine ses propres boutons de fenêtre.
            .with_decorations(false)
            .with_icon(app::app_icon()),
        // L'app mémorise elle-même taille, position et état « agrandi » (voir app.rs).
        persist_window: false,
        ..Default::default()
    };
    let result = eframe::run_native(
        "NetScan",
        options,
        Box::new(move |cc| Ok(Box::new(app::NetScanApp::new(cc, cli_range, autostart, console)))),
    );
    // « Effacer et quitter » : après la fermeture, eframe a déjà écrit les réglages, ils partent avec le reste.
    if app::WIPE.load(std::sync::atomic::Ordering::Relaxed) {
        if let Some(dir) = eframe::storage_dir("NetScan") {
            let _ = std::fs::remove_dir_all(&dir);
            let _ = dir.parent().map(std::fs::remove_dir); // %APPDATA%\NetScan, s'il est vide
        }
        netcfg::remove_temp_files();
    }
    // Pas de console en version release : sans cette fenêtre, l'échec serait muet.
    if let Err(e) = &result {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("NetScan")
            .set_description(format!("NetScan n'a pas pu démarrer.\n\n{e}"))
            .show();
    }
    result
}
