#![windows_subsystem = "windows"]
mod art;
mod engine;
mod profile;
mod proxy;
mod routing;
mod store;
mod ui;
mod update;
fn main() {
    if let Err(e) = ui::run() {
        ui::error(&format!("Не удалось запустить VIP VPN.\n\n{e}"));
    }
}
