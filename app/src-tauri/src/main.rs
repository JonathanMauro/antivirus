// Em release, não abre uma janela de console junto com o aplicativo.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod commands;
mod vpn;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};
use tkv_core::{AnomalyModel, Database, Quarantine, SignatureDb, YaraRules};

use commands::AppState;

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn main() {
    tauri::Builder::default()
        // Uma segunda execução (atalho, menu Iniciar) apenas reabre a janela.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let data_dir = tkv_core::default_data_dir();
            let db = Database::open(&data_dir.join("tkv.db"))?;
            let quarantine = Quarantine::open(data_dir.join("quarantine"))?;

            let mut signatures = SignatureDb::with_builtin();
            // Assinaturas extras opcionais em <dados>\signatures.txt
            let extra = data_dir.join("signatures.txt");
            if extra.is_file() {
                signatures.load_file(&extra)?;
            }

            // Regras YARA: as que acompanham o instalador + as do usuário.
            // Uma regra inválida não impede o app de abrir; o erro aparece no painel.
            let resource_dir = app.path().resource_dir().ok();
            let user_rules = data_dir.join("rules");
            std::fs::create_dir_all(&user_rules).ok();
            let mut rule_dirs = vec![user_rules];
            if let Some(res) = &resource_dir {
                rule_dirs.insert(0, res.join("rules").join("yara"));
            }
            let (yara, yara_error) = match YaraRules::compile_dirs(&rule_dirs) {
                Ok(r) => (Some(Arc::new(r)), None),
                Err(e) => (None, Some(e.to_string())),
            };

            // Modelo de IA: o do usuário (<dados>\models) tem prioridade sobre
            // o que acompanha o instalador. Falha de carga não impede o app.
            let model_path = [
                Some(data_dir.join("models").join("anomaly_v1.json")),
                resource_dir.map(|r| r.join("models").join("anomaly_v1.json")),
            ]
            .into_iter()
            .flatten()
            .find(|p| p.is_file());
            let (anomaly, model_error) = match model_path {
                Some(p) => match AnomalyModel::load(&p) {
                    Ok(m) => (Some(Arc::new(m)), None),
                    Err(e) => (None, Some(e.to_string())),
                },
                None => (None, None),
            };

            let realtime_enabled = commands::read_settings(&db).map(|s| s.realtime).unwrap_or(true);

            app.manage(vpn::VpnState::new(data_dir.clone()));
            vpn::init(app.handle());

            app.manage(AppState {
                data_dir,
                db: Mutex::new(db),
                quarantine,
                signatures,
                yara,
                yara_error,
                anomaly,
                model_error,
                scanning: AtomicBool::new(false),
                cancel: Arc::new(AtomicBool::new(false)),
                sys: Mutex::new(sysinfo::System::new()),
                realtime: Mutex::new(None),
                realtime_error: Mutex::new(None),
            });

            if realtime_enabled {
                // Falha (ex.: pasta inacessível) fica registrada e aparece no painel.
                let _ = commands::start_realtime(app.handle());
            }

            // Ícone na bandeja: mantém a proteção ativa com a janela fechada.
            let open = MenuItem::with_id(app, "open", "Abrir o TKV", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Sair", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            let mut tray = TrayIconBuilder::with_id("main")
                .tooltip("TKV Antivírus")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "quit" => {
                        // Não deixa túnel nem Kill Switch ativos sem o app para monitorá-los.
                        vpn::shutdown(app);
                        app.exit(0)
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;

            // Iniciado com o Windows: fica só na bandeja.
            if std::env::args().any(|a| a == autostart::MINIMIZED_ARG) {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Com a proteção em tempo real ou a VPN ligada, fechar a janela só a esconde.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.state::<AppState>().realtime_active() || window.state::<vpn::VpnState>().active() {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::start_scan,
            commands::cancel_scan,
            commands::history,
            commands::scan_details,
            commands::quarantine_list,
            commands::quarantine_add,
            commands::quarantine_restore,
            commands::quarantine_delete,
            commands::get_settings,
            commands::save_settings,
            commands::metrics,
            vpn::vpn_info,
            vpn::vpn_read_ca,
            vpn::vpn_login,
            vpn::vpn_logout,
            vpn::vpn_servers,
            vpn::vpn_connect,
            vpn::vpn_disconnect,
            vpn::vpn_status,
            vpn::vpn_save_settings,
            vpn::vpn_toggle_favorite,
        ])
        .run(tauri::generate_context!())
        .expect("falha ao iniciar o TKV");
}
