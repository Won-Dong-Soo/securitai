#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use securitai_core::EngineConfig;
use securitai_dashboard::{load_or_create_token, Dashboard, DashboardConfig};
use securitai_runtime::SecurityEngine;
use serde::Serialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;
use tauri::State;

struct RuntimeInfo {
    base_url: String,
    token: String,
    data_dir: PathBuf,
    cli_binary: Option<PathBuf>,
}

struct Backend {
    info: Option<RuntimeInfo>,
    error: Option<String>,
}

impl Backend {
    fn start() -> Self {
        let cli_binary = locate_cli_binary();
        let (tx, rx) = mpsc::sync_channel(1);

        std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(Err(format!(
                        "could not start the dashboard runtime: {error}"
                    )));
                    return;
                }
            };

            runtime.block_on(async move {
                let engine = match SecurityEngine::bootstrap(EngineConfig::resolve_default()) {
                    Ok(engine) => Arc::new(engine),
                    Err(error) => {
                        let _ = tx.send(Err(format!("could not open the local engine: {error}")));
                        return;
                    }
                };
                let token = match load_or_create_token(&engine.config().data_dir) {
                    Ok(token) => token,
                    Err(error) => {
                        let _ =
                            tx.send(Err(format!("could not load the dashboard token: {error}")));
                        return;
                    }
                };
                let mut dashboard_config =
                    DashboardConfig::new("127.0.0.1:0".parse().unwrap(), token.clone());
                if let Some(binary) = cli_binary.clone() {
                    dashboard_config = dashboard_config.with_cli_binary(binary);
                }
                let dashboard = Arc::new(Dashboard::new(engine.clone(), dashboard_config));
                let handle = match dashboard.bind().await {
                    Ok(handle) => handle,
                    Err(error) => {
                        let _ =
                            tx.send(Err(format!("could not start the local dashboard: {error}")));
                        return;
                    }
                };
                let info = RuntimeInfo {
                    base_url: format!("http://{}", handle.local_addr),
                    token,
                    data_dir: engine.config().data_dir.clone(),
                    cli_binary,
                };
                let _ = tx.send(Ok(info));
                // Keep the dashboard handle and its accept loop alive for the
                // lifetime of the desktop process.
                std::future::pending::<()>().await;
            });
        });

        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(Ok(info)) => Self {
                info: Some(info),
                error: None,
            },
            Ok(Err(error)) => Self {
                info: None,
                error: Some(error),
            },
            Err(error) => Self {
                info: None,
                error: Some(format!("timed out starting the local dashboard: {error}")),
            },
        }
    }

    fn request(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<Value, String> {
        let info = self.info.as_ref().ok_or_else(|| {
            self.error
                .clone()
                .unwrap_or_else(|| "local dashboard is not ready".into())
        })?;
        if !path.starts_with("/api/") || path.contains("..") {
            return Err("only local dashboard API paths are allowed".into());
        }
        let address = info
            .base_url
            .strip_prefix("http://")
            .ok_or_else(|| "invalid dashboard address".to_string())?;
        let mut stream =
            TcpStream::connect(address).map_err(|error| format!("connect: {error}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|error| format!("read timeout: {error}"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(|error| format!("write timeout: {error}"))?;

        let body = body.unwrap_or(&[]);
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
            info.token
        );
        if method == "POST" {
            request.push_str("Content-Type: application/json\r\nX-Securitai-Csrf: 1\r\n");
        }
        if !body.is_empty() || method == "POST" {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.write_all(body))
            .map_err(|error| format!("write: {error}"))?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|error| format!("shutdown: {error}"))?;

        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|error| format!("read: {error}"))?;
        let boundary = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| "malformed dashboard response".to_string())?;
        let head = String::from_utf8_lossy(&response[..boundary]);
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| "dashboard returned no status".to_string())?;
        let payload = &response[boundary + 4..];
        if !(200..300).contains(&status) {
            let detail = String::from_utf8_lossy(payload);
            return Err(format!("dashboard HTTP {status}: {detail}"));
        }
        serde_json::from_slice(payload).map_err(|error| format!("invalid dashboard JSON: {error}"))
    }
}

fn locate_cli_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SECURITAI_CLI") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(parent) = executable.parent() {
            for candidate in [parent.join("securitai"), parent.join("securitai.exe")] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|directory| directory.join("securitai"))
            .find(|candidate| candidate.is_file())
    })
}

#[derive(Serialize)]
struct AppInfo {
    ready: bool,
    error: Option<String>,
    data_dir: String,
    cli_binary: Option<String>,
}

#[tauri::command]
fn app_info(state: State<'_, Backend>) -> AppInfo {
    AppInfo {
        ready: state.info.is_some(),
        error: state.error.clone(),
        data_dir: state
            .info
            .as_ref()
            .map(|info| info.data_dir.display().to_string())
            .unwrap_or_default(),
        cli_binary: state
            .info
            .as_ref()
            .and_then(|info| info.cli_binary.as_ref())
            .map(|path| path.display().to_string()),
    }
}

#[tauri::command]
fn api_get(state: State<'_, Backend>, path: String) -> Result<Value, String> {
    state.request("GET", &path, None)
}

#[tauri::command]
fn api_post(state: State<'_, Backend>, path: String, payload: Value) -> Result<Value, String> {
    let body = serde_json::to_vec(&payload).map_err(|error| format!("invalid body: {error}"))?;
    state.request("POST", &path, Some(&body))
}

fn main() {
    let backend = Backend::start();
    tauri::Builder::default()
        .manage(backend)
        .invoke_handler(tauri::generate_handler![app_info, api_get, api_post])
        .run(tauri::generate_context!())
        .expect("error while running Securitai desktop");
}
