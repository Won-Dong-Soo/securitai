//! `securitai set_admin_path`: write a one-shot OS-specific maintenance
//! launcher for the narrow server-side maintenance endpoint.
//!
//! The launcher creates no listener, tunnel, scheduled task or background
//! service. It runs one SSH command when the operator invokes it and exits.
//! The server-side account is locked and its `ForceCommand` accepts only
//! `status`, `check` and `upgrade`; all three are handled by a fixed root
//! runner that never accepts arbitrary commands.

use crate::boxed_error;
use securitai_cli_spec::AdminPathOs;
use serde_json::json;
use std::path::{Path, PathBuf};

pub const LAUNCHER_NAME: &str = "securitai-maintenance";
pub const OPERATIONS: [&str; 3] = ["status", "check", "upgrade"];

#[derive(Debug, Clone)]
pub struct Request {
    pub os: AdminPathOs,
    pub host: String,
    pub user: String,
    pub identity: Option<String>,
    pub port: u16,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub os: AdminPathOs,
    pub launcher_path: String,
    pub content: String,
    pub executable: bool,
}

pub fn handle(request: Request, json_output: bool) -> Result<u8, Box<dyn std::error::Error>> {
    let plan = build_plan(&request).map_err(boxed_error)?;
    if request.dry_run {
        print_dry_run(&plan, &request, json_output);
        return Ok(0);
    }
    let host_os = current_host_os();
    if plan.os != host_os {
        return Err(boxed_error(format!(
            "set_admin_path {} can only be written on {}; this host is {}. Use --dry-run to inspect the launcher for another OS.",
            plan.os.as_str(),
            plan.os.as_str(),
            host_os.as_str()
        )));
    }
    let path = PathBuf::from(&plan.launcher_path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, &plan.content)?;
    set_permissions(&path, plan.executable)?;
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "os": plan.os.as_str(),
                "dry_run": false,
                "installed": true,
                "launcher": plan.launcher_path,
                "host": request.host,
                "user": request.user,
                "port": request.port,
                "operations": OPERATIONS,
                "listener_created": false,
                "background_service_created": false,
            }))?
        );
    } else {
        println!("wrote {} one-shot maintenance launcher", plan.os.as_str());
        println!("launcher       {}", plan.launcher_path);
        println!(
            "target         {}@{}:{}",
            request.user, request.host, request.port
        );
        println!("operations     {}", OPERATIONS.join(", "));
        println!("usage          {} status|check|upgrade", plan.launcher_path);
        println!("note: this creates no listener, tunnel or background service");
    }
    Ok(0)
}

fn current_host_os() -> AdminPathOs {
    if cfg!(target_os = "linux") {
        AdminPathOs::Linux
    } else if cfg!(target_os = "macos") {
        AdminPathOs::Mac
    } else {
        AdminPathOs::Win
    }
}

fn build_plan(request: &Request) -> Result<Plan, String> {
    validate_request(request)?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    build_plan_with(request, home.as_deref(), local_app_data.as_deref())
}

fn build_plan_with(
    request: &Request,
    home: Option<&Path>,
    local_app_data: Option<&Path>,
) -> Result<Plan, String> {
    validate_request(request)?;
    match request.os {
        AdminPathOs::Linux => {
            let home = home.ok_or_else(|| {
                "HOME is not set; cannot locate ~/.local/bin for the Linux launcher".to_string()
            })?;
            let path = home.join(".local").join("bin").join(LAUNCHER_NAME);
            Ok(Plan {
                os: AdminPathOs::Linux,
                launcher_path: path.display().to_string(),
                content: render_unix_launcher(request, "linux"),
                executable: true,
            })
        }
        AdminPathOs::Mac => {
            let home = home.ok_or_else(|| {
                "HOME is not set; cannot locate the macOS launcher directory".to_string()
            })?;
            let path = home
                .join("Library")
                .join("Application Support")
                .join("Securitai")
                .join("admin-path")
                .join(LAUNCHER_NAME);
            Ok(Plan {
                os: AdminPathOs::Mac,
                launcher_path: path.display().to_string(),
                content: render_unix_launcher(request, "mac"),
                executable: true,
            })
        }
        AdminPathOs::Win => {
            let root = local_app_data
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| r"C:\ProgramData".to_string());
            let trimmed = root.trim_end_matches(|c| c == '\\' || c == '/');
            let plan = Plan {
                os: AdminPathOs::Win,
                launcher_path: format!(r"{trimmed}\Securitai\AdminPath\{LAUNCHER_NAME}.cmd"),
                content: render_windows_launcher(request),
                executable: false,
            };
            Ok(plan)
        }
    }
}

fn render_unix_launcher(request: &Request, os: &str) -> String {
    let identity = match &request.identity {
        Some(path) => format!(" -o IdentitiesOnly=yes -i {}", shell_single_quote(path)),
        None => String::new(),
    };
    let destination = shell_single_quote(&format!("{}@{}", request.user, request.host));
    format!(
        r#"#!/bin/sh
# Generated by `securitai set_admin_path {os}`.
# One-shot maintenance launcher for the narrow server-side endpoint.
# It creates no listener, tunnel or background service.
set -eu
if [ "$#" -ne 1 ]; then
  echo "usage: $0 status|check|upgrade" >&2
  exit 64
fi
case "$1" in
  status|check|upgrade) op="$1" ;;
  *) echo "usage: $0 status|check|upgrade" >&2; exit 64 ;;
esac
exec /usr/bin/ssh -n -T \
  -o BatchMode=yes \
  -o ConnectTimeout=10 \
  -o StrictHostKeyChecking=accept-new \
  -o ClearAllForwardings=yes \
  -o ForwardAgent=no \
  -o ForwardX11=no \
  -o PermitLocalCommand=no \
  -o ControlMaster=no \
  -o ControlPath=none{identity} \
  -p {port} \
  {destination} \
  "$op"
"#,
        os = os,
        identity = identity,
        port = request.port,
        destination = destination,
    )
}

fn render_windows_launcher(request: &Request) -> String {
    let identity = match &request.identity {
        Some(path) => format!(" -o IdentitiesOnly=yes -i \"{path}\""),
        None => String::new(),
    };
    format!(
        r#"@echo off
setlocal
if "%~1"=="" goto usage
if "%~1"=="status" goto run
if "%~1"=="check" goto run
if "%~1"=="upgrade" goto run
:usage
echo usage: %~nx0 status^|check^|upgrade 1>&2
exit /b 64
:run
set "SSH=C:\Windows\System32\OpenSSH\ssh.exe"
if not exist "%SSH%" set "SSH=ssh.exe"
"%SSH%" -n -T -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no -o PermitLocalCommand=no -o ControlMaster=no -o ControlPath=none{identity} -p {port} "{user}@{host}" "%~1"
exit /b %ERRORLEVEL%
"#,
        identity = identity,
        port = request.port,
        user = request.user,
        host = request.host,
    )
}

fn validate_request(request: &Request) -> Result<(), String> {
    validate_host(&request.host)?;
    validate_user(&request.user)?;
    if request.port == 0 {
        return Err("SSH port must be 1..=65535".to_string());
    }
    if let Some(identity) = &request.identity {
        validate_identity(identity)?;
    }
    Ok(())
}

fn validate_host(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 253 {
        return Err("host must be 1..=253 bytes".to_string());
    }
    if value.starts_with('-')
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
    {
        return Err(format!(
            "host '{value}' contains an unsafe character or starts with '-'"
        ));
    }
    Ok(())
}

fn validate_user(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 64 {
        return Err("SSH user must be 1..=64 bytes".to_string());
    }
    let mut chars = value.chars();
    let first = chars.next().unwrap_or('\0');
    if !(first.is_ascii_alphanumeric() || first == '_' || first == '.')
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("SSH user '{value}' contains an unsafe character"));
    }
    Ok(())
}

fn validate_identity(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 512 {
        return Err("identity path must be 1..=512 bytes".to_string());
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '%'))
    {
        return Err(format!(
            "identity path '{value}' contains an unsafe character"
        ));
    }
    Ok(())
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(unix)]
fn set_permissions(path: &Path, executable: bool) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_permissions(_path: &Path, _executable: bool) -> Result<(), std::io::Error> {
    Ok(())
}

fn print_dry_run(plan: &Plan, request: &Request, json_output: bool) {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "os": plan.os.as_str(),
                "dry_run": true,
                "installed": false,
                "launcher": plan.launcher_path,
                "executable": plan.executable,
                "content": plan.content,
                "host": request.host,
                "user": request.user,
                "port": request.port,
                "operations": OPERATIONS,
                "listener_created": false,
                "background_service_created": false,
            }))
            .unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "dry run: {} one-shot maintenance launcher",
            plan.os.as_str()
        );
        println!("launcher       {}", plan.launcher_path);
        println!(
            "target         {}@{}:{}",
            request.user, request.host, request.port
        );
        println!("operations     {}", OPERATIONS.join(", "));
        println!("note: this creates no listener, tunnel or background service");
        println!("\n--- {} ---", plan.launcher_path);
        print!("{}", plan.content);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(os: AdminPathOs) -> Request {
        Request {
            os,
            host: "10.8.0.1".to_string(),
            user: "securitai-maint".to_string(),
            identity: Some("/home/admin/.ssh/securitai-maint_ed25519".to_string()),
            port: 22,
            dry_run: true,
        }
    }

    #[test]
    fn linux_launcher_is_oneshot_and_has_no_forwarding() {
        let plan = build_plan_with(
            &request(AdminPathOs::Linux),
            Some(Path::new("/home/admin")),
            None,
        )
        .unwrap();
        assert_eq!(
            plan.launcher_path,
            "/home/admin/.local/bin/securitai-maintenance"
        );
        assert!(plan.executable);
        assert!(plan.content.contains("status|check|upgrade"));
        assert!(plan.content.contains("ClearAllForwardings=yes"));
        assert!(plan.content.contains("ForwardAgent=no"));
        assert!(plan.content.contains("ControlMaster=no"));
        assert!(plan.content.contains("securitai-maint@10.8.0.1"));
        assert!(plan.content.contains("IdentitiesOnly=yes"));
        assert!(!plan.content.contains("-L "));
        assert!(!plan.content.contains(" -N "));
        assert!(!plan.content.contains("systemctl"));
    }

    #[test]
    fn mac_launcher_is_placed_in_the_application_support_directory() {
        let plan = build_plan_with(
            &request(AdminPathOs::Mac),
            Some(Path::new("/Users/admin")),
            None,
        )
        .unwrap();
        assert_eq!(
            plan.launcher_path,
            "/Users/admin/Library/Application Support/Securitai/admin-path/securitai-maintenance"
        );
        assert!(plan.content.contains("status|check|upgrade"));
        assert!(plan.content.contains("ClearAllForwardings=yes"));
    }

    #[test]
    fn windows_launcher_is_a_batch_file_with_only_three_operations() {
        let plan = build_plan_with(
            &request(AdminPathOs::Win),
            None,
            Some(Path::new(r"C:\Users\admin\AppData\Local")),
        )
        .unwrap();
        assert_eq!(
            plan.launcher_path,
            r"C:\Users\admin\AppData\Local\Securitai\AdminPath\securitai-maintenance.cmd"
        );
        assert!(plan.content.contains("ClearAllForwardings=yes"));
        assert!(plan.content.contains("if \"%~1\"==\"status\" goto run"));
        assert!(plan.content.contains("if \"%~1\"==\"check\" goto run"));
        assert!(plan.content.contains("if \"%~1\"==\"upgrade\" goto run"));
        assert!(!plan.content.contains("schtasks"));
        assert!(!plan.content.contains("Register-ScheduledTask"));
        assert!(!plan.content.contains("Start-Process"));
    }

    #[test]
    fn rejects_unsafe_inputs_and_invalid_ports() {
        let mut req = request(AdminPathOs::Linux);
        req.host = "10.8.0.1; id".to_string();
        assert!(build_plan_with(&req, Some(Path::new("/home/a")), None).is_err());

        let mut req = request(AdminPathOs::Linux);
        req.user = "-oProxyCommand=bad".to_string();
        assert!(build_plan_with(&req, Some(Path::new("/home/a")), None).is_err());

        let mut req = request(AdminPathOs::Linux);
        req.port = 0;
        assert!(build_plan_with(&req, Some(Path::new("/home/a")), None).is_err());

        let mut req = request(AdminPathOs::Linux);
        req.identity = Some("/tmp/key\"bad".to_string());
        assert!(build_plan_with(&req, Some(Path::new("/home/a")), None).is_err());
    }

    #[test]
    fn identity_with_single_quote_is_shell_quoted() {
        let mut req = request(AdminPathOs::Linux);
        req.identity = Some("/tmp/it's-key".to_string());
        let plan = build_plan_with(&req, Some(Path::new("/home/a")), None).unwrap();
        assert!(plan.content.contains("-i '/tmp/it'\\''s-key'"));
    }

    #[test]
    fn operation_list_has_exactly_the_allowed_operations() {
        assert_eq!(OPERATIONS, ["status", "check", "upgrade"]);
    }
}
