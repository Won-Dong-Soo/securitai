//! LaunchAgent installation for the macOS observe-only agent.
//!
//! `securitai agent service install` writes
//! `~/Library/LaunchAgents/com.securitai.agent.plist` and validates it with
//! `plutil -lint`. It deliberately does **not** load the service: starting a
//! persistent background daemon is the operator's decision, and the printed
//! `launchctl bootstrap` command is theirs to run.
//!
//! Everything here is user-scope: no `sudo`, no `/Library`, no system daemon.

use std::path::{Path, PathBuf};

/// Launchd label of the agent.
pub const LABEL: &str = "com.securitai.agent";

/// Where the plist lives.
pub fn plist_path() -> Result<PathBuf, std::io::Error> {
    let home = std::env::var_os("HOME").ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "HOME is not set; cannot locate ~/Library/LaunchAgents",
        )
    })?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LABEL}.plist")))
}

/// Renders the plist for `binary` with an explicit database and watch list.
///
/// `watch` may be empty, in which case the agent uses its default user folders.
pub fn render_plist(binary: &Path, database: &Path, watch: &[PathBuf]) -> String {
    let log_path = database
        .parent()
        .map(|parent| parent.join("agent.log"))
        .unwrap_or_else(|| PathBuf::from("agent.log"));

    let mut arguments = vec![
        binary.display().to_string(),
        "--db".to_string(),
        database.display().to_string(),
        "agent".to_string(),
        "run".to_string(),
    ];
    for path in watch {
        arguments.push("--watch".to_string());
        arguments.push(path.display().to_string());
    }

    let argument_xml: String = arguments
        .iter()
        .map(|argument| format!("    <string>{}</string>\n", escape_xml(argument)))
        .collect();

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
{argument_xml}\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>ProcessType</key>\n\
  <string>Background</string>\n\
  <key>StandardOutPath</key>\n\
  <string>{log}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{log}</string>\n\
</dict>\n\
</plist>\n",
        log = escape_xml(&log_path.display().to_string())
    )
}

/// Writes the plist and validates it with `plutil -lint`.
pub fn install(
    binary: &Path,
    database: &Path,
    watch: &[PathBuf],
) -> Result<PathBuf, std::io::Error> {
    let plist = plist_path()?;
    if let Some(parent) = plist.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let contents = render_plist(binary, database, watch);
    std::fs::write(&plist, contents)?;
    if let Err(error) = lint(&plist) {
        let _ = std::fs::remove_file(&plist);
        return Err(error);
    }
    Ok(plist)
}

/// Removes the plist. Returns whether a file was removed.
pub fn uninstall() -> Result<bool, std::io::Error> {
    let plist = plist_path()?;
    if !plist.exists() {
        return Ok(false);
    }
    std::fs::remove_file(&plist)?;
    Ok(true)
}

pub fn is_installed() -> bool {
    plist_path().map(|path| path.is_file()).unwrap_or(false)
}

/// Command the operator can run to start/stop the service.
pub fn load_command(plist: &Path) -> String {
    format!("launchctl bootstrap gui/$(id -u) {}", plist.display())
}

pub fn unload_command() -> String {
    format!("launchctl bootout gui/$(id -u)/{LABEL}")
}

fn lint(plist: &Path) -> Result<(), std::io::Error> {
    let output = std::process::Command::new("plutil")
        .arg("-lint")
        .arg(plist)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "plutil -lint rejected the plist: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_contains_the_agent_command_and_log_path() {
        let plist = render_plist(
            Path::new("/usr/local/bin/securitai"),
            Path::new("/tmp/data/securitai.db"),
            &[PathBuf::from("/Users/x/Downloads")],
        );
        assert!(plist.contains("<string>com.securitai.agent</string>"));
        assert!(plist.contains("<string>agent</string>"));
        assert!(plist.contains("<string>run</string>"));
        assert!(plist.contains("<string>--watch</string>"));
        assert!(plist.contains("/tmp/data/agent.log"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }

    #[test]
    fn plist_escapes_xml_metacharacters() {
        let plist = render_plist(
            Path::new("/tmp/a&b/securitai"),
            Path::new("/tmp/d/securitai.db"),
            &[PathBuf::from("/tmp/<watch>")],
        );
        assert!(plist.contains("/tmp/a&amp;b/securitai"));
        assert!(plist.contains("/tmp/&lt;watch&gt;"));
        assert!(!plist.contains("<watch>"));
    }

    #[test]
    fn generated_plist_passes_plutil_lint() {
        if std::process::Command::new("plutil")
            .arg("-help")
            .output()
            .is_err()
        {
            return; // plutil is macOS-only
        }
        let dir = std::env::temp_dir().join(format!(
            "securitai-plist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.plist");
        std::fs::write(
            &path,
            render_plist(
                Path::new("/usr/local/bin/securitai"),
                &dir.join("securitai.db"),
                &[],
            ),
        )
        .unwrap();
        lint(&path).expect("plutil must accept the generated plist");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plist_path_is_inside_the_user_launch_agents_directory() {
        let path = plist_path().expect("HOME should be set");
        assert!(path.starts_with(std::env::var("HOME").unwrap()));
        assert!(path.to_string_lossy().contains("Library/LaunchAgents"));
        assert!(path
            .to_string_lossy()
            .ends_with("com.securitai.agent.plist"));
    }

    #[test]
    fn load_and_unload_commands_use_the_user_domain() {
        let plist = PathBuf::from("/tmp/agent.plist");
        assert!(load_command(&plist).contains("gui/$(id -u)"));
        assert!(unload_command().contains("com.securitai.agent"));
    }
}
