//! Dashboard control plane.
//!
//! The GUI is not a second implementation of the CLI: it reads the shared clap
//! definition (`securitai-cli-spec`), renders one form per leaf subcommand and
//! executes the same binary with the arguments the operator chose. Adding a
//! subcommand, option or possible value therefore makes it available in the
//! dashboard automatically.
//!
//! Arguments are passed as separate `argv` entries (never through a shell), the
//! database path of the running dashboard is pinned with a global `--db`, and
//! long-running commands (gateway, agent, DNS proxy) are supervised as child
//! processes with captured output.

use clap::{ArgAction, CommandFactory};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;

use securitai_cli_spec::Cli;

/// Header a mutation must carry. A cross-site form or `fetch` cannot set it
/// without a CORS preflight, which this server never approves.
pub const CSRF_HEADER: &str = "x-securitai-csrf";

const SYNC_TIMEOUT: Duration = Duration::from_secs(120);
const OUTPUT_LINES: usize = 400;
const GLOBAL_ARGS: [&str; 5] = ["db", "json", "models", "no_ai", "ai_only"];

#[derive(Debug, Clone, Serialize)]
pub struct ActionArg {
    pub name: String,
    /// Long flag without the leading `--`; empty for positionals.
    pub flag: String,
    /// `flag`, `option` or `positional`.
    pub kind: String,
    pub about: Option<String>,
    pub required: bool,
    pub multiple: bool,
    pub default: Option<String>,
    pub choices: Vec<String>,
    pub value_name: Option<String>,
    pub index: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionSpec {
    /// Space-separated command path, e.g. `transactions list`.
    pub name: String,
    pub path: Vec<String>,
    pub about: String,
    /// Korean explanation shown in the GUI; English `about` stays in `--help`.
    pub about_ko: Option<String>,
    pub long_about: Option<String>,
    /// Commands that keep running until stopped.
    pub long_running: bool,
    pub args: Vec<ActionArg>,
}

#[derive(Debug, Deserialize)]
pub struct ActionRequest {
    pub name: String,
    #[serde(default)]
    pub params: Map<String, Value>,
    #[serde(default)]
    pub background: bool,
}

/// Every executable leaf of the CLI, minus the dashboard itself.
pub fn catalog() -> Vec<ActionSpec> {
    let root = Cli::command();
    let mut actions = Vec::new();
    for subcommand in root.get_subcommands() {
        walk(subcommand, &[], &mut actions);
    }
    actions.sort_by(|left, right| left.name.cmp(&right.name));
    actions
}

fn walk(command: &clap::Command, prefix: &[String], out: &mut Vec<ActionSpec>) {
    let name = command.get_name();
    if name == "help" || (prefix.is_empty() && name == "dashboard") {
        // Starting a second dashboard from the dashboard is a loop, not a
        // feature; everything else is exposed.
        return;
    }
    let mut path = prefix.to_vec();
    path.push(name.to_string());
    let children: Vec<&clap::Command> = command
        .get_subcommands()
        .filter(|child| child.get_name() != "help")
        .collect();
    if children.is_empty() {
        out.push(spec(&path, command));
    } else {
        for child in children {
            walk(child, &path, out);
        }
    }
}

fn spec(path: &[String], command: &clap::Command) -> ActionSpec {
    let name = path.join(" ");
    let mut args: Vec<ActionArg> = command.get_arguments().filter_map(arg).collect();
    args.sort_by_key(|arg| match arg.index {
        Some(index) => (0usize, index),
        None => (1, 0),
    });
    let about_ko = about_ko(&name).map(str::to_string);
    ActionSpec {
        long_running: matches!(
            name.as_str(),
            "proxy run" | "tcp run" | "agent run" | "net dns"
        ),
        name,
        path: path.to_vec(),
        about: command
            .get_about()
            .map(|text| text.to_string())
            .unwrap_or_default(),
        about_ko,
        long_about: command.get_long_about().map(|text| text.to_string()),
        args,
    }
}

/// Korean explanations for the dashboard. The CLI help stays English; this map
/// is the only translation layer, so a new command falls back to its English
/// description until a line is added here.
fn about_ko(name: &str) -> Option<&'static str> {
    Some(match name {
        "status" => "이 설치의 전반적인 보안 상태를 표시합니다.",
        "scan" => "파일을 해시하고 탐지 파이프라인으로 검사합니다.",
        "events list" => "최근 이벤트를 최신순으로 표시합니다.",
        "events ingest" => "이벤트 JSON을 수집합니다(객체, 배열 또는 {\"events\": [...]}).",
        "events export" => "데이터베이스를 JSON으로 내보냅니다.",
        "events prune" => "보존 기간을 적용해 오래된 이벤트를 정리합니다.",
        "rules list" => "설치된 규칙을 나열합니다.",
        "rules test" => "이벤트 JSON 한 건을 규칙 집합으로 평가합니다.",
        "rules conflicts" => "같은 우선순위에서 상충하는 규칙을 보고합니다.",
        "rules install" => "JSON 문서로 규칙을 설치하거나 교체합니다.",
        "rules enable" => "규칙을 활성화합니다.",
        "rules disable" => "규칙을 비활성화합니다.",
        "policy show" => "현재 활성 정책을 표시합니다.",
        "policy export" => "활성 HTTP 규칙을 외부 WAF 룰셋으로 컴파일합니다.",
        "policy diff" => "후보 정책·규칙이 뒤집는 결정을 기존 결정과 비교합니다.",
        "decision replay" => "저장된 결정을 같은 입력으로 다시 평가해 재현 여부를 비교합니다.",
        "decision counterfactual" => "결정을 뒤집는 최소 규칙 변경을 찾습니다.",
        "bench reproduce" => "라벨 코퍼스를 평가해 재현 가능한 보고서를 씁니다.",
        "bench gate" => "오탐 예산과 최소 재현율을 통과하지 못하면 실패합니다.",
        "contain file" => "실행 권한을 제거합니다(선택적 시간 벌기, 커널 차단 아님).",
        "contain restore" => "저장된 권한 비트를 복원합니다.",
        "contain list" => "자동·수동 격리 조치와 드라이런 기록을 표시합니다.",
        "contain release" => {
            "격리된 원본을 복원하고, 서로 다른 두 로컬 계정과 사유를 감사 로그에 남깁니다."
        }
        "contain expire" => {
            "TTL이 지난 격리 조치를 해제하고 원본을 복원합니다. 실행 중인 에이전트는 30초마다 자동으로 처리합니다."
        }
        "fleet export" => "이 호스트의 카운터와 격리 해시를 서명해 롤업 파일로 내보냅니다.",
        "fleet merge" => "롤업 파일들의 다이제스트·서명을 검증하고 합칩니다.",
        "fleet import" => "다른 호스트가 격리한 해시 목록을 이 데이터베이스에 적용합니다.",
        "diagnostics" => "무결성, 감사 체인, 큐, 플랫폼 상태를 진단합니다.",
        "agent run" => "파일과 프로세스 테이블을 관찰하고 모든 관찰을 평가합니다.",
        "agent service install" => "macOS LaunchAgent plist를 생성합니다(자동 로드는 하지 않음).",
        "agent service uninstall" => "LaunchAgent plist를 제거합니다.",
        "agent service status" => "LaunchAgent 설치 여부를 확인합니다.",
        "incidents" => "그룹화된 사건 목록을 표시합니다.",
        "incidents list" => "그룹화된 사건 목록을 표시합니다.",
        "incidents timeline" => "사건 하나의 상관된 이벤트 타임라인을 표시합니다.",
        "quarantine list" => "격리된 파일 목록을 표시합니다.",
        "quarantine add" => "파일을 격리 저장소로 복사합니다(명시 요청 없으면 원본 유지).",
        "quarantine restore" => "격리된 파일을 복원합니다(먼저 해시를 검증).",
        "quarantine delete" => "격리된 파일의 저장본을 폐기합니다.",
        "model status" => "로컬 모델 번들과 AI 게이트 상태를 표시합니다.",
        "model activate" => "번들 매니페스트를 검증하고 슬롯 a/b에 활성화합니다.",
        "model rollback" => "이전 모델 슬롯으로 되돌립니다.",
        "model score" => "HTTP 이벤트 JSON 한 건을 번들 모델로 채점합니다.",
        "model verify" => "저장된 sklearn 기준 출력으로 Rust 모델 패리티를 재생합니다.",
        "license status" => "라이선스와 등급 상태를 표시합니다.",
        "license activate" => "서명된 라이선스 파일을 검증하고 저장합니다.",
        "license deactivate" => "저장된 라이선스를 제거해 Free 등급으로 돌립니다.",
        "license issue" => "개발 키로 라이선스를 발급합니다(테스트 전용).",
        "transactions list" => "양방향 결정이 포함된 최근 트랜잭션을 표시합니다.",
        "transactions show" => "트랜잭션 하나의 메시지, 본문, 모델 기여도를 표시합니다.",
        "nexus status" => "A–F 번들의 모델별 로드 여부, 적용 범위, 한계를 표시합니다.",
        "nexus verify" => {
            "해시를 검증하고 실행 가능한 모든 모델을 한 번씩 실행해 지연을 보고합니다."
        }
        "proxy run" => "게이트웨이를 실행합니다: 포워드 프록시 또는 리버스 프록시.",
        "tcp run" => "TCP 게이트웨이를 실행합니다: 포워드 또는 리버스.",
        "throttle list" => "allow_and_log 폭주로 임시 차단된 클라이언트 목록입니다.",
        "throttle unban" => "임시 차단을 즉시 해제합니다(strike 기록은 유지).",
        "throttle reset" => "클라이언트의 차단·strike·윈도를 모두 지웁니다.",
        "throttle export" => "이 호스트의 유효한 ban을 서명 가능한 파일로 내보냅니다.",
        "throttle merge" => "여러 호스트의 ban 파일을 하나로 병합합니다.",
        "throttle import" => "fleet ban 파일을 검증해 이 데이터베이스에 적용합니다.",
        "proxy ca" => "검사용 CA 인증서 경로를 표시합니다(자동 신뢰 설치 안 함).",
        "net dns" => "정책 검사를 포함한 로컬 DNS 포워더를 실행합니다.",
        "net connections" => "설립된 TCP 연결을 샘플링합니다.",
        "update check" => "서명된 업데이트 매니페스트를 검증합니다.",
        "update apply" => "스테이징된 아티팩트를 검증하고 교체합니다.",
        "update rollback" => "이전 바이너리로 복구합니다.",
        "update sign-dev" => "개발 키로 매니페스트를 생성합니다(테스트 전용).",
        "policy set" => "정책 JSON을 두 계정(+패스프레이즈) 승인 후 저장합니다.",
        "sbom" => "내장 Cargo.lock에서 CycloneDX SBOM JSON을 생성합니다.",
        "set_admin_path" => {
            "Securitai를 거치지 않는 일회성 유지보수 실행 런처를 OS별로 생성합니다(상시 서비스·리스너 없음)."
        }
        "surface scan" => "로컬 폴더의 읽기 전용 공격 표면 인벤토리를 만듭니다.",
        "privileged status" => "관리자 권한과 사용 가능한 시스템 제어를 표시합니다.",
        "privileged hosts-block" => "관리자 권한으로 hosts 파일에 표시된 도메인 차단을 추가합니다.",
        "privileged hosts-unblock" => "관리자 권한으로 hosts 파일의 차단 표시를 제거합니다.",
        "patch add" => "시간 제한 가상 패치를 설치합니다(선택적 이인 승인).",
        "patch renew" => "두 계정(+패스프레이즈) 승인 후 가상 패치 TTL을 연장합니다.",
        "patch lab" => "후보 가상 패치를 저장 이벤트에 섀도 재생합니다(설치 없음).",
        "patch list" => "설치된 가상 패치와 만료 시각을 표시합니다.",
        "patch remove" => "가상 패치 규칙을 제거합니다.",
        "patch expire" => "TTL이 지난 가상 패치를 만료 처리합니다.",
        "patch break-glass-issue" => "관리자 권한으로 단일 사용 브레이크글래스 토큰을 발급합니다.",
        "patch break-glass-remove" => "단일 사용 토큰으로 가상 패치를 긴급 제거합니다(관리자 권한).",
        "patch break-glass-list" => "브레이크글래스 토큰과 사후 검토 상태를 나열합니다.",
        "patch break-glass-review" => "사용한 브레이크글래스 토큰의 사후 검토를 기록합니다.",
        "zeroday posture" => "제로데이 불변 조건 6단계의 통제와 공백을 표시합니다.",
        "zeroday self-check" => "고정 프로브 10건을 읽기 전용으로 재생해 불변 조건을 확인합니다.",
        "zeroday score" => "이벤트 JSON 한 건을 내장 제로데이 6단계 모델로 채점합니다.",
        "zeroday triage" => "최근 결정을 관찰·검토·결정적 3색으로 분류해 표시합니다.",
        "zeroday card" => "탐지 하나의 근거·규칙·감사·권고·피드백을 판결 카드로 표시합니다.",
        "zeroday map" => "소스 라우트·sink 우선순위·데이터 흐름·카나리 경로를 표시합니다.",
        "zeroday exposure" => "노출 우선순위·가상 패치 만료 알림·오프라인 자문 매칭을 표시합니다.",
        "zeroday drift" => "하이브리드 모델 불일치와 상태별 권고를 표시합니다.",
        "zeroday redteam" => "고정 공격/정상 코퍼스로 읽기 전용 회귀 평가를 실행합니다.",
        "zeroday fuzz" => "결정론적 변이 퍼징을 읽기 전용으로 실행하고 게이트를 적용합니다.",
        "zeroday survival" => "방어 시간 예산과 오프라인 생존 모드를 표시합니다.",
        "zeroday block-gate status" => "명시적 블록 게이트 설정과 최근 게이트 차단을 표시합니다.",
        "zeroday block-gate enable" => "이인 승인(+패스프레이즈) 후 블록 게이트를 켭니다.",
        "zeroday block-gate disable" => "이인 승인(+패스프레이즈) 후 블록 게이트를 끕니다.",
        "zeroday backup" => "SQLite 데이터베이스를 오프라인 백업 파일로 복사합니다.",
        "zeroday restore" => "백업을 검증하고 새 데이터베이스 파일로 복원합니다.",
        "zeroday approval set-passphrase" => "Argon2id 해시로 승인 패스프레이즈 요소를 설정합니다.",
        "zeroday approval clear-passphrase" => "승인 패스프레이즈 요소를 제거합니다.",
        "zeroday approval status" => "승인 패스프레이즈 설정과 대기 중 사후 검토를 표시합니다.",
        "zeroday feedback set" => "탐지 하나에 분석가 라벨을 기록하고 감사 로그를 남깁니다.",
        "zeroday feedback list" => "최근 분석가 라벨과 라벨별 집계를 표시합니다.",
        "zeroday playbook run-patch" => "승인 후 가상 패치 플레이북을 실행하거나 dry-run 합니다.",
        "zeroday playbook run-hosts-block" => "승인 후 hosts 차단 플레이북을 실행하거나 dry-run 합니다.",
        "zeroday playbook list" => "승인된 플레이북 실행 기록을 나열합니다.",
        "zeroday playbook rollback" => "활성 플레이북 실행을 롤백합니다.",
        "zeroday signals export" => "해시 지표와 서명·만료를 담은 신호 번들을 내보냅니다.",
        "zeroday signals import" => "신호 번들을 검증하고 미리보기 후 선택적으로 적용합니다.",
        "zeroday signals publish" => "서명된 신호 번들을 로컬 피드 디렉터리에 게시합니다.",
        "zeroday signals fetch" => "로컬 피드의 번들·철회 목록을 검증하고 선택적으로 적용합니다.",
        "zeroday signals revoke" => "해시 지표를 철회하고 서명 철회 목록을 게시합니다.",
        _ => return None,
    })
}

fn arg(argument: &clap::Arg) -> Option<ActionArg> {
    let id = argument.get_id().as_str();
    if id == "help" || id == "version" {
        return None;
    }
    let long = argument.get_long().map(str::to_string);
    if let Some(name) = &long {
        // Injected by the runner, not by the operator.
        if GLOBAL_ARGS.contains(&name.as_str()) {
            return None;
        }
    }
    let index = argument.get_index();
    if index.is_none() && long.is_none() {
        return None;
    }
    let action = argument.get_action();
    let kind = if index.is_some() {
        "positional"
    } else if matches!(action, ArgAction::SetTrue | ArgAction::Count) {
        "flag"
    } else {
        "option"
    };
    let multiple = matches!(action, ArgAction::Append)
        || argument
            .get_num_args()
            .map(|range| range.max_values() > 1)
            .unwrap_or(false);
    let choices = argument
        .get_possible_values()
        .iter()
        .map(|value| value.get_name().to_string())
        .collect();
    Some(ActionArg {
        name: id.to_string(),
        flag: long.unwrap_or_default(),
        kind: kind.to_string(),
        about: argument.get_help().map(|text| text.to_string()),
        required: argument.is_required_set(),
        multiple,
        default: argument
            .get_default_values()
            .first()
            .map(|value| value.to_string_lossy().into_owned()),
        choices,
        value_name: argument
            .get_value_names()
            .and_then(|names| names.first())
            .map(|name| name.to_string()),
        index,
    })
}

/// Resolves an action name and turns the submitted parameters into `argv`.
pub fn prepare(
    name: &str,
    params: &Map<String, Value>,
) -> Result<(ActionSpec, Vec<String>), String> {
    let spec = catalog()
        .into_iter()
        .find(|spec| spec.name == name)
        .ok_or_else(|| format!("unknown action '{name}'"))?;
    let argv = build_argv(&spec, params)?;
    Ok((spec, argv))
}

pub fn build_argv(spec: &ActionSpec, params: &Map<String, Value>) -> Result<Vec<String>, String> {
    let mut argv = spec.path.clone();
    for arg in &spec.args {
        let raw = params.get(&arg.name);
        if arg.kind == "flag" {
            if raw.and_then(Value::as_bool).unwrap_or(false) {
                argv.push(format!("--{}", arg.flag));
            }
            continue;
        }
        let values = values(arg, raw);
        if values.is_empty() {
            if arg.required {
                let label = if arg.flag.is_empty() {
                    arg.name.clone()
                } else {
                    format!("--{}", arg.flag)
                };
                return Err(format!("'{}' requires {label}", spec.name));
            }
            continue;
        }
        for value in &values {
            if !arg.choices.is_empty() && !arg.choices.contains(value) {
                return Err(format!(
                    "'{}' expects one of {:?} for --{}",
                    spec.name, arg.choices, arg.flag
                ));
            }
        }
        if arg.kind == "positional" {
            argv.push(values.join(" "));
        } else {
            if !arg.multiple && values.len() > 1 {
                return Err(format!(
                    "'{}' accepts a single value for --{}",
                    spec.name, arg.flag
                ));
            }
            for value in values {
                argv.push(format!("--{}", arg.flag));
                argv.push(value);
            }
        }
    }
    Ok(argv)
}

fn values(arg: &ActionArg, raw: Option<&Value>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    match raw {
        Value::Null => Vec::new(),
        Value::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(text) => Some(text.clone()),
                Value::Number(number) => Some(number.to_string()),
                Value::Bool(flag) => Some(flag.to_string()),
                _ => None,
            })
            .filter(|text| !text.is_empty())
            .collect(),
        Value::Bool(flag) => vec![flag.to_string()],
        Value::Number(number) => vec![number.to_string()],
        Value::String(text) if arg.multiple => text
            .split('\n')
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect(),
        Value::String(text) if !text.is_empty() => vec![text.clone()],
        Value::String(_) => Vec::new(),
        _ => Vec::new(),
    }
}

struct ManagedProcess {
    id: String,
    action: String,
    command: String,
    pid: Option<u32>,
    started_at: i64,
    status: String,
    output: Arc<Mutex<VecDeque<String>>>,
    child: Option<tokio::process::Child>,
}

impl ManagedProcess {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "action": self.action,
            "command": self.command,
            "pid": self.pid,
            "started_at": self.started_at,
            "status": self.status,
            "managed": true,
            "source": "dashboard",
            "output_lines": self.output.lock().map(|lines| lines.len()).unwrap_or(0),
        })
    }
}

/// Executes actions and supervises the long-running ones.
pub struct ActionRunner {
    binary: PathBuf,
    database: PathBuf,
    processes: Mutex<HashMap<String, ManagedProcess>>,
    sequence: AtomicU64,
}

impl ActionRunner {
    pub fn new(binary: PathBuf, database: PathBuf) -> Self {
        Self {
            binary,
            database,
            processes: Mutex::new(HashMap::new()),
            sequence: AtomicU64::new(0),
        }
    }

    fn command(&self, argv: &[String]) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .arg("--db")
            .arg(&self.database)
            .arg("--json")
            .args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Runs one command to completion and returns its captured output.
    pub async fn run(&self, argv: &[String]) -> Result<Value, String> {
        let started = Instant::now();
        let mut command = self.command(argv);
        command.kill_on_drop(true);
        let child = command
            .spawn()
            .map_err(|error| format!("cannot run '{}': {error}", self.binary.display()))?;
        let output = match tokio::time::timeout(SYNC_TIMEOUT, child.wait_with_output()).await {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => return Err(format!("command failed: {error}")),
            Err(_) => {
                return Err(format!(
                    "command timed out after {}s",
                    SYNC_TIMEOUT.as_secs()
                ))
            }
        };
        Ok(json!({
            "stdout": String::from_utf8_lossy(&output.stdout).into_owned(),
            "stderr": String::from_utf8_lossy(&output.stderr).into_owned(),
            "exit_code": output.status.code(),
            "duration_ms": started.elapsed().as_millis() as u64,
        }))
    }

    /// Starts a long-running command and keeps its output for the UI.
    pub fn start(&self, action: &str, argv: &[String]) -> Result<Value, String> {
        let id = format!("p{}", self.sequence.fetch_add(1, Ordering::Relaxed) + 1);
        let mut command = self.command(argv);
        let mut child = command
            .spawn()
            .map_err(|error| format!("cannot start '{action}': {error}"))?;
        let pid = child.id();
        let output = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(stdout) = child.stdout.take() {
            capture(stdout, output.clone(), "");
        }
        if let Some(stderr) = child.stderr.take() {
            capture(stderr, output.clone(), "stderr: ");
        }
        let record = ManagedProcess {
            id: id.clone(),
            action: action.to_string(),
            command: argv.join(" "),
            pid,
            started_at: now_millis(),
            status: "running".to_string(),
            output,
            child: Some(child),
        };
        let value = record.to_json();
        self.processes.lock().unwrap().insert(id, record);
        Ok(json!({ "process": value }))
    }

    pub fn list(&self) -> Vec<Value> {
        let mut managed_pids = HashSet::new();
        let mut out = Vec::new();
        {
            let mut processes = self.processes.lock().unwrap();
            out.reserve(processes.len());
            for process in processes.values_mut() {
                refresh(process);
                if process.status == "running" {
                    if let Some(pid) = process.pid {
                        managed_pids.insert(pid);
                    }
                }
                out.push(process.to_json());
            }
        }
        out.extend(crate::processes::external_processes(&managed_pids));
        out.sort_by(|left, right| {
            right["started_at"]
                .as_i64()
                .cmp(&left["started_at"].as_i64())
        });
        out
    }

    pub fn describe(&self, id: &str) -> Result<Value, String> {
        let mut processes = self.processes.lock().unwrap();
        if let Some(process) = processes.get_mut(id) {
            refresh(process);
            let summary = process.to_json();
            let output: Vec<String> = process
                .output
                .lock()
                .map(|lines| lines.iter().cloned().collect())
                .unwrap_or_default();
            return Ok(json!({ "process": summary, "output": output }));
        }
        let managed_pids: HashSet<u32> = processes
            .values()
            .filter(|process| process.status == "running")
            .filter_map(|process| process.pid)
            .collect();
        drop(processes);
        if let Some(summary) = crate::processes::describe(id, &managed_pids) {
            return Ok(json!({ "process": summary, "output": [] }));
        }
        Err(format!("no process '{id}'"))
    }

    pub async fn stop(&self, id: &str) -> Result<Value, String> {
        if id.starts_with("os-") {
            return Err(format!(
                "external process '{id}' is not supervised by the dashboard; stop it from its own CLI or LaunchAgent"
            ));
        }
        let mut process = self
            .processes
            .lock()
            .unwrap()
            .remove(id)
            .ok_or_else(|| format!("no process '{id}'"))?;
        if let Some(mut child) = process.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
            process.status = "stopped".to_string();
        }
        let value = process.to_json();
        self.processes
            .lock()
            .unwrap()
            .insert(id.to_string(), process);
        Ok(json!({ "process": value }))
    }
}

fn refresh(process: &mut ManagedProcess) {
    if process.status != "running" {
        return;
    }
    let Some(child) = process.child.as_mut() else {
        return;
    };
    if let Ok(Some(status)) = child.try_wait() {
        process.status = match status.code() {
            Some(code) => format!("exited({code})"),
            None => "exited".to_string(),
        };
        process.child = None;
    }
}

fn capture<R>(reader: R, sink: Arc<Mutex<VecDeque<String>>>, prefix: &'static str)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(mut sink) = sink.lock() {
                if sink.len() >= OUTPUT_LINES {
                    sink.pop_front();
                }
                sink.push_back(format!("{prefix}{line}"));
            }
        }
    });
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_the_cli_and_skips_the_dashboard_itself() {
        let actions = catalog();
        let names: Vec<&str> = actions.iter().map(|spec| spec.name.as_str()).collect();
        for expected in [
            "status",
            "scan",
            "events list",
            "events ingest",
            "rules enable",
            "quarantine restore",
            "transactions show",
            "proxy run",
            "tcp run",
            "agent service install",
            "net connections",
            "update apply",
            "license issue",
            "nexus verify",
        ] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }
        assert!(
            !names.iter().any(|name| name.starts_with("dashboard")),
            "the dashboard must not expose starting itself: {names:?}"
        );
        let proxy = actions
            .iter()
            .find(|spec| spec.name == "proxy run")
            .expect("proxy run");
        assert!(proxy.long_running);
        let mode = proxy
            .args
            .iter()
            .find(|arg| arg.name == "mode")
            .expect("mode arg");
        assert_eq!(mode.kind, "option");
        assert_eq!(mode.default.as_deref(), Some("forward"));
        let observe = proxy
            .args
            .iter()
            .find(|arg| arg.name == "observe")
            .expect("observe arg");
        assert_eq!(observe.kind, "flag");
        assert!(proxy
            .about_ko
            .as_deref()
            .unwrap_or("")
            .contains("게이트웨이"));
        let missing: Vec<&str> = actions
            .iter()
            .filter(|spec| spec.about_ko.is_none())
            .map(|spec| spec.name.as_str())
            .collect();
        assert!(
            missing.is_empty(),
            "every command needs a Korean description for the dashboard: {missing:?}"
        );
    }

    #[test]
    fn argv_is_built_without_a_shell_and_validates_required_and_choices() {
        let (spec, argv) = prepare(
            "proxy run",
            &serde_json::json!({
                "listen": "127.0.0.1:8788",
                "mode": "forward",
                "observe": true,
                "mitm_hosts": ["a.test", "b.test"],
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(spec.name, "proxy run");
        assert_eq!(
            argv,
            vec![
                "proxy",
                "run",
                "--listen",
                "127.0.0.1:8788",
                "--mode",
                "forward",
                "--observe",
                "--mitm-host",
                "a.test",
                "--mitm-host",
                "b.test",
            ]
        );

        let error = prepare("update rollback", &Map::new()).unwrap_err();
        assert!(error.contains("--current"), "{error}");

        let error = prepare(
            "proxy run",
            &serde_json::json!({ "mode": "sideways" })
                .as_object()
                .unwrap()
                .clone(),
        );
        // `mode` has no possible values in clap, so the child rejects it; the
        // bridge still passes it as a single argv entry, never shell-split.
        assert!(error.is_ok(), "{error:?}");
    }

    #[test]
    fn global_arguments_are_not_offered_to_the_operator() {
        for spec in catalog() {
            for arg in &spec.args {
                assert!(
                    !GLOBAL_ARGS.contains(&arg.flag.as_str()),
                    "{} exposes --{}",
                    spec.name,
                    arg.flag
                );
            }
        }
    }
}
