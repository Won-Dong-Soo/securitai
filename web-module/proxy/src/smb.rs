//! SMB1/SMB2 framing and metadata parsing for the inline TCP gateway.
//!
//! This module deliberately parses **structure**, not file content.  SMB2 is a
//! binary protocol carried inside the same `0x00 + 3-byte length` transport
//! header used by NetBIOS session service, so message boundaries are
//! recoverable even when a read splits a message.  The parser extracts the
//! fields an inline policy needs (command, share, path, access mask, IOCTL,
//! NTLMSSP type) and leaves READ/WRITE bodies alone.
//!
//! SMB3 encrypted (`0xFD`) and compressed (`0xFC`) frames are opaque: the
//! parser reports them as such instead of pretending to inspect them.
//!
//! All offsets below are from the start of the SMB2 header, matching
//! [MS-SMB2] 2.2.1 and the command-specific request/response structures.

use std::collections::HashMap;
use std::sync::Mutex;

/// Upper bound for a message we buffer before deciding.  Larger messages are
/// inspected on their first [`HEADER_INSPECT_BYTES`] and then streamed.
pub(crate) const MAX_BUFFERED_MESSAGE: usize = 1024 * 1024;
/// Prefix inspected for a message above the buffering limit.
pub(crate) const HEADER_INSPECT_BYTES: usize = 64 * 1024;
/// Absolute sanity bound for the transport length field (SMB2 allows 8 MiB
/// read/write payloads; compressed or future transports can be larger).
pub(crate) const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) const COMMAND_NEGOTIATE: u16 = 0x0000;
pub(crate) const COMMAND_SESSION_SETUP: u16 = 0x0001;
pub(crate) const COMMAND_TREE_CONNECT: u16 = 0x0003;
pub(crate) const COMMAND_CREATE: u16 = 0x0005;
pub(crate) const COMMAND_CLOSE: u16 = 0x0006;
pub(crate) const COMMAND_READ: u16 = 0x0008;
pub(crate) const COMMAND_WRITE: u16 = 0x0009;
pub(crate) const COMMAND_IOCTL: u16 = 0x000B;
pub(crate) const COMMAND_SET_INFO: u16 = 0x0011;

const FLAG_SERVER_TO_REDIR: u32 = 0x0000_0001;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const FSRVP_INTERFACE_GUID: [u8; 16] = [
    0x88, 0xd4, 0x81, 0xc6, 0x50, 0xd8, 0xd0, 0x11, 0x8c, 0x52, 0x00, 0xc0, 0x4f, 0xd9, 0x0f, 0x7e,
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum SmbError {
    #[error("not an SMB stream")]
    NotSmb,
    #[error("malformed SMB framing: {0}")]
    Framing(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FrameInfo {
    pub message_len: usize,
    pub total_len: usize,
}

/// Reads the Direct TCP header without needing a complete message.
pub(crate) fn frame_info(pending: &[u8]) -> Result<Option<FrameInfo>, SmbError> {
    if pending.len() < 4 {
        return Ok(None);
    }
    if pending[0] != 0 {
        return Err(SmbError::NotSmb);
    }
    let message_len = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
    if message_len == 0 {
        return Err(SmbError::Framing("zero-length message"));
    }
    if message_len > MAX_MESSAGE_BYTES {
        return Err(SmbError::Framing("message exceeds the 16 MiB sanity limit"));
    }
    Ok(Some(FrameInfo {
        message_len,
        total_len: 4 + message_len,
    }))
}

/// True when the buffered bytes begin with a Direct TCP header followed by an
/// SMB1 or SMB2 protocol id.
pub(crate) fn looks_like_smb(pending: &[u8]) -> bool {
    if pending.len() < 8 || pending[0] != 0 {
        return false;
    }
    let length = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
    if length == 0 || length > MAX_MESSAGE_BYTES {
        return false;
    }
    matches!(
        &pending[4..8],
        [0xFE, b'S', b'M', b'B']
            | [0xFF, b'S', b'M', b'B']
            | [0xFC, b'S', b'M', b'B']
            | [0xFD, b'S', b'M', b'B']
    )
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SmbMessage {
    pub version: u8,
    pub command: u16,
    pub command_name: String,
    pub status: u32,
    pub flags: u32,
    pub is_response: bool,
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub compound: bool,
    pub opaque: bool,

    pub share: Option<String>,
    pub path: Option<String>,
    pub pipe: Option<String>,
    pub rename_to: Option<String>,
    pub admin_share: bool,
    pub executable: bool,
    pub ads: bool,
    pub desired_access: Option<u32>,
    pub create_disposition: Option<u32>,
    pub create_options: Option<u32>,
    pub delete_on_close: bool,
    pub ioctl: Option<u32>,
    pub fsrvp: bool,
    pub ntlmssp_type: Option<u32>,
    pub ntlmssp_lm_len: Option<u16>,
    pub ntlmssp_nt_len: Option<u16>,
    pub anonymous: bool,
    pub file_id: Option<[u8; 16]>,
    pub data_len: Option<u32>,
    pub dialects: Vec<u16>,
    pub signing_required: Option<bool>,

    // Connection-level sequence observed *before* this message.  These let the
    // structural model distinguish a lone administrative file read from an
    // admin-share executable staged after a tree connect.
    pub seq_admin_tree: bool,
    pub seq_write: bool,
    pub seq_exec_write: bool,
    pub seq_shadow: bool,
    pub seq_service_pipe: bool,
    pub seq_rename_exec: bool,
    pub seq_ipc_lsarpc_only: bool,

    /// The `path` came from a file operation rather than a tree path.
    file_path: bool,
}

impl SmbMessage {
    pub(crate) fn pass_the_hash(&self) -> bool {
        self.ntlmssp_type == Some(3)
            && self.ntlmssp_nt_len == Some(24)
            && self.ntlmssp_lm_len == Some(0)
    }

    pub(crate) fn classify(&mut self) {
        if self.command == COMMAND_TREE_CONNECT {
            if let Some(path) = self.path.as_deref() {
                self.share = Some(share_name(path));
            }
        }
        self.admin_share = self.share.as_deref().is_some_and(is_admin_share);
        if self.file_path {
            if let Some(path) = self.path.as_deref() {
                self.ads = path.contains(':');
                self.executable = is_executable_path(path);
                if self
                    .share
                    .as_deref()
                    .is_some_and(|share| share.eq_ignore_ascii_case("IPC$"))
                {
                    self.pipe = pipe_name(path);
                }
            }
        }
    }

    pub(crate) fn summary(&self) -> String {
        if self.opaque {
            return format!(
                "SMB{} {} frame",
                self.version,
                if self.version >= 3 {
                    "encrypted/compressed"
                } else {
                    "opaque"
                }
            );
        }
        let direction = if self.is_response {
            "response"
        } else {
            "request"
        };
        let mut summary = format!("SMB{} {} {}", self.version, direction, self.command_name);
        if self.compound {
            summary.push_str(" compound");
        }
        if let Some(share) = &self.share {
            summary.push_str(&format!(" share={share}"));
        }
        if let Some(path) = &self.path {
            summary.push_str(&format!(" path={path}"));
        }
        if let Some(pipe) = &self.pipe {
            summary.push_str(&format!(" pipe={pipe}"));
        }
        if let Some(rename) = &self.rename_to {
            summary.push_str(&format!(" rename={rename}"));
        }
        if let Some(code) = self.ioctl {
            summary.push_str(&format!(" ioctl={}", ioctl_name(code)));
        }
        if self.is_response && self.status != 0 {
            summary.push_str(&format!(" status=0x{:08X}", self.status));
        }
        summary
    }
}

/// Parses one transport message (without the 4-byte Direct TCP header).
///
/// A compounded SMB2 message yields one [`SmbMessage`] per `NextCommand`
/// segment.  `truncated` is set when only the inspected prefix of an oversized
/// message is available; in that case only the first segment is parsed.
pub(crate) fn parse_frame(message: &[u8], truncated: bool) -> Result<Vec<SmbMessage>, SmbError> {
    match message.get(..4) {
        Some([0xFE, b'S', b'M', b'B']) => parse_smb2_chain(message, truncated),
        Some([0xFF, b'S', b'M', b'B']) => parse_smb1(message),
        Some([0xFD, b'S', b'M', b'B']) => Ok(vec![opaque_message(3, "SMB3 encrypted")]),
        Some([0xFC, b'S', b'M', b'B']) => Ok(vec![opaque_message(3, "SMB3 compressed")]),
        _ => Err(SmbError::NotSmb),
    }
}

fn opaque_message(version: u8, name: &str) -> SmbMessage {
    SmbMessage {
        version,
        command_name: name.to_string(),
        opaque: true,
        ..SmbMessage::default()
    }
}

fn parse_smb2_chain(message: &[u8], truncated: bool) -> Result<Vec<SmbMessage>, SmbError> {
    let mut messages = Vec::new();
    let mut offset = 0usize;
    loop {
        let remaining = message.len().saturating_sub(offset);
        if remaining < 64 {
            return Err(SmbError::Framing("short SMB2 header"));
        }
        let header = &message[offset..];
        let next = u32::from_le_bytes([header[20], header[21], header[22], header[23]]) as usize;
        let available = header.len();
        let length = if truncated || next == 0 {
            available
        } else {
            if next < 64 || next % 8 != 0 {
                return Err(SmbError::Framing("invalid NextCommand offset"));
            }
            if next > available {
                return Err(SmbError::Framing("NextCommand beyond the message"));
            }
            next
        };
        let mut parsed = parse_smb2(&header[..length])?;
        parsed.compound = next != 0 || !messages.is_empty();
        messages.push(parsed);
        if truncated || next == 0 {
            break;
        }
        offset += length;
    }
    Ok(messages)
}

fn parse_smb2(data: &[u8]) -> Result<SmbMessage, SmbError> {
    if data.len() < 64 {
        return Err(SmbError::Framing("short SMB2 header"));
    }
    if u16_at(data, 4).is_some_and(|size| size != 64) {
        return Err(SmbError::Framing("SMB2 StructureSize is not 64"));
    }
    let command = u16_at(data, 12).unwrap_or(0);
    let flags = u32_at(data, 16).unwrap_or(0);
    let mut message = SmbMessage {
        version: 2,
        command,
        command_name: smb2_command_name(command).to_string(),
        status: u32_at(data, 8).unwrap_or(0),
        flags,
        is_response: flags & FLAG_SERVER_TO_REDIR != 0,
        message_id: u64_at(data, 24).unwrap_or(0),
        tree_id: u32_at(data, 36).unwrap_or(0),
        session_id: u64_at(data, 40).unwrap_or(0),
        ..SmbMessage::default()
    };

    match command {
        COMMAND_NEGOTIATE if !message.is_response => parse_negotiate_request(data, &mut message),
        COMMAND_NEGOTIATE => parse_negotiate_response(data, &mut message),
        COMMAND_SESSION_SETUP => parse_session_setup(data, &mut message),
        COMMAND_TREE_CONNECT if !message.is_response => parse_tree_connect(data, &mut message),
        COMMAND_CREATE if !message.is_response => parse_create_request(data, &mut message),
        COMMAND_CREATE => parse_create_response(data, &mut message),
        COMMAND_READ | COMMAND_WRITE => parse_read_write(data, &mut message),
        COMMAND_IOCTL => parse_ioctl(data, message.is_response, &mut message),
        COMMAND_SET_INFO if !message.is_response => parse_set_info(data, &mut message),
        COMMAND_CLOSE => {
            message.file_id = file_id_at(data, 72);
        }
        _ => {}
    }
    message.classify();
    Ok(message)
}

fn parse_negotiate_request(data: &[u8], message: &mut SmbMessage) {
    message.signing_required = u16_at(data, 68).map(|mode| mode & 0x2 != 0);
    let count = u16_at(data, 66).unwrap_or(0) as usize;
    let count = count.min(16);
    for index in 0..count {
        if let Some(dialect) = u16_at(data, 100 + index * 2) {
            message.dialects.push(dialect);
        }
    }
}

fn parse_negotiate_response(data: &[u8], message: &mut SmbMessage) {
    if let Some(dialect) = u16_at(data, 66) {
        message.dialects.push(dialect);
    }
}

fn parse_session_setup(data: &[u8], message: &mut SmbMessage) {
    let offset = u16_at(data, 76).map(usize::from).unwrap_or(0);
    let length = u16_at(data, 78).map(usize::from).unwrap_or(0);
    let Some(token) = data.get(offset..offset.saturating_add(length)) else {
        return;
    };
    if token.len() < 12 || &token[..8] != b"NTLMSSP\0" {
        return;
    }
    let kind = u32::from_le_bytes([token[8], token[9], token[10], token[11]]);
    message.ntlmssp_type = Some(kind);
    if kind == 3 && token.len() >= 28 {
        let lm_len = u16::from_le_bytes([token[12], token[13]]);
        let nt_len = u16::from_le_bytes([token[20], token[21]]);
        message.ntlmssp_lm_len = Some(lm_len);
        message.ntlmssp_nt_len = Some(nt_len);
        message.anonymous = lm_len == 0 && nt_len == 0;
    }
}

fn parse_tree_connect(data: &[u8], message: &mut SmbMessage) {
    let offset = u16_at(data, 68).map(usize::from).unwrap_or(0);
    let length = u16_at(data, 70).map(usize::from).unwrap_or(0);
    if let Some(path) = utf16_at(data, offset, length) {
        message.path = Some(path);
        message.file_path = false;
    }
}

fn parse_create_request(data: &[u8], message: &mut SmbMessage) {
    message.desired_access = u32_at(data, 88);
    message.create_disposition = u32_at(data, 100);
    message.create_options = u32_at(data, 104);
    message.delete_on_close = message
        .create_options
        .is_some_and(|options| options & FILE_DELETE_ON_CLOSE != 0);
    let offset = u16_at(data, 108).map(usize::from).unwrap_or(0);
    let length = u16_at(data, 110).map(usize::from).unwrap_or(0);
    if let Some(path) = utf16_at(data, offset, length) {
        message.path = Some(path);
        message.file_path = true;
    }
}

fn parse_create_response(data: &[u8], message: &mut SmbMessage) {
    message.file_id = file_id_at(data, 128);
}

fn parse_read_write(data: &[u8], message: &mut SmbMessage) {
    message.data_len = u32_at(data, 68);
    message.file_id = file_id_at(data, 80);
}

fn parse_ioctl(data: &[u8], is_response: bool, message: &mut SmbMessage) {
    message.ioctl = u32_at(data, 68);
    message.file_id = file_id_at(data, 72);
    if is_response {
        return;
    }
    let offset = u32_at(data, 88).map(|value| value as usize).unwrap_or(0);
    let count = u32_at(data, 92).map(|value| value as usize).unwrap_or(0);
    if let Some(input) = data.get(offset..offset.saturating_add(count)) {
        message.fsrvp = input
            .windows(FSRVP_INTERFACE_GUID.len())
            .any(|window| window == FSRVP_INTERFACE_GUID);
    }
}

fn parse_set_info(data: &[u8], message: &mut SmbMessage) {
    let info_type = data.get(66).copied().unwrap_or(0);
    let info_class = data.get(67).copied().unwrap_or(0);
    message.file_id = file_id_at(data, 80);
    let offset = u16_at(data, 72).map(usize::from).unwrap_or(0);
    let length = u32_at(data, 68).map(|value| value as usize).unwrap_or(0);
    if info_type == 1 && info_class == 0x0D {
        if let Some(delete) = data.get(offset) {
            message.delete_on_close |= *delete != 0;
        }
    }
    if info_type == 1 && info_class == 0x0A {
        let Some(buffer) = data.get(offset..offset.saturating_add(length)) else {
            return;
        };
        if buffer.len() < 20 {
            return;
        }
        let name_len =
            u32::from_le_bytes([buffer[16], buffer[17], buffer[18], buffer[19]]) as usize;
        if let Some(name) = utf16_at(buffer, 20, name_len) {
            message.rename_to = Some(name);
        }
    }
}

fn parse_smb1(data: &[u8]) -> Result<Vec<SmbMessage>, SmbError> {
    if data.len() < 32 {
        return Err(SmbError::Framing("short SMB1 header"));
    }
    let command = data[4];
    let flags = data[9];
    let message = SmbMessage {
        version: 1,
        command: command as u16,
        command_name: smb1_command_name(command),
        status: u32::from_le_bytes([data[5], data[6], data[7], data[8]]),
        flags: flags as u32,
        is_response: flags & 0x80 != 0,
        message_id: u16::from_le_bytes([data[30], data[31]]) as u64,
        tree_id: u16::from_le_bytes([data[24], data[25]]) as u32,
        session_id: u16::from_le_bytes([data[28], data[29]]) as u64,
        ..SmbMessage::default()
    };
    Ok(vec![message])
}

fn smb2_command_name(command: u16) -> &'static str {
    match command {
        0x0000 => "NEGOTIATE",
        0x0001 => "SESSION_SETUP",
        0x0002 => "LOGOFF",
        0x0003 => "TREE_CONNECT",
        0x0004 => "TREE_DISCONNECT",
        0x0005 => "CREATE",
        0x0006 => "CLOSE",
        0x0007 => "FLUSH",
        0x0008 => "READ",
        0x0009 => "WRITE",
        0x000A => "LOCK",
        0x000B => "IOCTL",
        0x000C => "CANCEL",
        0x000D => "ECHO",
        0x000E => "QUERY_DIRECTORY",
        0x000F => "CHANGE_NOTIFY",
        0x0010 => "QUERY_INFO",
        0x0011 => "SET_INFO",
        0x0012 => "OPLOCK_BREAK",
        _ => "UNKNOWN",
    }
}

fn smb1_command_name(command: u8) -> String {
    match command {
        0x00 => "CREATE_DIRECTORY",
        0x01 => "DELETE_DIRECTORY",
        0x02 => "OPEN",
        0x03 => "CREATE",
        0x04 => "CLOSE",
        0x05 => "FLUSH",
        0x06 => "DELETE",
        0x07 => "RENAME",
        0x08 => "QUERY_INFORMATION",
        0x09 => "SET_INFORMATION",
        0x0A => "READ",
        0x0B => "WRITE",
        0x2E => "READ_ANDX",
        0x2F => "WRITE_ANDX",
        0x32 => "TRANS2",
        0x72 => "NEGOTIATE",
        0x73 => "SESSION_SETUP_ANDX",
        0x75 => "TREE_CONNECT_ANDX",
        0xA0 => "NT_TRANSACT",
        0xA2 => "NT_CREATE_ANDX",
        other => {
            return format!("0x{other:02X}");
        }
    }
    .to_string()
}

fn ioctl_name(code: u32) -> &'static str {
    match code {
        0x0006_0194 => "FSCTL_DFS_GET_REFERRALS",
        0x0011_C017 => "FSCTL_PIPE_TRANSCEIVE",
        0x0014_0078 => "FSCTL_SRV_REQUEST_RESUME_KEY",
        0x0014_01D4 => "FSCTL_LMR_REQUEST_RESILIENCY",
        0x0014_0204 => "FSCTL_VALIDATE_NEGOTIATE_INFO",
        0x0014_4064 => "FSCTL_SRV_ENUMERATE_SNAPSHOTS",
        0x0014_40F2 => "FSCTL_SRV_COPYCHUNK",
        0x0014_80F2 => "FSCTL_SRV_COPYCHUNK_WRITE",
        _ => "UNKNOWN_IOCTL",
    }
}

pub(crate) fn ioctl_feature(code: u32) -> String {
    let name = ioctl_name(code);
    if name == "UNKNOWN_IOCTL" {
        format!("0x{code:08X}")
    } else {
        name.to_string()
    }
}

fn share_name(unc: &str) -> String {
    unc.split('\\')
        .rfind(|part| !part.is_empty())
        .map(sanitize_text)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| sanitize_text(unc))
}

fn is_admin_share(share: &str) -> bool {
    let upper = share.to_ascii_uppercase();
    upper == "IPC$"
        || upper == "ADMIN$"
        || (upper.len() == 2
            && upper.as_bytes()[0].is_ascii_alphabetic()
            && upper.as_bytes()[1] == b'$')
}

pub(crate) fn is_executable_path(path: &str) -> bool {
    let Some((_, extension)) = path.rsplit_once('.') else {
        return false;
    };
    let extension = extension.to_ascii_lowercase();
    matches!(
        extension.as_str(),
        "exe"
            | "dll"
            | "scr"
            | "msi"
            | "com"
            | "pif"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "js"
            | "hta"
            | "jar"
            | "py"
            | "sh"
            | "lnk"
    )
}

pub(crate) fn is_service_pipe(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "svcctl" | "winreg" | "samr" | "lsarpc" | "atsvc" | "spoolss" | "netlogon"
    )
}

fn pipe_name(path: &str) -> Option<String> {
    let mut name = path.trim_start_matches('\\');
    if name.len() >= 5 && name[..5].eq_ignore_ascii_case("pipe\\") {
        name = &name[5..];
    }
    let name = name.split('\\').next().unwrap_or_default();
    let name = sanitize_text(name);
    (!name.is_empty()).then_some(name)
}

fn file_id_at(data: &[u8], offset: usize) -> Option<[u8; 16]> {
    let slice = data.get(offset..offset.checked_add(16)?)?;
    let mut id = [0u8; 16];
    id.copy_from_slice(slice);
    Some(id)
}

fn utf16_at(data: &[u8], offset: usize, byte_len: usize) -> Option<String> {
    if byte_len == 0 {
        return None;
    }
    let end = offset.checked_add(byte_len)?;
    let bytes = data.get(offset..end)?;
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    let text = String::from_utf16_lossy(&units);
    let text = text.trim_end_matches('\0');
    let text = sanitize_text(text);
    (!text.is_empty()).then_some(text)
}

fn sanitize_text(value: &str) -> String {
    value
        .chars()
        .filter(|character| *character != '\0' && !character.is_control())
        .take(512)
        .collect()
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// Per-connection SMB state: which TreeId names which share, and which FileId
/// names which path.  Both directions share it, so a CREATE response can teach
/// a later WRITE request what file it touches.
#[derive(Debug, Default)]
pub(crate) struct SmbSession {
    state: Mutex<SmbState>,
}

#[derive(Debug, Default)]
struct SmbState {
    shares: HashMap<u32, String>,
    pending_trees: HashMap<u64, String>,
    files: HashMap<[u8; 16], String>,
    pending_creates: HashMap<u64, String>,
    admin_tree: bool,
    non_ipc_admin_tree: bool,
    write_seen: bool,
    exec_write: bool,
    shadow_seen: bool,
    service_pipe: bool,
    lsarpc_pipe_seen: bool,
    other_service_pipe: bool,
    rename_exec: bool,
}

const MAX_TRACKED: usize = 4096;

impl SmbSession {
    /// Resolves share/path from the connection ledger and records pending
    /// request metadata for the matching response.  Call before evaluation.
    pub(crate) fn resolve(&self, message: &mut SmbMessage) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if message.command == COMMAND_TREE_CONNECT && !message.is_response {
            if let Some(path) = message.path.clone() {
                state.pending_trees.insert(message.message_id, path);
            }
        }
        if message.command == COMMAND_CREATE && !message.is_response {
            if let Some(path) = message.path.clone() {
                state.pending_creates.insert(message.message_id, path);
            }
        }
        if message.tree_id != 0 {
            if let Some(unc) = state.shares.get(&message.tree_id) {
                message.share = Some(share_name(unc));
            }
        }
        if let Some(file_id) = message.file_id {
            if message.path.is_none() {
                if let Some(path) = state.files.get(&file_id) {
                    message.path = Some(path.clone());
                    message.file_path = true;
                }
            }
        }
        message.seq_admin_tree = state.admin_tree;
        message.seq_write = state.write_seen;
        message.seq_exec_write = state.exec_write;
        message.seq_shadow = state.shadow_seen;
        message.seq_service_pipe = state.service_pipe;
        message.seq_rename_exec = state.rename_exec;
        message.seq_ipc_lsarpc_only = state.admin_tree
            && state.service_pipe
            && state.lsarpc_pipe_seen
            && !state.non_ipc_admin_tree
            && !state.other_service_pipe;
        message.classify();
    }

    /// Applies state changes that are only valid after the event was observed:
    /// a successful TREE_CONNECT response allocates a TreeId, a successful
    /// CREATE response allocates a FileId, and CLOSE forgets it.
    pub(crate) fn commit(&self, message: &SmbMessage) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if message.is_response && message.status == 0 {
            if message.command == COMMAND_TREE_CONNECT {
                if let Some(path) = state.pending_trees.remove(&message.message_id) {
                    state.shares.insert(message.tree_id, path);
                }
            }
            if message.command == COMMAND_CREATE {
                if let Some(path) = state.pending_creates.remove(&message.message_id) {
                    if let Some(file_id) = message.file_id {
                        state.files.insert(file_id, path);
                    }
                }
            }
        }
        if message.command == COMMAND_CLOSE && !message.is_response {
            if let Some(file_id) = message.file_id {
                state.files.remove(&file_id);
            }
        }

        if !message.is_response {
            if message.command == COMMAND_TREE_CONNECT && message.admin_share {
                state.admin_tree = true;
                if !message
                    .share
                    .as_deref()
                    .is_some_and(|share| share.eq_ignore_ascii_case("IPC$"))
                {
                    state.non_ipc_admin_tree = true;
                }
            }
            if message.command == COMMAND_WRITE {
                state.write_seen = true;
            }
            if matches!(message.command, COMMAND_CREATE | COMMAND_WRITE) && message.executable {
                state.exec_write = true;
            }
            if message.command == COMMAND_IOCTL
                && (message.ioctl == Some(0x0014_4064) || message.fsrvp)
            {
                state.shadow_seen = true;
            }
            if message.command == COMMAND_CREATE {
                if let Some(pipe) = message.pipe.as_deref().filter(|pipe| is_service_pipe(pipe)) {
                    state.service_pipe = true;
                    if pipe.eq_ignore_ascii_case("lsarpc") {
                        state.lsarpc_pipe_seen = true;
                    } else {
                        state.other_service_pipe = true;
                    }
                }
            }
            if message.command == COMMAND_SET_INFO
                && message.rename_to.as_deref().is_some_and(is_executable_path)
            {
                state.rename_exec = true;
            }
        }

        if state.shares.len() > MAX_TRACKED {
            state.shares.clear();
        }
        if state.pending_trees.len() > MAX_TRACKED {
            state.pending_trees.clear();
        }
        if state.files.len() > MAX_TRACKED {
            state.files.clear();
        }
        if state.pending_creates.len() > MAX_TRACKED {
            state.pending_creates.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(command: u16, flags: u32, body: &[u8]) -> Vec<u8> {
        let mut data = vec![0u8; 64];
        data[..4].copy_from_slice(&[0xFE, b'S', b'M', b'B']);
        data[4..6].copy_from_slice(&64u16.to_le_bytes());
        data[12..14].copy_from_slice(&command.to_le_bytes());
        data[16..20].copy_from_slice(&flags.to_le_bytes());
        data[24..32].copy_from_slice(&7u64.to_le_bytes());
        data[36..40].copy_from_slice(&9u32.to_le_bytes());
        data[40..48].copy_from_slice(&11u64.to_le_bytes());
        data.extend_from_slice(body);
        data
    }

    fn utf16(value: &str) -> Vec<u8> {
        value
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    #[test]
    fn create_request_extracts_path_and_delete_on_close() {
        let name = utf16("\\tools\\run.exe");
        let mut body = vec![0u8; 56];
        body[0..2].copy_from_slice(&57u16.to_le_bytes());
        body[24..28].copy_from_slice(&0x0010_0000u32.to_le_bytes()); // WRITE_DAC
        body[36..40].copy_from_slice(&1u32.to_le_bytes()); // FILE_OPEN
        body[40..44].copy_from_slice(&FILE_DELETE_ON_CLOSE.to_le_bytes());
        body[44..46].copy_from_slice(&120u16.to_le_bytes());
        body[46..48].copy_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(&name);

        let parsed = parse_frame(&message(COMMAND_CREATE, 0, &body), false).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path.as_deref(), Some("\\tools\\run.exe"));
        assert!(parsed[0].delete_on_close);
        assert!(parsed[0].executable);
        assert_eq!(parsed[0].desired_access, Some(0x0010_0000));
    }

    #[test]
    fn tree_connect_exposes_the_share_name() {
        let path = utf16("\\\\server\\ADMIN$");
        let mut body = vec![0u8; 8];
        body[0..2].copy_from_slice(&9u16.to_le_bytes());
        body[4..6].copy_from_slice(&72u16.to_le_bytes());
        body[6..8].copy_from_slice(&(path.len() as u16).to_le_bytes());
        body.extend_from_slice(&path);

        let parsed = parse_frame(&message(COMMAND_TREE_CONNECT, 0, &body), false).unwrap();
        assert_eq!(parsed[0].share.as_deref(), Some("ADMIN$"));
        assert!(parsed[0].admin_share);
    }

    #[test]
    fn set_info_rename_and_disposition_are_visible() {
        let new_name = utf16("locked.docx");
        let mut rename = vec![0u8; 20];
        rename[0] = 1;
        rename[16..20].copy_from_slice(&(new_name.len() as u32).to_le_bytes());
        rename.extend_from_slice(&new_name);

        let mut body = vec![0u8; 32];
        body[0..2].copy_from_slice(&33u16.to_le_bytes());
        body[2] = 1; // SMB2_0_INFO_FILE
        body[3] = 0x0A; // FileRenameInformation
        body[4..8].copy_from_slice(&(rename.len() as u32).to_le_bytes());
        body[8..10].copy_from_slice(&96u16.to_le_bytes());
        body.extend_from_slice(&rename);

        let parsed = parse_frame(&message(COMMAND_SET_INFO, 0, &body), false).unwrap();
        assert_eq!(parsed[0].rename_to.as_deref(), Some("locked.docx"));
    }

    #[test]
    fn ioctl_and_snapshot_enumeration_are_named() {
        let mut body = vec![0u8; 56];
        body[0..2].copy_from_slice(&57u16.to_le_bytes());
        body[4..8].copy_from_slice(&0x0014_4064u32.to_le_bytes());
        let parsed = parse_frame(&message(COMMAND_IOCTL, 0, &body), false).unwrap();
        assert_eq!(parsed[0].ioctl, Some(0x0014_4064));
        assert_eq!(ioctl_feature(0x0014_4064), "FSCTL_SRV_ENUMERATE_SNAPSHOTS");
    }

    #[test]
    fn smb3_transform_frames_are_opaque() {
        let parsed = parse_frame(&[0xFD, b'S', b'M', b'B', 0, 0, 0, 0], false).unwrap();
        assert!(parsed[0].opaque);
        assert_eq!(parsed[0].version, 3);
    }

    #[test]
    fn session_ledger_maps_tree_and_file_ids() {
        let session = SmbSession::default();

        let mut tree_request = SmbMessage {
            command: COMMAND_TREE_CONNECT,
            command_name: "TREE_CONNECT".into(),
            message_id: 1,
            path: Some("\\\\server\\ADMIN$".into()),
            ..SmbMessage::default()
        };
        session.resolve(&mut tree_request);

        let tree_response = SmbMessage {
            command: COMMAND_TREE_CONNECT,
            command_name: "TREE_CONNECT".into(),
            message_id: 1,
            tree_id: 5,
            is_response: true,
            status: 0,
            ..SmbMessage::default()
        };
        session.commit(&tree_response);

        let mut create_request = SmbMessage {
            command: COMMAND_CREATE,
            command_name: "CREATE".into(),
            message_id: 2,
            tree_id: 5,
            path: Some("payload.exe".into()),
            file_path: true,
            ..SmbMessage::default()
        };
        session.resolve(&mut create_request);
        assert_eq!(create_request.share.as_deref(), Some("ADMIN$"));
        assert!(create_request.admin_share);
        assert!(create_request.executable);

        let file_id = [4u8; 16];
        let create_response = SmbMessage {
            command: COMMAND_CREATE,
            command_name: "CREATE".into(),
            message_id: 2,
            tree_id: 5,
            is_response: true,
            status: 0,
            file_id: Some(file_id),
            ..SmbMessage::default()
        };
        session.commit(&create_response);

        let mut write_request = SmbMessage {
            command: COMMAND_WRITE,
            command_name: "WRITE".into(),
            tree_id: 5,
            file_id: Some(file_id),
            ..SmbMessage::default()
        };
        session.resolve(&mut write_request);
        assert_eq!(write_request.path.as_deref(), Some("payload.exe"));
        assert!(write_request.executable);
    }

    #[test]
    fn finder_ipc_lsarpc_history_is_distinguished_from_dangerous_sequences() {
        let session = SmbSession::default();
        session.commit(&SmbMessage {
            command: COMMAND_TREE_CONNECT,
            share: Some("IPC$".into()),
            admin_share: true,
            ..SmbMessage::default()
        });
        session.commit(&SmbMessage {
            command: COMMAND_CREATE,
            pipe: Some("lsarpc".into()),
            ..SmbMessage::default()
        });

        let mut afp = SmbMessage {
            command: COMMAND_CREATE,
            share: Some("NAS".into()),
            path: Some(":AFP_AfpInfo".into()),
            file_path: true,
            ..SmbMessage::default()
        };
        session.resolve(&mut afp);
        assert!(afp.seq_admin_tree);
        assert!(afp.seq_service_pipe);
        assert!(afp.seq_ipc_lsarpc_only);

        session.commit(&SmbMessage {
            command: COMMAND_CREATE,
            pipe: Some("svcctl".into()),
            ..SmbMessage::default()
        });
        let mut after_other_service_pipe = SmbMessage {
            command: COMMAND_CREATE,
            share: Some("NAS".into()),
            path: Some(":AFP_AfpInfo".into()),
            file_path: true,
            ..SmbMessage::default()
        };
        session.resolve(&mut after_other_service_pipe);
        assert!(after_other_service_pipe.seq_admin_tree);
        assert!(after_other_service_pipe.seq_service_pipe);
        assert!(!after_other_service_pipe.seq_ipc_lsarpc_only);

        let other_session = SmbSession::default();
        other_session.commit(&SmbMessage {
            command: COMMAND_TREE_CONNECT,
            share: Some("ADMIN$".into()),
            admin_share: true,
            ..SmbMessage::default()
        });
        other_session.commit(&SmbMessage {
            command: COMMAND_CREATE,
            pipe: Some("lsarpc".into()),
            ..SmbMessage::default()
        });
        let mut after_admin_share = SmbMessage {
            command: COMMAND_CREATE,
            share: Some("NAS".into()),
            path: Some(":AFP_AfpInfo".into()),
            file_path: true,
            ..SmbMessage::default()
        };
        other_session.resolve(&mut after_admin_share);
        assert!(after_admin_share.seq_admin_tree);
        assert!(after_admin_share.seq_service_pipe);
        assert!(!after_admin_share.seq_ipc_lsarpc_only);
    }
}
