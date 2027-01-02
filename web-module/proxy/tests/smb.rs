//! End-to-end tests for `tcp run --smb`.
//!
//! Each test drives a real proxy with a loopback upstream.  Frames are built by
//! hand so the assertions are about wire bytes and decisions, not a parser API.

use securitai_proxy::{TcpProxy, TcpProxyConfig, TcpProxyHandle};
use securitai_tests::TestWorkspace;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

const COMMAND_TREE_CONNECT: u16 = 0x0003;
const COMMAND_CREATE: u16 = 0x0005;
const COMMAND_WRITE: u16 = 0x0009;
const COMMAND_SET_INFO: u16 = 0x0011;
const FLAG_RESPONSE: u32 = 0x0000_0001;

struct Upstream {
    addr: SocketAddr,
    received: Arc<AtomicUsize>,
}

async fn upstream() -> Upstream {
    upstream_with_idle(Duration::from_millis(400)).await
}

async fn upstream_with_idle(idle: Duration) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = [0u8; 8192];
        loop {
            match tokio::time::timeout(idle, socket.read(&mut buffer)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(read)) => {
                    count.fetch_add(read, Ordering::SeqCst);
                }
                Ok(Err(_)) => break,
            }
        }
        let _ = socket.shutdown().await;
    });
    Upstream { addr, received }
}

async fn start(upstream: SocketAddr, smb: bool) -> (TcpProxyHandle, TestWorkspace) {
    let workspace = TestWorkspace::new("smb-gateway");
    let engine = Arc::new(workspace.engine());
    let mut config = TcpProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream);
    config.read_timeout = Duration::from_secs(2);
    if smb {
        config = config.with_smb();
    }
    let proxy = Arc::new(TcpProxy::new(engine, config));
    let handle = proxy.bind().await.unwrap();
    (handle, workspace)
}

fn utf16(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn transport(message: &[u8]) -> Vec<u8> {
    let length = message.len() as u32;
    let mut frame = vec![0u8, 0, 0, 0];
    frame[1..4].copy_from_slice(&length.to_be_bytes()[1..]);
    frame.extend_from_slice(message);
    frame
}

fn smb2(command: u16, flags: u32, message_id: u64, tree_id: u32, body: &[u8]) -> Vec<u8> {
    let mut message = vec![0u8; 64];
    message[..4].copy_from_slice(&[0xFE, b'S', b'M', b'B']);
    message[4..6].copy_from_slice(&64u16.to_le_bytes());
    message[12..14].copy_from_slice(&command.to_le_bytes());
    message[16..20].copy_from_slice(&flags.to_le_bytes());
    message[24..32].copy_from_slice(&message_id.to_le_bytes());
    message[36..40].copy_from_slice(&tree_id.to_le_bytes());
    message[40..48].copy_from_slice(&11u64.to_le_bytes());
    message.extend_from_slice(body);
    message
}

fn tree_connect(path: &str) -> Vec<u8> {
    let encoded = utf16(path);
    let mut body = vec![0u8; 8];
    body[0..2].copy_from_slice(&9u16.to_le_bytes());
    body[4..6].copy_from_slice(&72u16.to_le_bytes());
    body[6..8].copy_from_slice(&(encoded.len() as u16).to_le_bytes());
    body.extend_from_slice(&encoded);
    transport(&smb2(COMMAND_TREE_CONNECT, 0, 1, 0, &body))
}

fn tree_connect_response(tree_id: u32) -> Vec<u8> {
    let mut body = vec![0u8; 16];
    body[0..2].copy_from_slice(&9u16.to_le_bytes());
    body[3] = 1; // disk share
    transport(&smb2(
        COMMAND_TREE_CONNECT,
        FLAG_RESPONSE,
        1,
        tree_id,
        &body,
    ))
}

fn create(name: &str, message_id: u64, tree_id: u32) -> Vec<u8> {
    transport(&create_message(name, message_id, tree_id, 0))
}

fn create_message(name: &str, message_id: u64, tree_id: u32, next: u32) -> Vec<u8> {
    create_message_with_access(name, message_id, tree_id, 0x0012_019F, 1, next)
}

fn create_message_with_access(
    name: &str,
    message_id: u64,
    tree_id: u32,
    desired_access: u32,
    disposition: u32,
    next: u32,
) -> Vec<u8> {
    let encoded = utf16(name);
    let mut body = vec![0u8; 56];
    body[0..2].copy_from_slice(&57u16.to_le_bytes());
    body[24..28].copy_from_slice(&desired_access.to_le_bytes());
    body[36..40].copy_from_slice(&disposition.to_le_bytes());
    body[44..46].copy_from_slice(&120u16.to_le_bytes());
    body[46..48].copy_from_slice(&(encoded.len() as u16).to_le_bytes());
    body.extend_from_slice(&encoded);

    let mut message = smb2(COMMAND_CREATE, 0, message_id, tree_id, &body);
    if next != 0 {
        message[20..24].copy_from_slice(&next.to_le_bytes());
    }
    message
}

fn create_response(file_id: [u8; 16], message_id: u64, tree_id: u32) -> Vec<u8> {
    let mut body = vec![0u8; 80];
    body[0..2].copy_from_slice(&89u16.to_le_bytes());
    body[64..80].copy_from_slice(&file_id);
    transport(&smb2(
        COMMAND_CREATE,
        FLAG_RESPONSE,
        message_id,
        tree_id,
        &body,
    ))
}

fn write(file_id: [u8; 16], message_id: u64, tree_id: u32) -> Vec<u8> {
    let mut body = vec![0u8; 48];
    body[0..2].copy_from_slice(&49u16.to_le_bytes());
    body[4..8].copy_from_slice(&4u32.to_le_bytes());
    body[16..32].copy_from_slice(&file_id);
    transport(&smb2(COMMAND_WRITE, 0, message_id, tree_id, &body))
}

fn set_info_rename(file_id: [u8; 16], new_name: &str, message_id: u64, tree_id: u32) -> Vec<u8> {
    let encoded = utf16(new_name);
    let mut rename = vec![0u8; 20];
    rename[0] = 1; // ReplaceIfExists
    rename[16..20].copy_from_slice(&(encoded.len() as u32).to_le_bytes());
    rename.extend_from_slice(&encoded);

    let mut body = vec![0u8; 32];
    body[0..2].copy_from_slice(&33u16.to_le_bytes());
    body[2] = 1; // SMB2_0_INFO_FILE
    body[3] = 0x0A; // FileRenameInformation
    body[4..8].copy_from_slice(&(rename.len() as u32).to_le_bytes());
    body[8..10].copy_from_slice(&96u16.to_le_bytes());
    body[16..32].copy_from_slice(&file_id);
    body.extend_from_slice(&rename);
    transport(&smb2(COMMAND_SET_INFO, 0, message_id, tree_id, &body))
}

fn set_info_basic(file_id: [u8; 16], message_id: u64, tree_id: u32) -> Vec<u8> {
    let mut body = vec![0u8; 32];
    body[0..2].copy_from_slice(&33u16.to_le_bytes());
    body[2] = 1; // SMB2_0_INFO_FILE
    body[3] = 0x04; // FileBasicInformation
    body[4..8].copy_from_slice(&40u32.to_le_bytes());
    body[8..10].copy_from_slice(&96u16.to_le_bytes());
    body[16..32].copy_from_slice(&file_id);
    body.extend_from_slice(&[0u8; 40]);
    transport(&smb2(COMMAND_SET_INFO, 0, message_id, tree_id, &body))
}

fn compound(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut chain = Vec::new();
    for (index, message) in messages.iter().enumerate() {
        let start = chain.len();
        chain.extend_from_slice(message);
        if index + 1 < messages.len() {
            while chain.len() % 8 != 0 {
                chain.push(0);
            }
            let next = (chain.len() - start) as u32;
            chain[start + 20..start + 24].copy_from_slice(&next.to_le_bytes());
        }
    }
    transport(&chain)
}

#[tokio::test]
async fn benign_smb_frames_are_forwarded() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, true).await;

    let frames = [
        tree_connect("\\\\server\\public"),
        create("docs\\report.txt", 2, 5),
    ];
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &frames {
        client.write_all(frame).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let expected: usize = frames.iter().map(Vec::len).sum();
    assert_eq!(upstream.received.load(Ordering::SeqCst), expected);
    assert_eq!(handle.stats().smb_frames, 2);
    assert_eq!(handle.stats().blocked, 0);

    handle.shutdown().await;
}

#[tokio::test]
async fn executable_on_admin_share_is_blocked_by_default() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, true).await;

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client
        .write_all(&tree_connect("\\\\server\\ADMIN$"))
        .await
        .unwrap();
    client.write_all(&tree_connect_response(5)).await.unwrap();
    client
        .write_all(&create("payload.exe", 2, 5))
        .await
        .unwrap();

    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "the blocked SMB flow should be closed");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The TREE_CONNECT request/response were already complete and allowed;
    // only the CREATE carrying `payload.exe` must be withheld.
    assert_eq!(upstream.received.load(Ordering::SeqCst), 106 + 84);
    assert_eq!(handle.stats().blocked, 1);
    assert_eq!(handle.stats().smb_frames, 3);

    handle.shutdown().await;
}

#[tokio::test]
async fn lsarpc_pipe_request_is_forwarded_not_blocked() {
    let upstream = upstream().await;
    let (handle, workspace) = start(upstream.addr, true).await;

    // A normal Finder mount opens \lsarpc on IPC$ before connecting the share.
    let frames = [
        tree_connect("\\\\server\\IPC$"),
        tree_connect_response(5),
        create("lsarpc", 2, 5),
    ];
    let expected: usize = frames.iter().map(Vec::len).sum();
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &frames {
        client.write_all(frame).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert_eq!(upstream.received.load(Ordering::SeqCst), expected);
    assert_eq!(handle.stats().blocked, 0);
    assert_eq!(handle.stats().smb_frames, 3);

    let engine = workspace.engine();
    let detections = engine.storage().list_detections(10).unwrap();
    let detection = detections
        .iter()
        .find(|detection| {
            detection.analysis_source.contains("ai-smb-structural")
                && detection
                    .matched_rule_ids
                    .iter()
                    .any(|rule| rule == "sec.smb.service-pipe")
        })
        .expect("the lsarpc CREATE should still be detected by the rule and AI");
    assert_eq!(detection.decision.as_str(), "hold");

    handle.shutdown().await;
}

#[tokio::test]
async fn read_only_afp_metadata_create_in_compound_is_forwarded() {
    let upstream = upstream().await;
    let (handle, workspace) = start(upstream.addr, true).await;

    let setup = [
        tree_connect("\\\\server\\IPC$"),
        tree_connect_response(1),
        create("lsarpc", 2, 1),
        tree_connect("\\\\server\\NAS"),
        tree_connect_response(5),
    ];
    let compound_create = compound(&[
        create_message_with_access(":AFP_AfpInfo", 3, 5, 129, 1, 0),
        create_message_with_access("notes.txt", 4, 5, 0x80, 1, 0),
    ]);
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &setup {
        client.write_all(frame).await.unwrap();
    }
    client.write_all(&compound_create).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert_eq!(
        upstream.received.load(Ordering::SeqCst),
        setup.iter().map(Vec::len).sum::<usize>() + compound_create.len()
    );
    assert_eq!(handle.stats().blocked, 0);
    assert_eq!(handle.stats().smb_frames, 7);

    let detections = workspace.engine().storage().list_detections(20).unwrap();
    let afp_detection = detections
        .iter()
        .find(|detection| detection.reason.contains("Apple metadata stream open"))
        .expect("the AFP CREATE must be passed through by the Apple metadata stream exception");
    assert_eq!(afp_detection.decision.as_str(), "hold");
    assert!(afp_detection.matched_rule_ids.is_empty());

    handle.shutdown().await;
}

#[tokio::test]
async fn executable_ads_write_on_normal_share_is_still_blocked() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, true).await;

    let tree = [tree_connect("\\\\server\\NAS"), tree_connect_response(5)];
    let create = create("payload.txt:payload.exe", 2, 5);
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &tree {
        client.write_all(frame).await.unwrap();
    }
    client.write_all(&create).await.unwrap();

    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "the dangerous ADS flow should be closed");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        upstream.received.load(Ordering::SeqCst),
        tree.iter().map(Vec::len).sum::<usize>()
    );
    assert_eq!(handle.stats().blocked, 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn ai_blocks_a_ransomware_rename_without_a_matching_rule() {
    let upstream = upstream().await;
    let (handle, workspace) = start(upstream.addr, true).await;
    let file_id = [9u8; 16];
    let frames = [
        tree_connect("\\\\server\\finance"),
        tree_connect_response(5),
        create("finance\\q3.docx", 2, 5),
        create_response(file_id, 2, 5),
        write(file_id, 3, 5),
    ];
    let expected: usize = frames.iter().map(Vec::len).sum();

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &frames {
        client.write_all(frame).await.unwrap();
    }
    client
        .write_all(&set_info_rename(file_id, "finance\\q3.docx.locked", 4, 5))
        .await
        .unwrap();

    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "the blocked SMB flow should be closed");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(upstream.received.load(Ordering::SeqCst), expected);
    assert_eq!(handle.stats().blocked, 1);
    assert_eq!(handle.stats().smb_frames, 6);

    // The deterministic rules have no ransomware-rename signature, so only
    // the embedded structural model can have produced this decision.
    let engine = workspace.engine();
    let detections = engine.storage().list_detections(10).unwrap();
    let detection = detections
        .iter()
        .find(|detection| detection.analysis_source.contains("ai-smb-structural"))
        .expect("the SMB structural analyzer must contribute to the decision");
    assert_eq!(detection.decision.as_str(), "block");
    assert!(
        detection.matched_rule_ids.is_empty(),
        "the ransomware rename unexpectedly matched a rule: {:?}",
        detection.matched_rule_ids
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn finder_metadata_sequence_after_write_is_forwarded_not_blocked() {
    let upstream = upstream_with_idle(Duration::from_secs(3)).await;
    let (handle, workspace) = start(upstream.addr, true).await;
    let file_id = [8u8; 16];

    // Finder opens \lsarpc on IPC$, opens a normal share, writes a file,
    // then opens a folder and updates file metadata.
    let setup = [
        tree_connect("\\\\server\\IPC$"),
        tree_connect_response(1),
        create("lsarpc", 2, 1),
        tree_connect("\\\\server\\NAS"),
        tree_connect_response(5),
        create("q3.docx", 10, 5),
        create_response(file_id, 10, 5),
        write(file_id, 11, 5),
    ];
    let follow_up = [
        transport(&create_message_with_access("DATA", 12, 5, 1_048_704, 1, 0)),
        set_info_basic(file_id, 13, 5),
    ];
    let expected: usize = setup.iter().chain(follow_up.iter()).map(Vec::len).sum();

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in setup.iter().chain(follow_up.iter()) {
        client.write_all(frame).await.unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while upstream.received.load(Ordering::SeqCst) < expected && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(upstream.received.load(Ordering::SeqCst), expected);
    assert_eq!(handle.stats().blocked, 0);

    let detections = workspace.engine().storage().list_detections(50).unwrap();
    let softened: Vec<_> = detections
        .iter()
        .filter(|detection| detection.reason.contains("AI-only SMB positive"))
        .collect();
    assert_eq!(
        softened.len(),
        2,
        "folder open and SET_INFO must be held for review"
    );
    assert!(softened
        .iter()
        .all(|detection| detection.decision.as_str() == "hold"));

    handle.shutdown().await;
}

#[tokio::test]
async fn folder_open_after_write_without_lsarpc_is_forwarded_not_blocked() {
    let upstream = upstream_with_idle(Duration::from_secs(3)).await;
    let (handle, workspace) = start(upstream.addr, true).await;
    let dir_id = [6u8; 16];
    let file_id = [7u8; 16];

    // An SMB client can open IPC$ for DFS referrals and then a normal share on
    // the same connection without opening the lsarpc pipe.  The structural
    // model then scores a read-only folder open after a write about 0.92.
    let frames = [
        tree_connect("\\\\server\\IPC$"),
        tree_connect_response(1),
        tree_connect("\\\\server\\NAS"),
        tree_connect_response(5),
        create(".securitai-gw-check", 10, 5),
        create_response(dir_id, 10, 5),
        create("check.txt", 11, 5),
        create_response(file_id, 11, 5),
        write(file_id, 12, 5),
        transport(&create_message_with_access("DATA", 13, 5, 1_048_704, 1, 0)),
    ];
    let expected: usize = frames.iter().map(Vec::len).sum();

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &frames {
        client.write_all(frame).await.unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while upstream.received.load(Ordering::SeqCst) < expected && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(upstream.received.load(Ordering::SeqCst), expected);
    assert_eq!(handle.stats().blocked, 0);

    let detections = workspace.engine().storage().list_detections(50).unwrap();
    let softened: Vec<_> = detections
        .iter()
        .filter(|detection| detection.reason.contains("AI-only SMB positive (p=0.92)"))
        .collect();
    assert_eq!(
        softened.len(),
        1,
        "the read-only folder open after write must be held for review"
    );
    assert_eq!(softened[0].decision.as_str(), "hold");

    handle.shutdown().await;
}

#[tokio::test]
async fn observe_mode_records_create_and_resolved_write() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, true).await;
    // Rebuild the handle in observe mode: shutdown the enforce one first.
    handle.shutdown().await;

    let workspace = TestWorkspace::new("smb-observe");
    let engine = Arc::new(workspace.engine());
    let config = TcpProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr)
        .with_smb()
        .observe();
    let proxy = Arc::new(TcpProxy::new(engine, config));
    let handle = proxy.bind().await.unwrap();

    let file_id = [7u8; 16];
    let frames = [
        tree_connect("\\\\server\\ADMIN$"),
        tree_connect_response(5),
        create("payload.exe", 2, 5),
        create_response(file_id, 2, 5),
        write(file_id, 3, 5),
    ];
    let expected: usize = frames.iter().map(Vec::len).sum();
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &frames {
        client.write_all(frame).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert_eq!(upstream.received.load(Ordering::SeqCst), expected);
    assert_eq!(handle.stats().held, 2, "CREATE and WRITE are both held");
    assert_eq!(handle.stats().blocked, 0);
    assert_eq!(handle.stats().smb_frames, 5);

    handle.shutdown().await;
}

#[tokio::test]
async fn a_frame_split_across_tcp_reads_is_reassembled() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, true).await;

    let frame = tree_connect("\\\\server\\public");
    let (first, second) = frame.split_at(10);
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client.write_all(first).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    client.write_all(second).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(upstream.received.load(Ordering::SeqCst), frame.len());
    assert_eq!(handle.stats().smb_frames, 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn compound_messages_are_all_inspected() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, true).await;

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client
        .write_all(&tree_connect("\\\\server\\ADMIN$"))
        .await
        .unwrap();
    client.write_all(&tree_connect_response(5)).await.unwrap();

    let benign = create_message("notes.txt", 10, 5, 136);
    let malicious = create_message("payload.exe", 11, 5, 0);
    let frame = compound(&[benign, malicious]);
    client.write_all(&frame).await.unwrap();

    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read, 0,
        "a blocked message in the compound must close the flow"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(upstream.received.load(Ordering::SeqCst), 106 + 84);
    assert_eq!(handle.stats().blocked, 1);
    assert_eq!(
        handle.stats().smb_frames,
        4,
        "both compound messages are parsed"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn encrypted_smb3_frame_is_forwarded_and_counted_as_opaque() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, true).await;

    let mut message = vec![0u8; 52];
    message[..4].copy_from_slice(&[0xFD, b'S', b'M', b'B']);
    let frame = transport(&message);

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client.write_all(&frame).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert_eq!(upstream.received.load(Ordering::SeqCst), frame.len());
    assert_eq!(handle.stats().smb_opaque, 1);
    assert_eq!(handle.stats().blocked, 0);

    handle.shutdown().await;
}

#[tokio::test]
async fn smb_stats_separate_request_and_response_directions() {
    let responder = responder().await;
    let (handle, _workspace) = start(responder.addr, true).await;

    let (mut client, mut buffered) = open_bench_client(handle.local_addr).await;
    send_read(&mut client, &mut buffered, 77).await;

    let stats = handle.stats();
    assert_eq!(stats.smb_requests, 2, "tree connect + read request");
    assert_eq!(stats.smb_responses, 2, "one response for each request");
    assert_eq!(stats.smb_frames, 4);
    assert_eq!(stats.blocked, 0);

    let _ = client.shutdown().await;
    handle.shutdown().await;
}

#[tokio::test]
async fn without_the_smb_flag_the_same_flow_is_not_blocked() {
    let upstream = upstream().await;
    let (handle, _workspace) = start(upstream.addr, false).await;

    let frames = [
        tree_connect("\\\\server\\ADMIN$"),
        tree_connect_response(5),
        create("payload.exe", 2, 5),
    ];
    let expected: usize = frames.iter().map(Vec::len).sum();
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    for frame in &frames {
        client.write_all(frame).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(upstream.received.load(Ordering::SeqCst), expected);
    assert_eq!(handle.stats().blocked, 0);
    assert_eq!(handle.stats().smb_frames, 0);

    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// Loopback gateway benchmark
// ---------------------------------------------------------------------------

const COMMAND_READ: u16 = 0x0008;
const BENCH_LATENCY_REQUESTS: usize = 20_000;
const BENCH_CLIENTS: usize = 16;
const BENCH_REQUESTS_PER_CLIENT: usize = 5_000;
const BENCH_WARMUP_REQUESTS: usize = 500;

fn read_request(message_id: u64, tree_id: u32) -> Vec<u8> {
    let mut body = vec![0u8; 49];
    body[0..2].copy_from_slice(&49u16.to_le_bytes());
    body[4..8].copy_from_slice(&4096u32.to_le_bytes());
    body[16..32].copy_from_slice(&[42u8; 16]);
    transport(&smb2(COMMAND_READ, 0, message_id, tree_id, &body))
}

/// Reads one Direct TCP framed SMB message, preserving any following bytes.
async fn read_smb_frame(
    socket: &mut TcpStream,
    buffered: &mut Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    loop {
        if buffered.len() >= 4 {
            let length = u32::from_be_bytes([0, buffered[1], buffered[2], buffered[3]]) as usize;
            if buffered.len() >= 4 + length {
                return Ok(buffered.drain(..4 + length).collect());
            }
        }
        let mut chunk = [0u8; 16 * 1024];
        let read = socket.read(&mut chunk).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "SMB peer closed",
            ));
        }
        buffered.extend_from_slice(&chunk[..read]);
    }
}

fn response_for(request: &[u8]) -> Vec<u8> {
    let message = &request[4..];
    let mut response = message[..64].to_vec();
    response[8..12].fill(0); // NT_STATUS_SUCCESS
    let flags = u32::from_le_bytes(response[16..20].try_into().unwrap());
    response[16..20].copy_from_slice(&(flags | FLAG_RESPONSE).to_le_bytes());
    response.extend_from_slice(&[0u8; 8]);
    transport(&response)
}

struct Responder {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
}

async fn responder() -> Responder {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let count = count.clone();
            tokio::spawn(async move {
                let mut buffered = Vec::new();
                loop {
                    let frame = match tokio::time::timeout(
                        Duration::from_secs(5),
                        read_smb_frame(&mut socket, &mut buffered),
                    )
                    .await
                    {
                        Ok(Ok(frame)) => frame,
                        Ok(Err(_)) | Err(_) => break,
                    };
                    count.fetch_add(1, Ordering::Relaxed);
                    if socket.write_all(&response_for(&frame)).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Responder { addr, requests }
}

async fn open_bench_client(addr: SocketAddr) -> (TcpStream, Vec<u8>) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut buffered = Vec::new();
    client
        .write_all(&tree_connect("\\\\server\\public"))
        .await
        .unwrap();
    read_smb_frame(&mut client, &mut buffered).await.unwrap();
    (client, buffered)
}

async fn send_read(client: &mut TcpStream, buffered: &mut Vec<u8>, message_id: u64) {
    client
        .write_all(&read_request(message_id, 5))
        .await
        .unwrap();
    read_smb_frame(client, buffered).await.unwrap();
}

fn percentile(sorted: &[u64], fraction: f64) -> f64 {
    let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    sorted[index] as f64 / 1_000.0
}

/// Drives synthetic SMB2 frames through the real gateway to a loopback responder.
///
/// This measures the whole gateway path: proxy framing, SMB parsing, risk/policy,
/// AI inference and forwarding. It is not a disk or network SMB throughput test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: cargo test --release -p securitai-proxy --test smb -- --ignored --nocapture smb_gateway_benchmark"]
async fn smb_gateway_benchmark() {
    let responder = responder().await;
    let (handle, _workspace) = start(responder.addr, true).await;

    // Single-flow request/response latency.
    let (mut client, mut buffered) = open_bench_client(handle.local_addr).await;
    for message_id in 0..BENCH_WARMUP_REQUESTS as u64 {
        send_read(&mut client, &mut buffered, message_id).await;
    }
    let mut samples = Vec::with_capacity(BENCH_LATENCY_REQUESTS);
    for message_id in 0..BENCH_LATENCY_REQUESTS as u64 {
        let started = Instant::now();
        send_read(&mut client, &mut buffered, message_id + 1_000_000).await;
        samples.push(started.elapsed().as_nanos() as u64);
    }
    samples.sort_unstable();
    let mean =
        samples.iter().map(|sample| *sample as f64).sum::<f64>() / samples.len() as f64 / 1_000.0;
    println!(
        "SMB gateway latency  n={}  p50 {:.2}us  p95 {:.2}us  p99 {:.2}us  mean {:.2}us",
        samples.len(),
        percentile(&samples, 0.50),
        percentile(&samples, 0.95),
        percentile(&samples, 0.99),
        mean
    );
    let _ = client.shutdown().await;

    // Aggregate throughput: all clients start together after their warmup.
    let barrier = Arc::new(Barrier::new(BENCH_CLIENTS + 1));
    let listen = handle.local_addr;
    let mut tasks = JoinSet::new();
    for _ in 0..BENCH_CLIENTS {
        let barrier = barrier.clone();
        tasks.spawn(async move {
            let (mut client, mut buffered) = open_bench_client(listen).await;
            for message_id in 0..BENCH_WARMUP_REQUESTS as u64 {
                send_read(&mut client, &mut buffered, message_id).await;
            }
            barrier.wait().await;
            for message_id in 0..BENCH_REQUESTS_PER_CLIENT as u64 {
                send_read(&mut client, &mut buffered, message_id + 2_000_000).await;
            }
            let _ = client.shutdown().await;
        });
    }
    barrier.wait().await;
    let started = Instant::now();
    while let Some(result) = tasks.join_next().await {
        result.expect("benchmark client panicked");
    }
    let elapsed = started.elapsed();
    let total = BENCH_CLIENTS * BENCH_REQUESTS_PER_CLIENT;
    println!(
        "SMB gateway throughput  clients={}  requests={}  elapsed={:.3}s  {:.0} req/s",
        BENCH_CLIENTS,
        total,
        elapsed.as_secs_f64(),
        total as f64 / elapsed.as_secs_f64()
    );

    let stats = handle.stats();
    println!(
        "SMB gateway stats  frames={} ({} req / {} resp)  blocked={}  held={}  opaque={}  errors={}",
        stats.smb_frames,
        stats.smb_requests,
        stats.smb_responses,
        stats.blocked,
        stats.held,
        stats.smb_opaque,
        stats.smb_errors
    );
    assert_eq!(stats.blocked, 0, "benign benchmark frames must not block");
    assert_eq!(stats.smb_errors, 0, "benchmark frames must parse cleanly");
    let upstream_requests = responder.requests.load(Ordering::Relaxed) as u64;
    assert_eq!(
        stats.smb_requests, upstream_requests,
        "every client request must reach the local upstream exactly once"
    );
    assert_eq!(
        stats.smb_responses, upstream_requests,
        "the local upstream must return exactly one response per request"
    );
    assert_eq!(
        stats.smb_frames,
        stats.smb_requests + stats.smb_responses,
        "the frame count must be the sum of request and response directions"
    );

    handle.shutdown().await;
}
