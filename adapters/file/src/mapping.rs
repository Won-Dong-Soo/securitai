//! Mapping from file-system notifications to security events.

use notify::event::{CreateKind, ModifyKind, RemoveKind, RenameMode};
use notify::EventKind as Kind;
use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use std::path::Path;

/// Maps a notify event kind to the engine's event type.
///
/// Renames are reported as a create plus a delete by `notify` (or as a single
/// rename event); both interpretations are handled by emitting the kind(s) that
/// the flag combination implies.
pub fn event_types_for_kind(kind: &Kind) -> Vec<EventType> {
    match kind {
        Kind::Create(CreateKind::File) | Kind::Create(CreateKind::Any) => {
            vec![EventType::FileCreated]
        }
        Kind::Create(_) => vec![EventType::FileCreated],
        Kind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            vec![EventType::FileCreated]
        }
        Kind::Modify(ModifyKind::Name(_)) => vec![EventType::FileModified],
        Kind::Modify(_) => vec![EventType::FileModified],
        Kind::Remove(RemoveKind::File) | Kind::Remove(RemoveKind::Any) => {
            vec![EventType::FileDeleted]
        }
        Kind::Remove(_) => vec![EventType::FileDeleted],
        Kind::Access(_) => vec![],
        _ => vec![],
    }
}

/// Builds one event per (kind, path) pair.
///
/// Deleted files have no metadata, so `size` is omitted. Executable bits are not
/// inspected here: the platform agent decides whether a file should also be
/// reported as an execution event.
pub fn events_for_paths(
    kind: &Kind,
    paths: &[std::path::PathBuf],
    context: Option<&str>,
    priority: Priority,
) -> Vec<SecurityEvent> {
    let event_types = event_types_for_kind(kind);
    if event_types.is_empty() {
        return Vec::new();
    }

    let mut events = Vec::new();
    for path in paths {
        if !path.is_absolute() {
            continue;
        }
        let metadata = std::fs::metadata(path).ok();
        for event_type in &event_types {
            let mut event = SecurityEvent::new(EventSource::Endpoint, *event_type)
                .with_feature("path", path.display().to_string())
                .with_priority(priority);
            if let Some(metadata) = &metadata {
                event = event.with_feature("size", metadata.len() as i64);
            }
            if let Some(extension) = extension_of(path) {
                event = event.with_feature("extension", extension);
            }
            if let Some(context) = context {
                event = event.with_context_id(context);
            }
            events.push(event);
        }
    }
    events
}

fn extension_of(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty() && value.len() <= 32)
        .map(|value| value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{AccessKind, DataChange, ModifyKind};
    use std::path::PathBuf;

    #[test]
    fn maps_create_modify_and_remove() {
        assert_eq!(
            event_types_for_kind(&Kind::Create(CreateKind::File)),
            vec![EventType::FileCreated]
        );
        assert_eq!(
            event_types_for_kind(&Kind::Modify(ModifyKind::Data(DataChange::Content))),
            vec![EventType::FileModified]
        );
        assert_eq!(
            event_types_for_kind(&Kind::Remove(RemoveKind::File)),
            vec![EventType::FileDeleted]
        );
    }

    #[test]
    fn ignores_access_events() {
        assert!(event_types_for_kind(&Kind::Access(AccessKind::Close(
            notify::event::AccessMode::Read
        )))
        .is_empty());
    }

    #[test]
    fn builds_an_event_with_size_and_extension() {
        let dir = std::env::temp_dir().join(format!(
            "seruritai-adapter-file-{}",
            uuid_like()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notes.TXT");
        std::fs::write(&path, b"hello").unwrap();

        let events = events_for_paths(
            &Kind::Create(CreateKind::File),
            &[path.clone()],
            Some("watch:test"),
            Priority::Normal,
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EventType::FileCreated);
        assert_eq!(events[0].feature_i64("size"), Some(5));
        assert_eq!(events[0].feature_str("extension"), Some("txt"));
        assert_eq!(events[0].context_id.as_deref(), Some("watch:test"));
        securitai_core::validate_event(&events[0]).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn deletion_events_have_no_size() {
        let path = PathBuf::from("/tmp/definitely-not-here.txt");
        let events = events_for_paths(
            &Kind::Remove(RemoveKind::File),
            &[path],
            None,
            Priority::Normal,
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EventType::FileDeleted);
        assert!(events[0].feature("size").is_none());
    }

    #[test]
    fn relative_paths_are_skipped() {
        let events = events_for_paths(
            &Kind::Create(CreateKind::File),
            &[PathBuf::from("relative.txt")],
            None,
            Priority::Normal,
        );
        assert!(events.is_empty());
    }

    fn uuid_like() -> String {
        format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }
}
