//! Recomputing EMBER's compact 97-dimension vector from a PE file.
//!
//! Model A was trained by `securitai/nexus/data.py::ember_features` on EMBER's
//! feature records. At inference time the gateway only has the bytes, so this
//! module reproduces the same 97 columns from a real PE parse.
//!
//! **Documented deviations.** EMBER's extractor supplies `byteentropy`,
//! `strings`, `exports` and `imports` from its own instrumentation. Here:
//!
//! * `histogram` is exact (byte counts, 32 bins of 8),
//! * `byteentropy` is recomputed as 32 bins of per-window Shannon entropy,
//! * header/section/import/export fields come from the PE headers and tables,
//! * the string group is derived from printable ASCII runs.
//!
//! These are therefore *approximations of the training feature space*, and the
//! analyzer records that in its evidence. A file that does not parse as a PE
//! returns `None`, which is the signal not to run model A at all.

const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_STRINGS: usize = 200_000;

/// Returns the 97-dimension vector for a PE file, or `None` when the bytes are
/// not a parseable PE (wrong magic, truncated headers, implausible sizes).
pub fn ember_features(bytes: &[u8]) -> Option<Vec<f32>> {
    if bytes.len() < 0x40 || bytes.len() > MAX_FILE_BYTES {
        return None;
    }
    if &bytes[..2] != b"MZ" {
        return None;
    }
    let pe = goblin::pe::PE::parse(bytes).ok()?;
    let mut out = Vec::with_capacity(97);

    // 1) byte histogram: 32 bins, normalised to sum 1.
    let mut histogram = [0f64; 256];
    for byte in bytes {
        histogram[*byte as usize] += 1.0;
    }
    let total = bytes.len().max(1) as f64;
    for bin in histogram.chunks(8) {
        out.push((bin.iter().sum::<f64>() / total) as f32);
    }

    // 2) byte-entropy histogram: 32 bins of per-window entropy / 8 / 255.
    let mut entropy_bins = [0f64; 32];
    let mut windows = 0usize;
    for window in bytes.chunks(2048) {
        let entropy = shannon_entropy(window);
        let index = ((entropy / 8.0) * 31.0).round().clamp(0.0, 31.0) as usize;
        entropy_bins[index] += 1.0;
        windows += 1;
    }
    let window_total = windows.max(1) as f64;
    for bin in entropy_bins {
        out.push((bin / window_total) as f32);
    }

    // 3) general (10)
    let optional = pe.header.optional_header;
    let image_size = optional
        .map(|header| header.windows_fields.size_of_image as f64)
        .unwrap_or(0.0);
    let vsize = pe
        .sections
        .iter()
        .map(|section| section.virtual_size as f64)
        .sum::<f64>();
    let characteristics = pe.header.coff_header.characteristics;
    out.push((bytes.len() as f64).ln_1p() as f32);
    out.push(vsize.max(image_size).ln_1p() as f32);
    out.push(bool_f32(pe.debug_data.is_some()));
    out.push(pe.exports.iter().count() as f32);
    out.push(pe.imports.iter().count() as f32);
    // PE data-directory order: 0 export, 1 import, 2 resource, 4 certificate,
    // 5 base relocation, 6 debug, 9 TLS.
    let directory = |index: usize| {
        pe.header
            .optional_header
            .map(|header| header.data_directories.data_directories[index].is_some())
            .unwrap_or(false)
    };
    out.push(bool_f32(directory(5)));
    out.push(bool_f32(directory(2)));
    out.push(bool_f32(directory(4)));
    out.push(bool_f32(directory(9)));
    out.push(0.0); // symbols: stripped PEs carry none, which is also what we can see

    // 4) header (8)
    out.push((pe.header.coff_header.time_date_stamp as f64 / 1e9) as f32);
    out.push(pe.header.coff_header.machine as f32);
    out.push(characteristic_count(characteristics) as f32);
    out.push(optional.map(|h| h.windows_fields.subsystem).unwrap_or(0) as f32);
    out.push(
        optional
            .map(|h| h.windows_fields.dll_characteristics)
            .unwrap_or(0) as f32,
    );
    out.push(optional.map(|h| h.standard_fields.magic).unwrap_or(0) as f32);
    out.push(
        optional
            .map(|h| h.standard_fields.major_linker_version)
            .unwrap_or(0) as f32,
    );
    out.push(
        optional
            .map(|h| h.standard_fields.minor_linker_version)
            .unwrap_or(0) as f32,
    );

    // 5) sections (4)
    let entropies: Vec<f64> = pe
        .sections
        .iter()
        .map(|section| {
            let start = section.pointer_to_raw_data as usize;
            let end = start.saturating_add(section.size_of_raw_data as usize);
            if start < end && end <= bytes.len() {
                shannon_entropy(&bytes[start..end])
            } else {
                0.0
            }
        })
        .collect();
    let sizes: Vec<f64> = pe
        .sections
        .iter()
        .map(|section| section.size_of_raw_data as f64)
        .collect();
    out.push(pe.sections.len() as f32);
    out.push(mean(&entropies) as f32);
    out.push(entropies.iter().cloned().fold(0.0, f64::max) as f32);
    out.push(mean(&sizes).ln_1p() as f32);

    // 6) imports (3)
    let functions: usize = pe.imports.len();
    out.push(pe.imports.iter().count() as f32);
    out.push(functions as f32);
    out.push(pe.exports.iter().count() as f32);

    // 7) strings (8)
    let strings = StringStats::from_bytes(bytes);
    out.push((strings.count as f64).ln_1p() as f32);
    out.push(strings.average_length as f32);
    out.push(strings.printable_ratio as f32);
    out.push(strings.entropy as f32);
    out.push(strings.paths as f32);
    out.push(strings.urls as f32);
    out.push(strings.registry as f32);
    out.push(strings.mz_mentions as f32);

    debug_assert_eq!(out.len(), 97);
    Some(out)
}

/// The vector width model A expects.
pub const FEATURE_WIDTH: usize = 97;

fn bool_f32(value: bool) -> f32 {
    if value {
        1.0
    } else {
        0.0
    }
}

fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / values.len() as f64
    }
}

fn characteristic_count(characteristics: u16) -> usize {
    characteristics.count_ones() as usize
}

/// Shannon entropy in bits per byte (0..=8).
fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0f64; 256];
    for byte in bytes {
        counts[*byte as usize] += 1.0;
    }
    let total = bytes.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0.0)
        .map(|count| {
            let probability = count / total;
            -probability * probability.log2()
        })
        .sum()
}

struct StringStats {
    count: usize,
    average_length: f64,
    printable_ratio: f64,
    entropy: f64,
    paths: usize,
    urls: usize,
    registry: usize,
    mz_mentions: usize,
}

impl StringStats {
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut count = 0usize;
        let mut total_length = 0usize;
        let mut paths = 0usize;
        let mut urls = 0usize;
        let mut registry = 0usize;
        let mut mz_mentions = 0usize;
        let mut run: Vec<u8> = Vec::new();
        let mut printable = 0usize;

        for byte in bytes.iter().copied().chain(std::iter::once(0)) {
            let is_printable =
                (0x20..=0x7e).contains(&byte) || matches!(byte, b'\t' | b'\r' | b'\n');
            if is_printable {
                printable += 1;
            }
            if is_printable && run.len() < 4096 {
                run.push(byte);
                continue;
            }
            if run.len() >= 4 {
                count += 1;
                total_length += run.len();
                let text = String::from_utf8_lossy(&run);
                let lower = text.to_ascii_lowercase();
                if lower.contains("c:\\") || lower.contains("\\\\") || lower.contains("/usr/") {
                    paths += 1;
                }
                if lower.contains("http://") || lower.contains("https://") {
                    urls += 1;
                }
                if lower.contains("hkey_") || lower.contains("software\\") {
                    registry += 1;
                }
                if text.contains("MZ") || text.contains("This program cannot be run") {
                    mz_mentions += 1;
                }
            }
            run.clear();
            if count >= MAX_STRINGS {
                break;
            }
        }

        Self {
            count,
            average_length: if count == 0 {
                0.0
            } else {
                total_length as f64 / count as f64
            },
            printable_ratio: printable as f64 / bytes.len().max(1) as f64,
            entropy: shannon_entropy(bytes),
            paths,
            urls,
            registry,
            mz_mentions,
        }
    }
}

/// True when the bytes start like a PE image. Used by the adapter to decide
/// whether model A is applicable at all, before paying for a full parse.
pub fn looks_like_pe(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let offset = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    offset + 4 <= bytes.len() && &bytes[offset..offset + 4] == b"PE\0\0"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_pe_bytes_are_rejected() {
        assert!(ember_features(b"hello world, not a PE").is_none());
        assert!(!looks_like_pe(b"GET / HTTP/1.1"));
        // Two magic bytes are not an image; the PE header must be reachable.
        assert!(!looks_like_pe(&[b'M', b'Z', 0, 0, 0, 0, 0, 0]));
        assert!(looks_like_pe(&synthetic_pe()));
    }

    #[test]
    fn entropy_is_bounded() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert!(shannon_entropy(&[0u8; 1024]) < 1e-9);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-6);
    }

    #[test]
    fn the_feature_vector_has_the_width_model_a_was_trained_with() {
        // A minimal, structurally valid PE32+ header with one section. The
        // point of the test is the width and finiteness, not a verdict.
        let bytes = synthetic_pe();
        let features = ember_features(&bytes).unwrap_or_else(|| {
            panic!(
                "synthetic PE failed to parse: {:?}",
                goblin::pe::PE::parse(&bytes).err()
            )
        });
        assert_eq!(features.len(), FEATURE_WIDTH);
        assert!(features.iter().all(|value| value.is_finite()));
    }

    fn synthetic_pe() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        // goblin requires the PE pointer to sit after the DOS header.
        let pe_offset = 0x80usize;
        bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
        bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        // COFF header
        let coff = pe_offset + 4;
        bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // amd64
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
        bytes[coff + 4..coff + 8].copy_from_slice(&0u32.to_le_bytes()); // timestamp
        bytes[coff + 16..coff + 18].copy_from_slice(&0x00f0u16.to_le_bytes()); // size of optional header
        bytes[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // characteristics
                                                                               // Optional header (PE32+)
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
        // Section header
        let section = optional + 0x00f0;
        bytes[section..section + 8].copy_from_slice(b".text\0\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        for byte in bytes[0x200..0x400].iter_mut() {
            *byte = 0x90;
        }
        bytes
    }
}
