//! What documents look like: by name, and by their first bytes.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Bytes read from the start of each file.
const HEAD: usize = 4096;
/// Files shorter than this say too little to judge.
const MIN_HEAD: usize = 32;
/// Most entries of one folder looked at for renamed copies.
const MAX_FOLDER_ENTRIES: usize = 50_000;

/// File types worth attacking whose contents can be told from scrambled data.
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "7z", "accdb", "avi", "bmp", "cr2", "csv", "doc", "docm", "docx", "dwg", "epub", "flac", "gif",
    "gz", "heic", "jpeg", "jpg", "kdbx", "md", "mdb", "mkv", "mov", "mp3", "mp4", "nef", "odp",
    "ods", "odt", "ogg", "pdf", "png", "pptm", "pptx", "ppt", "psd", "pst", "rar", "rtf", "sqlite",
    "tif", "tiff", "txt", "wav", "webp", "xls", "xlsm", "xlsx", "zip",
];

/// Suffixes looked past to find the document type, as in
/// `report.docx.id-1A2B.[mail@example.com].locked`.
const MAX_SUFFIXES: usize = 6;

/// The document a (lower-case) path is about: the path itself if it has a document
/// extension, or the path without the suffixes added after one, so
/// `c:\a\report.docx.locked` is about `c:\a\report.docx`. `None` for other files.
pub fn document_of(path: &str) -> Option<&str> {
    let name_start = path.rfind(['\\', '/']).map_or(0, |i| i + 1);
    // Office's hidden owner files (`~$report.docx`) are not documents.
    if path[name_start..].starts_with("~$") {
        return None;
    }
    let mut rest = path;
    for _ in 0..=MAX_SUFFIXES {
        let dot = rest.rfind('.').filter(|&d| d > name_start)?;
        if DOCUMENT_EXTENSIONS.contains(&&rest[dot + 1..]) {
            return Some(rest);
        }
        rest = &rest[..dot];
    }
    None
}

/// Known beginnings: offset and bytes.
const SIGNATURES: &[(usize, &[u8])] = &[
    (0, b"PK\x03\x04"),
    (0, b"PK\x05\x06"),
    (0, b"PK\x07\x08"),
    (0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), // old Office, password-protected new Office
    (0, b"\x89PNG"),
    (0, b"\xFF\xD8\xFF"),
    (0, b"GIF8"),
    (0, b"BM"),
    (0, b"II*\0"),
    (0, b"MM\0*"),
    (0, b"RIFF"),
    (0, b"8BPS"),
    (0, b"ID3"),
    (0, b"fLaC"),
    (0, b"OggS"),
    (0, b"\x1A\x45\xDF\xA3"),
    (4, b"ftyp"),
    (4, b"moov"),
    (4, b"mdat"),
    (4, b"free"),
    (4, b"wide"),
    (4, b"skip"),
    (0, b"7z\xBC\xAF\x27\x1C"),
    (0, b"Rar!"),
    (0, b"\x1F\x8B"),
    (0, b"BZh"),
    (0, b"\xFD7zXZ"),
    (0, b"\x28\xB5\x2F\xFD"),
    (0, b"SQLite format 3\0"),
    (4, b"Standard Jet DB"),
    (4, b"Standard ACE DB"),
    (0, b"!BDN"),
    (0, b"AC10"),
    (0, b"\x03\xD9\xA2\x9A"),
    (0, b"MZ"),
];

/// Whether the start of a file looks like a known file type or readable text.
/// `None` if there is too little of it to say.
pub fn looks_ordinary(head: &[u8]) -> Option<bool> {
    if head.len() < MIN_HEAD {
        return None;
    }
    let known = SIGNATURES
        .iter()
        .any(|(at, sig)| head.get(*at..).is_some_and(|h| h.starts_with(sig)))
        // PDF readers accept some junk before the header.
        || head
            .get(..1024.min(head.len()))
            .is_some_and(|h| h.windows(5).any(|w| w == b"%PDF-"))
        // MP3 without a tag: an MPEG audio layer III frame.
        || (head[0] == 0xFF && head[1] & 0xE6 == 0xE2 && head[2] >> 4 != 0xF);
    Some(known || is_text(head))
}

/// File types that are often downloaded, and that programs reserve space for first: the
/// file is all zeros until its start has arrived.
const DOWNLOADED_EXTENSIONS: &[&str] = &[
    "7z", "avi", "epub", "flac", "gz", "mkv", "mov", "mp3", "mp4", "ogg", "pdf", "rar", "wav",
    "zip",
];

/// Whether this may be a download whose start hasn't arrived yet, rather than a file
/// that was wiped.
pub fn may_be_unfinished(path: &Path, head: &[u8]) -> bool {
    let path = path.to_string_lossy().to_lowercase();
    head.iter().all(|&b| b == 0)
        && document_of(&path)
            .and_then(|d| d.rsplit('.').next())
            .is_some_and(|e| DOWNLOADED_EXTENSIONS.contains(&e))
}

/// Readable text has almost no control characters; about one byte in nine of
/// encrypted data is one.
pub fn is_text(head: &[u8]) -> bool {
    if head.starts_with(b"\xFF\xFE") || head.starts_with(b"\xFE\xFF") {
        return true;
    }
    let mut control = 0;
    let mut nul = [0usize; 2];
    for (i, &b) in head.iter().enumerate() {
        match b {
            0 => nul[i % 2] += 1,
            b'\t' | b'\n' | b'\r' | 0x0C | 0x1A | 0x1B => {}
            0x01..=0x1F | 0x7F => control += 1,
            _ => {}
        }
    }
    // UTF-16 without a mark at the start: most of every other byte is zero.
    let half = head.len() / 2;
    let (fewer, more) = (nul[0].min(nul[1]), nul[0].max(nul[1]));
    let nuls = if more * 10 >= half * 6 && fewer * 50 <= half {
        0
    } else {
        nul[0] + nul[1]
    };
    (control + nuls) * 50 <= head.len()
}

/// Files in `folder` whose name is a document's name plus something, by that
/// document's path.
pub fn renamed_copies(folder: &Path) -> BTreeMap<String, Vec<PathBuf>> {
    let mut found: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for entry in std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .take(MAX_FOLDER_ENTRIES)
    {
        let path = entry.path();
        let lower = path.to_string_lossy().to_lowercase();
        if let Some(document) = document_of(&lower).filter(|d| *d != lower) {
            found.entry(document.to_string()).or_default().push(path);
        }
    }
    found
}

/// The first bytes of a file, without downloading it from the cloud (OneDrive).
pub fn read_head(path: &Path) -> Option<Vec<u8>> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_NO_RECALL: u32 = 0x0010_0000;
        options.custom_flags(FILE_FLAG_OPEN_NO_RECALL);
    }
    if !path.metadata().ok()?.is_file() {
        return None;
    }
    let mut head = Vec::with_capacity(HEAD);
    options
        .open(path)
        .ok()?
        .take(HEAD as u64)
        .read_to_end(&mut head)
        .ok()?;
    Some(head)
}
