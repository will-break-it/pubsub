//! Key files: a secret seed or a public key as one line of Bech32 text.
//!
//! | File | Content | Created with mode |
//! | --- | --- | --- |
//! | secret | `pubsub_sk1…`, the 32-byte Ed25519 seed | `0600` |
//! | public | `pubsub1…`, the 32-byte public key | `0644` |
//!
//! Each file is the text followed by a line feed. The two prefixes differ,
//! so a secret cannot be read where a public key is expected, nor the
//! reverse, and the Bech32 checksum catches a damaged file.
//!
//! A publisher key of another scheme than Ed25519 (Appendix F, F.4) is
//! written with a scheme field:
//!
//! | File | Content | Created with mode |
//! | --- | --- | --- |
//! | secret | `slh-dsa-sha2-128s <128 hex digits>`, the FIPS 205 private key | `0600` |
//! | public | the 72 hexadecimal digits of the key's CIP-0206 object | `0644` |
//!
//! A secret file without the field is Ed25519, so every existing file
//! reads as it did; an Ed25519 secret is never written with the field,
//! and a file that names `ed25519` in it is refused, so that each key has
//! one form. The secret of such a key has no checksum. Reading it
//! recomputes its public half from its seeds, which catches damage to
//! three of its four parts; damage to the fourth, the seed of the
//! signature's randomiser, leaves signatures that still verify. The node's
//! own key is always Ed25519 ([`read_secret`]); a publisher key may be of
//! any scheme the build signs under ([`read_publisher_secret`]).
//!
//! Rules for the secret file:
//!
//! - It is created by a single call that fails if anything exists at the
//!   path (a dangling symbolic link included) and that sets the mode at
//!   creation. There is no moment at which the file exists with a wider
//!   mode, and an existing file is never replaced.
//! - Before the seed is written, the open file's mode is read back; if the
//!   file system did not honour the mode, the file is removed and nothing
//!   secret is written.
//! - It is refused on reading if its mode grants anything to group or
//!   other. The mode is read from the open file, not from the path.
//! - Every buffer that holds the seed or its text is overwritten when it is
//!   dropped.
//!
//! Rules for both files:
//!
//! - Only a regular file is read. A directory, a socket, a device or a
//!   named pipe at the path is refused, and it is refused before it is
//!   opened, because opening a named pipe waits for a writer.
//! - A file longer than a key file can be is refused. A reader takes at
//!   most one byte more than that limit from the file, whatever its size,
//!   into a fixed buffer.
//! - No error carries any part of a file's content. The one exception is a
//!   constant: the error for a file that holds a key of the other kind
//!   names that kind's prefix, `pubsub` or `pubsub_sk`.
//!
//! The mode rules apply on Unix. Elsewhere files are created with the
//! platform's default permissions and the mode check is not made. Who owns
//! a secret file is not checked on any platform: a process that may open
//! other users' files reads a secret file of mode `0600` whoever owns it.
//!
//! These functions perform file I/O. They belong to the shell and are never
//! called from the node's core.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use std::sync::Arc;

use zeroize::Zeroizing;

use super::ed25519::{parse_public_key_bytes, Ed25519Signer};
use super::scheme::{key_text, parse_key_text, KeyTextError, SignatureScheme};
#[cfg(feature = "pq-signatures")]
use super::slh_dsa::{self, SlhDsaSigner};
use super::{PublicKey, Signer};
use crate::cip::bech32::{self, Bech32Error, MAX_TEXT_LEN, NODE_HRP};

/// The human-readable prefix of a secret seed.
pub const SECRET_HRP: &str = "pubsub_sk";

/// The mode a secret key file is created with.
const SECRET_MODE: u32 = 0o600;

/// The mode a public key file is created with.
const PUBLIC_MODE: u32 = 0o644;

/// The length of the FIPS 205 private key of an SLH-DSA-SHA2-128s key.
const SLH_DSA_SECRET_LEN: usize = 64;

/// The longest text a key file holds: a secret with a scheme field, the
/// longest of the forms.
const MAX_LINE_LEN: usize = {
    let tagged = "slh-dsa-sha2-128s ".len() + 2 * SLH_DSA_SECRET_LEN;
    if tagged > MAX_TEXT_LEN {
        tagged
    } else {
        MAX_TEXT_LEN
    }
};

/// The longest a key file can be: the longest text and a line end of two
/// bytes. A longer file is refused.
const MAX_FILE_LEN: usize = MAX_LINE_LEN + 2;

/// Why a key file could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    /// The file could not be created, opened, written or read, or what is
    /// at the path is not a regular file.
    #[error("cannot access key file {}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// Something exists where a key file was to be created.
    #[error("key file {} already exists; refusing to overwrite it", path.display())]
    Exists {
        /// The file.
        path: PathBuf,
    },
    /// A secret key file's mode grants access to group or other.
    #[error(
        "key file {} is readable by group or other (mode {mode:o}); restrict it to 0600",
        path.display()
    )]
    Permissions {
        /// The file.
        path: PathBuf,
        /// The file's permission bits.
        mode: u32,
    },
    /// The content is not the text of a key of the expected kind.
    #[error("key file {} is not a valid key: {source}", path.display())]
    Encoding {
        /// The file.
        path: PathBuf,
        /// What is wrong with the content.
        #[source]
        source: Bech32Error,
    },
    /// The content has a scheme field, and the key it gives is not one
    /// that can be read here.
    #[error("key file {} is not a valid key: {source}", path.display())]
    Tagged {
        /// The file.
        path: PathBuf,
        /// What is wrong with the content.
        #[source]
        source: TaggedKeyError,
    },
    /// The content of a public key file is not the text form of a key.
    #[error("key file {} is not a valid key: {source}", path.display())]
    Text {
        /// The file.
        path: PathBuf,
        /// What is wrong with the content.
        #[source]
        source: KeyTextError,
    },
}

/// Why a secret written with a scheme field was refused. No error repeats
/// any part of the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TaggedKeyError {
    /// The field names Ed25519, whose secret is written without one.
    #[error("an Ed25519 secret is written without a scheme field")]
    NeedlessField,
    /// The key is of another scheme than Ed25519, where the node's own key
    /// is asked for.
    #[error("the file holds a {0} key; the node's own key is an Ed25519 key")]
    NotEd25519(SignatureScheme),
    /// This build of the node does not sign under the scheme.
    #[error(
        "this build cannot sign with a {0} key: it was built without the feature pq-signatures"
    )]
    NotBuilt(SignatureScheme),
    /// The secret is not the hexadecimal digits of a secret of its scheme.
    #[error("the {0} secret is not {len} hexadecimal digits", len = 2 * SLH_DSA_SECRET_LEN)]
    Secret(SignatureScheme),
    /// The secret's public half is not the one its seeds give.
    #[error("the {0} secret is damaged: its public key does not match its seeds")]
    Damaged(SignatureScheme),
}

/// What is wrong with a file's text, before it is said of which file.
enum Content {
    Bech32(Bech32Error),
    Tagged(TaggedKeyError),
    Text(KeyTextError),
}

impl From<Bech32Error> for Content {
    fn from(error: Bech32Error) -> Self {
        Self::Bech32(error)
    }
}

impl From<TaggedKeyError> for Content {
    fn from(error: TaggedKeyError) -> Self {
        Self::Tagged(error)
    }
}

impl From<KeyTextError> for Content {
    fn from(error: KeyTextError) -> Self {
        Self::Text(error)
    }
}

/// Writes the signer's seed to a new file at `path`, as `pubsub_sk1…` and a
/// line feed, with mode `0600`.
///
/// Fails with [`KeyFileError::Exists`] if anything exists at `path`.
pub fn write_new_secret(path: &Path, signer: &Ed25519Signer) -> Result<(), KeyFileError> {
    let seed = signer.seed();
    let text = Zeroizing::new(bech32::encode(SECRET_HRP, &seed));
    // The line is built in a buffer of its final size, so that appending the
    // line feed cannot move the text and leave a copy behind.
    let mut line = Zeroizing::new(String::with_capacity(text.len().saturating_add(1)));
    line.push_str(&text);
    line.push('\n');
    write_new(path, SECRET_MODE, Privacy::Secret, |file| {
        file.write_all(line.as_bytes())
    })
}

/// Reads a secret key file.
///
/// Only a regular file is read. On Unix the file is refused if its mode
/// grants anything to group or other. One trailing `\n` or `\r\n` is
/// accepted; the rest must be the Bech32 text of 32 bytes under
/// `pubsub_sk`.
///
/// This is the reader of the node's own key, which is Ed25519: a file with
/// a scheme field is refused, saying which scheme it names if it is one
/// the node knows.
pub fn read_secret(path: &Path) -> Result<Ed25519Signer, KeyFileError> {
    read_line(path, Privacy::Secret, |line| match scheme_field(line) {
        Some((SignatureScheme::Ed25519, _)) => Err(TaggedKeyError::NeedlessField.into()),
        Some((scheme, _)) => Err(TaggedKeyError::NotEd25519(scheme).into()),
        None => Ok(ed25519_secret(line)?),
    })
}

/// The scheme a line's field names and the rest of the line, if the line
/// begins with the name of a scheme and a space. A line that does not is
/// read as the text of an Ed25519 seed, which has no space in it.
fn scheme_field(line: &str) -> Option<(SignatureScheme, &str)> {
    let (field, rest) = line.split_once(' ')?;
    Some((SignatureScheme::from_name(field)?, rest))
}

/// The Ed25519 signer of the text of a secret seed, `pubsub_sk1…`.
fn ed25519_secret(line: &str) -> Result<Ed25519Signer, Bech32Error> {
    let seed = Zeroizing::new(bech32::decode(SECRET_HRP, line)?);
    Ok(Ed25519Signer::from_seed(&seed))
}

/// Reads the secret key file of a publisher key: Ed25519 without a scheme
/// field, as [`read_secret`] reads it, or another scheme's with one.
///
/// Reading an SLH-DSA secret costs a key generation (tens of
/// milliseconds), which checks it.
pub fn read_publisher_secret(path: &Path) -> Result<Arc<dyn Signer>, KeyFileError> {
    read_line(path, Privacy::Secret, |line| match scheme_field(line) {
        None => Ok(Arc::new(ed25519_secret(line)?) as Arc<dyn Signer>),
        Some((SignatureScheme::Ed25519, _)) => Err(TaggedKeyError::NeedlessField.into()),
        Some((scheme @ SignatureScheme::SlhDsaSha2_128s, secret)) => {
            Ok(tagged_secret(scheme, secret)?)
        }
    })
}

/// The signer of the secret of a key of `scheme`, from its hexadecimal
/// digits.
#[cfg(feature = "pq-signatures")]
fn tagged_secret(scheme: SignatureScheme, digits: &str) -> Result<Arc<dyn Signer>, TaggedKeyError> {
    let mut secret = Zeroizing::new([0_u8; SLH_DSA_SECRET_LEN]);
    hex::decode_to_slice(digits, &mut secret[..]).map_err(|_| TaggedKeyError::Secret(scheme))?;
    let signer = SlhDsaSigner::from_secret(&secret[..]).map_err(|error| match error {
        slh_dsa::SlhDsaKeyError::WrongLength { .. } => TaggedKeyError::Secret(scheme),
        slh_dsa::SlhDsaKeyError::Inconsistent | slh_dsa::SlhDsaKeyError::Random => {
            TaggedKeyError::Damaged(scheme)
        }
    })?;
    Ok(Arc::new(signer))
}

/// A build without the feature reads the field and signs under no other
/// scheme than Ed25519.
#[cfg(not(feature = "pq-signatures"))]
fn tagged_secret(scheme: SignatureScheme, _: &str) -> Result<Arc<dyn Signer>, TaggedKeyError> {
    Err(TaggedKeyError::NotBuilt(scheme))
}

/// Writes the secret of an SLH-DSA key to a new file at `path`, as
/// `slh-dsa-sha2-128s <128 hex digits>` and a line feed, with mode `0600`.
///
/// Fails with [`KeyFileError::Exists`] if anything exists at `path`.
#[cfg(feature = "pq-signatures")]
pub fn write_new_slh_dsa_secret(path: &Path, signer: &SlhDsaSigner) -> Result<(), KeyFileError> {
    let secret = signer.secret();
    let field = SignatureScheme::SlhDsaSha2_128s.name();
    let mut line = Zeroizing::new(String::with_capacity(MAX_LINE_LEN + 1));
    line.push_str(field);
    line.push(' ');
    for byte in secret.iter() {
        // Two digits at a time into the buffer of its final size: no
        // other copy of the secret's text is made.
        let digits = Zeroizing::new(hex::encode([*byte]));
        line.push_str(&digits);
    }
    line.push('\n');
    write_new(path, SECRET_MODE, Privacy::Secret, |file| {
        file.write_all(line.as_bytes())
    })
}

/// Writes `key` to a new file at `path`, as `pubsub1…` and a line feed, with
/// mode `0644`.
///
/// Fails with [`KeyFileError::Exists`] if anything exists at `path`, and
/// with [`KeyFileError::Encoding`], creating nothing, if `key` is not a
/// valid Ed25519 public key.
pub fn write_public(path: &Path, key: &PublicKey) -> Result<(), KeyFileError> {
    let key = parse_public_key_bytes(key.as_bytes()).map_err(|error| KeyFileError::Encoding {
        path: path.to_path_buf(),
        source: Bech32Error::Key(error),
    })?;
    let mut line = bech32::encode_public_key(&key);
    line.push('\n');
    write_new(path, PUBLIC_MODE, Privacy::Public, |file| {
        file.write_all(line.as_bytes())
    })
}

/// Reads a public key file. Only a regular file is read; one trailing `\n`
/// or `\r\n` is accepted, and the rest must be the Bech32 text of a valid
/// Ed25519 public key under `pubsub`.
pub fn read_public(path: &Path) -> Result<PublicKey, KeyFileError> {
    read_line(path, Privacy::Public, |line| {
        Ok(bech32::decode_public_key(line).map(|key| PublicKey::new(key.to_vec()))?)
    })
}

/// Writes `key`, of `scheme`, to a new file at `path` in its text form
/// ([`key_text`]) and a line feed, with mode `0644`: `pubsub1…` for an
/// Ed25519 key, as [`write_public`] writes it.
///
/// Fails with [`KeyFileError::Exists`] if anything exists at `path`, and,
/// creating nothing, with [`KeyFileError::Encoding`] if an Ed25519 `key`
/// is not a valid one and with [`KeyFileError::Text`] if `key` is not of
/// its scheme's length.
pub fn write_public_of(
    path: &Path,
    scheme: SignatureScheme,
    key: &PublicKey,
) -> Result<(), KeyFileError> {
    if scheme == SignatureScheme::Ed25519 {
        return write_public(path, key);
    }
    let mut line = key_text(scheme, key).ok_or_else(|| KeyFileError::Text {
        path: path.to_path_buf(),
        source: KeyTextError::Length,
    })?;
    line.push('\n');
    write_new(path, PUBLIC_MODE, Privacy::Public, |file| {
        file.write_all(line.as_bytes())
    })
}

/// Reads a public key file of any scheme: one line in the text form of a
/// key ([`parse_key_text`]), and its scheme.
pub fn read_public_of(path: &Path) -> Result<(SignatureScheme, PublicKey), KeyFileError> {
    read_line(path, Privacy::Public, |line| Ok(parse_key_text(line)?))
}

/// Whether a file holds a secret, which decides the mode rules.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Privacy {
    Secret,
    Public,
}

fn io_error(path: &Path, source: io::Error) -> KeyFileError {
    KeyFileError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// What is at the path is not a regular file.
fn not_a_regular_file(path: &Path) -> KeyFileError {
    io_error(
        path,
        io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"),
    )
}

/// The permission bits of a file that grant anything to group or other, if
/// it has any: `Some(mode)` is a file a secret must not be in.
#[cfg(unix)]
fn open_to_others(metadata: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o7777;
    (mode & 0o077 != 0).then_some(mode)
}

/// Without Unix permission bits there is nothing to check.
#[cfg(not(unix))]
fn open_to_others(_: &fs::Metadata) -> Option<u32> {
    None
}

/// The refusal of a file that is to hold a secret, or holds one, and whose
/// mode grants anything to group or other. `metadata` is that of the open
/// file, not of whatever the path names now.
fn refuse_open_to_others(metadata: &fs::Metadata, path: &Path) -> Result<(), KeyFileError> {
    match open_to_others(metadata) {
        Some(mode) => Err(KeyFileError::Permissions {
            path: path.to_path_buf(),
            mode,
        }),
        None => Ok(()),
    }
}

/// An error of a key file's text with nothing of the file in it but one of
/// the two prefixes. The prefix of a Bech32 string is everything before its
/// last `1`, so the prefix a damaged or crafted file is found to have can be
/// most of its content; it is named only when it says that the file holds a
/// key of the other kind.
fn without_content(error: Bech32Error) -> Bech32Error {
    match error {
        Bech32Error::WrongPrefix { found, .. } if found != NODE_HRP && found != SECRET_HRP => {
            Bech32Error::Invalid
        }
        other => other,
    }
}

/// Creates the file at `path` with `mode`, failing if anything is there, and
/// has `write` fill it. If that fails, the file this call created is removed
/// again.
fn write_new(
    path: &Path,
    mode: u32,
    privacy: Privacy,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), KeyFileError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = options.open(path).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            KeyFileError::Exists {
                path: path.to_path_buf(),
            }
        } else {
            io_error(path, source)
        }
    })?;

    let written = fill(&mut file, path, privacy, write);
    if written.is_err() {
        // The file is this call's own: `create_new` made it. Nothing useful
        // can be done if removing it fails as well.
        drop(file);
        let _ = fs::remove_file(path);
    }
    written
}

/// Has `write` fill the open, empty `file` and syncs it. For a secret the
/// file's mode is read back first, and `write` does not run if the mode
/// grants anything to group or other: nothing secret reaches such a file.
fn fill(
    file: &mut File,
    path: &Path,
    privacy: Privacy,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), KeyFileError> {
    if privacy == Privacy::Secret {
        let metadata = file.metadata().map_err(|source| io_error(path, source))?;
        refuse_open_to_others(&metadata, path)?;
    }
    write(file)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error(path, source))
}

/// Opens the regular file at `path`, applies the mode rule of a secret,
/// reads it, strips one line end and hands the line to `parse`. A file
/// longer than [`MAX_FILE_LEN`] bytes is refused; to tell, at most one byte
/// more than that is read. The bytes read are held in a fixed buffer that
/// is overwritten when it is dropped.
fn read_line<T>(
    path: &Path,
    privacy: Privacy,
    parse: impl FnOnce(&str) -> Result<T, Content>,
) -> Result<T, KeyFileError> {
    let invalid = || KeyFileError::Encoding {
        path: path.to_path_buf(),
        source: Bech32Error::Invalid,
    };

    // What the path names is looked at before it is opened: opening a named
    // pipe waits until something opens it for writing, which would stop the
    // caller for good. The open file is looked at again, because the path
    // can name something else by then. (If it names a pipe by then, the
    // open does wait; putting one there between the two calls takes write
    // access to the directory.)
    let named = fs::metadata(path).map_err(|source| io_error(path, source))?;
    if !named.is_file() {
        return Err(not_a_regular_file(path));
    }
    let mut file = File::open(path).map_err(|source| io_error(path, source))?;
    let opened = file.metadata().map_err(|source| io_error(path, source))?;
    if !opened.is_file() {
        return Err(not_a_regular_file(path));
    }
    if privacy == Privacy::Secret {
        refuse_open_to_others(&opened, path)?;
    }

    // One byte more than a key file can hold, so that a longer file is told
    // from one of exactly the limit without reading on.
    let mut buffer = Zeroizing::new([0_u8; MAX_FILE_LEN + 1]);
    let mut len = 0_usize;
    while let Some(free) = buffer.get_mut(len..).filter(|free| !free.is_empty()) {
        match file.read(free) {
            Ok(0) => break,
            Ok(read) => len = len.saturating_add(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(source) => return Err(io_error(path, source)),
        }
    }
    if len > MAX_FILE_LEN {
        return Err(invalid());
    }
    let content = buffer.get(..len).ok_or_else(invalid)?;
    let text = std::str::from_utf8(content).map_err(|_| invalid())?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    parse(line).map_err(|content| match content {
        Content::Bech32(source) | Content::Text(KeyTextError::Ed25519(source)) => {
            KeyFileError::Encoding {
                path: path.to_path_buf(),
                source: without_content(source),
            }
        }
        Content::Tagged(source) => KeyFileError::Tagged {
            path: path.to_path_buf(),
            source,
        },
        Content::Text(source) => KeyFileError::Text {
            path: path.to_path_buf(),
            source,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, ErrorKind, Write};
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;
    use tempfile::TempDir;

    use super::{fill, write_new, Privacy};
    use super::{
        read_public, read_secret, write_new_secret, write_public, KeyFileError, SECRET_HRP,
    };
    use crate::cip::bech32::{self, Bech32Error};
    use crate::crypto::ed25519::{Ed25519KeyError, Ed25519Signer, Ed25519Verifier};
    use crate::crypto::mock::MockCryptoScheme;
    use crate::crypto::{PublicKey, Signer, Verifier};

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text)
            .expect("test vector is hex")
            .try_into()
            .expect("test vector has its length")
    }

    /// RFC 8032 test 1.
    fn signer_1() -> Ed25519Signer {
        Ed25519Signer::from_seed(&array(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ))
    }
    /// RFC 8032 test 2.
    fn signer_2() -> Ed25519Signer {
        Ed25519Signer::from_seed(&array(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        ))
    }
    const SEED_1_TEXT: &str =
        "pubsub_sk1n4smr800l4dxpw5yft6f9mpvc3zyn3tf0vexjxts8wkqx89w0asqd4pt74";
    const KEY_1_TEXT: &str = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7";

    fn dir() -> TempDir {
        tempfile::tempdir().expect("a temporary directory")
    }

    /// A file holding `content`, private to its owner.
    fn private_file(dir: &TempDir, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, content).expect("write the test file");
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("set the mode");
        path
    }

    /// The permission bits of the file at `path`.
    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
    }

    /// The bits this process's file creation mask clears, found by creating
    /// a file with every permission bit asked for.
    #[cfg(unix)]
    fn creation_mask(dir: &TempDir) -> u32 {
        let probe = dir.path().join("mask-probe");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o777)
            .open(&probe)
            .expect("create the probe");
        0o777 & !mode_of(&probe)
    }

    fn encoding_error(result: Result<impl Sized, KeyFileError>) -> Bech32Error {
        match result {
            Err(KeyFileError::Encoding { source, .. }) => source,
            Err(other) => panic!("expected an encoding error, got {other:?}"),
            Ok(_) => panic!("expected an encoding error, got a key"),
        }
    }

    // ---- writing a secret ----

    #[test]
    fn a_new_secret_file_is_the_seed_text_and_a_line_feed() {
        let dir = dir();
        let path = dir.path().join("node.sk");
        write_new_secret(&path, &signer_1()).expect("written");
        assert_eq!(
            fs::read_to_string(&path).expect("readable"),
            format!("{SEED_1_TEXT}\n"),
        );
        assert_eq!(SECRET_HRP, "pubsub_sk");
    }

    #[cfg(unix)]
    #[test]
    fn a_new_secret_file_has_mode_0600() {
        let dir = dir();
        let path = dir.path().join("node.sk");
        write_new_secret(&path, &signer_1()).expect("written");
        assert_eq!(mode_of(&path), 0o600 & !creation_mask(&dir));
        assert_eq!(mode_of(&path) & 0o077, 0);
        assert_eq!(mode_of(&path), 0o600, "the creation mask clears owner bits");
    }

    /// A file system that does not give the mode asked for is stood in for
    /// by a file whose mode was widened after it was created. The mode is
    /// read back before anything is written: the writer of the content does
    /// not run and the file stays empty.
    #[cfg(unix)]
    #[test]
    fn nothing_is_written_to_a_secret_file_open_to_others() {
        let dir = dir();
        for mode in [0o644, 0o640, 0o604, 0o660, 0o666, 0o601] {
            let path = private_file(&dir, &format!("node-{mode:o}.sk"), b"");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set the mode");
            let mut file = fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("open the file");
            let mut ran = false;
            let result = fill(&mut file, &path, Privacy::Secret, |file| {
                ran = true;
                file.write_all(b"the seed\n")
            });
            let error = result.expect_err("refused");
            assert!(
                matches!(&error, KeyFileError::Permissions { path: named, mode: found }
                    if *named == path && *found == mode),
                "mode {mode:o}: {error:?}",
            );
            assert!(!ran, "mode {mode:o}: the content was written");
            assert_eq!(fs::read(&path).expect("readable"), b"");
        }
    }

    /// The same file private to its owner is written, and so is a public
    /// file of any mode: the rule is the secret's alone.
    #[cfg(unix)]
    #[test]
    fn a_private_secret_file_and_any_public_file_are_filled() {
        let dir = dir();
        for (name, mode, privacy) in [
            ("private.sk", 0o600, Privacy::Secret),
            ("open.pub", 0o666, Privacy::Public),
            ("usual.pub", 0o644, Privacy::Public),
        ] {
            let path = private_file(&dir, name, b"");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set the mode");
            let mut file = fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("open the file");
            fill(&mut file, &path, privacy, |file| file.write_all(b"text\n")).expect("written");
            assert_eq!(fs::read(&path).expect("readable"), b"text\n", "{name}");
        }
    }

    /// The file a refused secret was to go to is removed again. The refusal
    /// is brought about by asking for a mode wider than a secret may have,
    /// which works unless this process's creation mask keeps group and other
    /// out by itself.
    #[cfg(unix)]
    #[test]
    fn a_secret_is_not_left_in_a_file_open_to_others() {
        let dir = dir();
        let path = dir.path().join("node.sk");
        let granted = 0o666 & !creation_mask(&dir);
        let mut ran = false;
        let result = write_new(&path, 0o666, Privacy::Secret, |file| {
            ran = true;
            file.write_all(b"not a seed\n")
        });
        let group_and_other = granted & 0o077;
        if group_and_other == 0 {
            // This process's creation mask keeps group and other out already.
            result.expect("written");
            assert_eq!(mode_of(&path), granted);
            return;
        }
        let error = result.expect_err("refused");
        let KeyFileError::Permissions {
            path: reported,
            mode,
        } = &error
        else {
            panic!("expected a permissions error, got {error:?}");
        };
        assert_eq!(reported, &path);
        assert_eq!(*mode, granted);
        assert!(!ran, "the content was written");
        assert!(
            fs::symlink_metadata(&path).is_err(),
            "the file is removed again"
        );
    }

    /// Whatever the creation mask: a file whose content could not be
    /// written is removed again, and the error is the writer's.
    #[test]
    fn a_failed_write_leaves_no_file() {
        let dir = dir();
        for (name, mode, privacy) in [
            ("node.sk", 0o600, Privacy::Secret),
            ("node.pub", 0o644, Privacy::Public),
        ] {
            let path = dir.path().join(name);
            let result = write_new(&path, mode, privacy, |file| {
                file.write_all(b"half of a ke")?;
                Err(io::Error::new(ErrorKind::StorageFull, "no space"))
            });
            assert!(
                matches!(&result, Err(KeyFileError::Io { path: named, source })
                    if *named == path && source.kind() == ErrorKind::StorageFull),
                "{result:?}",
            );
            assert!(
                fs::symlink_metadata(&path).is_err(),
                "{name} is removed again"
            );
        }
    }

    /// A public file may be created open to others.
    #[cfg(unix)]
    #[test]
    fn a_public_file_may_be_open_to_others() {
        let dir = dir();
        let path = dir.path().join("node.pk");
        write_new(&path, 0o666, Privacy::Public, |file| {
            file.write_all(b"text\n")
        })
        .expect("written");
        assert_eq!(mode_of(&path), 0o666 & !creation_mask(&dir));
        assert_eq!(fs::read(&path).expect("readable"), b"text\n");
    }

    #[test]
    fn an_existing_file_is_never_overwritten() {
        let dir = dir();
        let path = dir.path().join("node.sk");
        write_new_secret(&path, &signer_1()).expect("written");
        for attempt in [
            write_new_secret(&path, &signer_2()),
            write_new_secret(&path, &signer_1()),
            write_public(&path, &signer_2().public_key()),
        ] {
            assert!(
                matches!(&attempt, Err(KeyFileError::Exists { path: named }) if *named == path),
                "{attempt:?}",
            );
        }
        assert_eq!(
            fs::read_to_string(&path).expect("readable"),
            format!("{SEED_1_TEXT}\n"),
        );

        // Whatever is there stays: a file that is not a key, an empty file,
        // a directory.
        let other = private_file(&dir, "notes.txt", b"not a key");
        let empty = private_file(&dir, "empty", b"");
        let directory = dir.path().join("directory");
        fs::create_dir(&directory).expect("create the directory");
        for path in [&other, &empty, &directory] {
            assert!(matches!(
                write_new_secret(path, &signer_1()),
                Err(KeyFileError::Exists { .. }),
            ));
            assert!(matches!(
                write_public(path, &signer_1().public_key()),
                Err(KeyFileError::Exists { .. }),
            ));
        }
        assert_eq!(fs::read(&other).expect("readable"), b"not a key");
        assert_eq!(fs::read(&empty).expect("readable"), b"");
        assert!(directory.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_not_written_through() {
        let dir = dir();
        let target = dir.path().join("target");
        let link = dir.path().join("node.sk");
        std::os::unix::fs::symlink(&target, &link).expect("create the link");
        assert!(matches!(
            write_new_secret(&link, &signer_1()),
            Err(KeyFileError::Exists { .. }),
        ));
        assert!(matches!(
            write_public(&link, &signer_1().public_key()),
            Err(KeyFileError::Exists { .. }),
        ));
        assert!(!target.exists(), "nothing was created behind the link");
    }

    #[test]
    fn a_missing_directory_is_an_io_error_and_creates_nothing() {
        let dir = dir();
        let path = dir.path().join("missing").join("node.sk");
        for attempt in [
            write_new_secret(&path, &signer_1()),
            write_public(&path, &signer_1().public_key()),
        ] {
            assert!(
                matches!(&attempt, Err(KeyFileError::Io { path: named, source })
                    if *named == path && source.kind() == ErrorKind::NotFound),
                "{attempt:?}",
            );
        }
        assert!(!dir.path().join("missing").exists());
    }

    // ---- reading a secret ----

    #[test]
    fn a_secret_round_trips() {
        let dir = dir();
        let path = dir.path().join("node.sk");
        let written = signer_1();
        write_new_secret(&path, &written).expect("written");
        let read = read_secret(&path).expect("read back");
        assert_eq!(read.public_key_bytes(), written.public_key_bytes());
        assert_eq!(*read.seed(), *written.seed());
        assert_eq!(read.sign(b"message"), written.sign(b"message"));
    }

    #[test]
    fn a_generated_key_round_trips_and_signs() {
        let dir = dir();
        let path = dir.path().join("node.sk");
        let written = Ed25519Signer::generate();
        write_new_secret(&path, &written).expect("written");
        let read = read_secret(&path).expect("read back");
        assert_eq!(read.public_key(), written.public_key());
        let signature = read.sign(b"message");
        assert!(Ed25519Verifier
            .verify(&written.public_key(), b"message", &signature)
            .is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_file_open_to_group_or_other_is_refused() {
        let dir = dir();
        let path = dir.path().join("node.sk");
        write_new_secret(&path, &signer_1()).expect("written");
        for mode in [
            0o644, 0o640, 0o604, 0o660, 0o606, 0o620, 0o602, 0o610, 0o601, 0o666, 0o777, 0o440,
            0o404,
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set the mode");
            let attempt = read_secret(&path);
            assert!(
                matches!(&attempt, Err(KeyFileError::Permissions { path: named, mode: found })
                    if *named == path && *found == mode),
                "mode {mode:o}: {:?}",
                attempt.as_ref().err(),
            );
        }
        // Owner bits alone are fine, whichever they are.
        for mode in [0o600, 0o400, 0o700] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set the mode");
            let read = read_secret(&path).expect("private to its owner");
            assert_eq!(read.public_key_bytes(), signer_1().public_key_bytes());
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_mode_is_checked_before_the_content() {
        // A file that is both open to others and not a key reports the mode.
        let dir = dir();
        let path = private_file(&dir, "node.sk", b"not a key");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("set the mode");
        assert!(matches!(
            read_secret(&path),
            Err(KeyFileError::Permissions { mode: 0o644, .. }),
        ));
    }

    #[test]
    fn a_missing_file_is_an_io_error() {
        let dir = dir();
        let path = dir.path().join("absent");
        let secret = read_secret(&path);
        assert!(
            matches!(&secret, Err(KeyFileError::Io { path: named, source })
                if *named == path && source.kind() == ErrorKind::NotFound),
            "{:?}",
            secret.as_ref().err(),
        );
        assert!(matches!(
            read_public(&path),
            Err(KeyFileError::Io { source, .. }) if source.kind() == ErrorKind::NotFound,
        ));
    }

    /// Whether `result` is the refusal of something that is not a regular
    /// file, naming `path`.
    fn is_not_a_regular_file(result: &Result<(), KeyFileError>, path: &Path) -> bool {
        matches!(result, Err(KeyFileError::Io { path: named, source })
            if named == path && source.kind() == ErrorKind::InvalidInput)
    }

    fn secret_read(path: &Path) -> Result<(), KeyFileError> {
        read_secret(path).map(|_| ())
    }

    fn public_read(path: &Path) -> Result<(), KeyFileError> {
        read_public(path).map(|_| ())
    }

    #[test]
    fn a_directory_is_not_a_key_file() {
        let dir = dir();
        for read in [secret_read, public_read] {
            let attempt = read(dir.path());
            assert!(is_not_a_regular_file(&attempt, dir.path()), "{attempt:?}");
        }
        // Whatever its mode: a directory private to its owner is not told to
        // restrict its permissions.
        #[cfg(unix)]
        {
            let private = dir.path().join("private");
            fs::create_dir(&private).expect("create the directory");
            fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("set the mode");
            let attempt = secret_read(&private);
            assert!(is_not_a_regular_file(&attempt, &private), "{attempt:?}");
        }
        assert_eq!(
            secret_read(dir.path())
                .expect_err("a directory")
                .to_string(),
            format!(
                "cannot access key file {}: not a regular file",
                dir.path().display()
            ),
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_is_not_a_key_file() {
        let dir = dir();
        let path = dir.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bind the socket");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("set the mode");
        for read in [secret_read, public_read] {
            let attempt = read(&path);
            assert!(is_not_a_regular_file(&attempt, &path), "{attempt:?}");
        }
    }

    /// Opening a named pipe for reading waits until something opens it for
    /// writing. A reader that opened whatever is at the path would wait
    /// there for ever; this one answers at once.
    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_refused_without_waiting_for_a_writer() {
        let dir = dir();
        let path = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&path)
            .status()
            .expect("mkfifo runs");
        assert!(made.success(), "mkfifo made the pipe");

        for read in [secret_read, public_read] {
            let (sender, receiver) = std::sync::mpsc::channel();
            let reader = {
                let path = path.clone();
                std::thread::spawn(move || {
                    let _ = sender.send(read(&path));
                })
            };
            let answer = receiver.recv_timeout(std::time::Duration::from_secs(5));
            if answer.is_err() {
                // The reader is waiting in `open`. A writer lets it go, so
                // that the test fails and does not hang.
                drop(fs::OpenOptions::new().write(true).open(&path));
            }
            reader.join().expect("the reader ends");
            let attempt = answer.expect("the reader answers without a writer");
            assert!(is_not_a_regular_file(&attempt, &path), "{attempt:?}");
        }
    }

    /// The path is followed, as before: a link to a key file is read.
    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_to_a_key_file_is_read() {
        let dir = dir();
        let secret = dir.path().join("node.sk");
        write_new_secret(&secret, &signer_1()).expect("written");
        let link = dir.path().join("link.sk");
        std::os::unix::fs::symlink(&secret, &link).expect("create the link");
        let read = read_secret(&link).expect("read through the link");
        assert_eq!(read.public_key_bytes(), signer_1().public_key_bytes());

        let dangling = dir.path().join("dangling.sk");
        std::os::unix::fs::symlink(dir.path().join("absent"), &dangling).expect("create the link");
        assert!(matches!(
            read_secret(&dangling),
            Err(KeyFileError::Io { source, .. }) if source.kind() == ErrorKind::NotFound,
        ));
    }

    #[test]
    fn one_line_end_is_accepted_and_nothing_else_around_the_text() {
        let dir = dir();
        let accepted = [
            SEED_1_TEXT.to_owned(),
            format!("{SEED_1_TEXT}\n"),
            format!("{SEED_1_TEXT}\r\n"),
            SEED_1_TEXT.to_uppercase(),
        ];
        for (i, content) in accepted.iter().enumerate() {
            let path = private_file(&dir, &format!("accepted-{i}"), content.as_bytes());
            let read = read_secret(&path).expect("a valid secret file");
            assert_eq!(read.public_key_bytes(), signer_1().public_key_bytes());
        }
        let refused = [
            String::new(),
            "\n".to_owned(),
            format!("{SEED_1_TEXT}\n\n"),
            format!("{SEED_1_TEXT}\r"),
            format!("{SEED_1_TEXT}\n\r"),
            format!("{SEED_1_TEXT} \n"),
            format!(" {SEED_1_TEXT}\n"),
            format!("\n{SEED_1_TEXT}\n"),
            format!("{SEED_1_TEXT}\n{SEED_1_TEXT}\n"),
            format!("{SEED_1_TEXT}\0"),
            format!("# comment\n{SEED_1_TEXT}\n"),
            SEED_1_TEXT[..SEED_1_TEXT.len() - 1].to_owned(),
        ];
        for (i, content) in refused.iter().enumerate() {
            let path = private_file(&dir, &format!("refused-{i}"), content.as_bytes());
            assert_eq!(
                encoding_error(read_secret(&path)),
                Bech32Error::Invalid,
                "{content:?}",
            );
        }
    }

    #[test]
    fn content_that_is_not_text_or_is_too_long_is_refused() {
        let dir = dir();
        let binary = private_file(&dir, "binary", &[0xff; 68]);
        assert_eq!(encoding_error(read_secret(&binary)), Bech32Error::Invalid);
        assert_eq!(encoding_error(read_public(&binary)), Bech32Error::Invalid);
        // The raw seed is not a key file.
        let raw = private_file(&dir, "raw", &*signer_1().seed());
        assert_eq!(encoding_error(read_secret(&raw)), Bech32Error::Invalid);
        // A megabyte: the reader stops at its limit and refuses.
        let long = private_file(&dir, "long", &vec![b'q'; 1 << 20]);
        assert_eq!(encoding_error(read_secret(&long)), Bech32Error::Invalid);
        assert_eq!(encoding_error(read_public(&long)), Bech32Error::Invalid);
        // A valid key followed by a megabyte of line feeds.
        let mut padded = format!("{SEED_1_TEXT}\n").into_bytes();
        padded.resize(1 << 20, b'\n');
        let padded = private_file(&dir, "padded", &padded);
        assert_eq!(encoding_error(read_secret(&padded)), Bech32Error::Invalid);
    }

    #[test]
    fn a_public_key_file_is_not_a_secret_nor_the_reverse() {
        let dir = dir();
        let public = private_file(&dir, "node.pub", format!("{KEY_1_TEXT}\n").as_bytes());
        assert_eq!(
            encoding_error(read_secret(&public)),
            Bech32Error::WrongPrefix {
                expected: "pubsub_sk",
                found: "pubsub".to_owned(),
            },
        );
        let secret = dir.path().join("node.sk");
        write_new_secret(&secret, &signer_1()).expect("written");
        assert_eq!(
            encoding_error(read_public(&secret)),
            Bech32Error::WrongPrefix {
                expected: "pubsub",
                found: "pubsub_sk".to_owned(),
            },
        );
    }

    #[test]
    fn a_seed_of_another_length_is_refused() {
        let dir = dir();
        let hrp = ::bech32::Hrp::parse(SECRET_HRP).expect("valid prefix");
        for len in [0, 31, 33] {
            let text = ::bech32::encode::<::bech32::Bech32>(hrp, &vec![7; len]).expect("short");
            let path = private_file(&dir, &format!("seed-{len}"), text.as_bytes());
            assert_eq!(
                encoding_error(read_secret(&path)),
                Bech32Error::WrongLength {
                    expected: 32,
                    found: len,
                },
            );
        }
    }

    #[test]
    fn a_prefix_is_named_only_if_it_is_one_of_the_two() {
        let dir = dir();
        // The text of key 1 under the prefix `pubsuc`: well-formed, and a
        // key file of neither kind.
        let other = private_file(
            &dir,
            "other",
            b"pubsuc16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq24pnmq\n",
        );
        assert_eq!(encoding_error(read_secret(&other)), Bech32Error::Invalid);
        assert_eq!(encoding_error(read_public(&other)), Bech32Error::Invalid);
        // The whole text of a seed can stand where a prefix does.
        let crafted = private_file(&dir, "crafted", seed_text_as_a_prefix().as_bytes());
        assert_eq!(encoding_error(read_secret(&crafted)), Bech32Error::Invalid);
        assert_eq!(encoding_error(read_public(&crafted)), Bech32Error::Invalid);
    }

    // ---- no key material in errors ----

    /// A well-formed Bech32 string whose prefix is the whole text of seed 1:
    /// that text, the separator, no data, and the checksum that fits. The
    /// prefix of a Bech32 string is everything before its last `1`.
    fn seed_text_as_a_prefix() -> String {
        let hrp = ::bech32::Hrp::parse(SEED_1_TEXT).expect("68 characters a prefix may hold");
        let text = ::bech32::encode::<::bech32::Bech32>(hrp, &[]).expect("short");
        assert_eq!(
            text,
            "pubsub_sk1n4smr800l4dxpw5yft6f9mpvc3zyn3tf0vexjxts8wkqx89w0asqd4pt741u7mwuy",
        );
        assert_eq!(
            bech32::decode(SECRET_HRP, &text),
            Err(Bech32Error::WrongPrefix {
                expected: SECRET_HRP,
                found: SEED_1_TEXT.to_owned(),
            }),
            "the text decoder names the prefix it found",
        );
        text
    }

    /// An error and its whole source chain, in both formats.
    fn shown(error: &KeyFileError) -> String {
        let mut parts = vec![format!("{error} {error:?} {error:#?}")];
        let mut source = std::error::Error::source(error);
        while let Some(inner) = source {
            parts.push(format!("{inner} {inner:?}"));
            source = inner.source();
        }
        parts.join(" ")
    }

    #[test]
    fn errors_show_no_key_material() {
        let dir = dir();
        let data = &SEED_1_TEXT[SECRET_HRP.len() + 1..];
        let seed_hex = hex::encode(*signer_1().seed());

        let mut damaged = SEED_1_TEXT.to_owned();
        damaged.replace_range(20..21, "q");
        assert_ne!(damaged, SEED_1_TEXT);
        let short = &SEED_1_TEXT[..60];
        let long = format!("{SEED_1_TEXT}{SEED_1_TEXT}");

        let mut errors = Vec::new();
        for (i, content) in [damaged.as_str(), short, long.as_str()].iter().enumerate() {
            let path = private_file(&dir, &format!("damaged-{i}"), content.as_bytes());
            errors.push(read_secret(&path).expect_err("not a valid secret"));
            errors.push(read_public(&path).expect_err("not a public key"));
        }
        let crafted = private_file(&dir, "crafted", seed_text_as_a_prefix().as_bytes());
        errors.push(read_secret(&crafted).expect_err("not a valid secret"));
        errors.push(read_public(&crafted).expect_err("not a public key"));
        let valid = private_file(&dir, "valid", format!("{SEED_1_TEXT}\n").as_bytes());
        errors.push(read_public(&valid).expect_err("a secret is not a public key"));
        errors.push(write_new_secret(&valid, &signer_1()).expect_err("exists"));
        #[cfg(unix)]
        {
            fs::set_permissions(&valid, fs::Permissions::from_mode(0o644)).expect("set the mode");
            errors.push(read_secret(&valid).expect_err("open to others"));
        }
        errors.push(
            write_new_secret(&dir.path().join("missing").join("node.sk"), &signer_1())
                .expect_err("no such directory"),
        );

        for error in &errors {
            let shown = shown(error);
            for window in data.as_bytes().windows(6) {
                let window = std::str::from_utf8(window).expect("ASCII");
                assert!(!shown.contains(window), "{shown} repeats {window}");
            }
            assert!(!shown.to_lowercase().contains(&seed_hex[..8]));
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_permissions_error_shows_the_mode_in_octal() {
        let dir = dir();
        let path = private_file(&dir, "node.sk", format!("{SEED_1_TEXT}\n").as_bytes());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("set the mode");
        let error = read_secret(&path).expect_err("open to the group");
        assert_eq!(
            error.to_string(),
            format!(
                "key file {} is readable by group or other (mode 640); restrict it to 0600",
                path.display(),
            ),
        );
    }

    // ---- public key files ----

    #[test]
    fn a_new_public_file_is_the_key_text_and_a_line_feed() {
        let dir = dir();
        let path = dir.path().join("node.pub");
        write_public(&path, &signer_1().public_key()).expect("written");
        assert_eq!(
            fs::read_to_string(&path).expect("readable"),
            format!("{KEY_1_TEXT}\n"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_public_file_has_mode_0644() {
        let dir = dir();
        let path = dir.path().join("node.pub");
        write_public(&path, &signer_1().public_key()).expect("written");
        assert_eq!(mode_of(&path), 0o644 & !creation_mask(&dir));
        assert_eq!(mode_of(&path) & 0o133, 0);
    }

    #[test]
    fn a_public_key_round_trips() {
        let dir = dir();
        let path = dir.path().join("node.pub");
        write_public(&path, &signer_1().public_key()).expect("written");
        assert_eq!(
            read_public(&path).expect("read back"),
            signer_1().public_key()
        );
    }

    #[test]
    fn what_is_not_a_key_is_not_written() {
        let dir = dir();
        let path = dir.path().join("node.pub");
        let mock = MockCryptoScheme::with_seed([0; 32])
            .keypair_from_alias("node-a")
            .public;
        assert_eq!(
            encoding_error(write_public(&path, &mock)),
            Bech32Error::Key(Ed25519KeyError::WrongLength { got: 13 }),
        );
        let mut identity = vec![0; 32];
        identity[0] = 1;
        assert_eq!(
            encoding_error(write_public(&path, &PublicKey::new(identity.clone()))),
            Bech32Error::Key(Ed25519KeyError::SmallOrder),
        );
        assert!(!path.exists(), "nothing was created");

        // And is not read: the text of the identity point.
        let text = bech32::encode_public_key(&identity.try_into().expect("32 bytes"));
        let file = private_file(&dir, "identity.pub", text.as_bytes());
        assert_eq!(
            encoding_error(read_public(&file)),
            Bech32Error::Key(Ed25519KeyError::SmallOrder),
        );
    }

    // ---- properties ----

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn any_key_round_trips_through_its_files(seed in any::<[u8; 32]>()) {
            let dir = dir();
            let signer = Ed25519Signer::from_seed(&seed);
            let (secret, public) = (dir.path().join("k.sk"), dir.path().join("k.pub"));
            write_new_secret(&secret, &signer).expect("written");
            write_public(&public, &signer.public_key()).expect("written");

            let read = read_secret(&secret).expect("read back");
            prop_assert_eq!(*read.seed(), seed);
            prop_assert_eq!(read.public_key_bytes(), signer.public_key_bytes());
            prop_assert_eq!(read_public(&public).expect("read back"), signer.public_key());

            let text = fs::read_to_string(&secret).expect("readable");
            prop_assert_eq!(text, format!("{}\n", bech32::encode(SECRET_HRP, &seed)));
        }

        #[test]
        fn a_changed_byte_of_a_secret_file_is_refused(
            seed in any::<[u8; 32]>(),
            at in any::<prop::sample::Index>(),
            flip in 1_u8..,
        ) {
            // Any one byte of the file changed, the line feed included. A
            // changed letter cannot pass as the same text in the other
            // case: the prefix has letters, so the text becomes mixed-case.
            let dir = dir();
            let mut content = format!("{}\n", bech32::encode(SECRET_HRP, &seed)).into_bytes();
            let at = at.index(content.len());
            content[at] ^= flip;
            let path = private_file(&dir, "k.sk", &content);
            prop_assert!(read_secret(&path).is_err(), "{:?} was read", content);
        }
    }

    /// The secret of a tagged key file: the scheme field and the digits.
    #[cfg(feature = "pq-signatures")]
    fn slh_signer() -> crate::crypto::slh_dsa::SlhDsaSigner {
        crate::crypto::slh_dsa::SlhDsaSigner::from_seeds(&[1; 16], &[2; 16], &[3; 16])
    }

    fn tagged_error(result: Result<impl Sized, KeyFileError>) -> super::TaggedKeyError {
        match result {
            Err(KeyFileError::Tagged { source, .. }) => source,
            Err(other) => panic!("not a tagged-key error: {other}"),
            Ok(_) => panic!("the file was read"),
        }
    }

    #[test]
    fn a_publisher_secret_without_a_scheme_field_is_ed25519() {
        let dir = dir();
        let path = dir.path().join("p.sk");
        write_new_secret(&path, &signer_1()).expect("written");
        let signer = super::read_publisher_secret(&path).expect("read");
        assert_eq!(
            signer.scheme(),
            crate::crypto::scheme::SignatureScheme::Ed25519
        );
        assert_eq!(signer.public_key(), signer_1().public_key());
    }

    #[test]
    fn a_scheme_field_naming_ed25519_or_nothing_known_is_refused() {
        use super::TaggedKeyError;
        let dir = dir();
        let needless = private_file(&dir, "a.sk", format!("ed25519 {SEED_1_TEXT}\n").as_bytes());
        let unknown = private_file(
            &dir,
            "b.sk",
            format!("rsa {}\n", "00".repeat(64)).as_bytes(),
        );
        assert_eq!(
            tagged_error(super::read_publisher_secret(&needless)),
            TaggedKeyError::NeedlessField
        );
        assert_eq!(
            tagged_error(read_secret(&needless)),
            TaggedKeyError::NeedlessField
        );
        // A field that names no scheme is no field: the line is not the
        // text of a seed either.
        assert_eq!(
            encoding_error(super::read_publisher_secret(&unknown)),
            Bech32Error::Invalid
        );
        assert_eq!(encoding_error(read_secret(&unknown)), Bech32Error::Invalid);
    }

    #[test]
    fn the_node_key_reader_refuses_a_key_of_another_scheme() {
        use crate::crypto::scheme::SignatureScheme;
        let dir = dir();
        let path = private_file(
            &dir,
            "slh.sk",
            format!("slh-dsa-sha2-128s {}\n", "00".repeat(64)).as_bytes(),
        );
        assert_eq!(
            tagged_error(read_secret(&path)),
            super::TaggedKeyError::NotEd25519(SignatureScheme::SlhDsaSha2_128s)
        );
    }

    #[cfg(not(feature = "pq-signatures"))]
    #[test]
    fn a_build_without_the_feature_reads_no_slh_dsa_secret() {
        use crate::crypto::scheme::SignatureScheme;
        let dir = dir();
        let path = private_file(
            &dir,
            "slh.sk",
            format!("slh-dsa-sha2-128s {}\n", "00".repeat(64)).as_bytes(),
        );
        assert_eq!(
            tagged_error(super::read_publisher_secret(&path)),
            super::TaggedKeyError::NotBuilt(SignatureScheme::SlhDsaSha2_128s)
        );
    }

    #[cfg(feature = "pq-signatures")]
    #[test]
    fn an_slh_dsa_secret_round_trips_with_mode_0600_and_its_public_file_reads_back() {
        use crate::crypto::scheme::{key_text, SignatureScheme};
        let dir = dir();
        let secret = dir.path().join("slh.sk");
        let public = dir.path().join("slh.pub");
        let signer = slh_signer();
        super::write_new_slh_dsa_secret(&secret, &signer).expect("written");
        #[cfg(unix)]
        assert_eq!(mode_of(&secret), 0o600);
        let content = fs::read_to_string(&secret).expect("text");
        assert_eq!(
            content,
            format!("slh-dsa-sha2-128s {}\n", hex::encode(*signer.secret()))
        );
        let read = super::read_publisher_secret(&secret).expect("read back");
        assert_eq!(read.scheme(), SignatureScheme::SlhDsaSha2_128s);
        assert_eq!(read.public_key(), signer.public_key());
        // An existing file is not replaced.
        assert!(matches!(
            super::write_new_slh_dsa_secret(&secret, &signer),
            Err(KeyFileError::Exists { .. })
        ));

        super::write_public_of(
            &public,
            SignatureScheme::SlhDsaSha2_128s,
            &signer.public_key(),
        )
        .expect("written");
        assert_eq!(
            fs::read_to_string(&public).expect("text"),
            format!(
                "{}\n",
                key_text(SignatureScheme::SlhDsaSha2_128s, &signer.public_key()).expect("a key")
            )
        );
        assert_eq!(
            super::read_public_of(&public).expect("read back"),
            (SignatureScheme::SlhDsaSha2_128s, signer.public_key())
        );
        // An Ed25519 public file reads under its scheme too.
        let ed = dir.path().join("ed.pub");
        write_public(&ed, &signer_1().public_key()).expect("written");
        assert_eq!(
            super::read_public_of(&ed).expect("read back"),
            (SignatureScheme::Ed25519, signer_1().public_key())
        );
    }

    #[cfg(feature = "pq-signatures")]
    #[test]
    fn a_damaged_or_short_slh_dsa_secret_is_refused_without_its_digits() {
        use super::TaggedKeyError;
        use crate::crypto::scheme::SignatureScheme::SlhDsaSha2_128s;
        let dir = dir();
        let digits = hex::encode(*slh_signer().secret());
        // The last byte is a byte of `PK.root`, which the seeds give.
        let mut damaged = digits.clone();
        damaged.replace_range(126.., if digits.ends_with('0') { "01" } else { "00" });
        let cases = [
            (
                format!("slh-dsa-sha2-128s {damaged}\n"),
                TaggedKeyError::Damaged(SlhDsaSha2_128s),
            ),
            (
                format!("slh-dsa-sha2-128s {}\n", &digits[2..]),
                TaggedKeyError::Secret(SlhDsaSha2_128s),
            ),
            (
                format!("slh-dsa-sha2-128s {}zz\n", &digits[2..]),
                TaggedKeyError::Secret(SlhDsaSha2_128s),
            ),
            (
                format!("slh-dsa-sha2-128s  {digits}\n"),
                TaggedKeyError::Secret(SlhDsaSha2_128s),
            ),
        ];
        for (i, (content, error)) in cases.into_iter().enumerate() {
            let path = private_file(&dir, &format!("{i}.sk"), content.as_bytes());
            let result = super::read_publisher_secret(&path);
            let shown = match &result {
                Err(error) => error.to_string(),
                Ok(_) => String::new(),
            };
            assert_eq!(tagged_error(result), error, "{i}");
            assert!(!shown.contains(&digits[..16]), "no error shows the secret");
        }
        // Longer than any key file: refused before it is parsed.
        let long = private_file(
            &dir,
            "long.sk",
            format!("slh-dsa-sha2-128s {digits}00\n").as_bytes(),
        );
        assert_eq!(
            encoding_error(super::read_publisher_secret(&long)),
            Bech32Error::Invalid
        );
    }
}
