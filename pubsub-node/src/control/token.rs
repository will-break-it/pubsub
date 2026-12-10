//! The token a TCP connection to the local interface proves itself with,
//! and the file that holds it.
//!
//! A TCP socket on the loopback interface is reachable by every user of
//! the machine, and whoever is served by the interface can make the node
//! sign with its identity key. So the first line of such a connection
//! states a token, which is the content of a file only the node's user
//! can read. The node creates the file when it first starts, with mode
//! `0600`, and reads it at every later start.
//!
//! # What is kept and what is shown
//!
//! A [`Token`] is never printed: it has no `Display`, and its `Debug`
//! shows nothing of it. Its bytes are overwritten when it is dropped. The
//! node's side does not keep the token at all: a [`TokenCheck`] holds a
//! digest of it under a key drawn for the process, and compares digests,
//! so that how long a comparison takes says nothing about the token.
//!
//! A refusal of a token file repeats neither what is in the file nor the
//! file's path. The path is a value of the node's configuration, and the
//! token itself may have been written there where the path belongs. A
//! file that holds a secret key is told apart, because naming one here
//! by mistake would otherwise send the key over a socket.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::keyfile::SECRET_HRP;

/// How many random bytes the token of a file the node creates is drawn
/// from. The file holds them as hexadecimal digits.
pub const TOKEN_BYTES: usize = 32;

/// The shortest token, in characters.
pub const MIN_TOKEN_LEN: usize = 32;

/// The longest token, in characters.
pub const MAX_TOKEN_LEN: usize = 256;

/// The longest a token file may be, in bytes: a token and a line end.
const MAX_FILE_LEN: usize = MAX_TOKEN_LEN + 2;

/// Why a token file was not read or not created. Nothing here repeats
/// what a file holds, or where the file is.
#[derive(Debug, thiserror::Error)]
pub enum TokenFileError {
    /// The file could not be read or created.
    #[error("the token file could not be read or created: {source}")]
    Io {
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// The file's mode lets others than its owner read or write it.
    #[error(
        "the token file has mode {mode:04o}, which grants access to group or other; \
         a token file must be readable by its owner only (chmod 600)"
    )]
    Permissions {
        /// Its permission bits.
        mode: u32,
    },
    /// The file holds a secret key.
    #[error("the token file holds a secret key, not a token; name another file")]
    SecretKey,
    /// The file's content is not a token.
    #[error(
        "the token file does not hold a token: one line of {MIN_TOKEN_LEN} to {MAX_TOKEN_LEN} \
         printable ASCII characters without spaces, quotation marks or backslashes"
    )]
    NotAToken,
    /// The system gave no random bytes to make a token from.
    #[error("no random bytes for a new token: {0}")]
    Random(#[source] rand::Error),
}

/// A token: [`MIN_TOKEN_LEN`] to [`MAX_TOKEN_LEN`] printable ASCII
/// characters, none of them a space, a quotation mark or a backslash, so
/// that it stands in a line of JSON as it is.
#[derive(Clone)]
pub struct Token(Zeroizing<String>);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    /// `text` as a token, if it is one.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let is_token = (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\');
        is_token.then(|| Self(Zeroizing::new(text.to_owned())))
    }

    /// A new token, from the system's random bytes.
    pub fn generate() -> Result<Self, rand::Error> {
        let mut bytes = Zeroizing::new([0u8; TOKEN_BYTES]);
        OsRng.try_fill_bytes(bytes.as_mut())?;
        Ok(Self(Zeroizing::new(hex::encode(bytes.as_ref()))))
    }

    /// The token's text, for the line that states it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// What the node keeps of its token: enough to tell whether a text is the
/// token, and not the token.
#[derive(Clone)]
pub struct TokenCheck {
    key: [u8; 32],
    digest: [u8; 32],
}

impl fmt::Debug for TokenCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenCheck(..)")
    }
}

impl TokenCheck {
    /// The check of `token`.
    pub fn new(token: &Token) -> Result<Self, rand::Error> {
        let mut key = [0u8; 32];
        OsRng.try_fill_bytes(&mut key)?;
        let digest = Self::digest(&key, token.expose().as_bytes());
        Ok(Self { key, digest })
    }

    fn digest(key: &[u8; 32], text: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update(text);
        hasher.finalize().into()
    }

    /// Whether `presented` is the token. The two are compared as digests
    /// under the process's key, every byte of them, so that the time the
    /// comparison takes does not depend on where they differ.
    #[must_use]
    pub fn accepts(&self, presented: &[u8]) -> bool {
        same(&self.digest, &Self::digest(&self.key, presented))
    }
}

/// Whether two digests are the same. Every byte of both is looked at,
/// whatever the bytes before it were.
fn same(ours: &[u8; 32], theirs: &[u8; 32]) -> bool {
    let difference = ours
        .iter()
        .zip(theirs.iter())
        .fold(0u8, |difference, (ours, theirs)| {
            difference | (ours ^ theirs)
        });
    difference == 0
}

fn io_error(source: io::Error) -> TokenFileError {
    TokenFileError::Io { source }
}

fn not_a_regular_file() -> TokenFileError {
    io_error(io::Error::new(
        io::ErrorKind::InvalidInput,
        "not a regular file",
    ))
}

/// The permission bits of a file that grant anything to group or other,
/// if it has any.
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

fn refuse_open_to_others(metadata: &fs::Metadata) -> Result<(), TokenFileError> {
    match open_to_others(metadata) {
        Some(mode) => Err(TokenFileError::Permissions { mode }),
        None => Ok(()),
    }
}

/// Reads the token of the file at `path`.
///
/// The file is a regular file whose mode grants nothing to group or
/// other, and holds one token, which a line end may follow. Its mode is
/// checked before its content is read, and no more of it is read than a
/// token file can hold and one byte.
pub fn load(path: &Path) -> Result<Token, TokenFileError> {
    // What the path names is looked at before it is opened: opening a
    // named pipe would wait for a writer. The open file is looked at
    // again, because the path can name something else by then.
    let named = fs::metadata(path).map_err(io_error)?;
    if !named.is_file() {
        return Err(not_a_regular_file());
    }
    let mut file = File::open(path).map_err(io_error)?;
    let opened = file.metadata().map_err(io_error)?;
    if !opened.is_file() {
        return Err(not_a_regular_file());
    }
    refuse_open_to_others(&opened)?;

    let not_a_token = || TokenFileError::NotAToken;
    let mut buffer = Zeroizing::new([0u8; MAX_FILE_LEN + 1]);
    let mut len = 0usize;
    while let Some(free) = buffer.get_mut(len..).filter(|free| !free.is_empty()) {
        match file.read(free) {
            Ok(0) => break,
            Ok(read) => len = len.saturating_add(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(source) => return Err(io_error(source)),
        }
    }
    let content = buffer.get(..len).ok_or_else(not_a_token)?;
    // Told before the length is: a secret key file is shorter than the
    // longest token file, and one that is not is still better named.
    if content.starts_with(SECRET_HRP.as_bytes()) {
        return Err(TokenFileError::SecretKey);
    }
    if len > MAX_FILE_LEN {
        return Err(not_a_token());
    }
    let text = std::str::from_utf8(content).map_err(|_| not_a_token())?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    Token::parse(line).ok_or_else(not_a_token)
}

/// The token of the file at `path`, which is created with a new token
/// and mode `0600` if nothing is there. A file that is there is read as
/// [`load`] reads it, and never written.
pub fn load_or_create(path: &Path) -> Result<Token, TokenFileError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return load(path),
        Err(source) => return Err(io_error(source)),
    };
    let written = fill(&mut file);
    if written.is_err() {
        // The file is this call's own: `create_new` made it.
        drop(file);
        let _ = fs::remove_file(path);
    }
    written
}

/// Writes a new token to the open, empty `file`, after its mode was read
/// back: no token reaches a file that is open to others.
fn fill(file: &mut File) -> Result<Token, TokenFileError> {
    let metadata = file.metadata().map_err(io_error)?;
    refuse_open_to_others(&metadata)?;
    let token = Token::generate().map_err(TokenFileError::Random)?;
    file.write_all(token.expose().as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(io_error)?;
    Ok(token)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;

    fn dir() -> TempDir {
        tempfile::tempdir().expect("a temporary directory")
    }

    fn file_with(dir: &TempDir, name: &str, content: &[u8], mode: u32) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, content).expect("write the file");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set the mode");
        path
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
    }

    const A_TOKEN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_new_token_file_has_mode_0600_and_holds_64_digits_and_a_line_feed() {
        let dir = dir();
        let path = dir.path().join("control.token");
        let token = load_or_create(&path).expect("created");
        assert_eq!(
            mode_of(&path) & 0o177,
            0,
            "nothing beyond the owner's read and write"
        );
        let content = fs::read_to_string(&path).expect("read back");
        assert_eq!(content, format!("{}\n", token.expose()));
        assert_eq!(token.expose().len(), 2 * TOKEN_BYTES);
        assert!(token.expose().bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn a_token_file_that_is_there_is_read_and_not_written() {
        let dir = dir();
        let path = dir.path().join("control.token");
        let first = load_or_create(&path).expect("created");
        let before = fs::read(&path).expect("read");
        let second = load_or_create(&path).expect("read");
        assert_eq!(first.expose(), second.expose());
        assert_eq!(fs::read(&path).expect("read"), before);
        assert_eq!(load(&path).expect("read").expose(), first.expose());
    }

    #[test]
    fn two_new_tokens_differ() {
        let a = Token::generate().expect("random bytes");
        let b = Token::generate().expect("random bytes");
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn a_token_file_open_to_group_or_other_is_refused_before_it_is_read() {
        let dir = dir();
        for mode in [0o640, 0o604, 0o660, 0o644, 0o666, 0o610, 0o601] {
            // Not a token: the mode is what is refused, not the content.
            let path = file_with(&dir, &format!("t{mode:o}"), b"short", mode);
            match load(&path) {
                Err(TokenFileError::Permissions { mode: found, .. }) => assert_eq!(found, mode),
                other => panic!("mode {mode:o}: expected a refusal of the mode, got {other:?}"),
            }
            assert!(matches!(
                load_or_create(&path),
                Err(TokenFileError::Permissions { .. })
            ));
        }
        for mode in [0o600, 0o400] {
            let path = file_with(&dir, &format!("ok{mode:o}"), A_TOKEN.as_bytes(), mode);
            assert_eq!(load(&path).expect("read").expose(), A_TOKEN);
        }
    }

    #[test]
    fn a_token_is_one_line_of_32_to_256_plain_characters() {
        let dir = dir();
        let long = "a".repeat(MAX_TOKEN_LEN);
        let good: [&[u8]; 5] = [
            A_TOKEN.as_bytes(),
            b"0123456789abcdef0123456789abcdef\n",
            b"0123456789abcdef0123456789abcdef\r\n",
            long.as_bytes(),
            b"!#$%&'()*+,-./:;<=>?@[]^_`{|}~AZaz09",
        ];
        for (i, content) in good.iter().enumerate() {
            let path = file_with(&dir, &format!("good{i}"), content, 0o600);
            assert!(load(&path).is_ok(), "content {i} is a token");
        }
        let too_long = "a".repeat(MAX_TOKEN_LEN + 1);
        let far_too_long = "a".repeat(10 * MAX_TOKEN_LEN);
        let bad: [&[u8]; 10] = [
            b"",
            b"\n",
            b"0123456789abcdef0123456789abcde",
            too_long.as_bytes(),
            far_too_long.as_bytes(),
            b"0123456789abcdef 0123456789abcdef",
            b"0123456789abcdef\"0123456789abcdef",
            b"0123456789abcdef\\0123456789abcdef",
            b"0123456789abcdef0123456789abcdef\n\n",
            b"0123456789abcdef\n0123456789abcdef0123456789abcdef",
        ];
        for (i, content) in bad.iter().enumerate() {
            let path = file_with(&dir, &format!("bad{i}"), content, 0o600);
            assert!(
                matches!(load(&path), Err(TokenFileError::NotAToken)),
                "content {i} is not a token"
            );
        }
        let path = file_with(&dir, "bytes", &[0xff; 40], 0o600);
        assert!(matches!(load(&path), Err(TokenFileError::NotAToken)));
    }

    #[test]
    fn a_secret_key_file_is_told_apart_and_nothing_of_it_is_repeated() {
        let dir = dir();
        let key = "pubsub_sk1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sm6xqj5";
        for content in [key.to_owned(), format!("{key}\n"), key.repeat(8)] {
            let path = file_with(&dir, "node.sk", content.as_bytes(), 0o600);
            let error = load(&path).expect_err("a secret key is no token");
            assert!(matches!(error, TokenFileError::SecretKey));
            let said = error.to_string();
            assert!(!said.contains("qqqsyqcyq5"), "the refusal repeats the key");
            let _ = fs::remove_file(&path);
        }
    }

    #[test]
    fn no_refusal_repeats_what_a_file_holds() {
        let dir = dir();
        let content = b"this-is-what-the-file-holds and it is no token";
        for mode in [0o600, 0o644] {
            let path = file_with(&dir, &format!("f{mode:o}"), content, mode);
            let said = load(&path).expect_err("refused").to_string();
            assert!(!said.contains("this-is-what"), "{said}");
            let debugged = format!("{:?}", load(&path).expect_err("refused"));
            assert!(!debugged.contains("this-is-what"), "{debugged}");
        }
    }

    // The path of a token file is a value of the configuration, and the
    // token itself may have been written where the path belongs.
    #[test]
    fn no_refusal_names_the_file() {
        const MARK: &str = "M4RK-0f-a-path";
        let dir = dir();
        fs::create_dir(dir.path().join(MARK)).expect("a directory");
        let within = |name: &str| format!("{MARK}/{name}");
        let key = b"pubsub_sk1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sm6xqj5";
        let refusals = [
            load(&dir.path().join(within("absent"))).expect_err("nothing there"),
            load(&dir.path().join(MARK)).expect_err("a directory"),
            load_or_create(&dir.path().join(within("absent/t"))).expect_err("no directory"),
            load(&file_with(&dir, &within("open"), A_TOKEN.as_bytes(), 0o644))
                .expect_err("open to others"),
            load_or_create(&file_with(&dir, &within("open2"), b"", 0o604))
                .expect_err("open to others"),
            load(&file_with(&dir, &within("key"), key, 0o600)).expect_err("a key"),
            load(&file_with(&dir, &within("short"), b"short", 0o600)).expect_err("no token"),
        ];
        for refusal in refusals {
            let source = std::error::Error::source(&refusal);
            let said = format!("{refusal} / {refusal:?} / {source:?}");
            assert!(!said.contains(MARK), "{said}");
        }
    }

    // Two digests are the same only if every byte of them is.
    #[test]
    fn digests_that_differ_in_any_one_bit_are_told_apart() {
        let ours: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).expect("below 32"));
        assert!(same(&ours, &ours));
        for at in 0..32 {
            for bit in 0..8 {
                let mut theirs = ours;
                theirs[at] ^= 1 << bit;
                assert!(!same(&ours, &theirs), "byte {at}, bit {bit}");
            }
        }
    }

    #[test]
    fn what_is_not_a_regular_file_is_refused() {
        let dir = dir();
        assert!(matches!(load(dir.path()), Err(TokenFileError::Io { .. })));
        assert!(matches!(
            load(&dir.path().join("absent")),
            Err(TokenFileError::Io { .. })
        ));
        assert!(matches!(
            load_or_create(&dir.path().join("no-such-directory").join("t")),
            Err(TokenFileError::Io { .. })
        ));
        assert!(matches!(
            load_or_create(dir.path()),
            Err(TokenFileError::Io { .. })
        ));
    }

    #[test]
    fn a_token_is_not_shown() {
        let token = Token::parse(A_TOKEN).expect("a token");
        assert_eq!(format!("{token:?}"), "Token(..)");
        let check = TokenCheck::new(&token).expect("random bytes");
        assert_eq!(format!("{check:?}"), "TokenCheck(..)");
    }

    #[test]
    fn the_check_accepts_the_token_and_nothing_else() {
        let token = Token::parse(A_TOKEN).expect("a token");
        let check = TokenCheck::new(&token).expect("random bytes");
        assert!(check.accepts(A_TOKEN.as_bytes()));
        assert!(!check.accepts(b""));
        assert!(!check.accepts(&A_TOKEN.as_bytes()[..31]));
        assert!(!check.accepts(format!("{A_TOKEN}0").as_bytes()));
        assert!(!check.accepts(format!("{A_TOKEN}\n").as_bytes()));
        // Every single changed character is told, wherever it is.
        for at in 0..A_TOKEN.len() {
            let mut other = A_TOKEN.as_bytes().to_vec();
            other[at] ^= 1;
            assert!(!check.accepts(&other), "a change at {at} went unnoticed");
        }
        // Two checks of one token are under different keys.
        let again = TokenCheck::new(&token).expect("random bytes");
        assert_ne!(check.digest, again.digest);
        assert!(again.accepts(A_TOKEN.as_bytes()));
    }
}
