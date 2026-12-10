//! The token a TCP connection to the local interface proves itself with,
//! and the file that holds it.
//!
//! A TCP socket on the loopback interface is reachable by every user of
//! the machine, and whoever is served by the interface can make the node
//! sign with its identity key. So such a connection first proves that it
//! knows a token, which is the content of a file only the node's user can
//! read. The node creates the file when it first starts, with mode
//! `0600`, and reads it at every later start.
//!
//! # The token never crosses a connection
//!
//! Any user of the machine can listen on the node's port while the node
//! does not run, and a client cannot tell that listener from the node.
//! So a client does not state the token. The node writes a
//! [`Challenge`], 32 random bytes drawn for the connection, and the
//! client answers with a [proof](Token::proof): HMAC-SHA-256, keyed with
//! the token, of the challenge and of the two [`Ends`] of the
//! connection, each as the side that computes the proof sees them.
//!
//! # A proof is of one connection
//!
//! Whoever listens in the node's place can do more than ask a challenge
//! of its own. It can keep the connection of a client that came to it,
//! give the port up, and, once the node listens there, hand the node's
//! challenge to that client and the client's answer to the node. A proof
//! of the challenge alone would let it in. So the proof also covers the
//! address and port of the client's end and of the node's end. The
//! client's answer is of the connection the client holds, and the node
//! expects the proof of the connection it accepted: the listener's own,
//! which comes from another port. The two cannot be the same, because a
//! system has no two TCP connections at once with the same two ends,
//! and the client's connection is there for as long as the client
//! answers on it.
//!
//! What follows from it: a client whose connection reaches the node
//! through something that forwards it, so that the two sides see
//! different ends, is not let in.
//!
//! # What is kept and what is shown
//!
//! A [`Token`] is never printed: it has no `Display`, and its `Debug`
//! shows nothing of it. Its bytes are overwritten when it is dropped. The
//! node's side keeps the token for as long as it listens, in a
//! [`TokenCheck`], to compute the proof it expects; no line of a
//! connection holds it. Two proofs are compared in every byte, so that
//! how long a comparison takes says nothing of where they differ.
//!
//! A refusal of a token file repeats neither what is in the file nor the
//! file's path. The path is a value of the node's configuration, and the
//! token itself may have been written there where the path belongs. A
//! file that holds a secret key is told apart: it is the file most
//! likely to be named here by mistake, and its refusal says what it is.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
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

/// How many random bytes a challenge is drawn from. A line holds them as
/// hexadecimal digits.
pub const CHALLENGE_BYTES: usize = 32;

/// What the node asks a TCP connection to answer: 64 hexadecimal digits,
/// drawn anew for every connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge(String);

impl Challenge {
    /// A new challenge, from the system's random bytes.
    pub fn draw() -> Result<Self, rand::Error> {
        let mut bytes = [0u8; CHALLENGE_BYTES];
        OsRng.try_fill_bytes(&mut bytes)?;
        Ok(Self(hex::encode(bytes)))
    }

    /// `text` as a challenge, if it has the form of one: what a client
    /// reads from a line. Nothing else is given a proof.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let is_challenge =
            text.len() == 2 * CHALLENGE_BYTES && text.bytes().all(|byte| byte.is_ascii_hexdigit());
        is_challenge.then(|| Self(text.to_owned()))
    }

    /// The challenge as a line states it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// HMAC-SHA-256 of `message` under `key` (RFC 2104).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    // The key as one block of the hash: itself, or its digest if it is
    // longer than a block, with zeros after it.
    let mut block = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(key)));
        for (to, from) in block.iter_mut().zip(digest.iter()) {
            *to = *from;
        }
    } else {
        for (to, from) in block.iter_mut().zip(key) {
            *to = *from;
        }
    }
    let mut inner_pad = Zeroizing::new([0u8; BLOCK]);
    let mut outer_pad = Zeroizing::new([0u8; BLOCK]);
    for ((inner, outer), byte) in inner_pad
        .iter_mut()
        .zip(outer_pad.iter_mut())
        .zip(block.iter())
    {
        *inner = byte ^ 0x36;
        *outer = byte ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad.as_ref());
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(outer_pad.as_ref());
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// The two ends of a TCP connection: the address and port of the side
/// that connected, the client, and of the side that accepted, the node.
/// Each side reads them from its own socket, and a proof covers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ends {
    client: SocketAddr,
    node: SocketAddr,
}

impl Ends {
    /// The ends of a connection from `client` to `node`.
    ///
    /// For the side that connected, `client` is its socket's local
    /// address and `node` its socket's peer address; for the side that
    /// accepted, the other way round.
    #[must_use]
    pub const fn new(client: SocketAddr, node: SocketAddr) -> Self {
        Self { client, node }
    }

    /// The ends as a proof covers them: the client's and then the
    /// node's, with one space between.
    fn text(&self) -> String {
        format!("{} {}", end_text(self.client), end_text(self.node))
    }
}

/// One end as a proof covers it: `127.0.0.1:4200`, or `[::1]:4200` for
/// an address of IP version 6. An address of version 4 that a socket of
/// version 6 shows in its mapped form is written as the address of
/// version 4 it is, so that both sides write the same; no scope or flow
/// is written.
fn end_text(end: SocketAddr) -> String {
    match end.ip().to_canonical() {
        IpAddr::V4(address) => format!("{address}:{}", end.port()),
        IpAddr::V6(address) => format!("[{address}]:{}", end.port()),
    }
}

impl Token {
    /// What answers `challenge` on the connection with these `ends` for
    /// whoever knows this token: HMAC-SHA-256, keyed with the token's
    /// characters, of the challenge's 64 digits as its line has them, a
    /// space, the client's end, a space and the node's end; 64
    /// hexadecimal digits. A proof answers its own challenge on its own
    /// connection and nothing else, and says nothing of the token.
    #[must_use]
    pub fn proof(&self, challenge: &Challenge, ends: &Ends) -> String {
        hex::encode(self.proof_bytes(challenge, ends))
    }

    fn proof_bytes(&self, challenge: &Challenge, ends: &Ends) -> [u8; 32] {
        let message = format!("{} {}", challenge.as_str(), ends.text());
        hmac_sha256(self.0.as_bytes(), message.as_bytes())
    }
}

/// What the node checks a TCP connection by: the token, kept to compute
/// the proof of each challenge, and never shown.
#[derive(Clone)]
pub struct TokenCheck {
    token: Token,
}

impl fmt::Debug for TokenCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenCheck(..)")
    }
}

impl TokenCheck {
    /// The check of `token`.
    #[must_use]
    pub fn new(token: Token) -> Self {
        Self { token }
    }

    /// Whether `presented` is the proof of `challenge` on the connection
    /// with these `ends` under the token: its 64 hexadecimal digits, of
    /// either case. The two proofs are compared in every byte, so that
    /// the time the comparison takes does not depend on where they
    /// differ.
    #[must_use]
    pub fn accepts(&self, challenge: &Challenge, ends: &Ends, presented: &[u8]) -> bool {
        let mut theirs = [0u8; 32];
        if hex::decode_to_slice(presented, &mut theirs).is_err() {
            return false;
        }
        same(&self.token.proof_bytes(challenge, ends), &theirs)
    }
}

/// Whether two proofs are the same. Every byte of both is looked at,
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

    // Two proofs are the same only if every byte of them is.
    #[test]
    fn proofs_that_differ_in_any_one_bit_are_told_apart() {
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

    // RFC 4231, test cases 1, 2 and 6: a short key, a key shorter than
    // the digest, and a key longer than a block of the hash.
    #[test]
    fn the_keyed_hash_is_hmac_sha_256() {
        let cases: [(&[u8], &[u8], &str); 3] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
        ];
        for (key, message, expected) in cases {
            assert_eq!(hex::encode(hmac_sha256(key, message)), expected);
        }
    }

    fn end(text: &str) -> SocketAddr {
        text.parse().expect("an address and a port")
    }

    fn ends(client: &str, node: &str) -> Ends {
        Ends::new(end(client), end(node))
    }

    /// The ends of the connection the tests prove a token on.
    fn these_ends() -> Ends {
        ends("127.0.0.1:50000", "127.0.0.1:4200")
    }

    // What a client in another language computes: the token's characters
    // as the key; the challenge's 64 digits, the client's end and the
    // node's end, with a space between them, as the message. The digests
    // were computed apart from this code.
    #[test]
    fn a_proof_is_the_keyed_hash_of_the_challenge_and_the_ends_under_the_token() {
        let token = Token::parse(&"0123456789abcdef".repeat(4)).expect("a token");
        let challenge = Challenge::parse(&"ab".repeat(32)).expect("a challenge");
        assert_eq!(
            token.proof(&challenge, &these_ends()),
            "f65dac86af11cf7616e0a833b172f41a0debbc8309eba800a29df50b2eeb6480"
        );
        assert_eq!(
            token.proof(&challenge, &ends("[::1]:50000", "[::1]:4200")),
            "37373ee73ebba383b34b2e772783a12b516a16c65ec2001bbc48369a7f4cf581"
        );
        // The challenge alone is not what is proven.
        assert_ne!(
            token.proof(&challenge, &these_ends()),
            "ecfc5a0f9e456d5e45d33f36e263de150f49c4f336ff35b2d909a4a85763ae0f"
        );
    }

    // Both sides write an end in one way, whatever form their socket
    // shows it in.
    #[test]
    fn an_end_is_written_as_its_address_and_port_in_one_form() {
        assert_eq!(end_text(end("127.0.0.1:4200")), "127.0.0.1:4200");
        assert_eq!(end_text(end("127.8.9.10:1")), "127.8.9.10:1");
        assert_eq!(end_text(end("[::1]:65535")), "[::1]:65535");
        // An address of version 4 as a socket of version 6 shows it.
        assert_eq!(end_text(end("[::ffff:127.0.0.1]:4200")), "127.0.0.1:4200");
        // No scope and no flow.
        let scoped = std::net::SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, 4200, 7, 9);
        assert_eq!(end_text(SocketAddr::V6(scoped)), "[::1]:4200");
        assert_eq!(
            these_ends().text(),
            "127.0.0.1:50000 127.0.0.1:4200",
            "the client's end, then the node's"
        );
    }

    // A proof is of one connection: with the same token and the same
    // challenge, the proof of a connection that differs in anything of
    // either end is another.
    #[test]
    fn the_proof_of_one_connection_is_not_that_of_another() {
        let token = Token::parse(A_TOKEN).expect("a token");
        let check = TokenCheck::new(token.clone());
        let challenge = Challenge::draw().expect("random bytes");
        let ours = these_ends();
        let proof = token.proof(&challenge, &ours);
        assert!(check.accepts(&challenge, &ours, proof.as_bytes()));
        let others = [
            // Another port of the client: who stands between a client
            // and the node comes to the node from a port of its own.
            ends("127.0.0.1:50001", "127.0.0.1:4200"),
            ends("127.0.0.2:50000", "127.0.0.1:4200"),
            ends("[::1]:50000", "127.0.0.1:4200"),
            // Another port or address of the node.
            ends("127.0.0.1:50000", "127.0.0.1:4201"),
            ends("127.0.0.1:50000", "127.0.0.2:4200"),
            ends("127.0.0.1:50000", "[::1]:4200"),
            // The two ends the other way round.
            ends("127.0.0.1:4200", "127.0.0.1:50000"),
        ];
        for other in others {
            assert!(
                !check.accepts(&challenge, &other, proof.as_bytes()),
                "the proof of {ours:?} was taken on {other:?}"
            );
            assert!(check.accepts(
                &challenge,
                &other,
                token.proof(&challenge, &other).as_bytes()
            ));
        }
        // The same connection in the form a socket of version 6 shows an
        // address of version 4 in is the same connection.
        let mapped = ends("[::ffff:127.0.0.1]:50000", "[::ffff:127.0.0.1]:4200");
        assert!(check.accepts(&challenge, &mapped, proof.as_bytes()));
    }

    #[test]
    fn a_challenge_is_64_digits_and_no_two_are_drawn_alike() {
        let a = Challenge::draw().expect("random bytes");
        let b = Challenge::draw().expect("random bytes");
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 2 * CHALLENGE_BYTES);
        assert_eq!(Challenge::parse(a.as_str()), Some(a));
        let digits = "0123456789abcdefABCDEF0123456789".repeat(2);
        assert_eq!(
            Challenge::parse(&digits).expect("64 digits").as_str(),
            digits
        );
        for no_challenge in [
            String::new(),
            "ab".repeat(31),
            "ab".repeat(33),
            format!("{}g", "a".repeat(63)),
            format!("{} ", "a".repeat(63)),
            "ab".repeat(4096),
        ] {
            assert_eq!(Challenge::parse(&no_challenge), None, "{no_challenge}");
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

    // A named pipe at the path would have `open` wait for a writer that
    // never comes. What the path names is looked at before it is opened.
    #[test]
    fn a_named_pipe_is_refused_without_being_opened() {
        let dir = dir();
        let path = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&path)
            .status()
            .expect("the system has `mkfifo`");
        assert!(made.success(), "a named pipe was made");
        let (done, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let read = load(&path);
            let created = load_or_create(&path);
            let _ = done.send((read, created));
        });
        // A reader that opened the pipe waits for good, and is left
        // behind when the test fails.
        let (read, created) = waited
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the pipe was opened and waited on");
        assert!(matches!(read, Err(TokenFileError::Io { .. })), "{read:?}");
        assert!(
            matches!(created, Err(TokenFileError::Io { .. })),
            "{created:?}"
        );
    }

    #[test]
    fn a_token_is_not_shown() {
        let token = Token::parse(A_TOKEN).expect("a token");
        assert_eq!(format!("{token:?}"), "Token(..)");
        let check = TokenCheck::new(token.clone());
        assert_eq!(format!("{check:?}"), "TokenCheck(..)");
        // A proof is no secret, and does not hold the token.
        let challenge = Challenge::draw().expect("random bytes");
        assert!(!token.proof(&challenge, &these_ends()).contains(A_TOKEN));
    }

    #[test]
    fn the_check_accepts_the_proof_of_its_challenge_under_its_token_and_nothing_else() {
        let token = Token::parse(A_TOKEN).expect("a token");
        let check = TokenCheck::new(token.clone());
        let challenge = Challenge::draw().expect("random bytes");
        let ends = these_ends();
        let proof = token.proof(&challenge, &ends);
        assert!(check.accepts(&challenge, &ends, proof.as_bytes()));
        assert!(check.accepts(&challenge, &ends, proof.to_uppercase().as_bytes()));

        // The token itself, nothing, and a proof cut short or drawn out.
        assert!(!check.accepts(&challenge, &ends, A_TOKEN.as_bytes()));
        assert!(!check.accepts(&challenge, &ends, b""));
        assert!(!check.accepts(&challenge, &ends, &proof.as_bytes()[..63]));
        assert!(!check.accepts(&challenge, &ends, format!("{proof}0").as_bytes()));
        assert!(!check.accepts(&challenge, &ends, format!("{proof}\n").as_bytes()));
        assert!(!check.accepts(&challenge, &ends, &[0xff; 64]));
        // Every single changed digit is told, wherever it is.
        for at in 0..proof.len() {
            let mut other = proof.clone().into_bytes();
            other[at] = if other[at] == b'0' { b'1' } else { b'0' };
            assert!(
                !check.accepts(&challenge, &ends, &other),
                "a change at {at} went unnoticed"
            );
        }
        // The proof of another challenge, and the proof under a token
        // that differs in one character.
        let another = Challenge::draw().expect("random bytes");
        assert!(!check.accepts(&another, &ends, proof.as_bytes()));
        assert!(check.accepts(&another, &ends, token.proof(&another, &ends).as_bytes()));
        for at in 0..A_TOKEN.len() {
            let mut other = A_TOKEN.as_bytes().to_vec();
            other[at] ^= 1;
            let other = Token::parse(std::str::from_utf8(&other).expect("text")).expect("a token");
            assert!(
                !check.accepts(&challenge, &ends, other.proof(&challenge, &ends).as_bytes()),
                "a token changed at {at} was taken"
            );
        }
        // A token longer than a block of the hash is a key like any other.
        let long = Token::parse(&"k".repeat(MAX_TOKEN_LEN)).expect("a token");
        let check = TokenCheck::new(long.clone());
        assert!(check.accepts(&challenge, &ends, long.proof(&challenge, &ends).as_bytes()));
        assert!(!check.accepts(&challenge, &ends, proof.as_bytes()));
    }
}
