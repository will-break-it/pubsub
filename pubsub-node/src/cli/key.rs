//! `pubsub-node key`: the key files of a node.
//!
//! | Command | What it does |
//! | --- | --- |
//! | `generate --out <file> [--public-out <file>] [--scheme <scheme>]` | makes a new key, writes its secret key file and prints the public key |
//! | `show --key <file>` | prints the public key of a secret key file |
//! | `registration-proof --key <file> --operator <hash> [--deployment <hash> [--root <key>]]` | prints the proof that binds the key to an operator credential: of version 2, for that deployment and post-quantum root, with `--deployment` |
//!
//! A public key is printed as two lines: its text form and its 64
//! hexadecimal digits. The text form of an Ed25519 key is its Bech32 form
//! (`pubsub1…`), that of a key of another scheme the hexadecimal digits of
//! its CIP-0206 object, which is what a topic's publisher list is given.
//! A registration proof is one line of 128 hexadecimal digits.
//!
//! `generate` makes an Ed25519 key unless `--scheme slh-dsa-sha2-128s` asks
//! for an SLH-DSA key, a publisher key only: the node's own key is always
//! Ed25519, and a build without the feature `pq-signatures` makes none.
//!
//! No command prints a secret key, in any form, to either stream: what is
//! printed is derived from the public key or is a signature, and an error
//! names the file and never what is in it. A secret key file is never
//! replaced: `generate` refuses a path where anything exists.
//!
//! These commands hold the node's identity key and its publisher keys, and
//! nothing else. What spends from an operator's wallet is not among them.

use std::io::Write;
use std::path::{Path, PathBuf};

use super::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE};
use crate::cip::registration::{sign_proof, sign_proof_v2};
use crate::crypto::keyfile::{read_publisher_secret, read_secret, write_new_secret, KeyFileError};
use crate::crypto::scheme::{key_text, SignatureScheme};
use crate::crypto::Signer;
use crate::Ed25519Signer;

/// One command on key files.
#[derive(clap::Subcommand, Clone, Debug, PartialEq, Eq)]
pub enum KeyCommand {
    /// Create a new secret key file (refuses to overwrite) and print the public key.
    Generate {
        /// Where the secret key file is written. Nothing may exist there.
        #[arg(long)]
        out: PathBuf,
        /// Where the public key is also written, as a file. Nothing may
        /// exist there.
        #[arg(long)]
        public_out: Option<PathBuf>,
        /// The key's scheme: `ed25519`, or `slh-dsa-sha2-128s` for a
        /// publisher key.
        #[arg(long, default_value = "ed25519", value_parser = parse_scheme)]
        scheme: SignatureScheme,
    },
    /// Print the public key of a secret key file: its text form and hex.
    Show {
        /// The secret key file.
        #[arg(long)]
        key: PathBuf,
    },
    /// Print the registration proof binding this key to an operator credential (128 hex characters).
    RegistrationProof {
        /// The secret key file.
        #[arg(long)]
        key: PathBuf,
        /// The hash of the operator's payment credential: 56 hexadecimal
        /// digits.
        #[arg(long, value_parser = parse_hash28)]
        operator: [u8; 28],
        /// The deployment's parameter script hash: 56 hexadecimal digits.
        /// Given, the proof is of version 2, which every deployment of the
        /// contracts requires; without it, the CIP's version 1, for a
        /// devnet.
        #[arg(long, value_parser = parse_hash28)]
        deployment: Option<[u8; 28]>,
        /// The node's post-quantum root key (SLH-DSA-SHA2-128s, 64
        /// hexadecimal digits), if the registration names one.
        #[arg(long, value_parser = parse_key32, requires = "deployment")]
        root: Option<[u8; 32]>,
    },
}

/// A scheme from its name.
pub fn parse_scheme(text: &str) -> Result<SignatureScheme, String> {
    SignatureScheme::from_name(text).ok_or_else(|| {
        let names: Vec<&str> = SignatureScheme::ALL
            .into_iter()
            .map(SignatureScheme::name)
            .collect();
        format!("expected one of: {}", names.join(", "))
    })
}

/// A hash of 28 bytes from its 56 hexadecimal digits.
pub fn parse_hash28(text: &str) -> Result<[u8; 28], String> {
    let mut hash = [0_u8; 28];
    hex::decode_to_slice(text, &mut hash)
        .map(|()| hash)
        .map_err(|_| "expected 56 hexadecimal digits (28 bytes)".to_owned())
}

/// A 32-byte key from 64 hexadecimal digits.
pub fn parse_key32(text: &str) -> Result<[u8; 32], String> {
    let mut key = [0_u8; 32];
    hex::decode_to_slice(text, &mut key)
        .map(|()| key)
        .map_err(|_| "expected 64 hexadecimal digits (32 bytes)".to_owned())
}

/// Why a key command did not do what it was asked.
#[derive(Debug, thiserror::Error)]
enum KeyCommandError {
    /// A key file could not be written or read.
    #[error(transparent)]
    KeyFile(#[from] KeyFileError),
    /// The two files of `generate` are one path.
    #[error("--out and --public-out name the same file")]
    SameFile,
    /// The public key file could not be written after the secret key file
    /// was.
    #[error("the secret key file {} was written, and its public key file was not: {source}", secret.display())]
    PublicNotWritten {
        /// The secret key file, which exists now.
        secret: PathBuf,
        /// Why the public key file was not written.
        source: KeyFileError,
    },
    /// The result could not be printed.
    #[error("cannot write to standard output: {0}")]
    Output(#[source] std::io::Error),
    /// The key signed nothing. No Ed25519 key does that.
    #[error("the key did not produce a registration proof")]
    NoProof,
    /// This build makes no key of the scheme.
    #[cfg_attr(feature = "pq-signatures", allow(dead_code))]
    #[error("this build cannot make a {0} key: it was built without the feature pq-signatures")]
    NotBuilt(SignatureScheme),
    /// The system's random source failed while the key was made.
    #[cfg_attr(not(feature = "pq-signatures"), allow(dead_code))]
    #[error("the system's random source failed; no key was made")]
    Random,
}

impl KeyCommandError {
    /// The exit code: 1 for a result that could not be printed or made, 2
    /// for a key file or an argument.
    const fn exit_code(&self) -> u8 {
        match self {
            Self::Output(_) | Self::NoProof | Self::Random => EXIT_FAILURE,
            Self::KeyFile(_)
            | Self::SameFile
            | Self::PublicNotWritten { .. }
            | Self::NotBuilt(_) => EXIT_USAGE,
        }
    }
}

/// Runs one key command. What was asked for is written to `out`, a
/// failure to `err`; the exit code is returned.
pub fn run(command: &KeyCommand, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let result = match command {
        KeyCommand::Generate {
            out: secret,
            public_out,
            scheme,
        } => generate(secret, public_out.as_deref(), *scheme, out),
        KeyCommand::Show { key } => show(key, out),
        KeyCommand::RegistrationProof {
            key,
            operator,
            deployment,
            root,
        } => registration_proof(key, operator, deployment.as_ref(), root.as_ref(), out),
    };
    match result {
        Ok(()) => EXIT_OK,
        Err(error) => {
            // Nothing more can be done about a stream that takes nothing.
            let _ = writeln!(err, "pubsub-node: {error}");
            error.exit_code()
        }
    }
}

/// The two lines a public key is printed as.
fn print_public(signer: &dyn Signer, out: &mut dyn Write) -> Result<(), KeyCommandError> {
    let key = signer.public_key();
    let text = key_text(signer.scheme(), &key).unwrap_or_default();
    writeln!(out, "{text}")
        .and_then(|()| writeln!(out, "{key}"))
        .and_then(|()| out.flush())
        .map_err(KeyCommandError::Output)
}

fn generate(
    secret: &Path,
    public: Option<&Path>,
    scheme: SignatureScheme,
    out: &mut dyn Write,
) -> Result<(), KeyCommandError> {
    if let Some(public) = public {
        if same_file(public, secret) {
            return Err(KeyCommandError::SameFile);
        }
        // Looked at before the secret is made, so that a path that is
        // taken does not leave a new secret key behind without its public
        // file. The write below refuses a path taken since.
        if public.symlink_metadata().is_ok() {
            return Err(KeyFileError::Exists {
                path: public.to_path_buf(),
            }
            .into());
        }
    }
    let signer = new_key(secret, scheme)?;
    let written = public.map_or(Ok(()), |public| {
        crate::crypto::keyfile::write_public_of(public, scheme, &signer.public_key())
    });
    // The key exists from here on: its public key is printed whatever
    // became of the public file.
    print_public(signer.as_ref(), out)?;
    written.map_err(|source| KeyCommandError::PublicNotWritten {
        secret: secret.to_path_buf(),
        source,
    })
}

/// Whether the two paths name one file, which need not exist: they are
/// one path, or the same file name in one directory once each directory
/// is resolved, so that `a.sk` and `./a.sk`, a path through `..` and a
/// path through a link to the directory are found.
///
/// A path whose directory does not exist names no file that could be
/// written, and is the same as no other.
fn same_file(one: &Path, other: &Path) -> bool {
    one == other
        || matches!((resolved(one), resolved(other)), (Some(one), Some(other)) if one == other)
}

/// `path` with its directory as the system resolves it. `None` if the
/// path ends in no file name or its directory cannot be resolved.
fn resolved(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let directory = match path.parent() {
        Some(directory) if !directory.as_os_str().is_empty() => directory,
        // A bare file name is in the directory the command runs in.
        _ => Path::new("."),
    };
    Some(directory.canonicalize().ok()?.join(name))
}

/// Makes a key of `scheme` and writes its secret key file at `secret`.
fn new_key(secret: &Path, scheme: SignatureScheme) -> Result<Box<dyn Signer>, KeyCommandError> {
    match scheme {
        SignatureScheme::Ed25519 => {
            let signer = Ed25519Signer::generate();
            write_new_secret(secret, &signer)?;
            Ok(Box::new(signer))
        }
        SignatureScheme::SlhDsaSha2_128s => new_slh_dsa_key(secret),
    }
}

#[cfg(feature = "pq-signatures")]
fn new_slh_dsa_key(secret: &Path) -> Result<Box<dyn Signer>, KeyCommandError> {
    use crate::crypto::slh_dsa::SlhDsaSigner;
    let signer = SlhDsaSigner::generate().map_err(|_| KeyCommandError::Random)?;
    crate::crypto::keyfile::write_new_slh_dsa_secret(secret, &signer)?;
    Ok(Box::new(signer))
}

#[cfg(not(feature = "pq-signatures"))]
fn new_slh_dsa_key(_: &Path) -> Result<Box<dyn Signer>, KeyCommandError> {
    Err(KeyCommandError::NotBuilt(SignatureScheme::SlhDsaSha2_128s))
}

fn show(key: &Path, out: &mut dyn Write) -> Result<(), KeyCommandError> {
    let signer = read_publisher_secret(key)?;
    print_public(signer.as_ref(), out)
}

fn registration_proof(
    key: &Path,
    operator: &[u8; 28],
    deployment: Option<&[u8; 28]>,
    root: Option<&[u8; 32]>,
    out: &mut dyn Write,
) -> Result<(), KeyCommandError> {
    let signer = read_secret(key)?;
    let signer: &dyn Signer = &signer;
    let proof = match deployment {
        Some(deployment) => sign_proof_v2(signer, deployment, operator, root),
        None => sign_proof(signer, operator),
    }
    .ok_or(KeyCommandError::NoProof)?;
    writeln!(out, "{}", hex::encode(proof))
        .and_then(|()| out.flush())
        .map_err(KeyCommandError::Output)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{parse_hash28, parse_scheme, run, KeyCommand};
    use crate::cip::bech32::decode_public_key;
    use crate::cip::registration::{verify_proof, verify_proof_v2};
    use crate::cli::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE};
    use crate::crypto::keyfile::{read_public, read_secret, write_new_secret, SECRET_HRP};
    use crate::crypto::scheme::SignatureScheme;
    use crate::{Ed25519Signer, Ed25519Verifier};

    /// What a command wrote and the code it ended with.
    struct Ran {
        code: u8,
        out: String,
        err: String,
    }

    fn ran(command: &KeyCommand) -> Ran {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(command, &mut out, &mut err);
        Ran {
            code,
            out: String::from_utf8(out).expect("standard output is UTF-8"),
            err: String::from_utf8(err).expect("standard error is UTF-8"),
        }
    }

    /// The public key a command printed: the Bech32 line and the hex line,
    /// which must say the same 32 bytes.
    fn printed_key(out: &str) -> [u8; 32] {
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "two lines: {out:?}");
        assert!(out.ends_with('\n'));
        assert!(lines[0].starts_with("pubsub1"), "{}", lines[0]);
        let from_bech32 = decode_public_key(lines[0]).expect("the first line is a Bech32 key");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[1], lines[1].to_lowercase());
        let from_hex = hex::decode(lines[1]).expect("the second line is hex");
        assert_eq!(from_bech32.as_slice(), from_hex.as_slice());
        from_bech32
    }

    fn generate(out: &Path, public_out: Option<&Path>) -> KeyCommand {
        KeyCommand::Generate {
            out: out.to_path_buf(),
            public_out: public_out.map(Path::to_path_buf),
            scheme: SignatureScheme::Ed25519,
        }
    }

    fn show(key: &Path) -> KeyCommand {
        KeyCommand::Show {
            key: key.to_path_buf(),
        }
    }

    /// A key file of the key of seed `[1; 32]`.
    fn seed_one_key(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("seed-one.sk");
        write_new_secret(&path, &Ed25519Signer::from_seed(&[1; 32])).expect("a key file");
        path
    }

    /// The public key of seed `[1; 32]`, as other code derives it.
    const SEED_ONE_PUBLIC: &str =
        "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const SEED_ONE_BECH32: &str =
        "pubsub132yw8ht5p8cetl2jmvknewjawt9xwzdlrk2pyxlnwjyqrdq0dawq6aq2vn";

    #[test]
    fn generate_writes_the_key_file_and_prints_bech32_then_hex() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let done = ran(&generate(&path, None));
        assert_eq!(done.code, EXIT_OK, "{}", done.err);
        assert!(done.err.is_empty());
        let printed = printed_key(&done.out);
        // The file holds the key whose public key was printed.
        let signer = read_secret(&path).expect("the file is a secret key file");
        assert_eq!(signer.public_key_bytes(), printed);
        // Two keys are two keys.
        let other = dir.path().join("other.sk");
        assert_ne!(printed_key(&ran(&generate(&other, None)).out), printed);
    }

    #[test]
    fn generate_refuses_to_overwrite() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        assert_eq!(ran(&generate(&path, None)).code, EXIT_OK);
        let before = std::fs::read(&path).expect("the key file");
        let again = ran(&generate(&path, None));
        assert_eq!(again.code, EXIT_USAGE);
        assert!(
            again.out.is_empty(),
            "nothing is printed for a key not made"
        );
        assert!(again.err.contains("already exists"), "{}", again.err);
        assert_eq!(std::fs::read(&path).expect("the key file"), before);
        // Whatever is at the path: a file that is no key is not replaced
        // either.
        let other = dir.path().join("notes.txt");
        std::fs::write(&other, b"not a key").expect("a file");
        assert_eq!(ran(&generate(&other, None)).code, EXIT_USAGE);
        assert_eq!(std::fs::read(&other).expect("the file"), b"not a key");
    }

    #[test]
    fn generate_writes_the_public_key_file_it_is_asked_for() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let secret = dir.path().join("node.sk");
        let public = dir.path().join("node.pub");
        let done = ran(&generate(&secret, Some(&public)));
        assert_eq!(done.code, EXIT_OK, "{}", done.err);
        let printed = printed_key(&done.out);
        let key = read_public(&public).expect("the file is a public key file");
        assert_eq!(key.as_bytes(), printed);
    }

    // A public file that cannot be written is found before a key is made:
    // no secret key is left behind whose public file is missing.
    #[test]
    fn generate_makes_no_key_when_the_public_file_is_taken() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let secret = dir.path().join("node.sk");
        let public = dir.path().join("node.pub");
        std::fs::write(&public, b"taken").expect("a file");
        let done = ran(&generate(&secret, Some(&public)));
        assert_eq!(done.code, EXIT_USAGE);
        assert!(done.out.is_empty());
        assert!(done.err.contains("already exists"), "{}", done.err);
        assert!(!secret.exists());
        assert_eq!(std::fs::read(&public).expect("the file"), b"taken");

        let same = ran(&generate(&secret, Some(&secret)));
        assert_eq!(same.code, EXIT_USAGE);
        assert!(same.out.is_empty());
        assert!(!secret.exists());
    }

    // The two files are one file however the two paths are written: no
    // key is made, where a check of the spelling alone would write the
    // secret key file and then find the public file's path taken by it.
    #[cfg(unix)]
    #[test]
    fn generate_makes_no_key_when_the_two_paths_reach_one_file() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let secret = dir.path().join("node.sk");
        std::fs::create_dir(dir.path().join("sub")).expect("a directory");
        std::os::unix::fs::symlink(dir.path(), dir.path().join("link")).expect("a link");
        for public in [
            dir.path().join("sub").join("..").join("node.sk"),
            dir.path().join("link").join("node.sk"),
            dir.path()
                .join("link")
                .join("sub")
                .join("..")
                .join("node.sk"),
        ] {
            assert_ne!(public, secret, "another spelling");
            for (out, public_out) in [(&secret, &public), (&public, &secret)] {
                let same = ran(&generate(out, Some(public_out)));
                assert_eq!(same.code, EXIT_USAGE, "{}", public.display());
                assert!(same.out.is_empty(), "no key is printed: {}", same.out);
                assert!(same.err.contains("same file"), "{}", same.err);
                assert!(!secret.exists(), "{}", public.display());
            }
        }
        // Two files of one name in two directories are two files.
        let public = dir.path().join("sub").join("node.sk");
        let done = ran(&generate(&secret, Some(&public)));
        assert_eq!(done.code, EXIT_OK, "{}", done.err);
        assert!(secret.exists() && public.exists());
    }

    // A public file that cannot be written once the key exists: the key is
    // printed, so it is not lost, and the command fails.
    #[test]
    fn a_public_file_that_fails_late_still_leaves_the_key_printed() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let secret = dir.path().join("node.sk");
        let public = dir.path().join("no-such-directory").join("node.pub");
        let done = ran(&generate(&secret, Some(&public)));
        assert_eq!(done.code, EXIT_USAGE);
        let printed = printed_key(&done.out);
        assert_eq!(
            read_secret(&secret)
                .expect("the secret key file was written")
                .public_key_bytes(),
            printed
        );
        assert!(done.err.contains("node.sk"), "{}", done.err);
        assert!(done.err.contains("was not"), "{}", done.err);
    }

    #[test]
    fn show_prints_what_generate_printed() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let generated = ran(&generate(&path, None));
        let shown = ran(&show(&path));
        assert_eq!(shown.code, EXIT_OK, "{}", shown.err);
        assert_eq!(shown.out, generated.out);
        assert!(shown.err.is_empty());
    }

    #[test]
    fn show_prints_the_public_key_of_a_known_seed() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let shown = ran(&show(&seed_one_key(dir.path())));
        assert_eq!(shown.code, EXIT_OK, "{}", shown.err);
        assert_eq!(shown.out, format!("{SEED_ONE_BECH32}\n{SEED_ONE_PUBLIC}\n"));
    }

    #[test]
    fn a_file_that_is_no_secret_key_file_is_refused_and_nothing_is_printed() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let secret = dir.path().join("node.sk");
        let public = dir.path().join("node.pub");
        assert_eq!(ran(&generate(&secret, Some(&public))).code, EXIT_OK);
        let garbage = dir.path().join("garbage.sk");
        std::fs::write(&garbage, b"pubsub_sk1notakey\n").expect("a file");
        for path in [
            dir.path().join("absent.sk"),
            public,
            garbage,
            dir.path().to_path_buf(),
        ] {
            for command in [
                show(&path),
                KeyCommand::RegistrationProof {
                    key: path.clone(),
                    operator: [0xdd; 28],
                    deployment: None,
                    root: None,
                },
            ] {
                let done = ran(&command);
                assert_eq!(done.code, EXIT_USAGE, "{}", path.display());
                assert!(done.out.is_empty());
                assert!(done.err.starts_with("pubsub-node: "), "{}", done.err);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_key_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = seed_one_key(dir.path());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("the mode is set");
        let shown = ran(&show(&path));
        assert_eq!(shown.code, EXIT_USAGE);
        assert!(shown.out.is_empty());
    }

    // The proof of a known key for a known operator, against the value
    // other code computes: an Ed25519 signature is a function of the key
    // and the signed bytes.
    #[test]
    fn the_registration_proof_of_a_known_key_is_pinned_and_verifies() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let operator = [0xdd; 28];
        let done = ran(&KeyCommand::RegistrationProof {
            key: seed_one_key(dir.path()),
            operator,
            deployment: None,
            root: None,
        });
        assert_eq!(done.code, EXIT_OK, "{}", done.err);
        assert_eq!(
            done.out,
            "2b2d55ffdf7a0108945c39e6f357e3015973c5fb549cb5d28946b16e662ce7cc\
             9bb27e0e6e9c22c2343cb3328d63de531c9d6623fb799e89f9f5212d8807670d\n"
        );
        let proof = hex::decode(done.out.trim_end()).expect("the proof is hex");
        let node_id: [u8; 32] = hex::decode(SEED_ONE_PUBLIC)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        assert!(verify_proof(&Ed25519Verifier, &node_id, &operator, &proof));
        // For that operator and no other.
        assert!(!verify_proof(
            &Ed25519Verifier,
            &node_id,
            &[0xde; 28],
            &proof
        ));
    }

    #[test]
    fn the_registration_proof_of_a_new_key_verifies() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let node_id = printed_key(&ran(&generate(&path, None)).out);
        let operator = [0x07; 28];
        let done = ran(&KeyCommand::RegistrationProof {
            key: path.clone(),
            operator,
            deployment: None,
            root: None,
        });
        assert_eq!(done.code, EXIT_OK, "{}", done.err);
        assert_eq!(done.out.len(), 129, "128 digits and a line end");
        let proof = hex::decode(done.out.trim_end()).expect("the proof is hex");
        assert!(verify_proof(&Ed25519Verifier, &node_id, &operator, &proof));

        // With a deployment, version 2: for that deployment and root.
        let (deployment, root) = ([0xd0; 28], [0x41; 32]);
        let done = ran(&KeyCommand::RegistrationProof {
            key: path,
            operator,
            deployment: Some(deployment),
            root: Some(root),
        });
        assert_eq!(done.code, EXIT_OK, "{}", done.err);
        let proof = hex::decode(done.out.trim_end()).expect("the proof is hex");
        assert!(verify_proof_v2(
            &Ed25519Verifier,
            &deployment,
            &node_id,
            &operator,
            Some(&root),
            &proof
        ));
        assert!(!verify_proof(&Ed25519Verifier, &node_id, &operator, &proof));
    }

    // Nothing a key command prints holds the secret key: neither the text
    // of the key file nor the seed in hexadecimal digits.
    #[test]
    fn no_command_prints_the_secret_key() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let public = dir.path().join("node.pub");
        let mut printed = String::new();
        for command in [
            generate(&path, Some(&public)),
            generate(&path, None),
            show(&path),
            KeyCommand::RegistrationProof {
                key: path.clone(),
                operator: [0xdd; 28],
                deployment: None,
                root: None,
            },
        ] {
            let done = ran(&command);
            printed.push_str(&done.out);
            printed.push_str(&done.err);
        }
        let file = std::fs::read_to_string(&path).expect("the key file");
        let secret_text = file.trim_end();
        assert!(secret_text.starts_with(SECRET_HRP));
        assert!(!printed.contains(SECRET_HRP), "{printed}");
        assert!(!printed.contains(secret_text));
        let seed = crate::cip::bech32::decode(SECRET_HRP, secret_text).expect("the seed");
        assert!(!printed.contains(&hex::encode(seed.as_slice())));
    }

    /// A stream that takes nothing.
    struct Closed;

    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    /// A stream that takes everything and cannot hand it on.
    struct Stuck(Vec<u8>);

    impl std::io::Write for Stuck {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    // What was written and not handed on was not printed: a command does
    // not end well on a result that may still be in a buffer.
    #[test]
    fn a_result_that_stays_in_a_buffer_is_a_failure_of_the_run() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = seed_one_key(dir.path());
        for command in [
            show(&path),
            KeyCommand::RegistrationProof {
                key: path.clone(),
                operator: [0xdd; 28],
                deployment: None,
                root: None,
            },
        ] {
            let mut err = Vec::new();
            assert_eq!(
                run(&command, &mut Stuck(Vec::new()), &mut err),
                EXIT_FAILURE
            );
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn a_result_that_cannot_be_printed_is_a_failure_of_the_run() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = seed_one_key(dir.path());
        let mut err = Vec::new();
        assert_eq!(run(&show(&path), &mut Closed, &mut err), EXIT_FAILURE);
        assert!(!err.is_empty());
        // And a failure that cannot be reported is one all the same.
        assert_eq!(
            run(
                &show(&dir.path().join("absent.sk")),
                &mut Closed,
                &mut Closed
            ),
            EXIT_USAGE
        );
    }

    #[test]
    fn a_scheme_is_named_as_the_node_names_it() {
        assert_eq!(parse_scheme("ed25519"), Ok(SignatureScheme::Ed25519));
        assert_eq!(
            parse_scheme("slh-dsa-sha2-128s"),
            Ok(SignatureScheme::SlhDsaSha2_128s)
        );
        let refused = parse_scheme("rsa").expect_err("no such scheme");
        assert!(refused.contains("ed25519") && refused.contains("slh-dsa-sha2-128s"));
        assert!(
            !refused.contains("rsa"),
            "the refusal does not repeat the text"
        );
    }

    fn generate_slh(out: &Path, public_out: Option<&Path>) -> KeyCommand {
        KeyCommand::Generate {
            out: out.to_path_buf(),
            public_out: public_out.map(Path::to_path_buf),
            scheme: SignatureScheme::SlhDsaSha2_128s,
        }
    }

    #[cfg(feature = "pq-signatures")]
    #[test]
    fn an_slh_dsa_publisher_key_is_generated_shown_and_refused_as_a_node_key() {
        use crate::crypto::keyfile::{read_public_of, read_publisher_secret};
        use crate::crypto::scheme::parse_key_text;

        let dir = tempfile::tempdir().expect("a directory for the test");
        let secret = dir.path().join("publisher.sk");
        let public = dir.path().join("publisher.pub");
        let generated = ran(&generate_slh(&secret, Some(&public)));
        assert_eq!((generated.code, generated.err.as_str()), (EXIT_OK, ""));
        let lines: Vec<&str> = generated.out.lines().collect();
        assert_eq!(lines.len(), 2);
        let (scheme, key) = parse_key_text(lines[0]).expect("the first line is the text form");
        assert_eq!(scheme, SignatureScheme::SlhDsaSha2_128s);
        assert_eq!(lines[1], hex::encode(key.as_bytes()));
        assert_eq!(
            read_public_of(&public).expect("the public file reads"),
            (scheme, key.clone())
        );
        let signer = read_publisher_secret(&secret).expect("the secret file reads");
        assert_eq!((signer.scheme(), signer.public_key()), (scheme, key));

        let shown = ran(&show(&secret));
        assert_eq!(
            (shown.code, shown.out.as_str()),
            (EXIT_OK, generated.out.as_str())
        );

        // The node's own key is Ed25519: a registration proof is refused,
        // and the refusal names the scheme and nothing of the file.
        let proof = ran(&KeyCommand::RegistrationProof {
            key: secret.clone(),
            operator: [0xdd; 28],
            deployment: None,
            root: None,
        });
        assert_eq!(proof.code, EXIT_USAGE);
        assert!(proof.out.is_empty());
        assert!(proof.err.contains("slh-dsa-sha2-128s"), "{}", proof.err);
        let content = std::fs::read_to_string(&secret).expect("the secret file");
        let digits = content
            .trim_end()
            .split_once(' ')
            .expect("a scheme field")
            .1;
        assert!(!proof.err.contains(&digits[..16]));
    }

    #[cfg(not(feature = "pq-signatures"))]
    #[test]
    fn a_build_without_the_feature_makes_no_slh_dsa_key() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let secret = dir.path().join("publisher.sk");
        let refused = ran(&generate_slh(&secret, None));
        assert_eq!(refused.code, EXIT_USAGE);
        assert!(refused.out.is_empty());
        assert!(refused.err.contains("pq-signatures"), "{}", refused.err);
        assert!(!secret.exists(), "nothing is written");
    }

    #[test]
    fn an_operator_hash_is_fifty_six_hex_digits() {
        assert_eq!(parse_hash28(&"dd".repeat(28)), Ok([0xdd; 28]));
        assert_eq!(parse_hash28(&"DD".repeat(28)), Ok([0xdd; 28]));
        for text in [
            String::new(),
            "dd".repeat(27),
            "dd".repeat(29),
            format!("{}d", "dd".repeat(27)),
            format!("{}zz", "dd".repeat(27)),
            format!(" {}", "dd".repeat(28)),
        ] {
            assert!(parse_hash28(&text).is_err(), "{text:?}");
        }
    }
}
