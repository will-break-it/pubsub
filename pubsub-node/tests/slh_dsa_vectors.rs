//! The acceptance test of the SLH-DSA dependency (ADR 0065): the NIST ACVP
//! known answers for SLH-DSA-SHA2-128s, and CIP-0206's vectors for the
//! scheme.
//!
//! The vectors are vendored under `tests/vectors/slh-dsa/`; the README
//! there says where they come from. The NIST signing and verification
//! groups use context strings, which the node never does: those are run
//! through the dependency itself, and every case with an empty context
//! through the node's own signer and verifier as well.

#![cfg(feature = "pq-signatures")]

use std::path::Path;

use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::{SerDes, Signer as _, Verifier as _};
use pubsub_node::crypto::scheme::{parse_key_text, KeyTextError, SignatureScheme};
use pubsub_node::crypto::slh_dsa::{SlhDsaSigner, SlhDsaVerifier};
use pubsub_node::crypto::{PublicKey, Signature, Signer, Verifier};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/slh-dsa")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("the vendored vectors");
    serde_json::from_str(&text).expect("JSON")
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().expect("a hex field")).expect("hex")
}

fn array<const N: usize>(case: &Value, field: &str) -> [u8; N] {
    bytes(case, field).try_into().expect("the field's length")
}

/// Every test of every group of the vendored file `name`, with its group.
fn cases(name: &str) -> Vec<(Value, Value)> {
    let file = vectors(name);
    let mut cases = Vec::new();
    for group in file["testGroups"].as_array().expect("groups") {
        assert_eq!(group["parameterSet"], "SLH-DSA-SHA2-128s");
        for case in group["tests"].as_array().expect("tests") {
            cases.push((group.clone(), case.clone()));
        }
    }
    assert!(!cases.is_empty(), "{name} holds tests");
    cases
}

/// A random source that hands out the bytes it was given: what the hedged
/// signing vectors use as their randomness.
struct Given(Vec<u8>);

impl rand::RngCore for Given {
    fn next_u32(&mut self) -> u32 {
        unreachable!("only bytes are asked for")
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!("only bytes are asked for")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert!(
            dest.len() <= self.0.len(),
            "more randomness than the vector gives"
        );
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand::CryptoRng for Given {}

#[test]
fn key_generation_gives_nists_keys() {
    let cases = cases("SLH-DSA-SHA2-128s-keyGen.json");
    assert_eq!(cases.len(), 10);
    for (_, case) in cases {
        let signer = SlhDsaSigner::from_seeds(
            &array(&case, "skSeed"),
            &array(&case, "skPrf"),
            &array(&case, "pkSeed"),
        );
        assert_eq!(
            signer.public_key_bytes().to_vec(),
            bytes(&case, "pk"),
            "{}",
            case["tcId"]
        );
        assert_eq!(
            signer.secret().to_vec(),
            bytes(&case, "sk"),
            "{}",
            case["tcId"]
        );
        // The secret as a key file holds it reads back to the same key.
        let again = SlhDsaSigner::from_secret(&bytes(&case, "sk")).expect("NIST's secret");
        assert_eq!(again.public_key_bytes(), signer.public_key_bytes());
    }
}

#[test]
fn signing_gives_nists_signatures() {
    let cases = cases("SLH-DSA-SHA2-128s-sigGen.json");
    let mut empty_context = 0;
    for (group, case) in &cases {
        let id = &case["tcId"];
        let key = slh::PrivateKey::try_from_bytes(array(case, "sk")).expect("NIST's secret");
        let message = bytes(case, "message");
        let context = bytes(case, "context");
        let expected = bytes(case, "signature");
        let signature = if group["deterministic"] == true {
            key.try_sign_with_rng(&mut Given(Vec::new()), &message, &context, false)
        } else {
            let randomness = bytes(case, "additionalRandomness");
            key.try_sign_with_rng(&mut Given(randomness), &message, &context, true)
        }
        .expect("signed");
        assert_eq!(signature.to_vec(), expected, "{id}");
        if context.is_empty() && group["deterministic"] == true {
            // The node's signer is the deterministic variant with an empty
            // context: it gives the same signature.
            let signer = SlhDsaSigner::from_secret(&bytes(case, "sk")).expect("NIST's secret");
            assert_eq!(
                signer.sign(&message).as_bytes(),
                expected.as_slice(),
                "{id}"
            );
            empty_context += 1;
        }
    }
    assert_eq!(cases.len(), 14);
    assert_eq!(
        empty_context, 1,
        "one deterministic case has an empty context"
    );
}

#[test]
fn verification_gives_nists_verdicts() {
    let cases = cases("SLH-DSA-SHA2-128s-sigVer.json");
    let (mut passed, mut failed) = (0, 0);
    for (_, case) in &cases {
        let id = &case["tcId"];
        let key = slh::PublicKey::try_from_bytes(array(case, "pk")).expect("any 32 bytes");
        let message = bytes(case, "message");
        let context = bytes(case, "context");
        let signature = bytes(case, "signature");
        let verdict = <&[u8; slh::SIG_LEN]>::try_from(signature.as_slice())
            .is_ok_and(|signature| key.verify(&message, signature, &context));
        let expected = case["testPassed"].as_bool().expect("a verdict");
        assert_eq!(verdict, expected, "{id}: {}", case["reason"]);
        if expected {
            passed += 1;
        } else {
            failed += 1;
        }
        if context.is_empty() {
            let node = SlhDsaVerifier.verify(
                &PublicKey::new(bytes(case, "pk")),
                &message,
                &Signature::new(signature),
            );
            assert_eq!(node.is_ok(), expected, "{id}");
        }
    }
    assert_eq!((passed, failed), (2, 12));
}

// CIP-0206's vectors for the scheme: the public key object reads as the
// node's text form of a key, the signature object's body verifies over the
// message under the node's verifier and its spoiled copies do not, and
// every malformed object is refused.
#[test]
fn cip_0206s_vectors_hold_for_the_scheme() {
    let file = vectors("cip-0206-slh-dsa-sha2-128s.json");
    let message = hex::decode(file["message"].as_str().expect("hex")).expect("hex");
    let object = |text: &Value| hex::decode(text.as_str().expect("hex")).expect("hex");

    let encodings = file["encoding"].as_array().expect("encodings");
    assert_eq!(encodings.len(), 2);
    for entry in encodings {
        let bytes = object(&entry["object"]);
        assert_eq!(&bytes[..3], [0x01, 0x00, 0x04], "version 1, identifier 4");
        assert_eq!(
            u64::try_from(bytes.len() - 4).expect("a length"),
            entry["bodyLength"].as_u64().expect("a length")
        );
        let text = entry["object"].as_str().expect("hex");
        match entry["kind"].as_u64() {
            Some(1) => {
                let (scheme, key) = parse_key_text(text).expect("a public key");
                assert_eq!(scheme, SignatureScheme::SlhDsaSha2_128s);
                assert_eq!(key.as_bytes(), &bytes[4..]);
            }
            Some(2) => assert_eq!(parse_key_text(text), Err(KeyTextError::NotAPublicKey)),
            other => panic!("kind {other:?}"),
        }
    }

    let verifications = file["verification"].as_array().expect("verifications");
    assert_eq!(verifications.len(), 3);
    for entry in verifications {
        let (_, key) = parse_key_text(entry["publicKey"].as_str().expect("hex")).expect("a key");
        let signature = object(&entry["signature"]);
        assert_eq!(&signature[..4], [0x01, 0x00, 0x04, 0x02]);
        let signed = object(&entry["message"]);
        let verdict = SlhDsaVerifier
            .verify(&key, &signed, &Signature::new(signature[4..].to_vec()))
            .is_ok();
        assert_eq!(
            Value::Bool(verdict),
            entry["expected"],
            "{}",
            entry["description"]
        );
        assert_eq!(signed.len(), message.len());
    }

    let rejections = file["rejection"].as_array().expect("rejections");
    assert_eq!(rejections.len(), 4);
    for entry in rejections {
        assert!(
            parse_key_text(entry["object"].as_str().expect("hex")).is_err(),
            "{}",
            entry["description"]
        );
    }
}
