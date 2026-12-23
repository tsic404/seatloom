use seatloom_core::credential::{
    CredentialClaims, CredentialError, CredentialSigner, MAX_CREDENTIAL_TTL_NS,
};
use seatloom_core::{ProcessVerifier, StaticProcessVerifier};

fn claims() -> CredentialClaims {
    CredentialClaims {
        issuer_generation: 4,
        login_instance: 1,
        login_generation: 2,
        process_pid: 100,
        process_start_time: 55,
        uid: 1000,
        role: 1,
        purpose: 1,
        domain: 7,
        seat: 3,
        issued_at_ns: 1_000,
        expires_at_ns: 1_000 + MAX_CREDENTIAL_TTL_NS,
        nonce: [3u8; 16],
        renderer_generation: 1,
    }
}

#[test]
fn credential_roundtrip_and_tamper_detection() {
    let signer = CredentialSigner::new([9u8; 32], 4);
    assert_eq!(signer.issuer_generation(), 4);
    let bytes = signer.issue(&claims()).expect("issue");
    let decoded = signer.verify(&bytes).expect("verify");
    assert_eq!(decoded, claims());

    let mut tampered = bytes.clone();
    tampered[20] ^= 0x40;
    assert_eq!(signer.verify(&tampered), Err(CredentialError::BadSignature));

    let mut truncated = bytes.clone();
    truncated.pop();
    assert_eq!(signer.verify(&truncated), Err(CredentialError::Malformed));

    let other_signer = CredentialSigner::new([8u8; 32], 4);
    assert_eq!(
        other_signer.verify(&bytes),
        Err(CredentialError::BadSignature)
    );
}

#[test]
fn credential_ttl_is_capped() {
    let signer = CredentialSigner::random(1);
    let mut bad = claims();
    bad.expires_at_ns = bad.issued_at_ns + MAX_CREDENTIAL_TTL_NS + 1;
    assert_eq!(signer.issue(&bad), Err(CredentialError::Malformed));
    bad.expires_at_ns = bad.issued_at_ns - 1;
    assert_eq!(signer.issue(&bad), Err(CredentialError::Malformed));
}

#[test]
fn static_process_verifier_matches_exact_instance() {
    let verifier = StaticProcessVerifier::new();
    verifier.add(100, 55, 1000);
    assert!(verifier.verify(100, 55, 1000));
    assert!(!verifier.verify(100, 56, 1000));
    assert!(!verifier.verify(100, 55, 1001));
    assert!(!verifier.verify(101, 55, 1000));
    verifier.remove(100);
    assert!(!verifier.verify(100, 55, 1000));
}
