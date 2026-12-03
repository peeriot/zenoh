//
// Copyright (c) 2023 ZettaScale Technology
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Apache License, Version 2.0
// which is available at https://www.apache.org/licenses/LICENSE-2.0.
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
// Contributors:
//   ZettaScale Zenoh Team, <zenoh@zettascale.tech>
//

//! `WebPkiVerifierAnyServerName` under an aws-lc-rs default provider whose
//! only signature algorithm is a custom one: chain and handshake signature
//! both verify through it.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::{
    client::danger::ServerCertVerifier,
    crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm},
    SignatureScheme,
};

/// Verifications through `CountingP521`.
static USES: AtomicUsize = AtomicUsize::new(0);

/// ECDSA P-521 with SHA-512 under a type of the test's own: aws-lc-rs
/// verifies, and each use is counted.
#[derive(Debug)]
struct CountingP521;

impl SignatureVerificationAlgorithm for CountingP521 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        USES.fetch_add(1, Ordering::Relaxed);
        webpki::aws_lc_rs::ECDSA_P521_SHA512.verify_signature(public_key, message, signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        webpki::aws_lc_rs::ECDSA_P521_SHA512.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        webpki::aws_lc_rs::ECDSA_P521_SHA512.signature_alg_id()
    }
}

static ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&CountingP521],
    mapping: &[(SignatureScheme::ECDSA_NISTP521_SHA512, &[&CountingP521])],
};

fn install_provider() {
    let provider = CryptoProvider {
        signature_verification_algorithms: ALGORITHMS,
        ..aws_lc_rs::default_provider()
    };
    // Only the first test to get here installs it; the provider is the same.
    provider.install_default().ok();
}

#[test]
fn verifier_offers_the_providers_schemes() {
    install_provider();
    let chain = common::p521_chain();
    assert_eq!(
        common::verifier(&chain).supported_verify_schemes(),
        vec![SignatureScheme::ECDSA_NISTP521_SHA512]
    );
}

#[test]
fn chain_and_handshake_verify_through_the_providers_algorithm() {
    install_provider();
    let chain = common::p521_chain();

    let before = USES.load(Ordering::Relaxed);
    common::verify_chain(&common::verifier(&chain), &chain).unwrap();
    let after_chain = USES.load(Ordering::Relaxed);
    assert!(
        after_chain > before,
        "the chain bypassed the provider's algorithm"
    );

    common::handshake(&chain, common::verifier(&chain)).unwrap();
    // The leaf's certificate signature and the server's CertificateVerify.
    assert!(
        USES.load(Ordering::Relaxed) >= after_chain + 2,
        "the handshake bypassed the provider's algorithm"
    );
}
