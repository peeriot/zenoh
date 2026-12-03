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

//! `WebPkiVerifierAnyServerName` under the ring default provider refuses the
//! P-521 chain that `verifier_custom_provider` accepts.

mod common;

use rustls::{client::danger::ServerCertVerifier, crypto::ring, SignatureScheme};

fn install_provider() {
    // Only the first test to get here installs it; the provider is the same.
    ring::default_provider().install_default().ok();
}

#[test]
fn verifier_omits_schemes_the_provider_lacks() {
    install_provider();
    let chain = common::p521_chain();
    assert!(!common::verifier(&chain)
        .supported_verify_schemes()
        .contains(&SignatureScheme::ECDSA_NISTP521_SHA512));
}

#[test]
fn chain_and_handshake_are_refused() {
    install_provider();
    let chain = common::p521_chain();
    assert!(matches!(
        common::verify_chain(&common::verifier(&chain), &chain),
        Err(rustls::Error::InvalidCertificate(_))
    ));
    assert!(common::handshake(&chain, common::verifier(&chain)).is_err());
}
