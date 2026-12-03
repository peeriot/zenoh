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

//! A P-521 chain and an in-memory TLS 1.3 handshake for the verifier tests.
//! Each test binary installs its own process-default provider.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ECDSA_P521_SHA512,
};
use rustls::{
    client::danger::ServerCertVerifier,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    version::TLS13,
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
};
use zenoh_link_commons::tls::WebPkiVerifierAnyServerName;

const SERVER_NAME: &str = "node";
/// Round trips a TLS 1.3 handshake needs, with room to spare.
const HANDSHAKE_ROUNDS: usize = 8;

/// A root and a leaf it signed, both ECDSA P-521 with SHA-512, which the
/// rustls ring provider does not verify.
pub struct Chain {
    pub root: CertificateDer<'static>,
    pub leaf: CertificateDer<'static>,
    pub leaf_key: PrivateKeyDer<'static>,
}

pub fn p521_chain() -> Chain {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P521_SHA512).unwrap();
    let root = CertifiedIssuer::self_signed(root_params, root_key).unwrap();

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P521_SHA512).unwrap();
    let leaf = CertificateParams::new(vec![SERVER_NAME.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &root)
        .unwrap();

    Chain {
        root: root.der().clone(),
        leaf: leaf.der().clone(),
        leaf_key: PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    }
}

/// The verifier over the chain's root, built under the installed provider.
pub fn verifier(chain: &Chain) -> WebPkiVerifierAnyServerName {
    let mut roots = RootCertStore::empty();
    roots.add(chain.root.clone()).unwrap();
    WebPkiVerifierAnyServerName::new(roots)
}

pub fn verify_chain(
    verifier: &WebPkiVerifierAnyServerName,
    chain: &Chain,
) -> Result<(), rustls::Error> {
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    verifier
        .verify_server_cert(&chain.leaf, &[], &name, &[], UnixTime::now())
        .map(drop)
}

/// A TLS 1.3 handshake between a client on `verifier` and an aws-lc-rs
/// server presenting the chain's leaf.
pub fn handshake(
    chain: &Chain,
    verifier: WebPkiVerifierAnyServerName,
) -> Result<(), rustls::Error> {
    let client_config = ClientConfig::builder_with_protocol_versions(&[&TLS13])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let server_config =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![chain.leaf.clone()], chain.leaf_key.clone_key())?;

    let name = ServerName::try_from(SERVER_NAME).unwrap();
    let mut client = Connection::Client(ClientConnection::new(Arc::new(client_config), name)?);
    let mut server = Connection::Server(ServerConnection::new(Arc::new(server_config))?);
    for _ in 0..HANDSHAKE_ROUNDS {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
    }
    panic!("the handshake did not finish in {HANDSHAKE_ROUNDS} rounds");
}

/// Moves `from`'s pending records to `to`, which processes them.
fn transfer(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
    let mut records = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut records).unwrap();
    }
    let mut pending = records.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending).unwrap();
    }
    to.process_new_packets()?;
    Ok(())
}
