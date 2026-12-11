//
// Copyright (c) 2026 ZettaScale Technology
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

// Two peers without multilink that dial each other at the same time end up with one transport each,
// on the same single link, and messages pass both ways on it.
//
// A transport without multilink keeps the one link it was created with, so of the two links one
// must win on both sides: a peer that kept the other one would send on a link the other side
// dropped.
#![cfg(feature = "transport_tcp")]

use std::{
    any::Any,
    convert::TryFrom,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use zenoh_core::ztimeout;
use zenoh_link::Link;
use zenoh_protocol::{
    core::{CongestionControl, EndPoint, Priority, WhatAmI, ZenohIdProto},
    network::{push::ext::QoSType, NetworkMessage, NetworkMessageMut, Push},
};
use zenoh_result::ZResult;
use zenoh_test::get_free_tcp_port;
use zenoh_transport::{
    multicast::TransportMulticast,
    unicast::{test_helpers::make_transport_manager_builder, TransportUnicast},
    TransportEventHandler, TransportManager, TransportMulticastEventHandler, TransportPeer,
    TransportPeerEventHandler,
};

const TIMEOUT: Duration = Duration::from_secs(60);
const SLEEP: Duration = Duration::from_millis(10);
// Each round dials anew, to meet the different interleavings of the two handshakes
const ROUNDS: usize = 20;

struct SHPeer {
    received: Arc<AtomicUsize>,
}

impl TransportEventHandler for SHPeer {
    fn new_unicast(
        &self,
        _peer: TransportPeer,
        _transport: TransportUnicast,
    ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
        Ok(Arc::new(SCPeer {
            received: self.received.clone(),
        }))
    }

    fn new_multicast(
        &self,
        _transport: TransportMulticast,
    ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
        panic!("the test opens no multicast transport");
    }
}

struct SCPeer {
    received: Arc<AtomicUsize>,
}

impl TransportPeerEventHandler for SCPeer {
    fn handle_message(&self, _message: NetworkMessageMut) -> ZResult<()> {
        self.received.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn new_link(&self, _link: Link) {}

    fn del_link(&self, _link: Link) {}

    fn closed(&self) {}

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct Peer {
    zid: ZenohIdProto,
    manager: TransportManager,
    endpoint: EndPoint,
    received: Arc<AtomicUsize>,
}

async fn start_peer(id: u8) -> Peer {
    let zid = ZenohIdProto::try_from([id]).unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    // one link per transport: multilink is not negotiated
    let unicast = make_transport_manager_builder(
        #[cfg(feature = "transport_multilink")]
        1,
        false,
    );
    let manager = TransportManager::builder()
        .whatami(WhatAmI::Peer)
        .zid(zid)
        .unicast(unicast)
        .build_test(Arc::new(SHPeer {
            received: received.clone(),
        }))
        .unwrap();
    let endpoint: EndPoint = format!("tcp/127.0.0.1:{}", get_free_tcp_port())
        .parse()
        .unwrap();
    ztimeout!(manager.add_listener(endpoint.clone())).unwrap();
    Peer {
        zid,
        manager,
        endpoint,
        received,
    }
}

// The peer's only link to `other`, once it has a transport to it with exactly one link
async fn get_only_link(peer: &Peer, other: &Peer) -> Option<Link> {
    let transport = peer.manager.get_transport_unicast(&other.zid).await?;
    let mut links = transport.get_links().ok()?;
    if links.len() == 1 {
        links.pop()
    } else {
        None
    }
}

async fn send_one_message(from: &Peer, to: &Peer) {
    let message = NetworkMessage::from(Push {
        wire_expr: "test".into(),
        ext_qos: QoSType::new(Priority::Control, CongestionControl::Block, false),
        ..Push::from(vec![0u8; 8])
    });
    let transport = from.manager.get_transport_unicast(&to.zid).await.unwrap();
    assert!(transport.schedule(message.clone().as_mut()).unwrap());
    ztimeout!(async {
        while to.received.load(Ordering::Acquire) < 1 {
            tokio::time::sleep(SLEEP).await;
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_tcp_simultaneous_single_link() {
    zenoh_util::init_log_from_env_or("error");

    for round in 0..ROUNDS {
        println!("[{round}] L and H dial each other");
        let l = start_peer(1).await;
        let h = start_peer(2).await;
        let (l_opened, h_opened) = ztimeout!(async {
            tokio::join!(
                l.manager.open_transport_unicast(h.endpoint.clone()),
                h.manager.open_transport_unicast(l.endpoint.clone()),
            )
        });
        println!(
            "[{round}] L's open succeeded: {}, H's: {}",
            l_opened.is_ok(),
            h_opened.is_ok()
        );

        println!("[{round}] Both sides settle on the same link");
        ztimeout!(async {
            let mut same_link = false;
            while !same_link {
                tokio::time::sleep(SLEEP).await;
                let l_link = get_only_link(&l, &h).await;
                let h_link = get_only_link(&h, &l).await;
                same_link = matches!((&l_link, &h_link), (Some(l_link), Some(h_link))
                    if l_link.src == h_link.dst && l_link.dst == h_link.src);
                if !same_link {
                    println!("[{round}] L's link: {l_link:?}, H's link: {h_link:?}");
                }
            }
        });

        println!("[{round}] Messages pass both ways");
        send_one_message(&l, &h).await;
        send_one_message(&h, &l).await;

        ztimeout!(l.manager.close());
        ztimeout!(h.manager.close());
    }
}
