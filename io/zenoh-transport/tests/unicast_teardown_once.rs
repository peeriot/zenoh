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

// A transport is torn down once, however many paths ask for it: a second teardown must neither
// report the transport closed again nor remove the newer transport with the same peer.
//
// When a transport's last link fails, `del_link` runs the peer's `del_link` callback, which can be
// slow (the routing layer under load), and only then tears the transport down. If the transport is
// closed meanwhile (here by the user; also by an open that replaces it), that teardown completes
// first, and the peer can connect again. The teardown that `del_link` asks for afterwards must
// leave the new transport alone.
#![cfg(feature = "transport_tcp")]

use std::{
    any::Any,
    convert::TryFrom,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use tokio::{
    net::{TcpListener, TcpStream},
    task::AbortHandle,
};
use zenoh_core::ztimeout;
use zenoh_link::Link;
use zenoh_protocol::{
    core::{EndPoint, WhatAmI, ZenohIdProto},
    network::NetworkMessageMut,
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
// How long the test watches B after its held del_link callback returned: the rest of that
// `del_link` (closing the link, asking for the teardown) takes far less.
const AFTER_DEL_LINK: Duration = Duration::from_secs(1);

// Holds the first del_link callback of a peer until the test releases it
#[derive(Default)]
struct DelLinkGate {
    held: AtomicBool,
    released: AtomicBool,
    returned: AtomicBool,
}

struct SHPeer {
    closed: Arc<AtomicUsize>,
    gate: Arc<DelLinkGate>,
}

impl TransportEventHandler for SHPeer {
    fn new_unicast(
        &self,
        _peer: TransportPeer,
        _transport: TransportUnicast,
    ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
        Ok(Arc::new(SCPeer {
            closed: self.closed.clone(),
            gate: self.gate.clone(),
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
    closed: Arc<AtomicUsize>,
    gate: Arc<DelLinkGate>,
}

impl TransportPeerEventHandler for SCPeer {
    fn handle_message(&self, _message: NetworkMessageMut) -> ZResult<()> {
        Ok(())
    }

    fn new_link(&self, _link: Link) {}

    fn del_link(&self, _link: Link) {
        // Called from spawn_blocking
        if !self.gate.held.swap(true, Ordering::AcqRel) {
            while !self.gate.released.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.gate.returned.store(true, Ordering::Release);
        }
    }

    fn closed(&self) {
        self.closed.fetch_add(1, Ordering::AcqRel);
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// Forwards TCP connections to `target` and can drop all of them at once, like a cable pulled out.
struct TcpProxy {
    port: u16,
    connections: Arc<Mutex<Vec<AbortHandle>>>,
}

impl TcpProxy {
    async fn start(target: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(Mutex::new(vec![]));
        let c_connections = connections.clone();
        tokio::spawn(async move {
            loop {
                let (mut inbound, _) = listener.accept().await.unwrap();
                let mut outbound = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
                let task = tokio::spawn(async move {
                    // ends when either side closes, or when the test cuts the connection
                    let _copied = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                });
                c_connections.lock().unwrap().push(task.abort_handle());
            }
        });
        Self { port, connections }
    }

    // Closes both sockets of every connection.
    fn cut(&self) {
        for connection in self.connections.lock().unwrap().drain(..) {
            connection.abort();
        }
    }
}

fn make_peer(
    zid: ZenohIdProto,
    closed: Arc<AtomicUsize>,
    gate: Arc<DelLinkGate>,
) -> TransportManager {
    // one link per transport: multilink is not negotiated
    let unicast = make_transport_manager_builder(
        #[cfg(feature = "transport_multilink")]
        1,
        false,
    );
    TransportManager::builder()
        .whatami(WhatAmI::Peer)
        .zid(zid)
        .unicast(unicast)
        .build_test(Arc::new(SHPeer { closed, gate }))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_tcp_teardown_once() {
    zenoh_util::init_log_from_env_or("error");

    // [A] dials [B] through a proxy. B's first del_link callback waits for the test.
    let a_zid = ZenohIdProto::try_from([1]).unwrap();
    let b_zid = ZenohIdProto::try_from([2]).unwrap();
    let a_gate = DelLinkGate {
        released: AtomicBool::new(true),
        ..DelLinkGate::default()
    };
    let a = make_peer(a_zid, Arc::default(), Arc::new(a_gate));
    let b_closed = Arc::new(AtomicUsize::new(0));
    let b_gate = Arc::new(DelLinkGate::default());
    let b = make_peer(b_zid, b_closed.clone(), b_gate.clone());

    let b_port = get_free_tcp_port();
    let listener: EndPoint = format!("tcp/127.0.0.1:{b_port}").parse().unwrap();
    ztimeout!(b.add_listener(listener)).unwrap();
    let proxy = TcpProxy::start(b_port).await;
    let endpoint: EndPoint = format!("tcp/127.0.0.1:{}", proxy.port).parse().unwrap();

    println!("[1] A opens a transport to B");
    ztimeout!(a.open_transport_unicast(endpoint.clone())).unwrap();
    let b_old = ztimeout!(async {
        loop {
            if let Some(transport) = b.get_transport_unicast(&a_zid).await {
                break transport;
            }
            tokio::time::sleep(SLEEP).await;
        }
    });

    println!("[2] The link drops; B's del_link callback is held");
    proxy.cut();
    ztimeout!(async {
        while !b_gate.held.load(Ordering::Acquire) {
            tokio::time::sleep(SLEEP).await;
        }
    });

    println!("[3] B's old transport is closed meanwhile");
    ztimeout!(b_old.close()).unwrap();
    assert_eq!(b_closed.load(Ordering::Acquire), 1);

    println!("[4] A dials again until B accepts");
    ztimeout!(async {
        while a.open_transport_unicast(endpoint.clone()).await.is_err() {
            tokio::time::sleep(SLEEP).await;
        }
    });
    assert!(b.get_transport_unicast(&a_zid).await.is_some());

    println!("[5] The held callback returns; B's new transport stays");
    b_gate.released.store(true, Ordering::Release);
    ztimeout!(async {
        while !b_gate.returned.load(Ordering::Acquire) {
            tokio::time::sleep(SLEEP).await;
        }
    });
    let watched = tokio::time::Instant::now();
    while watched.elapsed() < AFTER_DEL_LINK {
        assert_eq!(
            b_closed.load(Ordering::Acquire),
            1,
            "B reported its old transport closed twice"
        );
        assert!(
            b.get_transport_unicast(&a_zid).await.is_some(),
            "the old transport's second teardown removed B's new transport"
        );
        tokio::time::sleep(SLEEP).await;
    }

    ztimeout!(a.close());
    ztimeout!(b.close());
}
