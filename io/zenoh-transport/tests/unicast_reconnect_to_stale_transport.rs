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

// A peer that reconnects after its transport expired must get a new transport on both ends, also
// when the other end still holds the old one.
//
// [P] dials [A]. The link then goes silent without being closed (an address that vanished), and A's
// lease on P runs out before P's lease on A. A closes its transport and dials P back, the other way
// round. P still holds its transport to A, whose only link is the one P dialed. Before the fix the
// new link, inbound on P, didn't hit the limit of one inbound link, and P added it to the old
// transport: A started a new session while P carried on with the old one, and since P never saw the
// old transport close, it never told the layer above that A left and came back. Now P either
// replaces the old transport with the new link, or refuses the link until the old one expires,
// depending on which link outranks the other.
#![cfg(feature = "transport_tcp")]

use std::{
    any::Any,
    convert::TryFrom,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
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
// How long A waits after P refused its redial, like a connector
const REDIAL_INTERVAL: Duration = Duration::from_millis(100);
// The lease P announces: A drops P this long after the link went silent.
const P_LEASE: Duration = Duration::from_secs(1);
// The lease A announces: P holds its transport to A this long after the link went silent.
const A_LEASE: Duration = Duration::from_secs(10);

// How often a manager opened and closed a transport, over all its peers.
#[derive(Default)]
struct Events {
    opened: AtomicUsize,
    closed: AtomicUsize,
}

struct SHPeer {
    events: Arc<Events>,
}

impl TransportEventHandler for SHPeer {
    fn new_unicast(
        &self,
        _peer: TransportPeer,
        _transport: TransportUnicast,
    ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
        self.events.opened.fetch_add(1, Ordering::AcqRel);
        Ok(Arc::new(SCPeer {
            events: self.events.clone(),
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
    events: Arc<Events>,
}

impl TransportPeerEventHandler for SCPeer {
    fn handle_message(&self, _message: NetworkMessageMut) -> ZResult<()> {
        Ok(())
    }

    fn new_link(&self, _link: Link) {}

    fn del_link(&self, _link: Link) {}

    fn closed(&self) {
        self.events.closed.fetch_add(1, Ordering::AcqRel);
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// Forwards TCP connections to `target` and can turn them all silent at once: it then drops whatever
// either side sends and keeps the other side's socket open when one side closes, like a link to an
// address that vanished.
struct TcpProxy {
    port: u16,
    silent: Arc<AtomicBool>,
}

impl TcpProxy {
    async fn start(target: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let silent = Arc::new(AtomicBool::new(false));
        let c_silent = silent.clone();
        tokio::spawn(async move {
            loop {
                let (inbound, _) = listener.accept().await.unwrap();
                let outbound = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
                let (inbound_read, inbound_write) = inbound.into_split();
                let (outbound_read, outbound_write) = outbound.into_split();
                tokio::spawn(pump(inbound_read, outbound_write, c_silent.clone()));
                tokio::spawn(pump(outbound_read, inbound_write, c_silent.clone()));
            }
        });
        Self { port, silent }
    }

    fn silence(&self) {
        self.silent.store(true, Ordering::Release);
    }
}

// Forward `from` to `to` until either closes, dropping the data once `silent` is set. A close of
// `from` reaches `to` only while the connection isn't silent.
async fn pump(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, silent: Arc<AtomicBool>) {
    let mut buffer = vec![0u8; 65_536];
    loop {
        let read = match from.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if !silent.load(Ordering::Acquire) && to.write_all(&buffer[..read]).await.is_err() {
            break;
        }
    }
    if silent.load(Ordering::Acquire) {
        // dropping `to` would close it
        let _open = to;
        std::future::pending::<()>().await;
    }
}

fn make_peer(zid: u8, lease: Duration, events: Arc<Events>) -> TransportManager {
    // one link per transport: multilink is not negotiated
    let unicast = make_transport_manager_builder(
        #[cfg(feature = "transport_multilink")]
        1,
        false,
    )
    .lease(lease);
    TransportManager::builder()
        .whatami(WhatAmI::Peer)
        .zid(ZenohIdProto::try_from([zid]).unwrap())
        .unicast(unicast)
        .build_test(Arc::new(SHPeer { events }))
        .unwrap()
}

// A's lower zid outranks P's: P replaces its transport with A's new link at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_tcp_reconnect_to_stale_transport_dialed_by_the_higher_zid() {
    zenoh_util::init_log_from_env_or("error");
    let refused_redials = reconnect_to_stale_transport(2, 1).await;
    assert_eq!(refused_redials, 0, "P refused A's redials");
}

// The stale link, dialed by P's lower zid, outranks A's new link: P refuses A until its lease on
// the stale link runs out, then takes A's next redial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_tcp_reconnect_to_stale_transport_dialed_by_the_lower_zid() {
    zenoh_util::init_log_from_env_or("error");
    let refused_redials = reconnect_to_stale_transport(1, 2).await;
    assert!(
        refused_redials > 0,
        "P took A's first redial while it still held the stale link"
    );
}

// Runs the scenario above until P has a new transport to A, and returns how many of A's redials
// P refused before.
async fn reconnect_to_stale_transport(p_id: u8, a_id: u8) -> usize {
    let p_events = Arc::new(Events::default());
    let a_events = Arc::new(Events::default());
    let p = make_peer(p_id, P_LEASE, p_events.clone());
    let a = make_peer(a_id, A_LEASE, a_events.clone());
    let p_zid = ZenohIdProto::try_from([p_id]).unwrap();
    let a_zid = ZenohIdProto::try_from([a_id]).unwrap();

    let p_port = get_free_tcp_port();
    let p_endpoint: EndPoint = format!("tcp/127.0.0.1:{p_port}").parse().unwrap();
    ztimeout!(p.add_listener(p_endpoint.clone())).unwrap();
    let a_port = get_free_tcp_port();
    let a_listener: EndPoint = format!("tcp/127.0.0.1:{a_port}").parse().unwrap();
    ztimeout!(a.add_listener(a_listener)).unwrap();
    let proxy = TcpProxy::start(a_port).await;
    let a_endpoint: EndPoint = format!("tcp/127.0.0.1:{}", proxy.port).parse().unwrap();

    println!("[1] P dials A");
    ztimeout!(p.open_transport_unicast(a_endpoint)).unwrap();
    ztimeout!(async {
        while a.get_transport_unicast(&p_zid).await.is_none() {
            tokio::time::sleep(SLEEP).await;
        }
    });

    println!("[2] The link goes silent; A's lease on P runs out first");
    proxy.silence();
    ztimeout!(async {
        while a.get_transport_unicast(&p_zid).await.is_some() {
            tokio::time::sleep(SLEEP).await;
        }
    });
    assert!(
        p.get_transport_unicast(&a_zid).await.is_some(),
        "the test must reconnect while P still holds its transport to A"
    );

    println!("[3] A dials P back, on a working link, until P takes it");
    let mut refused_redials = 0;
    ztimeout!(async {
        while a.open_transport_unicast(p_endpoint.clone()).await.is_err() {
            refused_redials += 1;
            tokio::time::sleep(REDIAL_INTERVAL).await;
        }
    });
    assert_eq!(a_events.opened.load(Ordering::Acquire), 2);

    println!("[4] P closes its old transport and opens a new one, as A did");
    // Without the fix, P adds A's link to its old transport and never closes it. Waiting past A's
    // lease shows that it stays that way after P's lease on the silent link ran out too.
    let p_renewed = tokio::time::timeout(2 * A_LEASE, async {
        while p_events.closed.load(Ordering::Acquire) < 1
            || p_events.opened.load(Ordering::Acquire) < 2
        {
            tokio::time::sleep(SLEEP).await;
        }
    })
    .await;
    assert!(
        p_renewed.is_ok(),
        "A opened a new transport to P, but P closed {} and opened {} transports in total: it took \
         A's new link into its old transport",
        p_events.closed.load(Ordering::Acquire),
        p_events.opened.load(Ordering::Acquire),
    );
    refused_redials
}
