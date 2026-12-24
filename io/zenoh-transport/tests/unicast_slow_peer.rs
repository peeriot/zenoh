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
#![cfg(feature = "transport_tcp")]

//! A peer that takes messages slowly, or not at all anymore, must not hold up the others.

use std::{
    any::Any,
    convert::TryFrom,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
};
use zenoh_buffers::buffer::SplitBuffer;
use zenoh_core::ztimeout;
use zenoh_link::{EndPoint, Link};
use zenoh_protocol::{
    core::{CongestionControl, Priority, WhatAmI, ZenohIdProto},
    network::{push::ext::QoSType, NetworkBodyMut, NetworkMessage, NetworkMessageMut, Push},
    zenoh::PushBody,
};
use zenoh_result::ZResult;
use zenoh_test::get_free_tcp_port;
use zenoh_transport::{
    multicast::TransportMulticast, unicast::TransportUnicast, TransportEventHandler,
    TransportManager, TransportMulticastEventHandler, TransportPeer, TransportPeerEventHandler,
};

const TIMEOUT: Duration = Duration::from_secs(60);

const WAIT_BEFORE_CLOSE: Duration = Duration::from_secs(2);

/// The longest a message to one peer may be held up by another peer: well below
/// [`WAIT_BEFORE_CLOSE`], and well above what a busy machine needs.
const HELD_UP: Duration = Duration::from_secs(1);

/// Small socket buffers, so that a peer that takes nothing is noticed soon.
const SOCKET_BUFFER: u32 = 64 * 1024;

type Callback = Arc<dyn Fn(NetworkMessageMut) + Send + Sync>;

/// Hands each message received from any peer to a callback, on the RX thread.
struct Handler(Callback);

impl TransportEventHandler for Handler {
    fn new_unicast(
        &self,
        _peer: TransportPeer,
        _transport: TransportUnicast,
    ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
        Ok(Arc::new(PeerHandler(self.0.clone())))
    }

    fn new_multicast(
        &self,
        _transport: TransportMulticast,
    ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
        panic!();
    }
}

struct PeerHandler(Callback);

impl TransportPeerEventHandler for PeerHandler {
    fn handle_message(&self, msg: NetworkMessageMut) -> ZResult<()> {
        (self.0)(msg);
        Ok(())
    }
    fn new_link(&self, _link: Link) {}
    fn del_link(&self, _link: Link) {}
    fn closed(&self) {}
    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn manager(
    id: u8,
    callback: impl Fn(NetworkMessageMut) + Send + Sync + 'static,
) -> TransportManager {
    TransportManager::builder()
        .whatami(WhatAmI::Peer)
        .zid(ZenohIdProto::try_from([id]).unwrap())
        .wait_before_close(WAIT_BEFORE_CLOSE)
        .build_test(Arc::new(Handler(Arc::new(callback))))
        .unwrap()
}

/// Has `peer` listen behind a proxy that passes on what `manager` sends in pieces of 16 KiB, `pause`
/// apart, and nothing anymore once `is_stalled`. Returns the transport to it.
async fn connect(
    manager: &TransportManager,
    peer: &TransportManager,
    pause: Duration,
    is_stalled: Arc<AtomicBool>,
) -> TransportUnicast {
    let port = get_free_tcp_port();
    let endpoint: EndPoint = format!("tcp/127.0.0.1:{port}").parse().unwrap();
    ztimeout!(peer.add_listener(endpoint)).unwrap();

    let proxy = TcpSocket::new_v4().unwrap();
    proxy.set_recv_buffer_size(SOCKET_BUFFER).unwrap();
    proxy.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let proxy = proxy.listen(1).unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let (downstream, _) = proxy.accept().await.unwrap();
        let upstream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut down_rx, mut down_tx) = downstream.into_split();
        let (mut up_rx, mut up_tx) = upstream.into_split();
        let back = tokio::spawn(async move { tokio::io::copy(&mut up_rx, &mut down_tx).await });
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n @ 1..) = down_rx.read(&mut buf).await {
            while is_stalled.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if up_tx.write_all(&buf[..n]).await.is_err() {
                break;
            }
            if !pause.is_zero() {
                tokio::time::sleep(pause).await;
            }
        }
        drop(up_tx);
        let _ = back.await;
    });

    let endpoint: EndPoint = format!("tcp/{proxy_addr}#so_sndbuf={SOCKET_BUFFER}")
        .parse()
        .unwrap();
    ztimeout!(manager.open_transport_unicast(endpoint)).unwrap()
}

/// A message numbered `n`.
fn message(n: usize, size: usize, congestion_control: CongestionControl) -> NetworkMessage {
    let mut payload = vec![0u8; size.max(8)];
    payload[..8].copy_from_slice(&(n as u64).to_le_bytes());
    NetworkMessage::from(Push {
        wire_expr: "test".into(),
        ext_qos: QoSType::new(Priority::DEFAULT, congestion_control, false),
        ..Push::from(payload)
    })
}

/// The number and size of a [`message`].
fn read(msg: &NetworkMessageMut) -> (usize, usize) {
    let NetworkBodyMut::Push(push) = &msg.body else {
        panic!("unexpected message");
    };
    let PushBody::Put(put) = &push.payload else {
        panic!("unexpected payload");
    };
    let payload = put.payload.contiguous();
    let n = u64::from_le_bytes(payload[..8].try_into().unwrap());
    (n as usize, payload.len())
}

/// While one peer takes nothing, with several threads sending to it and with messages relayed to it
/// by the thread that receives from another peer, messages to and from that other peer go on: until
/// the transport to the silent peer is closed, while it is torn down, and after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_silent_peer_holds_up_no_other() {
    zenoh_util::init_log_from_env_or("error");

    let silent: Arc<OnceLock<TransportUnicast>> = Arc::default();
    let longest_gap = Arc::new(Mutex::new((Instant::now(), Duration::ZERO)));

    // What the healthy peer sends back is relayed to the silent one, on the RX thread
    let ours = manager(1, {
        let (silent, longest_gap) = (silent.clone(), longest_gap.clone());
        move |mut msg| {
            let mut guard = longest_gap.lock().unwrap();
            let now = Instant::now();
            guard.1 = guard.1.max(now - guard.0);
            guard.0 = now;
            drop(guard);
            if let Some(silent) = silent.get() {
                let _ = silent.schedule(msg.as_mut());
            }
        }
    });
    let echo: Arc<OnceLock<TransportUnicast>> = Arc::default();
    let healthy_peer = manager(2, {
        let echo = echo.clone();
        move |mut msg| {
            if let Some(echo) = echo.get() {
                let _ = echo.schedule(msg.as_mut());
            }
        }
    });
    let silent_peer = manager(3, |_| {});

    let never = Arc::new(AtomicBool::new(false));
    let healthy = connect(&ours, &healthy_peer, Duration::ZERO, never).await;
    let back = ztimeout!(healthy_peer.get_transport_unicast(&ours.zid())).unwrap();
    assert!(echo.set(back).is_ok());
    let is_stalled = Arc::new(AtomicBool::new(false));
    let transport = connect(&ours, &silent_peer, Duration::ZERO, is_stalled.clone()).await;
    assert!(silent.set(transport.clone()).is_ok());

    is_stalled.store(true, Ordering::Relaxed);
    let is_done = Arc::new(AtomicBool::new(false));
    // 400 KB/s: the 1 MiB of extra batches is used up just after `WAIT_BEFORE_CLOSE`, so that the
    // transport is closed without anyone having to wait
    let senders: Vec<_> = (0..4)
        .map(|_| {
            let (transport, is_done) = (transport.clone(), is_done.clone());
            std::thread::spawn(move || {
                while !is_done.load(Ordering::Relaxed) {
                    let mut msg = message(0, 1_000, CongestionControl::Block);
                    let _ = transport.schedule(msg.as_mut());
                    std::thread::sleep(Duration::from_millis(10));
                }
            })
        })
        .collect();

    let start = Instant::now();
    *longest_gap.lock().unwrap() = (start, Duration::ZERO);
    let mut slowest = Duration::ZERO;
    // Past the close and the final flush of the link (2.5 s)
    while start.elapsed() < Duration::from_secs(8) {
        let mut msg = message(0, 100, CongestionControl::Block);
        let before = Instant::now();
        assert!(healthy.schedule(msg.as_mut()).unwrap());
        slowest = slowest.max(before.elapsed());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    is_done.store(true, Ordering::Relaxed);
    for sender in senders {
        sender.join().unwrap();
    }
    let gap = longest_gap.lock().unwrap().1;
    println!(
        "the slowest message took {slowest:?} to send, the longest gap between answers {gap:?}"
    );

    assert!(
        ztimeout!(ours.get_transport_unicast(&silent_peer.zid())).is_none(),
        "the transport to the silent peer is still open"
    );
    assert!(
        slowest < HELD_UP,
        "a message to the healthy peer took {slowest:?}"
    );
    assert!(
        gap < HELD_UP,
        "nothing came from the healthy peer for {gap:?}"
    );

    ztimeout!(ours.close());
    ztimeout!(healthy_peer.close());
    ztimeout!(silent_peer.close());
}

/// Waits up to 10 s until `received` is `count`, as the last messages may still be on their way.
async fn await_count(received: &AtomicUsize, count: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(10);
    while received.load(Ordering::Relaxed) < count && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    received.load(Ordering::Relaxed)
}

/// What `schedule` took is sent when the transport is closed right after, also to a slow peer, whole
/// and in order: small messages, some that are fragmented, and one larger than all the batches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_close_sends_what_was_taken() {
    zenoh_util::init_log_from_env_or("error");

    // Done well before the peer's first KeepAlive (2.5 s): one that arrives when the socket is closed
    // already makes the kernel discard what it still had to send
    const COUNT: usize = 100;
    fn size_of(n: usize) -> usize {
        match n {
            1 => 3_000_000,
            n => [100, 1_000, 200_000, 60_000, 8][n % 5],
        }
    }

    for pause in [Duration::ZERO, Duration::from_millis(1)] {
        let ours = manager(1, |_| {});
        let received = Arc::new(AtomicUsize::new(0));
        let peer = manager(2, {
            let received = received.clone();
            move |msg| {
                let expected = received.fetch_add(1, Ordering::Relaxed);
                assert_eq!(read(&msg), (expected, size_of(expected)));
            }
        });
        let transport = connect(&ours, &peer, pause, Arc::default()).await;

        let sender = transport.clone();
        ztimeout!(tokio::task::spawn_blocking(move || {
            for n in 0..COUNT {
                let mut msg = message(n, size_of(n), CongestionControl::Block);
                assert!(sender.schedule(msg.as_mut()).unwrap());
            }
        }))
        .unwrap();
        ztimeout!(transport.close()).unwrap();

        assert_eq!(
            await_count(&received, COUNT).await,
            COUNT,
            "messages lost on close, with a pause of {pause:?}"
        );

        ztimeout!(ours.close());
        ztimeout!(peer.close());
    }
}

/// A manager that closes waits for several peers that take nothing at once, not for one after the
/// other, and sends what it holds for the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_close_all_with_silent_peers() {
    zenoh_util::init_log_from_env_or("error");

    // More than the socket buffers take, so that the link to a silent peer is stuck in a write. The
    // messages are too small to go through shared memory.
    const COUNT: usize = 300;
    const SIZE: usize = 2_000;
    /// The time a session gives its transports to close
    const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

    let ours = manager(1, |_| {});
    let send = |transport: TransportUnicast| {
        tokio::task::spawn_blocking(move || {
            for n in 0..COUNT {
                let mut msg = message(n, SIZE, CongestionControl::Block);
                assert!(transport.schedule(msg.as_mut()).unwrap());
            }
        })
    };

    let mut silent = vec![];
    for id in 10..18 {
        let is_stalled = Arc::new(AtomicBool::new(false));
        let peer = manager(id, |_| {});
        let transport = connect(&ours, &peer, Duration::ZERO, is_stalled.clone()).await;
        is_stalled.store(true, Ordering::Relaxed);
        ztimeout!(send(transport)).unwrap();
        silent.push(peer);
    }
    let received = Arc::new(AtomicUsize::new(0));
    let mut slow = vec![];
    for id in 2..5 {
        let received = received.clone();
        let peer = manager(id, move |_| {
            received.fetch_add(1, Ordering::Relaxed);
        });
        let transport = connect(&ours, &peer, Duration::from_millis(5), Arc::default()).await;
        ztimeout!(send(transport)).unwrap();
        slow.push(peer);
    }

    tokio::time::timeout(CLOSE_TIMEOUT, ours.close())
        .await
        .expect("the silent peers held up each other's close");
    let count = slow.len() * COUNT;
    assert_eq!(await_count(&received, count).await, count);
}

/// A peer that takes nothing but still sends its KeepAlives is noticed after `WAIT_BEFORE_CLOSE`,
/// even if little is sent to it, so that the extra batches would last much longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_peer_that_only_keeps_alive() {
    zenoh_util::init_log_from_env_or("error");

    let ours = manager(1, |_| {});
    let peer = manager(2, |_| {});
    let is_stalled = Arc::new(AtomicBool::new(false));
    let transport = connect(&ours, &peer, Duration::ZERO, is_stalled.clone()).await;
    is_stalled.store(true, Ordering::Relaxed);

    let start = Instant::now();
    ztimeout!(tokio::task::spawn_blocking(move || {
        // 100 KB/s: the extra batches last for 10 s, beyond what the sockets and the queue take
        while let Ok(true) =
            transport.schedule(message(0, 2_000, CongestionControl::Block).as_mut())
        {
            std::thread::sleep(Duration::from_millis(20));
        }
    }))
    .unwrap();
    let elapsed = start.elapsed();
    println!("noticed after {elapsed:?}");
    // The peer hears nothing either, so that it ends the transport itself after its lease of 10 s
    assert!(elapsed >= WAIT_BEFORE_CLOSE, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
    ztimeout!(ours.close());
    ztimeout!(peer.close());
}

/// Closing a transport takes no longer than a session gives it, however slow the peer is with what is
/// left to send.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_close_very_slow_peer() {
    zenoh_util::init_log_from_env_or("error");

    let ours = manager(1, |_| {});
    let peer = manager(2, |_| {});
    // 64 KB/s: the link takes less than 2.5 s for each batch
    let pause = Duration::from_millis(250);
    let transport = connect(&ours, &peer, pause, Arc::default()).await;
    let sender = transport.clone();
    ztimeout!(tokio::task::spawn_blocking(move || {
        for n in 0..500 {
            let mut msg = message(n, 2_000, CongestionControl::Block);
            assert!(sender.schedule(msg.as_mut()).unwrap());
        }
    }))
    .unwrap();

    let start = Instant::now();
    ztimeout!(transport.close()).unwrap();
    let elapsed = start.elapsed();
    println!("closed in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(11), "{elapsed:?}");
    ztimeout!(ours.close());
    ztimeout!(peer.close());
}
