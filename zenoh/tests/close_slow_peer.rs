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

//! Closing a session sends what its transports still hold, but succeeds in time however slow a peer
//! is with it.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
};
use zenoh::{qos::CongestionControl, Session};
use zenoh_core::ztimeout;
use zenoh_test::get_free_tcp_port;

const TIMEOUT: Duration = Duration::from_secs(60);

/// Small socket buffers, so that what is sent waits in the session.
const SOCKET_BUFFER: u32 = 64 * 1024;

async fn open(listen: &str, connect: &str) -> Session {
    let mut config = zenoh::Config::default();
    config.insert_json5("mode", r#""peer""#).unwrap();
    config.insert_json5("listen/endpoints", listen).unwrap();
    config.insert_json5("connect/endpoints", connect).unwrap();
    config
        .insert_json5("scouting/multicast/enabled", "false")
        .unwrap();
    config
        .insert_json5("scouting/gossip/enabled", "false")
        .unwrap();
    ztimeout!(zenoh::open(config)).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_with_a_very_slow_peer() {
    zenoh::init_log_from_env_or("error");

    let port = get_free_tcp_port();
    let peer = open(&format!(r#"["tcp/127.0.0.1:{port}"]"#), "[]").await;
    let subscriber = ztimeout!(peer.declare_subscriber("close/slow")).unwrap();

    // Passes on 16 KiB at a time, `pause` milliseconds apart
    let pause = Arc::new(AtomicU64::new(0));
    let proxy = TcpSocket::new_v4().unwrap();
    proxy.set_recv_buffer_size(SOCKET_BUFFER).unwrap();
    proxy.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let proxy = proxy.listen(1).unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    tokio::spawn({
        let pause = pause.clone();
        async move {
            let (downstream, _) = proxy.accept().await.unwrap();
            let upstream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (mut down_rx, mut down_tx) = downstream.into_split();
            let (mut up_rx, mut up_tx) = upstream.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut up_rx, &mut down_tx).await });
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n @ 1..) = down_rx.read(&mut buf).await {
                if up_tx.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(pause.load(Ordering::Relaxed))).await;
            }
        }
    });

    let connect = format!(r#"["tcp/127.0.0.1:{proxy_port}#so_sndbuf={SOCKET_BUFFER}"]"#);
    let session = open("[]", &connect).await;
    let publisher = ztimeout!(session
        .declare_publisher("close/slow")
        .congestion_control(CongestionControl::Block))
    .unwrap();
    ztimeout!(async {
        while subscriber.try_recv().unwrap().is_none() {
            publisher.put("ready").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    // 64 KB/s: the link takes less than 2.5 s for each batch
    pause.store(250, Ordering::Relaxed);
    for _ in 0..500 {
        ztimeout!(publisher.put([0; 2_000])).unwrap();
    }
    let start = Instant::now();
    ztimeout!(session.close()).unwrap();
    let elapsed = start.elapsed();
    println!("closed in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    ztimeout!(peer.close()).unwrap();
}
