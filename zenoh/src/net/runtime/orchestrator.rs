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
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::DerefMut,
    str::FromStr,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use futures::{prelude::*, stream::FuturesUnordered};
use socket2::{Domain, Socket, Type};
use tokio::{
    net::UdpSocket,
    sync::{futures::Notified, Notify},
};
use tokio_util::sync::CancellationToken;
use zenoh_buffers::{
    reader::{DidntRead, HasReader},
    writer::HasWriter,
};
use zenoh_codec::{RCodec, WCodec, Zenoh080};
use zenoh_config::{
    get_global_connect_timeout, get_global_listener_timeout, unwrap_or_default,
    ConnectionRetryPeriod, ModeDependent,
};
use zenoh_link::{Locator, LocatorInspector};
use zenoh_protocol::{
    core::{
        whatami::WhatAmIMatcher, EndPoint, EndPoints, LocatorsStrategy, Metadata, PriorityRange,
        WhatAmI, ZenohIdProto,
    },
    scouting::{HelloProto, Scout, ScoutingBody, ScoutingMessage},
};
use zenoh_result::{bail, zerror, ZResult};

use super::{
    interface_monitor::{HostProbe, InterfaceMonitor, MonitorConfig},
    Runtime, RuntimeSession, ScoutTasks,
};
use crate::net::{common::AutoConnect, protocol::linkstate::LinkInfo};

const RCV_BUF_SIZE: usize = u16::MAX as usize;
const SCOUT_INITIAL_PERIOD: Duration = Duration::from_millis(1_000);
const SCOUT_MAX_PERIOD: Duration = Duration::from_millis(8_000);
const SCOUT_PERIOD_INCREASE_FACTOR: u32 = 2;
const SCOUT_RECV_ERROR_INITIAL_PERIOD: Duration = Duration::from_millis(100);
const SCOUT_RECV_ERROR_MAX_PERIOD: Duration = Duration::from_millis(5_000);

// TODO(fuzzypixelz): collapse per-interface scout sockets into one wildcard socket
// per address family. Select egress with `set_multicast_if_*` before send;
// serialize set+send because the socket option is mutable.
/// UDP scout socket for one multicast egress interface.
///
/// The socket is wildcard-bound; `iface` pins multicast egress via socket
/// options.[^mcast-if]
///
/// [^mcast-if]: [`Socket::set_multicast_if_v4`], [`Socket::set_multicast_if_v6`].
pub(crate) struct ScoutSocket {
    /// Wildcard-bound UDP socket used for Scout/Hello traffic.
    socket: UdpSocket,
    /// Interface address used for multicast egress and responder matching.
    iface: IpAddr,
}

impl ScoutSocket {
    /// Sends a multicast datagram through this socket's egress interface.
    async fn send_multicast(&self, buffer: &[u8], dst: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(buffer, dst).await
    }
}

#[derive(Debug)]
pub enum Loop {
    Continue,
    Break,
}

/// What came of an attempt to start the scout tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScoutStart {
    /// The tasks the configuration asks for are running.
    Started,
    /// No configured interface resolves to an address, so nothing was bound.
    NoUsableInterfaces,
    /// No interface could be bound, so no responder was started: answering a scout
    /// needs a socket to answer it on.
    NoUsableSockets,
}

#[derive(Default, Debug)]
pub(crate) struct PeerConnector {
    zid: Option<ZenohIdProto>,
    terminated: bool,
}

#[derive(Default, Debug)]
pub(crate) struct StartConditions {
    notify: Notify,
    // NOTE: this is a sync mutex on purpose: its critical sections never await
    // and it is locked from RX/routing contexts that hold the router
    // ctrl_lock. An async (fair) mutex here can hand ownership to a connector
    // task parked on a starved runtime and deadlock the whole session (see
    // gossip.rs link_states / hat/peer/interests.rs route_declare_final).
    peer_connectors: std::sync::Mutex<Vec<PeerConnector>>,
}

impl StartConditions {
    pub(crate) fn notified(&self) -> Notified<'_> {
        self.notify.notified()
    }

    pub(crate) fn add_peer_connector(&self) -> usize {
        let mut peer_connectors = zlock!(self.peer_connectors);
        peer_connectors.push(PeerConnector::default());
        peer_connectors.len() - 1
    }

    pub(crate) fn add_peer_connector_zid(&self, zid: ZenohIdProto) {
        let mut peer_connectors = zlock!(self.peer_connectors);
        if !peer_connectors.iter().any(|pc| pc.zid == Some(zid)) {
            peer_connectors.push(PeerConnector {
                zid: Some(zid),
                terminated: false,
            })
        }
    }

    pub(crate) fn set_peer_connector_zid(&self, idx: usize, zid: ZenohIdProto) {
        let mut peer_connectors = zlock!(self.peer_connectors);
        if let Some(peer_connector) = peer_connectors.get_mut(idx) {
            peer_connector.zid = Some(zid);
        }
    }

    pub(crate) fn terminate_peer_connector(&self, idx: usize) {
        let mut peer_connectors = zlock!(self.peer_connectors);
        if let Some(peer_connector) = peer_connectors.get_mut(idx) {
            peer_connector.terminated = true;
        }
        if peer_connectors.iter().all(|pc| pc.terminated) {
            self.notify.notify_one()
        }
    }

    pub(crate) fn terminate_peer_connector_zid(&self, zid: ZenohIdProto) {
        let mut peer_connectors = zlock!(self.peer_connectors);
        if let Some(peer_connector) = peer_connectors.iter_mut().find(|pc| pc.zid == Some(zid)) {
            peer_connector.terminated = true;
        } else {
            peer_connectors.push(PeerConnector {
                zid: Some(zid),
                terminated: true,
            })
        }
        if peer_connectors.iter().all(|pc| pc.terminated) {
            self.notify.notify_one()
        }
    }
}

/// The locators of a `oneOf` group, in the order they are preferred; `None` for anything else.
fn oneof_locators(group: &EndPoints) -> Option<&Vec<EndPoint>> {
    match group {
        EndPoints::Locators(locators) if matches!(locators.strategy, LocatorsStrategy::OneOf) => {
            Some(&locators.locators)
        }
        _ => None,
    }
}

impl Runtime {
    pub async fn start(&mut self) -> ZResult<()> {
        match self.whatami() {
            WhatAmI::Client => self.start_client().await,
            WhatAmI::Peer => self.start_peer().await,
            WhatAmI::Router => self.start_router().await,
        }
    }

    async fn start_client(&self) -> ZResult<()> {
        let listeners = self
            .state
            .config
            .lock()
            .listen()
            .endpoints()
            .client()
            .unwrap_or(&vec![])
            .clone();

        self.bind_listeners(&listeners).await?;

        self.connect_client(true).await
    }

    /// Connects the client to its configured endpoints or, if there are none, to a scouted router.
    /// The multicast responder is only started when `spawn_responder` is set, i.e. on startup.
    async fn connect_client(&self, spawn_responder: bool) -> ZResult<()> {
        let (peers, scouting, listen, autoconnect, addr, ifaces, timeout, multicast_ttl) = {
            let guard = &self.state.config.lock();
            (
                guard
                    .connect()
                    .endpoints()
                    .client()
                    .unwrap_or(&vec![])
                    .clone(),
                unwrap_or_default!(guard.scouting().multicast().enabled()),
                *unwrap_or_default!(guard.scouting().multicast().listen().client()),
                *unwrap_or_default!(guard.scouting().multicast().autoconnect().client()),
                unwrap_or_default!(guard.scouting().multicast().address()),
                unwrap_or_default!(guard.scouting().multicast().interface()),
                std::time::Duration::from_millis(unwrap_or_default!(guard.scouting().timeout())),
                unwrap_or_default!(guard.scouting().multicast().ttl()),
            )
        };

        if scouting {
            if listen || peers.is_empty() {
                let ifaces = Runtime::get_interfaces(&ifaces);
                let mcast_socket = if listen && spawn_responder {
                    Some(Runtime::bind_mcast_port(&addr, &ifaces, multicast_ttl).await?)
                } else {
                    None
                };
                if ifaces.is_empty() {
                    bail!("Unable to find multicast interface!")
                } else {
                    let sockets: Vec<ScoutSocket> = ifaces
                        .into_iter()
                        .filter_map(|iface| Runtime::bind_ucast_port(iface, multicast_ttl).ok())
                        .collect();
                    if sockets.is_empty() {
                        bail!("Unable to bind UDP port to any multicast interface!")
                    } else {
                        if peers.is_empty() {
                            self.connect_first(&sockets, autoconnect, &addr, timeout)
                                .await?
                        }
                        if let Some(mcast_socket) = mcast_socket {
                            let this = self.clone();
                            self.spawn_abortable(async move {
                                this.responder(&mcast_socket, &sockets).await;
                            });
                        }
                    }
                }
            }
            if !peers.is_empty() {
                self.connect_peers(&peers, true).await
            } else {
                Ok(())
            }
        } else if peers.is_empty() {
            bail!("No peer specified and multicast scouting deactivated!")
        } else {
            self.connect_peers(&peers, true).await
        }
    }

    async fn start_peer(&self) -> ZResult<()> {
        let (
            listeners,
            peers,
            scouting,
            wait_scouting,
            listen,
            autoconnect,
            addr,
            ifaces,
            delay,
            multicast_ttl,
            poll_interval,
        ) = {
            let guard = &self.state.config.lock();
            (
                guard.listen().endpoints().peer().unwrap_or(&vec![]).clone(),
                guard
                    .connect()
                    .endpoints()
                    .peer()
                    .unwrap_or(&vec![])
                    .clone(),
                unwrap_or_default!(guard.scouting().multicast().enabled()),
                unwrap_or_default!(guard.open().return_conditions().connect_scouted()),
                *unwrap_or_default!(guard.scouting().multicast().listen().peer()),
                AutoConnect::multicast(guard, WhatAmI::Peer, self.zid().into()),
                unwrap_or_default!(guard.scouting().multicast().address()),
                unwrap_or_default!(guard.scouting().multicast().interface()),
                Duration::from_millis(unwrap_or_default!(guard.scouting().delay())),
                unwrap_or_default!(guard.scouting().multicast().ttl()),
                Duration::from_millis(
                    unwrap_or_default!(guard.scouting().interface_poll_interval()).into(),
                ),
            )
        };

        self.bind_listeners(&listeners).await?;

        self.connect_peers(&peers, false).await?;

        if scouting {
            self.start_scout(listen, autoconnect, addr, ifaces.clone())
                .await?;
        }

        self.start_interface_monitor(MonitorConfig {
            poll_interval,
            scouting,
            interfaces: ifaces,
            multicast_address: addr,
            multicast_ttl,
            listen,
            autoconnect,
        });

        if wait_scouting
            && (scouting || !peers.is_empty())
            && tokio::time::timeout(delay, self.state.start_conditions.notified())
                .await
                .is_err()
            && !peers.is_empty()
        {
            tracing::warn!("Scouting delay elapsed before start conditions are met.");
        }
        Ok(())
    }

    async fn start_router(&self) -> ZResult<()> {
        let (
            listeners,
            peers,
            scouting,
            listen,
            autoconnect,
            addr,
            ifaces,
            delay,
            multicast_ttl,
            poll_interval,
        ) = {
            let guard = &self.state.config.lock();
            (
                guard
                    .listen()
                    .endpoints()
                    .router()
                    .unwrap_or(&vec![])
                    .clone(),
                guard
                    .connect()
                    .endpoints()
                    .router()
                    .unwrap_or(&vec![])
                    .clone(),
                unwrap_or_default!(guard.scouting().multicast().enabled()),
                *unwrap_or_default!(guard.scouting().multicast().listen().router()),
                AutoConnect::multicast(guard, WhatAmI::Router, self.zid().into()),
                unwrap_or_default!(guard.scouting().multicast().address()),
                unwrap_or_default!(guard.scouting().multicast().interface()),
                Duration::from_millis(unwrap_or_default!(guard.scouting().delay())),
                unwrap_or_default!(guard.scouting().multicast().ttl()),
                Duration::from_millis(
                    unwrap_or_default!(guard.scouting().interface_poll_interval()).into(),
                ),
            )
        };

        self.bind_listeners(&listeners).await?;

        self.connect_peers(&peers, false).await?;

        if scouting {
            self.start_scout(listen, autoconnect, addr, ifaces.clone())
                .await?;
        }

        self.start_interface_monitor(MonitorConfig {
            poll_interval,
            scouting,
            interfaces: ifaces,
            multicast_address: addr,
            multicast_ttl,
            listen,
            autoconnect,
        });

        tokio::time::sleep(delay).await;
        Ok(())
    }

    /// Starts the poll that keeps the node's own addresses current.
    ///
    /// An interval of zero leaves it unstarted for the life of the process: that is
    /// the operator turning the capability off, and a later configuration write must
    /// not be able to turn it back on.
    fn start_interface_monitor(&self, config: MonitorConfig) {
        if config.poll_interval.is_zero() {
            tracing::debug!("The host interface poll is turned off");

            return;
        }

        let probe = Arc::new(HostProbe::new(Runtime::downgrade(self)));
        let monitor = InterfaceMonitor::new(Runtime::downgrade(self), config, probe);
        *zlock!(self.state.interface_monitor) = Some(monitor.counters());
        self.spawn_abortable(monitor.run());
    }

    async fn start_scout(
        &self,
        listen: bool,
        autoconnect: AutoConnect,
        addr: SocketAddr,
        ifaces: String,
    ) -> ZResult<ScoutStart> {
        let multicast_ttl = {
            let config_guard = self.config().lock();
            let config = &config_guard;
            unwrap_or_default!(config.scouting().multicast().ttl())
        };
        let ifaces = Runtime::get_interfaces(&ifaces);
        let (mcast_socket, ucast_sockets) =
            Runtime::bind_scout_sockets(&addr, &ifaces, multicast_ttl).await?;
        if ifaces.is_empty() {
            // The callers carry on without scouting, so this is the only place the
            // node says it is not answering scouts at all.
            tracing::warn!("No interface to scout on, not answering scouts on {}", addr);

            return Ok(ScoutStart::NoUsableInterfaces);
        }

        Ok(self.spawn_scout_tasks(mcast_socket, ucast_sockets, listen, autoconnect, addr))
    }

    /// Binds a fresh set of scout sockets and moves the scout tasks onto them.
    ///
    /// The new sockets are bound and their tasks are running before the previous
    /// ones are stopped, so the node keeps answering scouts across the move. A step
    /// that does not work out leaves the running tasks and their sockets alone:
    /// scouting on the old addresses beats scouting on none.
    pub(crate) async fn rebuild_scout_tasks(
        &self,
        listen: bool,
        autoconnect: AutoConnect,
        addr: SocketAddr,
        ifaces: &str,
        multicast_ttl: u32,
    ) -> ScoutStart {
        let ifaces = Runtime::get_interfaces_strict(ifaces);
        if ifaces.is_empty() {
            tracing::warn!("No multicast interface left, keeping the current scout sockets");

            return ScoutStart::NoUsableInterfaces;
        }

        let (mcast_socket, ucast_sockets) =
            match Runtime::bind_scout_sockets(&addr, &ifaces, multicast_ttl).await {
                Ok(sockets) => sockets,
                Err(err) => {
                    tracing::warn!(
                        "Unable to bind new scout sockets, keeping the current ones: {}",
                        err
                    );

                    return ScoutStart::NoUsableSockets;
                }
            };

        let previous_token = self.scout_token();
        let previous_addrs = self.scout_socket_addrs();
        let outcome =
            self.spawn_scout_tasks(mcast_socket, ucast_sockets, listen, autoconnect, addr);
        if outcome != ScoutStart::Started {
            return outcome;
        }

        if let Some(token) = previous_token {
            token.cancel();
        }
        tracing::info!(
            "Scouting moved from {:?} to {:?}",
            previous_addrs,
            self.scout_socket_addrs()
        );

        outcome
    }

    /// Binds the socket the scouts arrive on, and one answering socket per interface.
    ///
    /// The answering set comes back short, or empty, when the host does not currently
    /// hold one of the addresses. The multicast bind is the one that has to succeed.
    /// The time to live is a parameter rather than a configuration read, so that a
    /// caller rebuilding these sockets holds no configuration guard while it binds.
    pub(crate) async fn bind_scout_sockets(
        addr: &SocketAddr,
        ifaces: &[IpAddr],
        multicast_ttl: u32,
    ) -> ZResult<(UdpSocket, Vec<ScoutSocket>)> {
        let mcast_socket = Runtime::bind_mcast_port(addr, ifaces, multicast_ttl).await?;
        let ucast_sockets = ifaces
            .iter()
            .filter_map(|iface| Runtime::bind_ucast_port(*iface, multicast_ttl).ok())
            .collect();

        Ok((mcast_socket, ucast_sockets))
    }

    /// Starts the scout tasks the configuration asks for on already bound sockets.
    ///
    /// Answering a scout means sending from the socket closest to the sender, so a
    /// responder without a single answering socket is refused here rather than
    /// started and left to fail on its first datagram.
    pub(crate) fn spawn_scout_tasks(
        &self,
        mcast_socket: UdpSocket,
        ucast_sockets: Vec<ScoutSocket>,
        listen: bool,
        autoconnect: AutoConnect,
        addr: SocketAddr,
    ) -> ScoutStart {
        if ucast_sockets.is_empty() {
            tracing::warn!("No socket to answer scouts on, not scouting on {}", addr);

            return ScoutStart::NoUsableSockets;
        }

        let socket_addrs = scout_socket_addrs(&ucast_sockets);
        let token = self.get_cancellation_token();
        let task_token = token.clone();
        let this = self.clone();
        match (listen, autoconnect.is_enabled()) {
            (true, true) => {
                self.spawn_abortable(async move {
                    task_token
                        .run_until_cancelled(async move {
                            tokio::select! {
                                _ = this.responder(&mcast_socket, &ucast_sockets) => {},
                                _ = this.autoconnect_all(
                                    &ucast_sockets,
                                    autoconnect,
                                    &addr
                                ) => {},
                            }
                        })
                        .await;
                });
            }
            (true, false) => {
                self.spawn_abortable(async move {
                    task_token
                        .run_until_cancelled(this.responder(&mcast_socket, &ucast_sockets))
                        .await;
                });
            }
            (false, true) => {
                self.spawn_abortable(async move {
                    task_token
                        .run_until_cancelled(this.autoconnect_all(
                            &ucast_sockets,
                            autoconnect,
                            &addr,
                        ))
                        .await;
                });
            }
            _ => {}
        }
        *zlock!(self.state.scout_tasks) = Some(ScoutTasks {
            token,
            socket_addrs,
        });

        ScoutStart::Started
    }

    async fn connect_peers(&self, peers: &[EndPoints], single_link: bool) -> ZResult<()> {
        let timeout = self.get_global_connect_timeout();
        if timeout.is_zero() {
            self.connect_peers_impl(peers, single_link).await
        } else {
            let res = tokio::time::timeout(timeout, async {
                self.connect_peers_impl(peers, single_link).await
            })
            .await;
            match res {
                Ok(r) => r,
                Err(_) => {
                    let e = zerror!("Unable to connect to any of {:?}. Timeout!", peers);
                    tracing::warn!("{}", &e);
                    Err(e.into())
                }
            }
        }
    }

    async fn connect_peers_impl(&self, peers: &[EndPoints], single_link: bool) -> ZResult<()> {
        if single_link {
            self.connect_peers_single_link(peers).await
        } else {
            self.connect_peers_multiply_links(peers).await
        }
    }

    async fn connect_peers_single_link(&self, peers: &[EndPoints]) -> ZResult<()> {
        let mut success_flag = false;
        for peer_group in peers {
            // try to connect to each peer in the group
            let mut peers_to_retry = Vec::new();
            for peer in peer_group.as_vec() {
                let endpoint = peer.clone();
                let retry_config = self.get_connect_retry_config(&endpoint);
                if retry_config.timeout().is_zero() || self.get_global_connect_timeout().is_zero() {
                    tracing::debug!(
                        "Try to connect: {:?}: global timeout: {:?}, retry: {:?}",
                        endpoint,
                        self.get_global_connect_timeout(),
                        retry_config
                    );
                    // try to connect directly when there is no timeout configuration
                    if self.peer_connector(endpoint).await.is_ok() {
                        success_flag = true;
                    }
                } else {
                    peers_to_retry.push(endpoint);
                }
            }
            // sequentially try to connect to one of the remaining peers
            // respecting connection retry delays
            if self
                .peers_connector_retry(peers_to_retry, false)
                .await
                .is_ok()
            {
                success_flag = true;
            }
            // any endpoint in the group is available, it's marked as success and break
            if success_flag {
                break;
            }
        }

        // return error if none of them succeeded
        if success_flag {
            Ok(())
        } else {
            let e = zerror!("Unable to connect to any of {:?}! ", peers);
            tracing::warn!("{}", &e);
            Err(e.into())
        }
    }

    async fn connect_peers_multiply_links(&self, peers: &[EndPoints]) -> ZResult<()> {
        for peer_group in peers {
            if let Some(locators) = oneof_locators(peer_group) {
                self.connect_oneof(locators.clone()).await?;
                continue;
            }
            for peer in peer_group.as_vec() {
                let endpoint = peer.clone();
                let retry_config = self.get_connect_retry_config(&endpoint);
                tracing::debug!(
                    "Try to connect: {:?}: global timeout: {:?}, retry: {:?}",
                    endpoint,
                    self.get_global_connect_timeout(),
                    retry_config
                );
                if retry_config.timeout().is_zero() || self.get_global_connect_timeout().is_zero() {
                    // try to connect and exit immediately without retry
                    if let Err(e) = self.peer_connector(endpoint).await {
                        if retry_config.exit_on_failure {
                            return Err(e);
                        }
                    }
                } else if retry_config.exit_on_failure {
                    // try to connect with retry waiting
                    let _ = self.peer_connector_retry(endpoint).await;
                } else {
                    // try to connect in background
                    if let Err(e) = self.spawn_peer_connector(endpoint.clone()).await {
                        tracing::warn!("Error connecting to {}: {}", endpoint, e);
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    /// A `oneOf` group: one link, to the first locator that answers, tried in order.
    async fn connect_oneof(&self, peers: Vec<EndPoint>) -> ZResult<()> {
        let Some(first) = peers.first() else {
            return Ok(());
        };
        let retry_config = self.get_connect_retry_config(first);
        if retry_config.timeout().is_zero() || self.get_global_connect_timeout().is_zero() {
            for peer in &peers {
                if self.peer_connector(peer.clone()).await.is_ok() {
                    return Ok(());
                }
            }
            if retry_config.exit_on_failure {
                bail!("Unable to connect to any of {:?}", peers);
            }
            Ok(())
        } else if retry_config.exit_on_failure {
            self.oneof_connector_retry(peers).await.map(|_| ())
        } else {
            self.spawn_oneof_connector(peers);
            Ok(())
        }
    }

    fn spawn_oneof_connector(&self, peers: Vec<EndPoint>) {
        let this = self.clone();
        let idx = self.state.start_conditions.add_peer_connector();
        let config_guard = this.config().lock();
        let gossip = unwrap_or_default!(config_guard.scouting().gossip().enabled());
        let wait_declares = unwrap_or_default!(config_guard.open().return_conditions().declares());
        drop(config_guard);
        self.spawn_abortable(async move {
            if let Ok(zid) = this.oneof_connector_retry(peers).await {
                this.state.start_conditions.set_peer_connector_zid(idx, zid);
            }
            if !gossip && (!wait_declares || this.whatami() != WhatAmI::Peer) {
                this.state.start_conditions.terminate_peer_connector(idx);
            }
        });
    }

    /// Tries each of `peers` in order until one links. Only when every one fails does it wait the
    /// first locator's retry period and start again from the top; a link made is kept, not upgraded.
    async fn oneof_connector_retry(&self, peers: Vec<EndPoint>) -> ZResult<ZenohIdProto> {
        let Some(first) = peers.first() else {
            bail!("An empty oneOf group connects to nothing");
        };
        let mut period = self.get_connect_retry_config(first).period();
        let cancellation_token = self.get_cancellation_token();
        loop {
            for peer in &peers {
                match self.open_configured_peer(peer).await {
                    Ok(zid) => {
                        tracing::debug!("Successfully connected to configured peer {}", peer);
                        return Ok(zid);
                    }
                    Err(e) => {
                        tracing::debug!("Unable to connect to configured peer {}! {}", peer, e)
                    }
                }
                if cancellation_token.is_cancelled() {
                    bail!("Connector for {:?} cancelled", peers);
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(period.next_duration()) => {}
                _ = cancellation_token.cancelled() => bail!("Connector for {:?} cancelled", peers),
            }
        }
    }

    /// Opens a transport to a configured `peer` and records it as the endpoint the session
    /// reconnects to.
    async fn open_configured_peer(&self, peer: &EndPoint) -> ZResult<ZenohIdProto> {
        self.manager()
            .open_transport_unicast(peer.clone())
            .await
            .and_then(|transport| -> ZResult<_> {
                let zid = transport.get_zid()?;
                let cb = transport
                    .get_callback()?
                    .ok_or_else(|| zerror!("Transport closed immediately"))?;
                let session = cb
                    .as_any()
                    .downcast_ref::<super::RuntimeSession>()
                    .ok_or_else(|| zerror!("Unexpected callback type"))?;
                zwrite!(session.endpoints).insert(peer.clone());
                Ok(zid)
            })
    }

    async fn peer_connector(&self, peer: EndPoint) -> ZResult<()> {
        let result = self
            .manager()
            .open_transport_unicast(peer.clone())
            .await
            .and_then(|transport| -> ZResult<_> {
                let cb = transport
                    .get_callback()?
                    .ok_or_else(|| zerror!("Transport closed immediately"))?;
                let session = cb
                    .as_any()
                    .downcast_ref::<super::RuntimeSession>()
                    .ok_or_else(|| zerror!("Unexpected callback type"))?;
                zwrite!(session.endpoints).insert(peer.clone());
                Ok(())
            });

        if let Err(e) = &result {
            tracing::warn!("Unable to connect to {}! {}", peer, e);
        }
        result
    }

    fn get_listen_retry_config(&self, endpoint: &EndPoint) -> zenoh_config::ConnectionRetryConf {
        let guard = &self.state.config.lock();
        zenoh_config::get_retry_config(guard, Some(endpoint), true)
    }

    fn get_connect_retry_config(&self, endpoint: &EndPoint) -> zenoh_config::ConnectionRetryConf {
        let guard = &self.state.config.lock();
        zenoh_config::get_retry_config(guard, Some(endpoint), false)
    }

    fn get_global_listener_timeout(&self) -> std::time::Duration {
        let guard = &self.state.config.lock();
        get_global_listener_timeout(guard)
    }

    fn get_global_connect_timeout(&self) -> std::time::Duration {
        let guard = &self.state.config.lock();
        get_global_connect_timeout(guard)
    }

    async fn bind_listeners(&self, listeners: &[EndPoint]) -> ZResult<()> {
        if listeners.is_empty() {
            tracing::debug!("Starting with no listener endpoints!");
            return Ok(());
        }
        let timeout = self.get_global_listener_timeout();
        if timeout.is_zero() {
            self.bind_listeners_impl(listeners).await
        } else {
            let res = tokio::time::timeout(timeout, async {
                self.bind_listeners_impl(listeners).await.ok()
            })
            .await;
            match res {
                Ok(_) => Ok(()),
                Err(e) => {
                    tracing::error!("Unable to open listeners: {}", e);
                    Err(Box::new(e))
                }
            }
        }
    }

    async fn bind_listeners_impl(&self, listeners: &[EndPoint]) -> ZResult<()> {
        for listener in listeners {
            let endpoint = listener.clone();
            let retry_config = self.get_listen_retry_config(&endpoint);
            tracing::debug!("Try to add listener: {:?}: {:?}", endpoint, retry_config);
            if retry_config.timeout().is_zero() || self.get_global_listener_timeout().is_zero() {
                // try to add listener and exit immediately without retry
                if let Err(e) = self.add_listener(endpoint).await {
                    if retry_config.exit_on_failure {
                        return Err(e);
                    }
                };
            } else if retry_config.exit_on_failure {
                // try to add listener with retry waiting
                self.add_listener_retry(endpoint, retry_config).await
            } else {
                // try to add listener in background
                self.spawn_add_listener(endpoint, retry_config).await
            }
        }
        self.print_locators();
        Ok(())
    }

    async fn spawn_add_listener(
        &self,
        listener: EndPoint,
        retry_config: zenoh_config::ConnectionRetryConf,
    ) {
        let this = self.clone();
        // Not abortable: a listener aborted part way through its setup can keep what it bound.
        // The retry loop gives way to the runtime's cancellation between attempts instead.
        self.spawn(async move {
            this.add_listener_retry(listener, retry_config).await;
            this.print_locators();
        });
    }

    async fn add_listener_retry(
        &self,
        listener: EndPoint,
        retry_config: zenoh_config::ConnectionRetryConf,
    ) {
        let mut period = retry_config.period();
        let cancellation_token = self.get_cancellation_token();
        loop {
            if self.add_listener(listener.clone()).await.is_ok() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(period.next_duration()) => {}
                _ = cancellation_token.cancelled() => break,
            }
        }
    }

    async fn add_listener(&self, listener: EndPoint) -> ZResult<()> {
        let endpoint = listener.clone();
        match self.manager().add_listener(endpoint).await {
            Ok(listener) => tracing::debug!("Listener added: {}", listener),
            Err(err) => {
                tracing::warn!("Unable to open listener {}: {}", listener, err);
                return Err(err);
            }
        }
        Ok(())
    }

    fn print_locators(&self) {
        self.store_locators(
            self.manager().get_locators(),
            self.manager().get_locators_noloopback(),
        );
    }

    /// Stores the locator sets the node can be reached at, and reports them.
    ///
    /// The caller computes the sets, because computing them blocks the thread and
    /// doing that under these locks stalls every reader of the locator sets.
    pub(crate) fn store_locators(&self, locators: Vec<Locator>, locators_noloopback: Vec<Locator>) {
        *self.state.locators.write().unwrap() = locators;
        let mut stored = self.state.locators_noloopback.write().unwrap();
        *stored = locators_noloopback;
        for locator in &*stored {
            tracing::info!("Zenoh can be reached at: {}", locator);
        }
    }

    pub fn get_interfaces(names: &str) -> Vec<IpAddr> {
        let ifaces = Self::get_interfaces_strict(names);
        if names == "auto" && ifaces.is_empty() {
            tracing::warn!(
                "Unable to find active, non-loopback multicast interface. Will use [::]."
            );

            vec![Ipv6Addr::UNSPECIFIED.into()]
        } else {
            ifaces
        }
    }

    /// Resolves the configured multicast interface names to addresses, with no fallback.
    ///
    /// `get_interfaces` answers `auto` with `[::]` when nothing resolves, which reads
    /// the same as a host that has one usable wildcard interface. A caller that has to
    /// tell those two apart asks here.
    pub(crate) fn get_interfaces_strict(names: &str) -> Vec<IpAddr> {
        if names == "auto" {
            zenoh_util::net::get_multicast_interfaces()
        } else {
            names
                .split(',')
                .filter_map(|name| match name.trim().parse::<IpAddr>() {
                    Ok(addr) => Some(addr),
                    Err(_) => match zenoh_util::net::get_interface(name.trim()) {
                        Ok(opt_addr) => match opt_addr {
                            Some(addr) => Some(addr),
                            None => {
                                tracing::error!("Unable to find interface {}", name);
                                None
                            }
                        },
                        Err(err) => {
                            tracing::error!("Unable to find interface {}: {}", name, err);
                            None
                        }
                    },
                })
                .collect()
        }
    }

    pub async fn bind_mcast_port(
        sockaddr: &SocketAddr,
        ifaces: &[IpAddr],
        multicast_ttl: u32,
    ) -> ZResult<UdpSocket> {
        let socket = match Socket::new(Domain::for_address(*sockaddr), Type::DGRAM, None) {
            Ok(socket) => socket,
            Err(err) => {
                tracing::error!("Unable to create datagram socket: {}", err);
                bail!(err => "Unable to create datagram socket");
            }
        };
        if let Err(err) = socket.set_reuse_address(true) {
            tracing::error!("Unable to set SO_REUSEADDR option: {}", err);
            bail!(err => "Unable to set SO_REUSEADDR option");
        }
        let addr: IpAddr = {
            #[cfg(unix)]
            {
                sockaddr.ip()
            } // See UNIX Network Programmping p.212
            #[cfg(windows)]
            {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            }
        };
        match socket.bind(&SocketAddr::new(addr, sockaddr.port()).into()) {
            Ok(()) => tracing::debug!("UDP port bound to {}", sockaddr),
            Err(err) => {
                tracing::error!("Unable to bind UDP port {}: {}", sockaddr, err);
                bail!(err => "Unable to bind UDP port {}", sockaddr);
            }
        }

        match sockaddr.ip() {
            IpAddr::V6(addr) => match socket.join_multicast_v6(&addr, 0) {
                Ok(()) => {
                    tracing::debug!("Joined multicast group {} on interface 0", sockaddr.ip())
                }
                Err(err) => {
                    tracing::error!(
                        "Unable to join multicast group {} on interface 0: {}",
                        sockaddr.ip(),
                        err
                    );
                    bail!(err =>
                        "Unable to join multicast group {} on interface 0",
                        sockaddr.ip()
                    )
                }
            },
            IpAddr::V4(addr) => {
                for iface in ifaces {
                    if let IpAddr::V4(iface_addr) = iface {
                        match socket.join_multicast_v4(&addr, iface_addr) {
                            Ok(()) => tracing::debug!(
                                "Joined multicast group {} on interface {}",
                                sockaddr.ip(),
                                iface_addr,
                            ),
                            Err(err) => tracing::warn!(
                                "Unable to join multicast group {} on interface {}: {}",
                                sockaddr.ip(),
                                iface_addr,
                                err,
                            ),
                        }
                    } else {
                        tracing::warn!(
                            "Cannot join IpV4 multicast group {} on IpV6 iface {}",
                            sockaddr.ip(),
                            iface
                        );
                    }
                }
            }
        }
        tracing::info!("Listening scout messages on {}", sockaddr);

        // the kernel stamps each datagram with when it arrived, for `recv_fresh_scout`
        #[cfg(target_os = "linux")]
        nix::sys::socket::setsockopt(
            &socket,
            nix::sys::socket::sockopt::ReceiveTimestampns,
            &true,
        )
        .map_err(|err| zerror!("Unable to set SO_TIMESTAMPNS option: {}", err))?;

        // Must set to nonblocking according to the doc of tokio
        // https://docs.rs/tokio/latest/tokio/net/struct.UdpSocket.html#notes
        socket.set_nonblocking(true)?;
        socket.set_multicast_ttl_v4(multicast_ttl)?;

        if sockaddr.is_ipv6() && multicast_ttl > 1 {
            tracing::warn!("UDP Multicast TTL has been set to a value greater than 1 on a socket bound to an IPv6 address. This might not have the desired effect");
        }

        // UdpSocket::from_std requires a runtime even though it's a sync function
        let udp_socket = zenoh_runtime::ZRuntime::Net
            .block_in_place(async { UdpSocket::from_std(socket.into()) })?;
        Ok(udp_socket)
    }

    /// Binds a scout socket for `iface`.
    ///
    /// The socket is bound to the address-family wildcard; `iface` is selected
    /// with multicast egress socket options.[^mcast-if]
    ///
    /// [^mcast-if]: [`Socket::set_multicast_if_v4`], [`Socket::set_multicast_if_v6`].
    pub(crate) fn bind_ucast_port(iface: IpAddr, multicast_ttl: u32) -> ZResult<ScoutSocket> {
        let bind_addr = match iface {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = match Socket::new(Domain::for_address(bind_addr), Type::DGRAM, None) {
            Ok(socket) => socket,
            Err(err) => {
                tracing::warn!(
                    "Unable to create UDP scout socket for multicast interface {}: {}",
                    iface,
                    err
                );
                bail!(err => "Unable to create UDP scout socket for multicast interface {}", iface);
            }
        };

        match iface {
            IpAddr::V4(addr) => {
                if !addr.is_unspecified() {
                    socket.set_multicast_if_v4(&addr).map_err(|err| {
                        zerror!(
                            "Unable to select multicast interface {} on UDP scout socket: {}",
                            iface,
                            err
                        )
                    })?;
                }
                socket.set_multicast_ttl_v4(multicast_ttl).map_err(|err| {
                    zerror!(
                        "Unable to set multicast TTL {} on UDP scout socket for multicast interface {}: {}",
                        multicast_ttl,
                        iface,
                        err
                    )
                })?;
            }
            IpAddr::V6(addr) => {
                if !addr.is_unspecified() {
                    let idx = zenoh_util::net::get_index_of_interface(IpAddr::V6(addr))?;
                    socket.set_multicast_if_v6(idx).map_err(|err| {
                        zerror!(
                            "Unable to select multicast interface {} on UDP scout socket: {}",
                            iface,
                            err
                        )
                    })?;
                }
                socket.set_multicast_hops_v6(multicast_ttl).map_err(|err| {
                    zerror!(
                        "Unable to set multicast hop limit {} on UDP scout socket for multicast interface {}: {}",
                        multicast_ttl,
                        iface,
                        err
                    )
                })?;
            }
        }

        match socket.bind(&bind_addr.into()) {
            Ok(()) => {
                #[allow(clippy::or_fun_call)]
                let local_addr = socket
                    .local_addr()
                    .unwrap_or(bind_addr.into())
                    .as_socket()
                    .unwrap_or(bind_addr);
                tracing::debug!(
                    "UDP scout socket bound to {} for multicast interface {}",
                    local_addr,
                    iface
                );
            }
            Err(err) => {
                tracing::warn!(
                    "Unable to bind UDP scout socket to {} for multicast interface {}: {}",
                    bind_addr,
                    iface,
                    err
                );
                bail!(err => "Unable to bind UDP scout socket to {} for multicast interface {}", bind_addr, iface);
            }
        }

        // Must set to nonblocking according to the doc of tokio
        // https://docs.rs/tokio/latest/tokio/net/struct.UdpSocket.html#notes
        socket.set_nonblocking(true).map_err(|err| {
            zerror!(
                "Unable to make UDP scout socket non-blocking for multicast interface {}: {}",
                iface,
                err
            )
        })?;

        // UdpSocket::from_std requires a runtime even though it's a sync function
        let udp_socket = zenoh_runtime::ZRuntime::Net
            .block_in_place(async { UdpSocket::from_std(socket.into()) })
            .map_err(|err| {
                zerror!(
                    "Unable to create async UDP scout socket for multicast interface {}: {}",
                    iface,
                    err
                )
            })?;
        Ok(ScoutSocket {
            socket: udp_socket,
            iface,
        })
    }

    async fn spawn_peer_connector(&self, peer: EndPoint) -> ZResult<()> {
        if !LocatorInspector::default()
            .is_multicast(&peer.to_locator())
            .await?
        {
            let this = self.clone();
            let idx = self.state.start_conditions.add_peer_connector();
            let config_guard = this.config().lock();
            let config = &config_guard;
            let gossip = unwrap_or_default!(config.scouting().gossip().enabled());
            let wait_declares = unwrap_or_default!(config.open().return_conditions().declares());
            drop(config_guard);
            self.spawn_abortable(async move {
                if let Ok(zid) = this.peer_connector_retry(peer).await {
                    this.state.start_conditions.set_peer_connector_zid(idx, zid);
                }
                if !gossip && (!wait_declares || this.whatami() != WhatAmI::Peer) {
                    this.state.start_conditions.terminate_peer_connector(idx);
                }
            });
            Ok(())
        } else {
            bail!("Forbidden multicast endpoint in connect list!")
        }
    }

    async fn peers_connector_retry(
        &self,
        peers: Vec<EndPoint>,
        stop_after_first_connection: bool,
    ) -> ZResult<Vec<ZenohIdProto>> {
        async fn wait_next_peer_retry(
            peer: EndPoint,
            period: ConnectionRetryPeriod,
            wait_time: Duration,
            cancellation_token: CancellationToken,
        ) -> Option<(EndPoint, ConnectionRetryPeriod)> {
            tokio::select! {
                _ = tokio::time::sleep(wait_time) => {
                    Some((peer, period))
                }
                _ = cancellation_token.cancelled() => {
                    None
                }
            }
        }

        let mut connected_peers = Vec::new();

        let mut tasks = FuturesUnordered::new();
        let cancellation_token = self.get_cancellation_token();

        for peer in peers {
            let retry_config = self.get_connect_retry_config(&peer);
            let period = retry_config.period();
            tasks.push(wait_next_peer_retry(
                peer,
                period,
                Duration::ZERO,
                cancellation_token.clone(),
            ));
        }

        while let Some(task) = tasks.next().await {
            if let Some((peer, mut period)) = task {
                tracing::debug!(
                    "Try to connect: {:?}: global timeout: {:?}, retry: {:?}",
                    peer,
                    self.get_global_connect_timeout(),
                    self.get_connect_retry_config(&peer)
                );
                let result = self.open_configured_peer(&peer).await;

                match result {
                    Ok(zid) => {
                        tracing::debug!("Successfully connected to configured peer {}", peer);
                        connected_peers.push(zid);
                        if stop_after_first_connection {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            "Unable to connect to configured peer {}! {}. Retry in {:?}.",
                            peer,
                            e,
                            period.duration()
                        );
                        let wait_time = period.next_duration();
                        tasks.push(wait_next_peer_retry(
                            peer,
                            period,
                            wait_time,
                            cancellation_token.clone(),
                        ));
                    }
                }
            }
        }
        if connected_peers.is_empty() {
            bail!("Peer connector terminated without connecting to any endpoint")
        } else {
            Ok(connected_peers)
        }
    }

    /// Re-runs the client connect, which finds a router again by scouting or by the configured
    /// endpoints, until it is connected or the runtime is closed.
    async fn client_reconnect(&self) {
        let mut period = {
            let guard = &self.state.config.lock();
            zenoh_config::get_retry_config(guard, None, false).period()
        };
        let cancellation_token = self.get_cancellation_token();
        loop {
            while !self.is_closed() && !self.has_upstream().await {
                match self.connect_client(false).await {
                    Ok(()) if self.has_upstream().await => {}
                    result => {
                        let wait_time = period.next_duration();
                        tracing::debug!(
                            "Client has no upstream ({result:?}). Retry in {wait_time:?}."
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(wait_time) => {}
                            _ = cancellation_token.cancelled() => break,
                        }
                    }
                }
            }
            self.state
                .client_reconnecting
                .store(false, Ordering::Release);
            // A transport lost before the flag was cleared found it set and spawned nothing.
            if self.is_closed()
                || self.has_upstream().await
                || self.state.client_reconnecting.swap(true, Ordering::AcqRel)
            {
                break;
            }
        }
    }

    /// Whether the client still has a live transport to a router. Inbound peer sessions do not
    /// count: a client attached to a router rejects them.
    async fn has_upstream(&self) -> bool {
        self.manager()
            .get_transports_unicast()
            .await
            .iter()
            .filter_map(|t| t.get_peer().ok())
            .any(|p| !p.links.is_empty() && p.whatami != WhatAmI::Client)
    }

    async fn peer_connector_retry(&self, peer: EndPoint) -> ZResult<ZenohIdProto> {
        self.peers_connector_retry(vec![peer], true)
            .await
            .map(|peers| peers[0])
    }

    pub(crate) async fn scout<Fut, F>(
        sockets: &[ScoutSocket],
        matcher: WhatAmIMatcher,
        mcast_addr: &SocketAddr,
        f: F,
    ) where
        F: Fn(HelloProto) -> Fut + std::marker::Send + std::marker::Sync + Clone,
        Fut: Future<Output = Loop> + std::marker::Send,
        Self: Sized,
    {
        let send = async {
            let mut delay = SCOUT_INITIAL_PERIOD;

            let scout: ScoutingMessage = Scout {
                version: zenoh_protocol::VERSION,
                what: matcher,
                zid: None,
            }
            .into();
            let mut wbuf = vec![];
            let mut writer = wbuf.writer();
            let codec = Zenoh080::new();
            codec.write(&mut writer, &scout).unwrap();

            loop {
                for socket in sockets {
                    tracing::trace!(
                        "Send {:?} to {} on interface {}",
                        scout.body,
                        mcast_addr,
                        socket.iface
                    );
                    if let Err(err) = socket.send_multicast(wbuf.as_slice(), *mcast_addr).await {
                        tracing::debug!(
                            "Unable to send {:?} to {} on interface {}: {}",
                            scout.body,
                            mcast_addr,
                            socket.iface,
                            err
                        );
                    }
                }
                tokio::time::sleep(delay).await;
                if delay * SCOUT_PERIOD_INCREASE_FACTOR <= SCOUT_MAX_PERIOD {
                    delay *= SCOUT_PERIOD_INCREASE_FACTOR;
                }
            }
        };
        let recvs = futures::future::select_all(sockets.iter().map(move |socket| {
            let f = f.clone();
            async move {
                let mut buf = vec![0; RCV_BUF_SIZE];
                let mut backoff = ScoutRecvBackoff::new();
                loop {
                    match socket.socket.recv_from(&mut buf).await {
                        Ok((n, peer)) => {
                            backoff.reset();
                            let mut reader = buf.as_slice()[..n].reader();
                            let codec = Zenoh080::new();
                            let res: Result<ScoutingMessage, DidntRead> = codec.read(&mut reader);
                            if let Ok(msg) = res {
                                tracing::trace!("Received {:?} from {}", msg.body, peer);
                                if let ScoutingBody::Hello(hello) = &msg.body {
                                    if matcher.matches(hello.whatami) {
                                        if let Loop::Break = f(hello.clone()).await {
                                            break;
                                        }
                                    } else {
                                        tracing::warn!("Received unexpected Hello: {:?}", msg.body);
                                    }
                                }
                            } else {
                                tracing::trace!(
                                    "Received unexpected UDP datagram from {}: {:?}",
                                    peer,
                                    &buf.as_slice()[..n]
                                );
                            }
                        }
                        Err(e) => {
                            tracing::warn!("Error receiving UDP datagram: {}", e);
                            tokio::time::sleep(backoff.next_delay()).await;
                        }
                    }
                }
            }
            .boxed()
        }));
        tokio::select! {
            _ = send => {},
            _ = recvs => {},
        }
    }

    /// Returns `true` if a new Transport instance is established with `zid` or had already been established.
    #[must_use]
    async fn connect(&self, zid: &ZenohIdProto, scouted_locators: &[Locator]) -> bool {
        if scouted_locators.is_empty() {
            return false;
        }

        if !self.insert_pending_connection(*zid).await {
            tracing::debug!("Already connecting to {}. Ignore.", zid);
            return false;
        }

        const ERR: &str = "Unable to connect to newly scouted peer";

        let configured_locators = self
            .state
            .config
            .lock()
            .connect()
            .endpoints()
            .get(self.whatami())
            .unwrap_or(&vec![])
            .iter()
            .flat_map(|e| e.as_vec())
            .map(|e| e.to_locator())
            .collect::<HashSet<_>>();

        let locators = scouted_locators
            .iter()
            .filter(|l| !configured_locators.contains(l))
            .collect::<Vec<&Locator>>();

        if locators.is_empty() {
            tracing::debug!(
                "Already connecting to locators of {} (connect configuration). Ignore.",
                zid
            );
            self.remove_pending_connection(zid).await;
            return false;
        }

        let manager = self.manager();

        let inspector = LocatorInspector::default();
        for locator in locators {
            let is_multicast = match inspector.is_multicast(locator).await {
                Ok(im) => im,
                Err(e) => {
                    tracing::trace!("{} {} on {}: {}", ERR, zid, locator, e);
                    continue;
                }
            };

            let endpoint = locator.to_owned().into();
            let priorities = locator
                .metadata()
                .get(Metadata::PRIORITIES)
                .and_then(|p| PriorityRange::from_str(p).ok());
            let reliability = inspector.is_reliable(locator).ok();
            if !manager
                .get_transport_unicast(zid)
                .await
                .as_ref()
                .is_some_and(|t| {
                    t.get_links().is_ok_and(|ls| {
                        ls.iter().any(|l| {
                            l.priorities == priorities
                                && inspector.is_reliable(&l.dst).ok() == reliability
                        })
                    })
                })
            {
                if is_multicast {
                    match manager.open_transport_multicast(endpoint).await {
                        Ok(transport) => {
                            tracing::debug!(
                                "Successfully connected to newly scouted peer: {:?}",
                                transport
                            );
                        }
                        Err(e) => tracing::trace!("{} {} on {}: {}", ERR, zid, locator, e),
                    }
                } else {
                    match manager.open_transport_unicast_with_zid(endpoint, zid).await {
                        Ok(transport) => {
                            tracing::debug!(
                                "Successfully connected to newly scouted peer: {:?}",
                                transport
                            );
                        }
                        Err(e) => tracing::trace!("{} {} on {}: {}", ERR, zid, locator, e),
                    }
                }
            } else {
                tracing::trace!(
                    "Will not attempt to connect to {} via {}: already connected to this peer for this PriorityRange-Reliability pair",
                    zid, locator
                );
            }
        }

        self.remove_pending_connection(zid).await;

        if self.manager().get_transport_unicast(zid).await.is_none() {
            tracing::warn!(
                "Unable to connect to any locator of scouted peer {}: {:?}",
                zid,
                scouted_locators
            );
            false
        } else {
            true
        }
    }

    /// Returns `true` if a new Transport instance is established with `zid` or had already been established.
    pub async fn connect_peer(&self, zid: &ZenohIdProto, locators: &[Locator]) -> bool {
        let manager = self.manager();
        if zid != &manager.zid() {
            let has_unicast = manager.get_transport_unicast(zid).await.is_some();
            let has_multicast = {
                let mut hm = manager.get_transport_multicast(zid).await.is_some();
                for t in manager.get_transports_multicast().await {
                    if let Ok(l) = t.get_link() {
                        if let Some(g) = l.group.as_ref() {
                            hm |= locators.iter().any(|l| l == g);
                        }
                    }
                }
                hm
            };

            if !has_unicast && !has_multicast {
                tracing::debug!("Try to connect to peer {} via any of {:?}", zid, locators);
                self.connect(zid, locators).await
            } else {
                tracing::trace!("Already connected scouted peer: {}", zid);
                true
            }
        } else {
            true
        }
    }

    async fn connect_first(
        &self,
        sockets: &[ScoutSocket],
        what: WhatAmIMatcher,
        addr: &SocketAddr,
        timeout: std::time::Duration,
    ) -> ZResult<()> {
        // One connect at a time. The sockets are read by one task, and a transport that opens blocks
        // it until it gets the lock of the manager's transports (see `new_unicast`). Another connect
        // of the same task could hold that lock or be next in line for it, and would never run again.
        let connecting = tokio::sync::Mutex::new(());
        let connecting = &connecting;
        let scout = async {
            Runtime::scout(sockets, what, addr, move |hello| async move {
                tracing::info!("Found {:?}", hello);
                if !hello.locators.is_empty() {
                    let _connecting = connecting.lock().await;
                    if self.connect(&hello.zid, &hello.locators).await {
                        return Loop::Break;
                    }
                } else {
                    tracing::debug!("Received Hello with no locators: {:?}", hello);
                }
                Loop::Continue
            })
            .await;
            Ok(())
        };
        let timeout = async {
            tokio::time::sleep(timeout).await;
            bail!("timeout")
        };
        tokio::select! {
            res = scout => { res },
            res = timeout => { res }
        }
    }

    async fn autoconnect_all(
        &self,
        ucast_sockets: &[ScoutSocket],
        autoconnect: AutoConnect,
        addr: &SocketAddr,
    ) {
        Runtime::scout(
            ucast_sockets,
            autoconnect.matcher(),
            addr,
            move |hello| async move {
                if hello.locators.is_empty() {
                    tracing::debug!("Received Hello with no locators: {:?}", hello);
                } else if autoconnect.should_autoconnect(hello.zid, hello.whatami) {
                    self.connect_peer(&hello.zid, &hello.locators).await;
                }
                Loop::Continue
            },
        )
        .await
    }

    /// Locators advertised in a scouting [`HelloProto`] to `peer`.
    ///
    /// Loopback peers get loopback locators; public locators intentionally
    /// exclude loopback.
    fn get_hello_locators(&self, peer: &SocketAddr) -> Vec<Locator> {
        if peer.ip().is_loopback() {
            self.get_locators()
        } else {
            self.get_locators_noloopback()
        }
    }

    /// Answers a single scout datagram, or reports that there is nothing to answer.
    ///
    /// The answer names the socket it has to leave from, because a peer expects the
    /// reply from the interface closest to it. A datagram from one of the node's own
    /// addresses is its own scout coming back and is never answered.
    pub(crate) fn scout_reply<'a>(
        &self,
        peer: SocketAddr,
        datagram: &[u8],
        local_addrs: &[SocketAddr],
        ucast_sockets: &'a [ScoutSocket],
    ) -> Option<(ScoutingMessage, &'a ScoutSocket)> {
        if local_addrs.contains(&peer) {
            tracing::trace!("Ignore UDP datagram from own socket");
            return None;
        }

        let mut reader = datagram.reader();
        let codec = Zenoh080::new();
        let res: Result<ScoutingMessage, DidntRead> = codec.read(&mut reader);
        let Ok(msg) = res else {
            tracing::trace!(
                "Received unexpected UDP datagram from {}: {:?}",
                peer,
                datagram
            );
            return None;
        };

        tracing::trace!("Received {:?} from {}", msg.body, peer);
        let ScoutingBody::Scout(Scout { what, .. }) = &msg.body else {
            return None;
        };
        if !what.matches(self.whatami()) {
            return None;
        }

        let Some(socket) = get_best_match(&peer.ip(), ucast_sockets) else {
            tracing::warn!(
                "No socket to answer the scout from {} on, dropping it",
                peer
            );
            return None;
        };

        let hello: ScoutingMessage = HelloProto {
            version: zenoh_protocol::VERSION,
            whatami: self.whatami(),
            zid: self.manager().zid(),
            locators: self.get_hello_locators(&peer),
        }
        .into();

        Some((hello, socket))
    }

    async fn responder(&self, mcast_socket: &UdpSocket, ucast_sockets: &[ScoutSocket]) {
        let mut buf = vec![0; RCV_BUF_SIZE];
        let local_addrs = scout_socket_addrs(ucast_sockets);
        let mut backoff = ScoutRecvBackoff::new();
        tracing::debug!("Waiting for UDP datagram...");
        loop {
            let (n, peer) = match recv_fresh_scout(mcast_socket, &mut buf, MAX_SCOUT_AGE).await {
                Ok(datagram) => {
                    backoff.reset();
                    datagram
                }
                Err(err) => {
                    tracing::warn!("Error receiving UDP datagram: {}", err);
                    tokio::time::sleep(backoff.next_delay()).await;
                    continue;
                }
            };
            let Some((hello, socket)) =
                self.scout_reply(peer, &buf.as_slice()[..n], &local_addrs, ucast_sockets)
            else {
                continue;
            };

            tracing::trace!(
                "Send {:?} to {} on interface {}",
                hello.body,
                peer,
                socket.iface
            );
            let mut wbuf = vec![];
            let mut writer = wbuf.writer();
            let codec = Zenoh080::new();
            codec.write(&mut writer, &hello).unwrap();

            if let Err(err) = socket.socket.send_to(wbuf.as_slice(), peer).await {
                tracing::error!("Unable to send {:?} to {}: {}", hello.body, peer, err);
            }
        }
    }

    pub(super) fn closed_session(session: &RuntimeSession) {
        if session.runtime.is_closed() {
            return;
        }

        if zread!(session.endpoints).is_empty() {
            if session.runtime.whatami() == WhatAmI::Client
                && !session
                    .runtime
                    .state
                    .client_reconnecting
                    .swap(true, Ordering::AcqRel)
            {
                let runtime = session.runtime.clone();
                session
                    .runtime
                    .spawn_abortable(async move { runtime.client_reconnect().await });
            }
            return;
        }
        let endpoints = session
            .runtime
            .state
            .config
            .lock()
            .connect()
            .endpoints()
            .get(session.runtime.state.whatami)
            .unwrap_or(&vec![])
            .clone();
        let client = session.runtime.whatami() == WhatAmI::Client;
        let mut peers = vec![];
        let mut groups = vec![];
        for peer in endpoints {
            match oneof_locators(&peer) {
                // A client links once in any case, so it keeps reconnecting as before.
                Some(locators) if !client => groups.push(locators.clone()),
                _ => peers.extend(peer.flatten()),
            }
        }

        if !client {
            let endpoints = std::mem::take(zwrite!(session.endpoints).deref_mut());
            peers.retain(|p| endpoints.contains(p));
            groups.retain(|group| group.iter().any(|p| endpoints.contains(p)));
        }

        // A lost `oneOf` link is dialled again from the group's first locator, not the one it had.
        for group in groups {
            let runtime = session.runtime.clone();
            session.runtime.spawn_abortable(async move {
                let _ = runtime.oneof_connector_retry(group).await;
            });
        }

        if !peers.is_empty() {
            let runtime = session.runtime.clone();
            session.runtime.spawn_abortable(async move {
                runtime
                    .peers_connector_retry(peers, runtime.whatami() == WhatAmI::Client)
                    .await
            });
        }
    }

    pub(super) fn closed_link(session: &RuntimeSession, endpoint: EndPoint) {
        if session.runtime.whatami() == WhatAmI::Client {
            // Currently Client can have only one link,
            // so we process reconnect in closed_session
            return;
        }
        if session.runtime.is_closed() {
            return;
        }
        let endpoints = session
            .runtime
            .state
            .config
            .lock()
            .connect()
            .endpoints()
            .get(session.runtime.state.whatami)
            .unwrap_or(&vec![])
            .clone();
        let group = endpoints
            .iter()
            .filter_map(oneof_locators)
            .find(|locators| locators.contains(&endpoint))
            .cloned();
        let mut peers = vec![];
        for peer in endpoints {
            peers.extend(peer.flatten());
        }

        if peers.contains(&endpoint) && zwrite!(session.endpoints).remove(&endpoint) {
            let runtime = session.runtime.clone();
            session.runtime.spawn_abortable(async move {
                match group {
                    // From the group's first locator, as when it was first dialled.
                    Some(group) => {
                        let _ = runtime.oneof_connector_retry(group).await;
                    }
                    None => {
                        let _ = runtime.peer_connector_retry(endpoint).await;
                    }
                }
            });
        }
    }

    /// Pushes the node's own locator set to every peer whose link is established.
    ///
    /// Takes the control lock and then the tables write lock, the order every other
    /// tables writer uses, so a caller already holding either of them deadlocks.
    pub(crate) fn announce_locators(&self) {
        let router = self.router();
        let _ctrl_lock = zlock!(router.tables.ctrl_lock);
        let mut wtables = zwrite!(router.tables.tables);
        for hat in wtables.hats.values_mut() {
            hat.announce_locators();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn update_network(&self) -> ZResult<()> {
        let router = self.router();
        let _ctrl_lock = zlock!(router.tables.ctrl_lock);
        let mut wtables = zwrite!(router.tables.tables);
        let tables = &mut *wtables;
        for hat in tables.hats.values_mut() {
            hat.update_from_config(&router.tables, self)?;
        }
        Ok(())
    }

    pub(crate) fn get_links_info(&self) -> HashMap<ZenohIdProto, LinkInfo> {
        let router = self.router();
        let tables = zread!(router.tables.tables);
        tables
            .hats
            .values()
            .flat_map(|hat| hat.links_info().into_iter())
            .collect()
    }
}

/// Picks the socket whose address shares the longest prefix with the given one, so
/// an answer leaves from the interface closest to whoever asked.
fn get_best_match<'a>(addr: &IpAddr, sockets: &'a [ScoutSocket]) -> Option<&'a ScoutSocket> {
    fn octets(addr: &IpAddr) -> Vec<u8> {
        match addr {
            IpAddr::V4(addr) => addr.octets().to_vec(),
            IpAddr::V6(addr) => addr.octets().to_vec(),
        }
    }
    fn matching_octets(addr: &IpAddr, sock: &ScoutSocket) -> usize {
        octets(addr)
            .iter()
            .zip(octets(&sock.iface))
            .map(|(x, y)| x.cmp(&y))
            .position(|ord| ord != std::cmp::Ordering::Equal)
            .unwrap_or_else(|| octets(addr).len())
    }
    sockets
        .iter()
        .max_by(|sock1, sock2| matching_octets(addr, sock1).cmp(&matching_octets(addr, sock2)))
}

/// The addresses scout sockets answer from. The sockets are bound to the wildcard
/// address, so each one is named by its interface address and its bound port.
fn scout_socket_addrs(sockets: &[ScoutSocket]) -> Vec<SocketAddr> {
    sockets
        .iter()
        .filter_map(|sock| {
            sock.socket
                .local_addr()
                .ok()
                .map(|addr| SocketAddr::new(sock.iface, addr.port()))
        })
        .collect()
}

/// How long a scout may have waited in the multicast socket and still be answered. A node that
/// is still scouting sends a new scout at least this often, so an older one has been replaced. One
/// that waited longer, e.g. while this node was stopped (`SIGSTOP`) or stalled, may come from a
/// port that another process holds by now: a hello to it would make that process connect to a
/// node it never scouted for, which can join two separate systems on one machine.
const MAX_SCOUT_AGE: Duration = SCOUT_MAX_PERIOD;

/// [`UdpSocket::recv_from`] on the multicast socket, skipping each datagram that waited in the
/// socket longer than `max_age` ([`MAX_SCOUT_AGE`] but in tests), by the arrival time the kernel
/// stamped it with (see [`Runtime::bind_mcast_port`]).
#[cfg(target_os = "linux")]
async fn recv_fresh_scout(
    socket: &UdpSocket,
    buf: &mut [u8],
    max_age: Duration,
) -> std::io::Result<(usize, SocketAddr)> {
    loop {
        let fresh = socket
            .async_io(tokio::io::Interest::READABLE, || {
                recv_if_fresh(socket, &mut *buf, max_age)
            })
            .await?;
        if let Some(datagram) = fresh {
            return Ok(datagram);
        }
    }
}

/// Not implemented outside Linux: panics, so multicast scouting fails at its start instead of
/// answering stale scouts unnoticed.
#[cfg(not(target_os = "linux"))]
async fn recv_fresh_scout(
    socket: &UdpSocket,
    // the Linux version's signature, which the responder calls
    _buf: &mut [u8],
    _max_age: Duration,
) -> std::io::Result<(usize, SocketAddr)> {
    panic!(
        "can't answer the scouts arriving on {:?}: multicast scouting needs the time each scout \
         arrived, to leave unanswered those that waited longer than {MAX_SCOUT_AGE:?} (e.g. while \
         this process was stopped). A hello to such a scout's port, which another process may \
         hold by now, makes that process connect to this node. Only Linux is implemented \
         (`recv_fresh_scout` reads SO_TIMESTAMPNS); implement it for this platform, or disable \
         multicast scouting",
        socket.local_addr()
    )
}

/// Reads one datagram from `socket`, which must be readable, and returns its length and sender,
/// or nothing if it waited longer than `max_age`.
#[cfg(target_os = "linux")]
fn recv_if_fresh(
    socket: &UdpSocket,
    buf: &mut [u8],
    max_age: Duration,
) -> std::io::Result<Option<(usize, SocketAddr)>> {
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrStorage};

    let mut iov = [std::io::IoSliceMut::new(buf)];
    let mut cmsg_buf = nix::cmsg_space!(nix::sys::time::TimeSpec);
    let msg = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_buf),
        MsgFlags::empty(),
    )?;
    // `bind_mcast_port` turns on SO_TIMESTAMPNS and no other control message
    let arrival = match msg.cmsgs()?.next() {
        Some(ControlMessageOwned::ScmTimestampns(stamp)) => Duration::from(stamp),
        Some(other) => panic!("a multicast scout came with the control message {other:?}"),
        None => panic!("a multicast scout came without the arrival time SO_TIMESTAMPNS stamps"),
    };
    let sender = msg.address.expect("a UDP datagram has a sender");
    let peer = if let Some(v4) = sender.as_sockaddr_in() {
        SocketAddr::from(std::net::SocketAddrV4::from(*v4))
    } else if let Some(v6) = sender.as_sockaddr_in6() {
        SocketAddr::from(std::net::SocketAddrV6::from(*v6))
    } else {
        unreachable!("a UDP datagram's sender is an IPv4 or IPv6 address")
    };
    // a clock stepped back since the arrival makes the age negative: the datagram is fresh
    let age = get_kernel_realtime().saturating_sub(arrival);
    if age > max_age {
        tracing::debug!(
            "Ignore UDP datagram from {}: it waited {:?} to be read, its sender scouted anew since",
            peer,
            age
        );
        Ok(None)
    } else {
        Ok(Some((msg.bytes, peer)))
    }
}

/// The kernel's `CLOCK_REALTIME`, the clock it stamps datagrams with, read with the system call
/// itself rather than through libc: libfaketime, which tests use to skew a process's clock,
/// replaces libc's `clock_gettime`, and would make every datagram look as old as the skew.
#[cfg(target_os = "linux")]
fn get_kernel_realtime() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_gettime` writes one `timespec` to the pointer it gets, which `now` is.
    let result = unsafe { libc::syscall(libc::SYS_clock_gettime, libc::CLOCK_REALTIME, &mut now) };
    assert_eq!(result, 0, "CLOCK_REALTIME is always readable");
    Duration::new(
        u64::try_from(now.tv_sec).expect("the realtime clock is after 1970"),
        u32::try_from(now.tv_nsec).expect("a timespec's nanoseconds are below a second"),
    )
}

/// Retry delay for a failing read on a scout socket. A socket that errors on every
/// read would otherwise spin its receive loop at full speed for as long as it lives.
struct ScoutRecvBackoff(Duration);

impl ScoutRecvBackoff {
    const fn new() -> Self {
        Self(SCOUT_RECV_ERROR_INITIAL_PERIOD)
    }

    /// Returns the delay to wait before the next read, and grows it towards the bound.
    fn next_delay(&mut self) -> Duration {
        let delay = self.0;
        self.0 = (delay * SCOUT_PERIOD_INCREASE_FACTOR).min(SCOUT_RECV_ERROR_MAX_PERIOD);

        delay
    }

    fn reset(&mut self) {
        self.0 = SCOUT_RECV_ERROR_INITIAL_PERIOD;
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use tokio::time::{timeout, Duration};
    use zenoh_transport::TransportManager;

    use super::*;
    use crate::{net::runtime::RuntimeBuilder, Config};

    #[tokio::test]
    async fn empty_scouted_locators_do_not_leave_connection_pending() {
        let runtime = RuntimeBuilder::new(Config::default())
            .build()
            .await
            .unwrap();
        let zid = ZenohIdProto::rand();

        assert!(!runtime.connect(&zid, &[]).await);
        assert!(!runtime.remove_pending_connection(&zid).await);
    }

    #[tokio::test]
    async fn configured_scouted_locator_does_not_leave_connection_pending() {
        let mut config = Config::default();
        config
            .insert_json5("connect/endpoints", r#"["tcp/localhost:12345"]"#)
            .unwrap();
        let runtime = RuntimeBuilder::new(config).build().await.unwrap();
        let zid = ZenohIdProto::rand();
        let locator = "tcp/localhost:12345".parse().unwrap();

        assert!(!runtime.connect(&zid, &[locator]).await);
        assert!(!runtime.remove_pending_connection(&zid).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scout_sender_can_multicast_on_loopback() {
        let iface = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let group = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 224));
        let rx = Runtime::bind_mcast_port(&SocketAddr::new(group, 0), &[iface], 1)
            .await
            .unwrap();
        let dst = SocketAddr::new(group, rx.local_addr().unwrap().port());
        let tx = Runtime::bind_ucast_port(iface, 1).unwrap();
        let payload = b"zenoh loopback multicast regression";

        let sent = tx.send_multicast(payload, dst).await.unwrap();
        assert_eq!(sent, payload.len());

        let mut buf = [0; 256];
        let (n, _) = timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
            .await
            .expect("timed out waiting for loopback multicast packet")
            .unwrap();
        assert_eq!(&buf[..n], payload);
    }

    /// The kernel stamps the arrival in real time, so the test waits for real, with a short
    /// maximum age.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_scout_that_waited_too_long_to_be_read_is_skipped() {
        let iface = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let group = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 224));
        let rx = Runtime::bind_mcast_port(&SocketAddr::new(group, 0), &[iface], 1)
            .await
            .unwrap();
        let dst = SocketAddr::new(group, rx.local_addr().unwrap().port());
        let tx = Runtime::bind_ucast_port(iface, 1).unwrap();

        // long enough that the fresh datagram is read within it on a loaded machine
        let max_age = Duration::from_secs(1);
        tx.send_multicast(b"stale", dst).await.unwrap();
        tokio::time::sleep(max_age * 2).await;
        tx.send_multicast(b"fresh", dst).await.unwrap();

        let mut buf = [0; 256];
        let (n, _) = timeout(
            Duration::from_secs(2),
            recv_fresh_scout(&rx, &mut buf, max_age),
        )
        .await
        .expect("timed out waiting for the fresh datagram")
        .unwrap();
        assert_eq!(&buf[..n], b"fresh");
    }

    /// Two routers answer a client on two of its sockets at once, and the first one dialed never
    /// completes the handshake: the client must not dial the other one meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_dials_one_scouted_router_at_a_time() {
        let iface = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let group = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 224));
        let responder = Runtime::bind_mcast_port(&SocketAddr::new(group, 0), &[iface], 1)
            .await
            .unwrap();
        let group = SocketAddr::new(group, responder.local_addr().unwrap().port());
        let sockets = [(); 2].map(|()| Runtime::bind_ucast_port(iface, 1).unwrap());
        let routers = [
            tokio::net::TcpListener::bind((iface, 0)).await.unwrap(),
            tokio::net::TcpListener::bind((iface, 0)).await.unwrap(),
        ];
        let mut config = Config::default();
        config.insert_json5("mode", r#""client""#).unwrap();
        let client = RuntimeBuilder::new(config).build().await.unwrap();

        let answer_scouts = async {
            let mut scouts = vec![];
            for _ in &sockets {
                let mut buf = [0; 256];
                scouts.push(responder.recv_from(&mut buf).await.unwrap().1);
            }
            for (router, scout) in routers.iter().zip(scouts) {
                let address = router.local_addr().unwrap();
                let hello: ScoutingMessage = HelloProto {
                    version: zenoh_protocol::VERSION,
                    whatami: WhatAmI::Router,
                    zid: ZenohIdProto::rand(),
                    locators: vec![format!("tcp/{address}").parse().unwrap()],
                }
                .into();
                let mut wbuf = vec![];
                Zenoh080::new().write(&mut wbuf.writer(), &hello).unwrap();
                responder.send_to(&wbuf, scout).await.unwrap();
            }
            let dialed = tokio::select! {
                dialed = routers[0].accept() => (dialed, &routers[1]),
                dialed = routers[1].accept() => (dialed, &routers[0]),
            };
            let (_handshake_pending, other) = (dialed.0.unwrap(), dialed.1);
            timeout(Duration::from_secs(1), other.accept()).await
        };

        let both_dialed = tokio::select! {
            res = client.connect_first(
                &sockets,
                WhatAmI::Router.into(),
                &group,
                Duration::from_secs(10),
            ) => panic!("no router completes a handshake, but the connect ended: {res:?}"),
            other = answer_scouts => other.is_ok(),
        };
        assert!(!both_dialed, "dialed both routers at once");
    }

    /// Waits for a transport to `zid` whose session has recorded `endpoint` as the one it
    /// reconnects to.
    async fn wait_for_recorded_endpoint(
        manager: &TransportManager,
        zid: ZenohIdProto,
        endpoint: &EndPoint,
    ) {
        timeout(Duration::from_secs(5), async {
            loop {
                let recorded = manager
                    .get_transport_unicast(&zid)
                    .await
                    .and_then(|transport| transport.get_callback().ok().flatten())
                    .is_some_and(|callback| {
                        callback
                            .as_any()
                            .downcast_ref::<RuntimeSession>()
                            .is_some_and(|session| zread!(session.endpoints).contains(endpoint))
                    });
                if recorded {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("Timed out waiting for a transport to {zid} through {endpoint}")
        });
    }

    /// A `oneOf` link this router closes itself reaches `closed_session` with its endpoint
    /// still recorded, and is dialled again from the group's first locator.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn oneof_link_this_router_closes_redials_from_the_first_locator() {
        let listening_on = |endpoint: &str| {
            let mut config = Config::default();
            config
                .insert_json5("scouting/multicast/enabled", "false")
                .unwrap();
            config
                .insert_json5("listen/endpoints", &format!(r#"["{endpoint}"]"#))
                .unwrap();
            config
        };
        let second = crate::open(listening_on("tcp/127.0.0.1:0")).await.unwrap();
        let second_locator = second.static_runtime().unwrap().get_locators()[0].to_endpoint();
        let first_locator: EndPoint = format!("tcp/127.0.0.1:{}", zenoh_test::get_free_tcp_port())
            .parse()
            .unwrap();

        let mut config = Config::default();
        config.set_mode(Some(WhatAmI::Router)).unwrap();
        config.insert_json5("listen/endpoints", "[]").unwrap();
        config
            .insert_json5("scouting/multicast/enabled", "false")
            .unwrap();
        config
            .insert_json5("scouting/gossip/enabled", "false")
            .unwrap();
        config
            .insert_json5(
                "connect/endpoints",
                &format!(
                    r#"[{{ strategy: "oneOf", locators: ["{first_locator}", "{second_locator}"] }}]"#
                ),
            )
            .unwrap();
        let router = crate::open(config).await.unwrap();
        let manager = router.static_runtime().unwrap().manager();
        wait_for_recorded_endpoint(manager, second.zid().into(), &second_locator).await;

        let first = crate::open(listening_on(&first_locator.to_string()))
            .await
            .unwrap();
        manager
            .get_transport_unicast(&second.zid().into())
            .await
            .unwrap()
            .close()
            .await
            .unwrap();
        wait_for_recorded_endpoint(manager, first.zid().into(), &first_locator).await;
        assert_eq!(manager.get_transports_unicast().await.len(), 1);

        router.close().await.unwrap();
        first.close().await.unwrap();
        second.close().await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn auto_interfaces_fall_back_to_unspecified_when_none_resolve() {
        let _guard = lock_interface_cache();

        zenoh_util::net::replace_interfaces(Vec::new());
        assert_eq!(
            Runtime::get_interfaces("auto"),
            vec![IpAddr::from(Ipv6Addr::UNSPECIFIED)]
        );

        zenoh_util::net::refresh_interfaces();
    }

    #[test]
    fn explicit_interfaces_that_resolve_to_nothing_yield_no_address() {
        assert!(Runtime::get_interfaces("no-such-interface-42").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn the_strict_interface_lookup_never_falls_back() {
        let _guard = lock_interface_cache();

        zenoh_util::net::replace_interfaces(Vec::new());
        assert!(Runtime::get_interfaces_strict("auto").is_empty());
        assert!(Runtime::get_interfaces_strict("no-such-interface-42").is_empty());

        zenoh_util::net::refresh_interfaces();
    }

    #[test]
    fn scout_recv_backoff_grows_to_the_bound_and_resets() {
        let mut backoff = ScoutRecvBackoff::new();
        assert_eq!(backoff.next_delay(), SCOUT_RECV_ERROR_INITIAL_PERIOD);
        assert_eq!(backoff.next_delay(), SCOUT_RECV_ERROR_INITIAL_PERIOD * 2);
        assert_eq!(backoff.next_delay(), SCOUT_RECV_ERROR_INITIAL_PERIOD * 4);

        for _ in 0..10 {
            backoff.next_delay();
        }
        assert_eq!(backoff.next_delay(), SCOUT_RECV_ERROR_MAX_PERIOD);
        assert_eq!(backoff.next_delay(), SCOUT_RECV_ERROR_MAX_PERIOD);

        backoff.reset();
        assert_eq!(backoff.next_delay(), SCOUT_RECV_ERROR_INITIAL_PERIOD);
    }

    /// The interface cache is process global, so no two of these tests may run at once.
    #[cfg(unix)]
    static INTERFACE_CACHE_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(unix)]
    fn lock_interface_cache() -> MutexGuard<'static, ()> {
        INTERFACE_CACHE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
