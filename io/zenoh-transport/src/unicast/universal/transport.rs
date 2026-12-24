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
    fmt::DebugStruct,
    ops::{Deref, Not},
    panic::AssertUnwindSafe,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock, RwLock,
    },
    time::Duration,
};

use async_trait::async_trait;
use futures::{future::join_all, FutureExt};
use tokio::sync::{watch, Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};
use zenoh_core::{zasynclock, zcondfeat, zread, zwrite};
use zenoh_link::Link;
use zenoh_protocol::{
    core::{Bound, Priority, RegionName, WhatAmI, ZenohIdProto},
    network::NetworkMessageMut,
    transport::{close, Close, PrioritySn, TransportMessage, TransportSn},
};
use zenoh_result::{bail, zerror, ZResult};

#[cfg(feature = "shared-memory")]
use crate::common::shm::shm_context::UnicastTransportShmContext;
use crate::{
    common::priority::{TransportPriorityRx, TransportPriorityTx},
    unicast::{
        authentication::TransportAuthId,
        link::{LinkUnicastWithOpenAck, TransportLinkUnicastDirection},
        transport_unicast_inner::{
            AddLinkResult, TransportIdentity, TransportStatus, TransportUnicastTrait,
        },
        universal::link::TransportLinkUnicastUniversal,
        TransportConfigUnicast,
    },
    TransportManager, TransportPeerEventHandler,
};

pub(crate) struct ClosableCallback {
    callback: OnceLock<Arc<dyn TransportPeerEventHandler>>,
    closed: AtomicBool,
}

impl ClosableCallback {
    pub(crate) fn new() -> Self {
        ClosableCallback {
            callback: OnceLock::new(),
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) fn set(&self, cb: Arc<dyn TransportPeerEventHandler>) {
        let _ = self.callback.set(cb);
    }

    pub(crate) fn get(&self) -> Option<&Arc<dyn TransportPeerEventHandler>> {
        self.callback
            .get()
            .filter(|_| !self.closed.load(Ordering::Relaxed))
    }

    pub(crate) fn close(&self) -> Option<&Arc<dyn TransportPeerEventHandler>> {
        self.closed.store(true, Ordering::Relaxed);
        self.callback.get()
    }
}

/// How far the teardown of a transport got (see [`TransportUnicastUniversal::delete`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TeardownState {
    NotStarted,
    Running,
    /// finished, or cancelled because its runtime shut down
    Ended,
    Panicked,
}

/// Publishes how the teardown ended when dropped: when its task finishes, panics, or is
/// cancelled because its runtime shuts down.
struct TeardownEnd {
    teardown: Arc<watch::Sender<TeardownState>>,
    state: TeardownState,
}

impl Drop for TeardownEnd {
    fn drop(&mut self) {
        self.teardown.send_replace(self.state);
    }
}

/*************************************/
/*        UNIVERSAL TRANSPORT        */
/*************************************/
#[derive(Clone)]
pub(crate) struct TransportUnicastUniversal {
    // Transport Manager
    pub(crate) manager: Arc<TransportManager>,
    // Transport config
    pub(super) config: Arc<TransportConfigUnicast>,
    // Tx priorities
    pub(super) priority_tx: Arc<[TransportPriorityTx]>,
    // Rx priorities
    pub(super) priority_rx: Arc<[TransportPriorityRx]>,
    #[cfg(feature = "shared-memory")]
    pub(super) shm_context: Option<UnicastTransportShmContext>,
    // The links associated to the channel
    pub(super) links: Arc<RwLock<TransportLinks>>,
    // The callback
    pub(super) callback: Arc<ClosableCallback>,
    // Mutex for notification
    pub(super) status: Arc<AsyncMutex<TransportStatus>>,
    // The zid that dialed the transport's first link, which is its only link without multilink
    dialer: ZenohIdProto,
    // Set once the transport loses its last link or starts its teardown; read without a lock
    closing: Arc<AtomicBool>,
    // How far the teardown got. It exists from the start, so it can be awaited before it starts.
    teardown: Arc<watch::Sender<TeardownState>>,
    // Transport statistics
    #[cfg(feature = "stats")]
    pub(super) stats: zenoh_stats::TransportStats,
}

impl TransportUnicastUniversal {
    /// `dialer` is the zid that dialed the link the transport is made for.
    pub fn make(
        manager: TransportManager,
        config: TransportConfigUnicast,
        dialer: ZenohIdProto,
        #[cfg(feature = "shared-memory")] shm_context: Option<UnicastTransportShmContext>,
        #[cfg(feature = "stats")] stats: zenoh_stats::TransportStats,
    ) -> ZResult<Arc<dyn TransportUnicastTrait>> {
        let mut priority_tx = vec![];
        let mut priority_rx = vec![];

        let num = if config.is_qos { Priority::NUM } else { 1 };
        for _ in 0..num {
            priority_tx.push(TransportPriorityTx::make(config.sn_resolution)?);
        }

        for _ in 0..Priority::NUM {
            priority_rx.push(TransportPriorityRx::make(
                config.sn_resolution,
                manager.config.defrag_buff_size,
            )?);
        }

        let initial_sn = PrioritySn {
            reliable: config.tx_initial_sn,
            best_effort: config.tx_initial_sn,
        };
        for c in priority_tx.iter() {
            c.sync(initial_sn)?;
        }

        let t = Arc::new(TransportUnicastUniversal {
            manager: Arc::new(manager),
            config: Arc::new(config),
            priority_tx: priority_tx.into_boxed_slice().into(),
            priority_rx: priority_rx.into_boxed_slice().into(),
            links: Arc::new(RwLock::new(TransportLinks::default())),
            callback: Arc::new(ClosableCallback::new()),
            status: Arc::new(AsyncMutex::new(TransportStatus::Uninitialized)),
            dialer,
            closing: Arc::new(AtomicBool::new(false)),
            teardown: Arc::new(watch::channel(TeardownState::NotStarted).0),
            #[cfg(feature = "stats")]
            stats,
            #[cfg(feature = "shared-memory")]
            shm_context,
        });

        Ok(t)
    }

    /*************************************/
    /*           TERMINATION             */
    /*************************************/
    /// Tears the transport down and returns once that is done. Only the first call starts the
    /// teardown, as a task of its own: it runs once however many clones of the transport call
    /// this, and a caller that is cancelled (e.g. by an open's timeout) doesn't stop it halfway,
    /// which would leave the transport closing in the manager for good.
    pub(super) async fn delete(&self) {
        let is_first = self.teardown.send_if_modified(|state| {
            let is_first = *state == TeardownState::NotStarted;
            if is_first {
                *state = TeardownState::Running;
            }
            is_first
        });
        if is_first {
            let transport = self.clone();
            let mut end = TeardownEnd {
                teardown: self.teardown.clone(),
                state: TeardownState::Ended,
            };
            // Not on TX: a link's close waits for its TX task
            zenoh_runtime::ZRuntime::Net.spawn(async move {
                if let Err(panic) = AssertUnwindSafe(transport.tear_down()).catch_unwind().await {
                    end.state = TeardownState::Panicked;
                    drop(end);
                    std::panic::resume_unwind(panic);
                }
            });
        }
        self.wait_for_teardown().await;
    }

    /// Waits until the teardown [`Self::delete`] starts has ended, also if it hasn't started yet.
    pub(crate) async fn wait_for_teardown(&self) {
        let end = *self
            .teardown
            .subscribe()
            .wait_for(|state| matches!(state, TeardownState::Ended | TeardownState::Panicked))
            .await
            .expect("the transport holds the sender");
        assert_ne!(
            end,
            TeardownState::Panicked,
            "the teardown of the transport with peer {} panicked",
            self.config.zid
        );
    }

    async fn tear_down(&self) {
        tracing::debug!(
            "[{}] Closing transport with peer: {}",
            self.manager.config.zid,
            self.config.zid
        );
        self.closing.store(true, Ordering::Release);

        // Mark the transport as no longer alive and keep the lock
        // to avoid concurrent new_transport and closing/closed notifications
        let mut status_guard = self.get_status().await;
        *status_guard = TransportStatus::Closed;
        let callback = self.callback.close();

        // Close all the links, at once: each may take a while to send what is left. An associated link
        // only follows its main one, as they share a connection, which either of them closes.
        let links = zwrite!(self.links).take();
        join_all(links.into_iter().map(|(link, associated_link)| async {
            let _ = link.close().await;
            if let Some(associated_link) = associated_link {
                let _ = associated_link.close().await;
            }
        }))
        .await;

        // Notify the callback that we have closed the transport. It can block (the routing layer
        // waits for its tasks), so not on this task's runtime: its one worker thread serves every
        // transport of the process.
        if let Some(cb) = callback.cloned() {
            if let Err(e) = tokio::task::spawn_blocking(move || cb.closed()).await {
                if e.is_panic() {
                    std::panic::resume_unwind(e.into_panic());
                }
                // otherwise cancelled: the runtime is shutting down, so is the transport
            }
        }
        // Delete the transport on the manager - this should be the last step to ensure that no new transport to the same peer can be added while we are closing this transport.
        // We also drop the status_guard, to avoid deadlock due to different lock acquisition order in init_existing_transport unicast.
        // The lock is no longer needed at this point, as we have already marked the transport as not alive and taken the callback to notify it of the closure.
        drop(status_guard);
        self.manager
            .del_transport_unicast(&self.config.zid, self.get_identity())
            .await;
    }

    pub(crate) async fn del_link(&self, link: Link) -> ZResult<()> {
        // Remove the link and, if it was the last one, mark the transport as closed in one step,
        // under the status lock. Otherwise, until delete() below marks it closed (after the
        // callback, which can be slow), the transport stays in the manager as alive with no link:
        // a link from the same peer arriving meanwhile would be added to this transport by
        // init_existing_transport_unicast, then closed with it right after its open succeeded.
        let mut status_guard = zasynclock!(self.status);
        // Try to remove the link
        let Some((is_last, stl, associated_link)) = zwrite!(self.links).remove_link(&link) else {
            bail!(
                "Can not delete Link {} with peer: {}",
                link,
                self.config.zid
            )
        };
        if is_last {
            *status_guard = TransportStatus::Closed;
            self.closing.store(true, Ordering::Release);
        }
        drop(status_guard);

        // Notify the callback. If that fails, the links still get closed and the transport torn
        // down: it is already closing, and a closing transport refuses new links.
        let mut notified = Ok(());
        if let Some(callback) = self.callback.get().cloned() {
            let associated_link = associated_link.clone();
            notified = tokio::task::spawn_blocking(move || {
                callback.del_link(link);
                if let Some(asl) = &associated_link {
                    callback.del_link(Link::new_unicast(
                        &asl.link.link,
                        asl.link.config.priorities.clone(),
                        asl.link.config.reliability,
                    ));
                }
            })
            .await;
        }

        // Associated link must also be closed. run both close calls, return whichever failed first
        let close_asl = async {
            match associated_link {
                Some(asl) => asl.close().await,
                None => Ok(()),
            }
        };
        let (close_stl_res, close_asl_res) = tokio::join!(stl.close(), close_asl);

        if is_last {
            self.delete().await;
        }
        notified?;
        close_stl_res.and(close_asl_res)
    }

    /// Whether the transport lost its last link or started its teardown; it refuses new links.
    pub(crate) fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    /// The zid that dialed the transport's first link (its only one without multilink).
    pub(crate) fn get_dialer(&self) -> ZenohIdProto {
        self.dialer
    }

    async fn sync(
        &self,
        initial_sn_rx: TransportSn,
    ) -> ZResult<AsyncMutexGuard<'_, TransportStatus>> {
        // Mark the transport as alive and keep the lock
        // to avoid concurrent new_transport and closing/closed notifications
        let mut status_guard = zasynclock!(self.status);

        match *status_guard {
            TransportStatus::Uninitialized => {
                let csn = PrioritySn {
                    reliable: initial_sn_rx,
                    best_effort: initial_sn_rx,
                };
                for c in self.priority_rx.iter() {
                    c.sync(csn)?;
                }
                *status_guard = TransportStatus::Alive;
                Ok(status_guard)
            }
            TransportStatus::Alive => Ok(status_guard),
            TransportStatus::Closed => {
                let e = zerror!("Transport with peer {} is closed", self.config.zid);
                tracing::trace!("{}", e);
                Err(e.into())
            }
        }
    }
}

#[async_trait]
impl TransportUnicastTrait for TransportUnicastUniversal {
    /*************************************/
    /*               LINK                */
    /*************************************/
    async fn add_link(
        &self,
        link: LinkUnicastWithOpenAck,
        other_initial_sn: TransportSn,
        other_lease: Duration,
    ) -> AddLinkResult {
        // sync the RX sequence number
        let status_guard = match self.sync(other_initial_sn).await {
            Ok(status_guard) => status_guard,
            Err(e) => {
                tracing::error!(
                    "Error syncing transport with peer {}: {}",
                    self.config.zid,
                    e
                );
                let (l, asl) = link.fail();
                return Err((e, l, asl, close::reason::GENERIC));
            }
        };

        let mut guard = zwrite!(self.links);

        // Check if we can add more inbound links
        if let TransportLinkUnicastDirection::Inbound = link.inner_config().direction {
            let limit = zcondfeat!(
                "transport_multilink",
                match self.config.multilink {
                    Some(_) => self.manager.config.unicast.max_links,
                    None => 1,
                },
                1
            );

            let count = guard.nb_links_multilink(TransportLinkUnicastDirection::Inbound);
            if count >= limit {
                let e = zerror!(
                    "Can not add Link {} with peer {}: max num of links reached ({}/{})",
                    link,
                    self.config.zid,
                    count,
                    limit
                );
                let (l, asl) = link.fail();
                return Err((e.into(), l, asl, close::reason::MAX_LINKS));
            }
        }

        // Wrap the link
        let (link, ack, associated_link) = link.unpack();
        let (mut link, consumer) =
            TransportLinkUnicastUniversal::new(self, link, &self.priority_tx);

        // Handle associated link (if mixed-reliability link)
        let al_with_consumer =
            associated_link.map(|l| TransportLinkUnicastUniversal::new(self, l, &self.priority_tx));
        let associated_link = al_with_consumer.as_ref().map(|(l, _)| l.clone());
        // Add the link to the channel
        guard.push_link(link.clone(), associated_link.clone());

        drop(guard);

        // create a callback to start the link
        let transport = self.clone();
        let start_tx = {
            let mut link = link.clone();
            let transport = transport.clone();
            Box::new(move || {
                // Start the TX loop
                let keep_alive = self.manager.config.unicast.lease
                    / self.manager.config.unicast.keep_alive as u32;
                link.start_tx(transport.clone(), consumer, keep_alive);
                if let Some((mut associated_link, al_consumer)) = al_with_consumer {
                    associated_link.start_tx(transport, al_consumer, keep_alive);
                }
            })
        };

        let start_rx = Box::new(move || {
            // Start the RX loop
            link.start_rx(transport.clone(), other_lease);
            if let Some(mut associated_link) = associated_link {
                associated_link.start_rx(transport, other_lease);
            }
        });

        Ok((start_tx, start_rx, ack, status_guard))
    }

    /*************************************/
    /*            ACCESSORS              */
    /*************************************/
    fn set_callback(&self, callback: Arc<dyn TransportPeerEventHandler>) {
        self.callback.set(callback)
    }

    async fn get_status(&self) -> AsyncMutexGuard<'_, TransportStatus> {
        zasynclock!(self.status)
    }

    fn get_zid(&self) -> ZenohIdProto {
        self.config.zid
    }

    fn get_identity(&self) -> TransportIdentity {
        TransportIdentity::from(&self.teardown)
    }

    fn as_universal(&self) -> Option<&TransportUnicastUniversal> {
        Some(self)
    }

    fn get_whatami(&self) -> WhatAmI {
        self.config.whatami
    }

    #[cfg(feature = "shared-memory")]
    fn is_shm(&self) -> bool {
        self.config.shm.is_some()
    }

    fn is_qos(&self) -> bool {
        self.config.is_qos
    }

    fn region_name(&self) -> Option<RegionName> {
        self.config.region_name.clone()
    }

    fn get_bound(&self) -> Option<Bound> {
        self.config.bound
    }

    fn get_callback(&self) -> Option<Arc<dyn TransportPeerEventHandler>> {
        self.callback.get().cloned()
    }

    fn get_config(&self) -> &TransportConfigUnicast {
        &self.config
    }

    #[cfg(feature = "stats")]
    fn stats(&self) -> zenoh_stats::TransportStats {
        self.stats.clone()
    }

    /*************************************/
    /*           TERMINATION             */
    /*************************************/
    async fn close(&self, reason: u8) -> ZResult<()> {
        tracing::trace!("Closing transport with peer: {}", self.config.zid);

        let mut pipelines = zread!(self.links)
            .get_links()
            .iter()
            .map(|sl| sl.pipeline.clone())
            .collect::<Vec<_>>();
        for p in pipelines.drain(..) {
            // Close message to be sent on all the links
            // session should always be true for user-triggered close. However, in case of
            // multiple links, it is safer to close all the links first. When no links are left,
            // the transport is then considered closed.
            let msg: TransportMessage = Close {
                reason,
                session: false,
            }
            .into();

            p.push_transport_message(msg, Priority::Background);
        }
        // Terminate and clean up the transport
        self.delete().await;
        Ok(())
    }

    async fn close_link(&self, link: Link) -> ZResult<()> {
        self.del_link(link).await
    }

    fn get_links(&self) -> Vec<Link> {
        zread!(self.links)
            .get_links()
            .iter()
            .map(|l| l.link.link())
            .collect()
    }

    fn get_auth_ids(&self) -> TransportAuthId {
        let mut transport_auth_id = TransportAuthId::new(self.get_zid());
        // Convert LinkUnicast auth ids to AuthId
        zread!(self.links)
            .get_links()
            .iter()
            .for_each(|l| transport_auth_id.push_link_auth_id(l.link.link.get_auth_id().clone()));

        // Convert usrpwd auth id to AuthId
        #[cfg(feature = "auth_usrpwd")]
        transport_auth_id.set_username(&self.config.auth_id);
        transport_auth_id
    }

    /*************************************/
    /*                TX                 */
    /*************************************/
    fn schedule(&self, msg: NetworkMessageMut) -> ZResult<bool> {
        self.internal_schedule(msg)
    }

    fn add_debug_fields<'a, 'b: 'a, 'c>(
        &self,
        s: &'c mut DebugStruct<'a, 'b>,
    ) -> &'c mut DebugStruct<'a, 'b> {
        s.field("sn_resolution", &self.config.sn_resolution)
    }
}

/// Container for Transport links that manages link associations (namely for mixed-reliability).
/// Manages insertion/removal of links and their potential associated links while providing the
/// following:
/// - Evaluate multilink limit by considering each link association as a single link.
/// - Expose a read-only view on links that mixes associations in the same set (as if they were
///   separate links) for message scheduling based on QoS.
#[derive(Default)]
pub(super) struct TransportLinks {
    /// Two associated links are contiguous within the array as such:
    /// \[..., Link, AssociatedLink, ...\].
    ///
    /// This order is guaranteed at insertion, and assumed at removal.
    inner: Box<[TransportLinkMarker]>,
}

impl TransportLinks {
    pub(super) fn get_links(&self) -> &[TransportLinkMarker] {
        &self.inner
    }

    fn push_link(
        &mut self,
        link: TransportLinkUnicastUniversal,
        associated_link: Option<TransportLinkUnicastUniversal>,
    ) {
        let mut links =
            Vec::with_capacity(self.inner.len() + if associated_link.is_some() { 2 } else { 1 });
        links.extend_from_slice(&self.inner);
        links.push(TransportLinkMarker::Link(link));

        if let Some(l) = associated_link {
            links.push(TransportLinkMarker::AssociatedLink(l));
        }

        self.inner = links.into_boxed_slice();
    }

    fn remove_link(
        &mut self,
        link: &Link,
    ) -> Option<(
        bool,
        TransportLinkUnicastUniversal,
        Option<TransportLinkUnicastUniversal>,
    )> {
        let link_equality = |tl: &TransportLinkUnicastUniversal, link: &Link| {
            // Compare LinkUnicast link to not compare TransportLinkUnicast direction
            Link::new_unicast(
                &tl.link.link,
                tl.link.config.priorities.clone(),
                tl.link.config.reliability,
            )
            .eq(link)
        };
        let index = self.inner.iter().position(|tl| link_equality(tl, link))?;
        let is_asl = matches!(self.inner[index], TransportLinkMarker::AssociatedLink(_));

        let mut links = self.inner.to_vec();

        // Remove the link
        let stl = links.remove(index);

        // Remove associated link if applicable (also minding the array bounds)
        let asl = if is_asl {
            // Remove the link at index-1, which should NOT be an AssociatedLink variant
            index.checked_sub(1).map(|i| {
                let l = links.remove(i);
                debug_assert!(
                    matches!(l, TransportLinkMarker::AssociatedLink(_)).not(),
                    "should be the main link of the removed associated link"
                );
                l
            })
        } else {
            // Remove the link at index+1 (which is now at index after removal of the main link) IF it is an AssociatedLink
            if let Some(l) = links.get(index) {
                match l {
                    TransportLinkMarker::Link(_) => None,
                    TransportLinkMarker::AssociatedLink(_) => Some(links.remove(index)),
                }
            } else {
                None
            }
        };

        self.inner = links.into_boxed_slice();
        Some((
            self.inner.is_empty(),
            stl.into_inner(),
            asl.map(TransportLinkMarker::into_inner),
        ))
    }

    /// Takes all the links, each with its associated one.
    fn take(
        &mut self,
    ) -> Vec<(
        TransportLinkUnicastUniversal,
        Option<TransportLinkUnicastUniversal>,
    )> {
        let mut links: Vec<(_, Option<_>)> = vec![];
        for link in std::mem::take(&mut self.inner).into_vec() {
            match (link, links.last_mut()) {
                (TransportLinkMarker::AssociatedLink(l), Some((_, associated))) => {
                    *associated = Some(l)
                }
                (link, _) => links.push((link.into_inner(), None)),
            }
        }
        links
    }

    fn nb_links_multilink(&self, direction: TransportLinkUnicastDirection) -> usize {
        // Do not count AssociatedLink: pairs of (Link, AssociatedLink) must count as only one for
        // multilink limit.
        self.inner
            .iter()
            .filter(|l| {
                matches!(l, TransportLinkMarker::Link(_)) && l.link.config.direction == direction
            })
            .count()
    }
}

#[derive(Clone)]
pub(super) enum TransportLinkMarker {
    Link(TransportLinkUnicastUniversal),
    AssociatedLink(TransportLinkUnicastUniversal),
}

impl TransportLinkMarker {
    fn into_inner(self) -> TransportLinkUnicastUniversal {
        match self {
            TransportLinkMarker::Link(l) | TransportLinkMarker::AssociatedLink(l) => l,
        }
    }
}

impl Deref for TransportLinkMarker {
    type Target = TransportLinkUnicastUniversal;
    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            TransportLinkMarker::Link(l) => l,
            TransportLinkMarker::AssociatedLink(l) => l,
        }
    }
}
