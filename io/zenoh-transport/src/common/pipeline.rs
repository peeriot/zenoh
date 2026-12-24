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
    fmt,
    ops::Add,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use crossbeam_utils::CachePadded;
use ringbuffer_spsc::{RingBuffer, RingBufferReader, RingBufferWriter};
use zenoh_buffers::{
    reader::{HasReader, Reader},
    writer::HasWriter,
    ZBuf,
};
use zenoh_codec::{transport::batch::BatchError, WCodec, Zenoh080};
use zenoh_config::{QueueAllocConf, QueueAllocMode, QueueSizeConf};
use zenoh_core::zlock;
use zenoh_protocol::{
    core::Priority,
    network::{NetworkMessageExt, NetworkMessageRef},
    transport::{
        fragment,
        fragment::FragmentHeader,
        frame::{self, FrameHeader},
        AtomicBatchSize, BatchSize, TransportMessage,
    },
};
use zenoh_sync::{event, Notifier, WaitDeadlineError, Waiter};

use super::{
    batch::{Encode, WBatch},
    priority::{TransportChannelTx, TransportPriorityTx},
};
use crate::common::batch::BatchConfig;

// Batches are moved all over the pipeline and are quite big (56B+), so they are boxed to optimize
// the moves. They are always reused, so there is no allocation performance penalty.
type BoxedWBatch = Box<WBatch>;

const RBLEN: usize = QueueSizeConf::MAX;

/// How many bytes of batches a link may use beyond its queue sizes, over all its priorities, for
/// non droppable messages to a peer that is slow to take them.
///
/// Senders serve other peers too, so they must not wait for one that is slow or gone: they leave
/// their messages in these batches and go on. They only wait once the batches are used up. More of
/// them means more data ahead of a new message on a slow link, and more to send on close, for which
/// a session has 10 s: a link of 1 Mbit/s just gets rid of this much in that time.
const EXTRA_BATCHES_SIZE: usize = 1 << 20;

// The ring buffers to the link hold the batches of the queue, the extra ones, and the ephemeral ones:
// at most one stop fragment behind each other batch, and the few of transport messages. Links with
// small batches run out of extra ones here, before they use up `EXTRA_BATCHES_SIZE`.
const RBLEN_OUT: usize = 256;
const EXTRA_BATCHES: usize = RBLEN_OUT / 2 - 2 * RBLEN;

/// How many batches of higher priorities pass a queue whose sender waits for a batch before one of
/// its own is sent, and how many of its own come back before one is kept from droppable messages. The
/// sender then waits no longer than the link needs for these, however much others send.
///
/// Only the messages of priority Control all go first, as those that follow may use what they
/// declare. They are declarations, interests and routing messages, no user data, so they end.
const MAX_PASSED: u8 = 8;

/// How many batches of one priority there are.
#[derive(Default)]
struct BatchCounts {
    // In the refill ring buffer
    refilled: AtomicUsize,
    // Beyond the queue size, wherever they are
    extra: AtomicUsize,
    // Whether the next one in the refill ring buffer is kept for the sender that waits for room
    is_reserved: AtomicBool,
}

// Inner structure to reuse serialization batches
struct StageInRefill {
    n_ref_r: Waiter,
    s_ref_r: RingBufferReader<BoxedWBatch, RBLEN>,
    batch_config: (usize, BatchConfig),
    batch_allocs: usize,
    counts: Arc<BatchCounts>,
    writing: Arc<Writing>,
    status: Arc<TransmissionPipelineStatus>,
    // The index of the queue
    idx: usize,
}

#[derive(Debug)]
pub(crate) struct TransportClosed;
impl fmt::Display for TransportClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "transport closed")
    }
}
impl std::error::Error for TransportClosed {}

impl StageInRefill {
    fn pull(&mut self, is_yielding: bool) -> Option<BoxedWBatch> {
        if is_yielding && self.counts.is_reserved.load(Ordering::Relaxed) {
            return None;
        }
        match self.s_ref_r.pull() {
            Some(b) => {
                self.counts.refilled.fetch_sub(1, Ordering::Relaxed);
                self.counts.is_reserved.store(false, Ordering::Relaxed);
                Some(b)
            }
            None if self.batch_allocs < self.batch_config.0 => {
                self.batch_allocs += 1;
                Some(Box::new(WBatch::new(self.batch_config.1)))
            }
            None => None,
        }
    }

    /// Returns a batch beyond the queue size, or `None` if the link uses too many already, has been
    /// stuck in one for `wait_before_close`, or takes no more of this priority.
    fn pull_extra(&mut self) -> Option<BoxedWBatch> {
        let batch_config = self.batch_config.1;
        if self.status.is_gone(self.idx)
            || !self.writing.keeps_up(self.status.waits.wait_before_close)
            || self.counts.extra.load(Ordering::Relaxed) == EXTRA_BATCHES
            || !self.status.reserve_extra(batch_config.mtu as usize)
        {
            return None;
        }
        self.counts.extra.fetch_add(1, Ordering::Relaxed);
        Some(Box::new(WBatch::new(batch_config)))
    }

    fn uses_extra(&self) -> bool {
        self.counts.extra.load(Ordering::Relaxed) > 0
    }

    /// Waits for a batch while the peer keeps up, i.e. takes each one within `wait_before_drop`.
    /// Returns `false` if it doesn't. `start` is when the caller first waited.
    fn wait_keeping_up(&self, start: &mut Option<Instant>) -> Result<bool, TransportClosed> {
        let start = *start.get_or_insert_with(Instant::now);
        let deadline =
            || self.writing.since().unwrap_or(start) + self.status.waits.wait_before_drop;
        self.status.set_waiting(self.idx, true);
        let has_batch = self.wait_deadline(deadline());
        self.status.set_waiting(self.idx, false);
        // Without a batch, the link may still have gone on to the next one
        Ok(has_batch? || Instant::now() < deadline())
    }

    fn wait_deadline(&self, instant: Instant) -> Result<bool, TransportClosed> {
        match self.n_ref_r.wait_deadline(instant) {
            Ok(()) => Ok(true),
            Err(WaitDeadlineError::Deadline) => Ok(false),
            Err(WaitDeadlineError::WaitError) => Err(TransportClosed),
        }
    }
}

/// Since when the link has been writing its current batch, `None` if it isn't writing any: the peer
/// took all the batches before it. One for all priorities, or for each if the link supports them.
#[derive(Default)]
struct Writing(Mutex<Option<Instant>>);

impl Writing {
    fn since(&self) -> Option<Instant> {
        *zlock!(self.0)
    }

    fn set(&self, since: Option<Instant>) {
        *zlock!(self.0) = since;
    }

    /// Whether the peer takes the current batch within `time`, so far.
    fn keeps_up(&self, time: Duration) -> bool {
        self.since().map_or(true, |since| since.elapsed() < time)
    }
}

lazy_static::lazy_static! {
   static ref LOCAL_EPOCH: Instant = Instant::now();
}

type AtomicMicroSeconds = AtomicU32;
type MicroSeconds = u32;

struct AtomicBackoff {
    active: CachePadded<AtomicBool>,
    bytes: CachePadded<AtomicBatchSize>,
    first_write: CachePadded<AtomicMicroSeconds>,
}

// Inner structure to link the initial stage with the final stage of the pipeline
struct StageInOut {
    n_out_w: Notifier,
    s_out_w: RingBufferWriter<BoxedWBatch, RBLEN_OUT>,
    atomic_backoff: Arc<AtomicBackoff>,
    status: Arc<TransmissionPipelineStatus>,
}

impl StageInOut {
    #[inline]
    fn notify(&self, bytes: BatchSize) {
        self.atomic_backoff.bytes.store(bytes, Ordering::Relaxed);
        if !self.atomic_backoff.active.load(Ordering::Relaxed) {
            let _ = self.n_out_w.notify();
        }
    }

    #[inline]
    fn move_batch(&mut self, batch: BoxedWBatch) -> Result<(), TransportClosed> {
        if self.s_out_w.push(batch).is_some() {
            // Not expected, see `RBLEN_OUT`. Going on would lose messages without a notice. The peer
            // of a unicast transport misses the KeepAlives then and closes it. A multicast transport
            // has nothing that closes it: it no longer sends, but goes on receiving.
            tracing::error!("No room for a batch: the transmission pipeline is disabled");
            self.status.set_disabled(true);
            return Err(TransportClosed);
        }
        self.atomic_backoff.bytes.store(0, Ordering::Relaxed);
        let _ = self.n_out_w.notify();
        Ok(())
    }
}

struct Current {
    batch: Option<BoxedWBatch>,
    status: Arc<TransmissionPipelineStatus>,
    prioflag: u8,
}

impl Current {
    fn notify_pending(&mut self) {
        self.status
            .pending
            .fetch_or(self.prioflag, Ordering::Relaxed);
    }

    fn reset_pending(&mut self) {
        self.status
            .pending
            .fetch_and(!self.prioflag, Ordering::Relaxed);
    }

    /// Takes the batch to send it, unless a sender that waits for its [`Turn`] left it empty.
    fn take_batch(&mut self) -> Option<BoxedWBatch> {
        self.batch.as_ref().filter(|batch| !batch.is_empty())?;
        self.batch.take()
    }
}

// Inner structure containing mutexes for current serialization batch and SNs
struct StageInMutex {
    current: Arc<Mutex<Current>>,
    priority: TransportPriorityTx,
}

impl StageInMutex {
    #[inline]
    fn channel(&self, is_reliable: bool) -> MutexGuard<'_, TransportChannelTx> {
        if is_reliable {
            zlock!(self.priority.reliable)
        } else {
            zlock!(self.priority.best_effort)
        }
    }
}

#[derive(Debug)]
struct WaitTime {
    wait_time: Duration,
    max_wait_time: Option<Duration>,
}

impl WaitTime {
    fn new(wait_time: Duration, max_wait_time: Option<Duration>) -> Self {
        Self {
            wait_time,
            max_wait_time,
        }
    }

    fn advance(&mut self, instant: &mut Instant) {
        // grow wait_time exponentially
        self.wait_time = self.wait_time.saturating_mul(2);

        // check for waiting limits
        match &mut self.max_wait_time {
            // if we have reached the waiting limit, we do not increase wait instant
            Some(max_wait_time) if *max_wait_time == Duration::ZERO => {
                tracing::trace!("Backoff increase limit reached")
            }
            // if the leftover of waiting time is less than next iteration, we select leftover
            Some(max_wait_time) if *max_wait_time <= self.wait_time => {
                *instant += *max_wait_time;
                *max_wait_time = Duration::ZERO;
            }
            // if the leftover of waiting time is bigger than next iteration, select next iteration
            Some(max_wait_time) => {
                *instant += self.wait_time;
                *max_wait_time -= self.wait_time;
            }
            // just select next iteration without checking the upper limit
            None => {}
        }
    }

    fn wait_time(&self) -> Duration {
        self.wait_time
    }
}

#[derive(Clone)]
enum DeadlineSetting {
    Immediate,
    Finite(Instant),
}

struct LazyDeadline {
    deadline: Option<DeadlineSetting>,
    wait_time: WaitTime,
}

impl LazyDeadline {
    fn new(wait_time: WaitTime) -> Self {
        Self {
            deadline: None,
            wait_time,
        }
    }

    fn advance(&mut self) {
        match self.deadline().to_owned() {
            DeadlineSetting::Immediate => {}
            DeadlineSetting::Finite(mut instant) => {
                self.wait_time.advance(&mut instant);
                self.deadline = Some(DeadlineSetting::Finite(instant));
            }
        }
    }

    #[inline]
    fn deadline(&mut self) -> &mut DeadlineSetting {
        self.deadline
            .get_or_insert_with(|| match self.wait_time.wait_time() {
                Duration::ZERO => DeadlineSetting::Immediate,
                nonzero_wait_time => DeadlineSetting::Finite(Instant::now().add(nonzero_wait_time)),
            })
    }
}

struct Deadline {
    lazy_deadline: LazyDeadline,
}

impl Deadline {
    fn new(wait_time: Duration, max_wait_time: Option<Duration>) -> Self {
        Self {
            lazy_deadline: LazyDeadline::new(WaitTime::new(wait_time, max_wait_time)),
        }
    }

    #[inline]
    fn wait(&mut self, s_ref: &StageInRefill) -> Result<bool, TransportClosed> {
        match self.lazy_deadline.deadline() {
            DeadlineSetting::Immediate => Ok(false),
            DeadlineSetting::Finite(instant) => s_ref.wait_deadline(*instant),
        }
    }

    fn on_next_fragment(&mut self) {
        self.lazy_deadline.advance();
    }
}

/// The turn of a sender of non droppable messages to wait for the peer to make room. Whoever has it
/// waits without the lock of the [`StageIn`], and the other senders wait for the turn.
struct Turn<'a> {
    mutex: &'a Mutex<()>,
    guard: Option<MutexGuard<'a, ()>>,
}

impl Turn<'_> {
    fn is_held(&self) -> bool {
        self.guard.is_some()
    }

    fn wait(&mut self) {
        self.guard = Some(zlock!(self.mutex));
    }

    fn try_take(&mut self) -> bool {
        if self.guard.is_none() {
            self.guard = self.mutex.try_lock().ok();
        }
        self.is_held()
    }
}

// This is the initial stage of the pipeline where messages are serliazed on
struct StageIn {
    s_ref: StageInRefill,
    s_out: StageInOut,
    mutex: StageInMutex,
    fragbuf: ZBuf,
    // The next fragment of the message in `fragbuf` if its sender, who has the turn, waits for
    // room with some fragments sent: no other message may come between them
    next_fragment: Option<FragmentHeader>,
    // A sender waits for room
    awaiting_room: bool,
    batching: bool,
    // used for messages that don't wait for a batch
    batch_config: BatchConfig,
}

/// What a message does if there is no batch for it.
enum Wait<'a, 'b> {
    /// It is dropped at the deadline.
    UntilDropped(&'a mut Deadline),
    /// It goes into an extra batch if the peer doesn't keep up. Without any of those left, its
    /// sender has to wait for room, once it has the turn, and then push it again.
    ForRoom(&'a mut Turn<'b>),
}

impl StageIn {
    /// Returns `false` if there was no batch for the message, see [`Wait`].
    fn push_network_message(
        &mut self,
        msg: NetworkMessageRef,
        priority: Priority,
        mut wait: Wait<'_, '_>,
    ) -> Result<bool, TransportClosed> {
        // Lock the current serialization batch.
        let mut c_guard = zlock!(self.mutex.current);
        c_guard.notify_pending();
        let mut start = None;
        // A droppable message leaves a batch kept for the sender that waits for room
        let is_yielding = self.awaiting_room && matches!(wait, Wait::UntilDropped(_));

        macro_rules! zgetbatch_rets {
            ($($restore_sn:stmt)?) => {
                loop {
                    match c_guard.batch.take() {
                        Some(batch) => break batch,
                        None => match self.s_ref.pull(is_yielding) {
                            Some(mut batch) => {
                                batch.clear();
                                self.s_out.atomic_backoff.first_write.store(
                                    LOCAL_EPOCH.elapsed().as_micros() as MicroSeconds,
                                    Ordering::Relaxed,
                                );
                                break batch;
                            }
                            None => {
                                // Wait for an available batch until deadline
                                let has_waited = match &mut wait {
                                    Wait::UntilDropped(deadline) => deadline.wait(&self.s_ref)?,
                                    Wait::ForRoom(_) => self.s_ref.wait_keeping_up(&mut start)?,
                                };
                                if has_waited {
                                    continue;
                                }
                                // Still no available batch.
                                if let Wait::ForRoom(_) = wait {
                                    if let Some(batch) = self.s_ref.pull_extra() {
                                        break batch;
                                    }
                                }
                                // Restore the sequence number and give up
                                $($restore_sn)?
                                tracing::trace!("No batch available for {:?}", msg);
                                return Ok(false);
                            }
                        },
                    }
                }
            };
        }

        macro_rules! zretok {
            ($batch:expr, $msg:expr) => {{
                // Behind extra batches, one for an express message alone would gain it nothing
                if !self.batching || ($msg.is_express() && !self.s_ref.uses_extra()) {
                    // Move out existing batch
                    self.s_out.move_batch($batch)?;
                    return Ok(true);
                } else {
                    let bytes = $batch.len();
                    c_guard.batch = Some($batch);
                    drop(c_guard);
                    self.s_out.notify(bytes);
                    return Ok(true);
                }
            }};
        }

        let mut batch;
        let mut tch;
        let sn;
        let mut fragment;
        if let Some(next) = self.next_fragment {
            // Go on with the message in the expandable buffer
            self.next_fragment = None;
            tch = self.mutex.channel(msg.is_reliable());
            sn = next.sn;
            fragment = next;
        } else {
            // Get the current serialization batch.
            batch = zgetbatch_rets!();
            // Attempt the serialization on the current batch
            let e = match batch.encode(msg) {
                Ok(_) => zretok!(batch, msg),
                Err(e) => e,
            };

            // Lock the channel. We are the only one that will be writing on it.
            tch = self.mutex.channel(msg.is_reliable());

            // Retrieve the next SN
            sn = tch.sn.get();

            // The Frame
            let frame = FrameHeader {
                reliability: msg.reliability,
                sn,
                ext_qos: frame::ext::QoSType::new(priority),
            };

            if let BatchError::NewFrame = e {
                // Attempt a serialization with a new frame
                if batch.encode((msg, &frame)).is_ok() {
                    zretok!(batch, msg);
                }
            }

            if !batch.is_empty() {
                // Move out existing batch
                self.s_out.move_batch(batch)?;
                batch = zgetbatch_rets!(tch.sn.set(sn).unwrap());
            }

            // Attempt a second serialization on fully empty batch
            if batch.encode((msg, &frame)).is_ok() {
                zretok!(batch, msg);
            }

            // The second serialization attempt has failed. This means that the message is
            // too large for the current batch size: we need to fragment.
            // Reinsert the current batch for fragmentation.
            c_guard.batch = Some(batch);

            // The sender may have to wait between two fragments, for which it needs the turn
            if let Wait::ForRoom(turn) = &mut wait {
                if !turn.try_take() {
                    tch.sn.set(sn).unwrap();
                    return Ok(false);
                }
            }

            // Take the expandable buffer and serialize the totality of the message
            self.fragbuf.clear();

            let mut writer = self.fragbuf.writer();
            let codec = Zenoh080::new();
            codec.write(&mut writer, msg).unwrap();

            // Fragment the whole message
            fragment = FragmentHeader {
                reliability: frame.reliability,
                more: true,
                sn,
                ext_qos: frame.ext_qos,
                ext_first: Some(fragment::ext::First::new()),
                ext_drop: None,
            };
        }

        let mut reader = self.fragbuf.reader();
        while reader.can_read() {
            // Get the current serialization batch
            batch = zgetbatch_rets!({
                // If no fragment has been sent, the sequence number is just reset
                if fragment.ext_first.is_some() {
                    tch.sn.set(sn).unwrap()
                // The sender goes on from here once there is room
                } else if let Wait::ForRoom(_) = wait {
                    let mut rest = ZBuf::empty();
                    let _ = reader.read_zslices(reader.remaining(), |s| rest.push_zslice(s));
                    self.fragbuf = rest;
                    self.next_fragment = Some(fragment);
                // Otherwise, an ephemeral batch is created to send the stop fragment
                } else {
                    let mut batch = Box::new(WBatch::new_ephemeral(self.batch_config));
                    self.fragbuf.clear();
                    fragment.ext_drop = Some(fragment::ext::Drop::new());
                    let _ = batch.encode((&mut self.fragbuf.reader(), &mut fragment));
                    self.s_out.move_batch(batch)?;
                }
            });

            // Serialize the message fragment
            match batch.encode((&mut reader, &mut fragment)) {
                Ok(_) => {
                    // Update the SN
                    fragment.sn = tch.sn.get();
                    fragment.ext_first = None;
                    // Move the serialization batch into the OUT pipeline
                    self.s_out.move_batch(batch)?;
                }
                Err(_) => {
                    // Restore the sequence number
                    tch.sn.set(sn).unwrap();
                    // Reinsert the batch
                    c_guard.batch = Some(batch);
                    tracing::warn!(
                        "Zenoh message dropped because it can not be fragmented: {:?}",
                        msg
                    );
                    break;
                }
            }

            // adopt deadline for the next fragment
            if let Wait::UntilDropped(deadline) = &mut wait {
                deadline.on_next_fragment();
            }
        }

        // Clean the fragbuf
        self.fragbuf.clear();

        Ok(true)
    }

    #[inline]
    fn push_transport_message(&mut self, msg: TransportMessage) -> bool {
        // Lock the current serialization batch.
        let mut c_guard = zlock!(self.mutex.current);
        c_guard.notify_pending();

        macro_rules! zgetbatch_rets {
            () => {
                loop {
                    match c_guard.batch.take() {
                        Some(batch) => break batch,
                        None => match self.s_ref.pull(false) {
                            Some(mut batch) => {
                                batch.clear();
                                self.s_out.atomic_backoff.first_write.store(
                                    LOCAL_EPOCH.elapsed().as_micros() as MicroSeconds,
                                    Ordering::Relaxed,
                                );
                                break batch;
                            }
                            // Transport messages are few and small: they don't wait for the peer
                            None => break Box::new(WBatch::new_ephemeral(self.batch_config)),
                        },
                    }
                }
            };
        }

        macro_rules! zretok {
            ($batch:expr) => {{
                if !self.batching {
                    // Move out existing batch
                    return self.s_out.move_batch($batch).is_ok();
                } else {
                    let bytes = $batch.len();
                    c_guard.batch = Some($batch);
                    drop(c_guard);
                    self.s_out.notify(bytes);
                    return true;
                }
            }};
        }

        // Get the current serialization batch.
        let mut batch = zgetbatch_rets!();
        // Attempt the serialization on the current batch
        match batch.encode(&msg) {
            Ok(_) => zretok!(batch),
            Err(_) => {
                if !batch.is_empty() {
                    if self.s_out.move_batch(batch).is_err() {
                        return false;
                    }
                    batch = zgetbatch_rets!();
                }
            }
        };

        // The first serialization attempt has failed. This means that the current
        // batch is full. Therefore, we move the current batch to stage out.
        batch.encode(&msg).is_ok()
    }
}

// The result of the pull operation
enum Pull {
    Some(BoxedWBatch),
    None,
    Backoff(MicroSeconds),
}

// Inner structure to keep track and signal backoff operations
#[derive(Clone)]
struct Backoff {
    threshold: MicroSeconds,
    last_bytes: BatchSize,
    atomic: Arc<AtomicBackoff>,
    // active: bool,
}

impl Backoff {
    fn new(threshold: Duration, atomic: Arc<AtomicBackoff>) -> Self {
        Self {
            threshold: threshold.as_micros() as MicroSeconds,
            last_bytes: 0,
            atomic,
            // active: false,
        }
    }
}

// Inner structure to link the final stage with the initial stage of the pipeline
struct StageOutIn {
    s_out_r: RingBufferReader<BoxedWBatch, RBLEN_OUT>,
    current: Arc<Mutex<Current>>,
    backoff: Backoff,
}

impl StageOutIn {
    #[inline]
    fn try_pull(&mut self) -> Pull {
        if let Some(batch) = self.s_out_r.pull() {
            self.backoff.atomic.active.store(false, Ordering::Relaxed);
            return Pull::Some(batch);
        }

        self.try_pull_deep()
    }

    fn try_pull_deep(&mut self) -> Pull {
        // Verify first backoff is not active
        let mut pull = !self.backoff.atomic.active.load(Ordering::Relaxed);

        // If backoff is active, verify the current number of bytes is equal to the old number
        // of bytes seen in the previous backoff iteration
        if !pull {
            let new_bytes = self.backoff.atomic.bytes.load(Ordering::Relaxed);
            let old_bytes = self.backoff.last_bytes;
            self.backoff.last_bytes = new_bytes;

            pull = new_bytes == old_bytes;
        }

        // Verify that we have not been doing backoff for too long
        let mut backoff = 0;
        if !pull {
            let diff = (LOCAL_EPOCH.elapsed().as_micros() as MicroSeconds)
                .saturating_sub(self.backoff.atomic.first_write.load(Ordering::Relaxed));

            if diff >= self.backoff.threshold {
                pull = true;
            } else {
                backoff = self.backoff.threshold - diff;
            }
        }

        if pull {
            // It seems no new bytes have been written on the batch, try to pull
            if let Ok(mut g) = self.current.try_lock() {
                self.backoff.atomic.active.store(false, Ordering::Relaxed);

                // First try to pull from stage OUT to make sure we are not in the case
                // where new_bytes == old_bytes are because of two identical serializations
                if let Some(batch) = self.s_out_r.pull() {
                    return Pull::Some(batch);
                }

                // An incomplete (non-empty) batch may be available in the state IN pipeline.
                g.reset_pending();
                match g.take_batch() {
                    Some(batch) => {
                        return Pull::Some(batch);
                    }
                    None => {
                        return Pull::None;
                    }
                }
            }
        }

        // Activate backoff
        self.backoff.atomic.active.store(true, Ordering::Relaxed);

        // Do backoff
        Pull::Backoff(backoff)
    }
}

struct StageOutRefill {
    n_ref_w: Notifier,
    s_ref_w: RingBufferWriter<BoxedWBatch, RBLEN>,
    counts: Arc<BatchCounts>,
    // One for each queue: notifies the sender that waits for room without the lock of the `StageIn`
    n_room_w: Arc<[Notifier]>,
    // The index of the queue
    idx: usize,
    // Whether the last extra batch that came back was freed
    was_freed: bool,
    // How many came back while a sender waited, since the last one kept for it, see `MAX_PASSED`
    passed: u8,
    writing: Arc<Writing>,
    status: Arc<TransmissionPipelineStatus>,
}

impl StageOutRefill {
    fn refill(&mut self, batch: BoxedWBatch) {
        // While the peer is behind, one is left for whoever comes next, as droppable messages have
        // no other batches to go to. Without a sender of others, it is only every other one, so that
        // droppable messages don't keep the extra batches in use.
        self.was_freed = self.counts.extra.load(Ordering::Relaxed) > 0
            && (self.counts.refilled.load(Ordering::Relaxed) > 0
                || self.writing.keeps_up(self.status.waits.wait_before_drop)
                || !(self.was_freed || self.status.is_waiting(self.idx)));
        if self.was_freed {
            self.counts.extra.fetch_sub(1, Ordering::Relaxed);
            self.status.release_extra(batch.config.mtu as usize);
            // There is room for a sender of any priority now
            for n_room_w in self.n_room_w.iter() {
                let _ = n_room_w.notify();
            }
        } else {
            if self.status.is_waiting(self.idx) {
                self.passed += 1;
                if self.passed == MAX_PASSED {
                    self.passed = 0;
                    self.counts.is_reserved.store(true, Ordering::Relaxed);
                }
            }
            self.counts.refilled.fetch_add(1, Ordering::Relaxed);
            assert!(self.s_ref_w.push(batch).is_none());
            let _ = self.n_ref_w.notify();
            let _ = self.n_room_w[self.idx].notify();
        }
    }
}

struct StageOut {
    s_in: StageOutIn,
    s_ref: StageOutRefill,
    n_out_r: Waiter,
    writing: Arc<Writing>,
    // How many batches of higher priorities were sent before what is pending here, while a sender
    // waited for one of this priority or a lower one, see `MAX_PASSED`
    passed: u8,
}

impl Drop for StageOut {
    fn drop(&mut self) {
        let StageOutRefill {
            status,
            n_room_w,
            idx,
            ..
        } = &self.s_ref;
        status.set_gone(*idx);
        let _ = n_room_w[*idx].notify();
    }
}

impl StageOut {
    #[inline]
    fn try_pull(&mut self) -> Pull {
        self.s_in.try_pull()
    }

    #[inline]
    fn refill(&mut self, batch: BoxedWBatch) {
        self.s_ref.refill(batch);
    }

    fn drain(&mut self, guard: &mut MutexGuard<'_, Current>) -> Vec<BoxedWBatch> {
        let mut batches = vec![];
        // Empty the ring buffer
        while let Some(batch) = self.s_in.s_out_r.pull() {
            batches.push(batch);
        }
        // Take the current batch
        if let Some(batch) = guard.take_batch() {
            batches.push(batch);
        }
        batches
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TransmissionPipelineConf {
    pub(crate) batch: BatchConfig,
    pub(crate) queue_size: [usize; Priority::NUM],
    pub(crate) wait_before_drop: Duration,
    pub(crate) max_wait_before_drop_fragments: Duration,
    pub(crate) wait_before_close: Duration,
    pub(crate) batching_enabled: bool,
    pub(crate) batching_time_limit: Duration,
    pub(crate) queue_alloc: QueueAllocConf,
}

// A 2-stage transmission pipeline
pub(crate) struct TransmissionPipeline;
impl TransmissionPipeline {
    // A MPSC pipeline
    pub(crate) fn make(
        config: TransmissionPipelineConf,
        priority: &[TransportPriorityTx],
        link_supports_priority: bool,
    ) -> (TransmissionPipelineProducer, TransmissionPipelineConsumer) {
        let status = Arc::new(TransmissionPipelineStatus {
            disabled: AtomicBool::new(false),
            congested: AtomicU8::new(0),
            pending: AtomicU8::new(0),
            waiting: AtomicU8::new(0),
            gone: AtomicU8::new(0),
            extra: AtomicUsize::new(0),
            waits: Waits {
                wait_before_drop: config.wait_before_drop,
                max_wait_before_drop_fragments: config.max_wait_before_drop_fragments,
                wait_before_close: config.wait_before_close,
            },
        });

        let mut stage_in = vec![];
        let mut senders = vec![];
        let mut stage_out = vec![];

        let default_queue_size = [config.queue_size[Priority::DEFAULT as usize]];
        let size_iter = if priority.len() == 1 {
            default_queue_size.iter()
        } else {
            config.queue_size.iter()
        };

        // Create the channel for notifying that new batches are in the out ring buffer
        // This is a MPSC channel
        let (n_out_w, n_out_r) = event::new();
        let writing = Arc::new(Writing::default());
        // Create the channels for notifying the sender of each priority that waits for room
        let (n_room_w, n_room_r): (Vec<_>, Vec<_>) = priority.iter().map(|_| event::new()).unzip();
        let n_room_w: Arc<[Notifier]> = n_room_w.into();

        for ((prio, num), n_room_r) in size_iter.enumerate().zip(n_room_r) {
            assert!(*num != 0 && *num <= RBLEN);

            // Create the refill ring buffer
            // This is a SPSC ring buffer
            let (mut s_ref_w, s_ref_r) = RingBuffer::<BoxedWBatch, RBLEN>::init();
            let mut batch_allocs = 0;
            if *config.queue_alloc.mode() == QueueAllocMode::Init {
                // Fill the refill ring buffer with batches
                for _ in 0..*num {
                    let batch = Box::new(WBatch::new(config.batch));
                    batch_allocs += 1;
                    assert!(s_ref_w.push(batch).is_none());
                }
            }
            let counts = Arc::new(BatchCounts::default());
            counts.refilled.store(batch_allocs, Ordering::Relaxed);
            // Create the channel for notifying that new batches are in the refill ring buffer
            // This is a SPSC channel
            let (n_ref_w, n_ref_r) = event::new();
            // If link supports priority, use per priority channel to notify for new batches
            let (n_out_w, n_out_r) = if link_supports_priority {
                event::new()
            } else {
                (n_out_w.clone(), n_out_r.clone())
            };
            let writing = if link_supports_priority {
                Arc::new(Writing::default())
            } else {
                writing.clone()
            };
            senders.push(Senders {
                turn: Mutex::new(()),
                n_room_r,
                writing: writing.clone(),
            });

            // Create the refill ring buffer
            // This is a SPSC ring buffer
            let (s_out_w, s_out_r) = RingBuffer::<BoxedWBatch, RBLEN_OUT>::init();
            let current = Arc::new(Mutex::new(Current {
                batch: None,
                status: status.clone(),
                prioflag: 1 << (prio as u8),
            }));
            let bytes = Arc::new(AtomicBackoff {
                active: CachePadded::new(AtomicBool::new(false)),
                bytes: CachePadded::new(AtomicBatchSize::new(0)),
                first_write: CachePadded::new(AtomicMicroSeconds::new(
                    LOCAL_EPOCH.elapsed().as_micros() as MicroSeconds,
                )),
            });

            stage_in.push(Mutex::new(StageIn {
                s_ref: StageInRefill {
                    n_ref_r,
                    s_ref_r,
                    batch_config: (*num, config.batch),
                    batch_allocs,
                    counts: counts.clone(),
                    writing: writing.clone(),
                    status: status.clone(),
                    idx: prio,
                },
                s_out: StageInOut {
                    n_out_w: n_out_w.clone(),
                    s_out_w,
                    atomic_backoff: bytes.clone(),
                    status: status.clone(),
                },
                mutex: StageInMutex {
                    current: current.clone(),
                    priority: priority[prio].clone(),
                },
                fragbuf: ZBuf::empty(),
                next_fragment: None,
                awaiting_room: false,
                batching: config.batching_enabled,
                batch_config: config.batch,
            }));

            // The stage out for this priority
            stage_out.push(StageOut {
                s_in: StageOutIn {
                    s_out_r,
                    current,
                    backoff: Backoff::new(config.batching_time_limit, bytes),
                },
                s_ref: StageOutRefill {
                    n_ref_w,
                    s_ref_w,
                    counts,
                    n_room_w: n_room_w.clone(),
                    idx: prio,
                    was_freed: false,
                    passed: 0,
                    writing: writing.clone(),
                    status: status.clone(),
                },
                n_out_r,
                writing,
                passed: 0,
            });
        }

        let producer = TransmissionPipelineProducer {
            stage_in: stage_in.into_boxed_slice().into(),
            senders: senders.into(),
            status: status.clone(),
        };
        let consumer = TransmissionPipelineConsumer {
            stage_out: stage_out.into_boxed_slice(),
            n_out_r: (!link_supports_priority).then_some(n_out_r),
            status,
        };

        (producer, consumer)
    }
}

struct TransmissionPipelineStatus {
    // The whole pipeline is enabled or disabled
    disabled: AtomicBool,
    // Bitflags to indicate the given priority queue is congested
    congested: AtomicU8,
    // Bitflags to indicate the given priority queue has messages waiting to be sent
    pending: AtomicU8,
    // Bitflags to indicate that the sender of a non droppable message waits for a batch of the given
    // priority queue
    waiting: AtomicU8,
    // Bitflags to indicate that nothing takes the batches of the given priority queue anymore
    gone: AtomicU8,
    // The bytes of the batches in use beyond the queue sizes, see [`EXTRA_BATCHES_SIZE`]
    extra: AtomicUsize,
    // wait parameters
    // Note: this is placed here to optimize TransmissionPipelineProducer memory layout and improve performance
    waits: Waits,
}

impl TransmissionPipelineStatus {
    fn set_disabled(&self, status: bool) {
        self.disabled.store(status, Ordering::Relaxed);
    }

    fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    fn set_congested(&self, idx: usize, status: bool) {
        let prioflag = 1 << idx as u8;
        if status {
            self.congested.fetch_or(prioflag, Ordering::Relaxed);
        } else {
            self.congested.fetch_and(!prioflag, Ordering::Relaxed);
        }
    }

    fn is_congested(&self, idx: usize) -> bool {
        let prioflag = 1 << idx as u8;
        self.congested.load(Ordering::Relaxed) & prioflag != 0
    }

    fn get_pending(&self) -> Option<Priority> {
        let pending = self.pending.load(Ordering::Relaxed);
        let prio = pending.trailing_zeros();
        // Don't use try_from directly because it unfortunately returns a costly error
        if prio as usize >= Priority::NUM {
            return None;
        }
        Some(Priority::try_from(prio as u8).unwrap())
    }

    fn set_waiting(&self, idx: usize, status: bool) {
        let prioflag = 1 << idx as u8;
        if status {
            self.waiting.fetch_or(prioflag, Ordering::Relaxed);
        } else {
            self.waiting.fetch_and(!prioflag, Ordering::Relaxed);
        }
    }

    fn is_waiting(&self, idx: usize) -> bool {
        let prioflag = 1 << idx as u8;
        self.waiting.load(Ordering::Relaxed) & prioflag != 0
    }

    fn is_pending(&self, idx: usize) -> bool {
        let prioflag = 1 << idx as u8;
        self.pending.load(Ordering::Relaxed) & prioflag != 0
    }

    fn set_gone(&self, idx: usize) {
        self.gone.fetch_or(1 << idx as u8, Ordering::Relaxed);
    }

    fn is_gone(&self, idx: usize) -> bool {
        let prioflag = 1 << idx as u8;
        self.gone.load(Ordering::Relaxed) & prioflag != 0
    }

    fn reserve_extra(&self, size: usize) -> bool {
        let is_reserved =
            self.extra.fetch_add(size, Ordering::Relaxed) + size <= EXTRA_BATCHES_SIZE;
        if !is_reserved {
            self.release_extra(size);
        }
        is_reserved
    }

    fn release_extra(&self, size: usize) {
        self.extra.fetch_sub(size, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct Waits {
    wait_before_drop: Duration,
    max_wait_before_drop_fragments: Duration,

    wait_before_close: Duration,
}

/// Where the senders of one priority wait for room, without its [`StageIn`] lock.
struct Senders {
    // See [`Turn`]
    turn: Mutex<()>,
    n_room_r: Waiter,
    writing: Arc<Writing>,
}

#[derive(Clone)]
pub(crate) struct TransmissionPipelineProducer {
    // Each priority queue has its own Mutex. Whoever holds it only waits for a peer that keeps up,
    // see `wait_before_drop`.
    stage_in: Arc<[Mutex<StageIn>]>,
    senders: Arc<[Senders]>,
    status: Arc<TransmissionPipelineStatus>,
}

impl TransmissionPipelineProducer {
    #[inline]
    pub(crate) fn push_network_message(
        &self,
        msg: NetworkMessageRef,
    ) -> Result<bool, TransportClosed> {
        // Fail fast if the pipeline has already been disabled (e.g. because a previous
        // non droppable message could not be pushed and the transport is being closed).
        // This prevents threads from blocking up to `wait_before_close` on a transport
        // that is already known to be unresponsive.
        if self.status.is_disabled() {
            return Err(TransportClosed);
        }
        // If the queue is not QoS, it means that we only have one priority with index 0.
        let (idx, priority) = if self.stage_in.len() > 1 {
            let priority = msg.priority();
            (priority as usize, priority)
        } else {
            (0, Priority::DEFAULT)
        };

        if !msg.is_droppable() {
            return self.push_non_droppable(msg, idx, priority);
        }

        // Checked if we are blocked on the priority queue and we drop directly the message
        if self.status.is_congested(idx) {
            return Ok(false);
        }
        // Compute a deadline after which the sample could be dropped
        let mut deadline = Deadline::new(
            self.status.waits.wait_before_drop,
            Some(self.status.waits.max_wait_before_drop_fragments),
        );
        // Lock the channel. We are the only one that will be writing on it.
        let mut queue = zlock!(self.stage_in[idx]);
        // Check again for congestion in case it happens when blocking on the mutex.
        if self.status.is_congested(idx) || queue.next_fragment.is_some() {
            return Ok(false);
        }
        let mut sent =
            queue.push_network_message(msg, priority, Wait::UntilDropped(&mut deadline))?;
        // If the message cannot be sent, mark the pipeline as congested.
        if !sent {
            self.status.set_congested(idx, true);
            // During the time between deadline wakeup and setting the congested flag,
            // all batches could have been refilled (especially if there is a single one),
            // so try again with the same already expired deadline.
            sent = queue.push_network_message(msg, priority, Wait::UntilDropped(&mut deadline))?;
            // If the message is sent in the end, reset the status.
            // Setting the status to `true` is only done with the stage_in mutex acquired,
            // so it is not possible that further messages see the congestion flag set
            // after this point.
            if sent {
                self.status.set_congested(idx, false);
            }
            // There is one edge case that is fortunately supported: if the message that
            // has been pushed again is fragmented, we might have some batches actually
            // refilled, but still end with dropping the message, not resetting the
            // congested flag in that case. However, if some batches were available,
            // that means that they would have still been pushed, so we can expect them to
            // be refilled, and they will eventually unset the congested flag.
        }
        Ok(sent)
    }

    /// Pushes a message that must not be dropped. Waits for the peer only once the link's extra
    /// batches are used up, and returns `false` if the peer took nothing for `wait_before_close`.
    fn push_non_droppable(
        &self,
        msg: NetworkMessageRef,
        idx: usize,
        priority: Priority,
    ) -> Result<bool, TransportClosed> {
        let mut turn = Turn {
            mutex: &self.senders[idx].turn,
            guard: None,
        };
        let res = loop {
            let mut queue = zlock!(self.stage_in[idx]);
            // The pipeline may have been disabled while this thread waited for the lock
            if self.status.is_disabled() {
                break Err(TransportClosed);
            }
            if turn.is_held() || !queue.awaiting_room {
                match queue.push_network_message(msg, priority, Wait::ForRoom(&mut turn)) {
                    Ok(false) => {}
                    res => {
                        drop(queue);
                        break res;
                    }
                }
            }
            queue.awaiting_room |= turn.is_held();
            drop(queue);

            if !turn.is_held() {
                turn.wait();
                continue;
            }
            match self.wait_for_room(idx) {
                Ok(true) => {}
                res => break res,
            }
        };
        if turn.is_held() {
            let mut queue = zlock!(self.stage_in[idx]);
            queue.awaiting_room = false;
            queue.next_fragment = None;
        }
        res
    }

    /// Waits until the peer took something, with the turn but without the [`StageIn`] lock.
    /// Returns `false` once it took nothing for `wait_before_close`, whenever the wait began.
    fn wait_for_room(&self, idx: usize) -> Result<bool, TransportClosed> {
        let senders = &self.senders[idx];
        let start = Instant::now();
        let unresponsive_at =
            || senders.writing.since().unwrap_or(start) + self.status.waits.wait_before_close;
        loop {
            if self.status.is_gone(idx) {
                return Err(TransportClosed);
            }
            let deadline = unresponsive_at();
            self.status.set_waiting(idx, true);
            let has_room = senders.n_room_r.wait_deadline(deadline);
            self.status.set_waiting(idx, false);
            match has_room {
                Ok(()) => return Ok(true),
                Err(WaitDeadlineError::WaitError) => return Err(TransportClosed),
                // The peer may have taken batches of other priorities meanwhile, but no more than
                // `MAX_PASSED` for each queue with a sender that waits
                Err(WaitDeadlineError::Deadline) if unresponsive_at() > deadline => {}
                Err(WaitDeadlineError::Deadline) => return Ok(false),
            }
        }
    }

    #[inline]
    pub(crate) fn push_transport_message(&self, msg: TransportMessage, priority: Priority) -> bool {
        // If the queue is not QoS, it means that we only have one priority with index 0.
        let priority = if self.stage_in.len() > 1 {
            priority as usize
        } else {
            0
        };
        // Lock the channel. We are the only one that will be writing on it.
        let mut queue = zlock!(self.stage_in[priority]);
        queue.push_transport_message(msg)
    }

    /// Marks the pipeline as disabled without acquiring the `stage_in` locks.
    ///
    /// Returns whether it was enabled until now. New network message pushes, and those waiting
    /// for a lock, fail fast with [`TransportClosed`]. This does not cancel an in-flight link
    /// write; the caller must arrange teardown to stop a stalled consumer task.
    pub(crate) fn mark_disabled(&self) -> bool {
        !self.status.disabled.swap(true, Ordering::Relaxed)
    }

    pub(crate) fn disable(&self) {
        self.status.set_disabled(true);

        // Acquire all the locks, in_guard first, out_guard later
        // Use the same locking order as in drain to avoid deadlocks
        let mut in_guards: Vec<MutexGuard<'_, StageIn>> =
            self.stage_in.iter().map(|x| zlock!(x)).collect();

        // Unblock waiting pullers
        for ig in in_guards.iter_mut() {
            ig.s_out.notify(BatchSize::MAX);
        }
    }
}

pub(crate) struct TransmissionPipelineConsumer {
    // A single Mutex for all the priority queues
    stage_out: Box<[StageOut]>,
    n_out_r: Option<Waiter>,
    status: Arc<TransmissionPipelineStatus>,
}

pub(crate) trait PipelineConsumer {
    #[allow(private_interfaces)]
    fn status(&self) -> &TransmissionPipelineStatus;
    fn stage_pull(&mut self) -> Result<(BoxedWBatch, Priority), Option<MicroSeconds>>;
    fn n_out_r(&self) -> &Waiter;
    #[allow(private_interfaces)]
    fn writing(&self) -> &Writing;
    async fn pull(&mut self) -> Option<(BoxedWBatch, Priority)> {
        while !self.status().is_disabled() {
            let backoff = match self.stage_pull() {
                Ok(res) => {
                    self.writing().set(Some(Instant::now()));
                    return Some(res);
                }
                Err(b) => b,
            };
            self.writing().set(None);
            // In case of writing many small messages, `recv_async()` will most likely return immediately.
            // While trying to pull from the queue, the stage_in `lock()` will most likely taken, leading to
            // a spinning behaviour while attempting to take the lock. Yield the current task to avoid
            // spinning the current task indefinitely.
            tokio::task::yield_now().await;

            // Wait for the backoff to expire or for a new message
            let backoff_wait = match backoff {
                Some(b) => {
                    tokio::time::timeout(
                        Duration::from_micros(b as u64),
                        self.n_out_r().wait_async(),
                    )
                    .await
                }
                None => Ok(self.n_out_r().wait_async().await),
            };
            match backoff_wait {
                Ok(Ok(())) => {
                    // We have received a notification from the channel that some bytes are available, retry to pull.
                }
                Ok(Err(_channel_error)) => {
                    // The channel is closed, we can't be notified anymore. Break the loop and return None.
                    break;
                }
                Err(_timeout) => {
                    // The backoff timeout expired. Be aware that tokio timeout may not sleep for short duration since
                    // it has time resolution of 1ms: https://docs.rs/tokio/latest/tokio/time/fn.sleep.html
                }
            }
        }
        None
    }
    fn refill(&mut self, batch: BoxedWBatch, priority: Priority);
    fn drain(&mut self) -> Vec<(BoxedWBatch, Priority)>;
}

impl PipelineConsumer for TransmissionPipelineConsumer {
    #[allow(private_interfaces)]
    fn status(&self) -> &TransmissionPipelineStatus {
        &self.status
    }

    fn stage_pull(&mut self) -> Result<(BoxedWBatch, Priority), Option<MicroSeconds>> {
        // Nothing passes priority Control. That it is pending is not enough to know: it also is after
        // its last batch was pulled, until it is found empty.
        while self.status.get_pending() == Some(Priority::Control) {
            if let Some(res) = self.pull_from(Priority::Control) {
                return res;
            }
        }
        if let Some(res) = self.pull_passed() {
            return Ok(res);
        }
        while let Some(prio) = self.status.get_pending() {
            if let Some(res) = self.pull_from(prio) {
                return res;
            }
        }
        Err(None)
    }

    fn n_out_r(&self) -> &Waiter {
        self.n_out_r.as_ref().unwrap()
    }

    #[allow(private_interfaces)]
    fn writing(&self) -> &Writing {
        // The same for all priorities
        &self.stage_out[0].writing
    }

    fn refill(&mut self, batch: BoxedWBatch, priority: Priority) {
        if !batch.is_ephemeral() {
            self.stage_out[priority as usize].refill(batch);
            self.status.set_congested(priority as usize, false);
        }
    }

    fn drain(&mut self) -> Vec<(BoxedWBatch, Priority)> {
        // Drain the remaining batches
        let mut batches = vec![];

        // Acquire all the locks, in_guard first, out_guard later
        // Use the same locking order as in disable to avoid deadlocks
        let locks = self
            .stage_out
            .iter()
            .map(|x| x.s_in.current.clone())
            .collect::<Vec<_>>();
        let mut currents: Vec<_> = locks.iter().map(|x| zlock!(x)).collect::<Vec<_>>();

        for (prio, s_out) in self.stage_out.iter_mut().enumerate() {
            let mut bs = s_out.drain(&mut currents[prio]);
            for b in bs.drain(..) {
                batches.push((b, Priority::try_from(prio as u8).unwrap()));
            }
        }

        batches
    }
}

impl TransmissionPipelineConsumer {
    /// Pulls from the queue of `prio`. Returns `None` if it is empty.
    fn pull_from(
        &mut self,
        prio: Priority,
    ) -> Option<Result<(BoxedWBatch, Priority), Option<MicroSeconds>>> {
        match self.stage_out[prio as usize].try_pull() {
            Pull::Some(batch) => {
                self.count_passed(prio as usize);
                Some(Ok((batch, prio)))
            }
            Pull::Backoff(deadline) => Some(Err(Some(deadline))),
            Pull::None => None,
        }
    }

    /// Pulls from the first queue that `MAX_PASSED` batches of higher priorities passed, see
    /// [`Self::count_passed`]. To be called when nothing of priority Control is pending.
    fn pull_passed(&mut self) -> Option<(BoxedWBatch, Priority)> {
        if self.status.waiting.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut queues = self.stage_out.iter();
        let idx = queues.position(|queue| queue.passed >= MAX_PASSED)?;
        match self.stage_out[idx].try_pull() {
            Pull::Some(batch) => {
                self.count_passed(idx);
                Some((batch, Priority::try_from(idx as u8).unwrap()))
            }
            Pull::None => {
                self.stage_out[idx].passed = 0;
                None
            }
            Pull::Backoff(_) => None,
        }
    }

    /// Counts a batch of the queue `idx` for those of lower priorities that have a sender waiting,
    /// or messages pending above one that has: the latter must not get its turn before them.
    fn count_passed(&mut self, idx: usize) {
        self.stage_out[idx].passed = 0;
        let waiting = self.status.waiting.load(Ordering::Relaxed);
        if waiting == 0 {
            return;
        }
        for (lower, queue) in self.stage_out.iter_mut().enumerate().skip(idx + 1) {
            if waiting >> lower != 0 && self.status.is_pending(lower) {
                queue.passed = queue.passed.saturating_add(1);
            }
        }
    }

    pub(crate) fn split(self) -> Vec<SplitTransmissionPipelineConsumer> {
        assert!(self.n_out_r.is_none());
        self.stage_out
            .into_vec()
            .into_iter()
            .enumerate()
            .map(|(prio, stage_out)| SplitTransmissionPipelineConsumer {
                priority: Priority::try_from(prio as u8).unwrap(),
                stage_out,
                status: self.status.clone(),
            })
            .collect()
    }
}

pub(crate) struct SplitTransmissionPipelineConsumer {
    priority: Priority,
    stage_out: StageOut,
    status: Arc<TransmissionPipelineStatus>,
}

impl SplitTransmissionPipelineConsumer {
    pub(crate) fn priority(&self) -> Priority {
        self.priority
    }
}

impl PipelineConsumer for SplitTransmissionPipelineConsumer {
    #[allow(private_interfaces)]
    fn status(&self) -> &TransmissionPipelineStatus {
        &self.status
    }

    fn stage_pull(&mut self) -> Result<(BoxedWBatch, Priority), Option<MicroSeconds>> {
        match self.stage_out.try_pull() {
            Pull::Some(batch) => Ok((batch, self.priority)),
            Pull::Backoff(deadline) => Err(Some(deadline)),
            Pull::None => Err(None),
        }
    }

    fn n_out_r(&self) -> &Waiter {
        &self.stage_out.n_out_r
    }

    #[allow(private_interfaces)]
    fn writing(&self) -> &Writing {
        &self.stage_out.writing
    }

    fn refill(&mut self, batch: BoxedWBatch, priority: Priority) {
        if !batch.is_ephemeral() {
            debug_assert_eq!(self.priority, priority);
            self.stage_out.refill(batch);
            self.status.set_congested(priority as usize, false);
        }
    }

    fn drain(&mut self) -> Vec<(BoxedWBatch, Priority)> {
        let current = self.stage_out.s_in.current.clone();
        let batches = self.stage_out.drain(&mut current.lock().unwrap());
        batches.into_iter().map(|b| (b, self.priority)).collect()
    }
}

#[cfg(test)]
mod slow_peer_tests;

#[cfg(test)]
mod tests {
    use std::{
        convert::TryFrom,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use tokio::{task, time::timeout};
    use zenoh_buffers::reader::{DidntRead, HasReader};
    use zenoh_codec::{RCodec, Zenoh080};
    use zenoh_config::{QueueAllocConf, QueueAllocMode};
    use zenoh_protocol::{
        core::{Bits, CongestionControl, Priority},
        network::{ext, NetworkMessage, Push},
        transport::{BatchSize, Fragment, Frame, TransportBody, TransportSn},
    };
    use zenoh_result::ZResult;

    use super::*;

    const SLEEP: Duration = Duration::from_millis(100);
    const TIMEOUT: Duration = Duration::from_secs(60);

    const CONFIG_STREAMED: TransmissionPipelineConf = TransmissionPipelineConf {
        batch: BatchConfig {
            mtu: BatchSize::MAX,
            is_streamed: true,
            #[cfg(feature = "transport_compression")]
            is_compression: true,
        },
        queue_size: [1; Priority::NUM],
        batching_enabled: true,
        wait_before_drop: Duration::from_millis(1),
        max_wait_before_drop_fragments: Duration::from_millis(1024),
        wait_before_close: Duration::from_secs(5),
        batching_time_limit: Duration::from_micros(1),
        queue_alloc: QueueAllocConf {
            mode: QueueAllocMode::Init,
        },
    };

    const CONFIG_NOT_STREAMED: TransmissionPipelineConf = TransmissionPipelineConf {
        batch: BatchConfig {
            mtu: BatchSize::MAX,
            is_streamed: false,
            #[cfg(feature = "transport_compression")]
            is_compression: false,
        },
        queue_size: [1; Priority::NUM],
        batching_enabled: true,
        wait_before_drop: Duration::from_millis(1),
        max_wait_before_drop_fragments: Duration::from_millis(1024),
        wait_before_close: Duration::from_secs(5),
        batching_time_limit: Duration::from_micros(1),
        queue_alloc: QueueAllocConf {
            mode: QueueAllocMode::Init,
        },
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tx_pipeline_flow() -> ZResult<()> {
        fn schedule(queue: TransmissionPipelineProducer, num_msg: usize, payload_size: usize) {
            // Send reliable messages
            let key = "test".into();

            let message = NetworkMessage::from(Push {
                wire_expr: key,
                ext_qos: ext::QoSType::new(Priority::Control, CongestionControl::Block, false),
                ..Push::from(vec![0_u8; payload_size])
            });

            println!(
                "Pipeline Flow [>>>]: Sending {num_msg} messages with payload size of {payload_size} bytes"
            );
            for i in 0..num_msg {
                println!(
                    "Pipeline Flow [>>>]: Pushed {} msgs ({payload_size} bytes)",
                    i + 1
                );
                queue.push_network_message(message.as_ref()).unwrap();
            }
        }

        async fn consume(mut queue: impl PipelineConsumer, num_msg: usize) {
            let mut batches: usize = 0;
            let mut bytes: usize = 0;
            let mut msgs: usize = 0;
            let mut fragments: usize = 0;

            while msgs != num_msg {
                let (batch, priority) = queue.pull().await.unwrap();
                batches += 1;
                bytes += batch.len() as usize;
                // Create a ZBuf for deserialization starting from the batch
                let bytes = batch.as_slice();
                // Deserialize the messages
                let mut reader = bytes.reader();
                let codec = Zenoh080::new();

                loop {
                    let res: Result<TransportMessage, DidntRead> = codec.read(&mut reader);
                    match res {
                        Ok(msg) => {
                            match msg.body {
                                TransportBody::Frame(Frame { payload, .. }) => {
                                    msgs += payload.len()
                                }
                                TransportBody::Fragment(Fragment { more, .. }) => {
                                    fragments += 1;
                                    if !more {
                                        msgs += 1;
                                    }
                                }
                                _ => {
                                    msgs += 1;
                                }
                            }
                            println!("Pipeline Flow [<<<]: Pulled {} msgs", msgs + 1);
                        }
                        Err(_) => break,
                    }
                }
                println!("Pipeline Flow [+++]: Refill {} msgs", msgs + 1);
                // Reinsert the batch
                queue.refill(batch, priority);
            }

            println!(
                "Pipeline Flow [<<<]: Received {msgs} messages, {bytes} bytes, {batches} batches, {fragments} fragments"
            );
        }

        // Pipeline priorities
        let tct = TransportPriorityTx::make(Bits::from(TransportSn::MAX))?;
        let priorities = vec![tct];

        // Total amount of bytes to send in each test
        let bytes: usize = 100_000_000;
        let max_msgs: usize = 1_000;
        // Payload size of the messages
        let payload_sizes = [8, 64, 512, 4_096, 8_192, 32_768, 262_144, 2_097_152];

        for link_supports_priority in [false, true] {
            for ps in payload_sizes.iter() {
                if u64::try_from(*ps).is_err() {
                    break;
                }

                // Compute the number of messages to send
                let num_msg = max_msgs.min(bytes / ps);

                let (producer, consumer) = TransmissionPipeline::make(
                    CONFIG_NOT_STREAMED,
                    priorities.as_slice(),
                    link_supports_priority,
                );

                let t_c = if link_supports_priority {
                    consumer
                        .split()
                        .into_iter()
                        .map(|c| task::spawn(consume(c, num_msg)))
                        .collect()
                } else {
                    vec![task::spawn(consume(consumer, num_msg))]
                };

                let c_ps = *ps;
                let t_s = task::spawn_blocking(move || {
                    schedule(producer, num_msg, c_ps);
                });

                let res = tokio::time::timeout(
                    TIMEOUT,
                    futures::future::join_all(std::iter::once(t_s).chain(t_c)),
                )
                .await;
                assert!(res.is_ok());
            }
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tx_pipeline_blocking() -> ZResult<()> {
        fn schedule(queue: TransmissionPipelineProducer, counter: Arc<AtomicUsize>, id: usize) {
            // Make sure to put only one message per batch: set the payload size
            // to half of the batch in such a way the serialized zenoh message
            // will be larger then half of the batch size (header + payload).
            let payload_size = (CONFIG_STREAMED.batch.mtu / 2) as usize;

            // Send reliable messages
            let key = "test".into();

            let message = NetworkMessage::from(Push {
                wire_expr: key,
                ext_qos: ext::QoSType::new(Priority::Control, CongestionControl::Block, false),
                ..Push::from(vec![0_u8; payload_size])
            });

            // The last push should wait for a batch of the queue and then use an extra one,
            // since there shouldn't any more batches available for serialization.
            let num_msg = 1 + CONFIG_STREAMED.queue_size[0];
            for i in 0..num_msg {
                println!(
                    "Pipeline Blocking [>>>]: ({id}) Scheduling message #{i} with payload size of {payload_size} bytes"
                );
                queue.push_network_message(message.as_ref()).unwrap();
                let c = counter.fetch_add(1, Ordering::AcqRel);
                println!(
                    "Pipeline Blocking [>>>]: ({}) Scheduled message #{} (tot {}) with payload size of {} bytes",
                    id, i, c + 1,
                    payload_size
                );
            }
        }

        // Pipeline
        let tct = TransportPriorityTx::make(Bits::from(TransportSn::MAX))?;
        let priorities = vec![tct];
        for link_supports_priority in [false, true] {
            let (producer, mut consumer) = TransmissionPipeline::make(
                CONFIG_NOT_STREAMED,
                priorities.as_slice(),
                link_supports_priority,
            );

            let counter = Arc::new(AtomicUsize::new(0));

            let c_producer = producer.clone();
            let c_counter = counter.clone();
            let h1 = task::spawn_blocking(move || {
                schedule(c_producer, c_counter, 1);
            });

            let c_counter = counter.clone();
            let h2 = task::spawn_blocking(move || {
                schedule(producer, c_counter, 2);
            });

            // Wait to have sent enough messages and to have blocked
            println!(
                "Pipeline Blocking [---]: waiting to have {} messages being scheduled",
                CONFIG_STREAMED.queue_size[Priority::MAX as usize]
            );
            let check = async {
                while counter.load(Ordering::Acquire)
                    < CONFIG_STREAMED.queue_size[Priority::MAX as usize]
                {
                    tokio::time::sleep(SLEEP).await;
                }
            };

            timeout(TIMEOUT, check).await?;

            // Drain the queue (but don't drop it to avoid dropping the messages)
            let _consumers = if link_supports_priority {
                let status = consumer.status.clone();
                let splits = timeout(
                    TIMEOUT,
                    futures::future::try_join_all(consumer.split().into_iter().map(|mut c| {
                        task::spawn_blocking(move || {
                            println!("Pipeline Blocking [---]: draining the queue");
                            let _ = c.drain();
                            c
                        })
                    })),
                )
                .await??;
                TransmissionPipelineConsumer {
                    stage_out: splits
                        .into_iter()
                        .map(|s| s.stage_out)
                        .collect::<Vec<_>>()
                        .into_boxed_slice(),
                    n_out_r: None,
                    status,
                }
            } else {
                timeout(
                    TIMEOUT,
                    task::spawn_blocking(move || {
                        println!("Pipeline Blocking [---]: draining the queue");
                        let _ = consumer.drain();
                        consumer
                    }),
                )
                .await??
            };

            // Make sure that the tasks scheduling have been unblocked
            println!("Pipeline Blocking [---]: waiting for schedule (1) to be unblocked");
            timeout(TIMEOUT, h1).await??;
            println!("Pipeline Blocking [---]: waiting for schedule (2) to be unblocked");
            timeout(TIMEOUT, h2).await??;
        }

        Ok(())
    }

    /// Without QoS too, droppable messages are sent again once the congestion is over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tx_pipeline_congested_without_qos() {
        let tct = TransportPriorityTx::make(Bits::from(TransportSn::MAX)).unwrap();
        let (producer, mut consumer) = TransmissionPipeline::make(CONFIG_STREAMED, &[tct], false);
        let message = NetworkMessage::from(Push {
            wire_expr: "test".into(),
            ext_qos: ext::QoSType::new(Priority::DEFAULT, CongestionControl::Drop, false),
            ..Push::from(vec![0_u8; 40_000])
        });

        while producer.push_network_message(message.as_ref()).unwrap() {}
        let (batch, priority) = consumer.pull().await.unwrap();
        consumer.refill(batch, priority);
        assert!(producer.push_network_message(message.as_ref()).unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn tx_pipeline_thr() {
        // Queue
        let tct = TransportPriorityTx::make(Bits::from(TransportSn::MAX)).unwrap();
        let priorities = vec![tct];
        let (producer, mut consumer) =
            TransmissionPipeline::make(CONFIG_STREAMED, priorities.as_slice(), false);
        let count = Arc::new(AtomicUsize::new(0));
        let size = Arc::new(AtomicUsize::new(0));

        let c_size = size.clone();
        task::spawn_blocking(move || {
            loop {
                let payload_sizes: [usize; 16] = [
                    8, 16, 32, 64, 128, 256, 512, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768,
                    65_536, 262_144, 1_048_576,
                ];
                for size in payload_sizes.iter() {
                    c_size.store(*size, Ordering::Release);

                    // Send reliable messages
                    let key = "pipeline/thr".into();

                    let message = NetworkMessage::from(Push {
                        wire_expr: key,
                        ext_qos: ext::QoSType::new(
                            Priority::Control,
                            CongestionControl::Block,
                            false,
                        ),
                        ..Push::from(vec![0_u8; *size])
                    });

                    let duration = Duration::from_millis(5_500);
                    let start = Instant::now();
                    while start.elapsed() < duration {
                        producer.push_network_message(message.as_ref()).unwrap();
                    }
                }
            }
        });

        let c_count = count.clone();
        task::spawn(async move {
            loop {
                let (batch, priority) = consumer.pull().await.unwrap();
                c_count.fetch_add(batch.len() as usize, Ordering::AcqRel);
                consumer.refill(batch, priority);
            }
        });

        let mut prev_size: usize = usize::MAX;
        loop {
            let received = count.swap(0, Ordering::AcqRel);
            let current: usize = size.load(Ordering::Acquire);
            if current == prev_size {
                let thr = (8.0 * received as f64) / 1_000_000_000.0;
                println!("{} bytes: {:.6} Gbps", current, 2.0 * thr);
            }
            prev_size = current;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tx_pipeline_closed() -> ZResult<()> {
        // Pipeline
        let tct = TransportPriorityTx::make(Bits::from(TransportSn::MAX))?;
        let priorities = vec![tct];
        for link_supports_priority in [false, true] {
            let (producer, consumer) = TransmissionPipeline::make(
                CONFIG_NOT_STREAMED,
                priorities.as_slice(),
                link_supports_priority,
            );
            // Drop consumer to close the pipeline
            if link_supports_priority {
                for split in consumer.split() {
                    drop(split);
                }
            } else {
                drop(consumer);
            }

            let message = NetworkMessage::from(Push {
                wire_expr: "test".into(),
                ext_qos: ext::QoSType::new(Priority::Control, CongestionControl::Block, true),
                ..Push::from(vec![42u8])
            });
            // First message should not be rejected as the is one batch available in the queue
            assert!(producer.push_network_message(message.as_ref()).is_ok());
            // Second message should be rejected
            assert!(producer.push_network_message(message.as_ref()).is_err());
        }

        Ok(())
    }
}
