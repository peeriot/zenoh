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

//! The pipeline to a peer that is slow to take batches, or takes none.
use std::thread;

use tokio::{sync::watch, task, time::timeout};
use zenoh_buffers::buffer::SplitBuffer;
use zenoh_codec::RCodec;
use zenoh_protocol::{
    core::{Bits, CongestionControl, Reliability},
    network::{ext, NetworkBody, NetworkMessage, Push},
    transport::{Close, TransportBody, TransportSn},
    zenoh::PushBody,
};

use super::*;
use crate::common::defragmentation::DefragBuffer;

const TIMEOUT: Duration = Duration::from_secs(60);

/// Longer than `wait_before_drop`
const SLOW: Duration = Duration::from_millis(3);

const QUEUE_SIZE: usize = 2;

const CONFIG: TransmissionPipelineConf = TransmissionPipelineConf {
    batch: BatchConfig {
        mtu: BatchSize::MAX,
        is_streamed: false,
        #[cfg(feature = "transport_compression")]
        is_compression: false,
    },
    queue_size: [QUEUE_SIZE; Priority::NUM],
    batching_enabled: true,
    wait_before_drop: Duration::from_millis(1),
    max_wait_before_drop_fragments: Duration::from_millis(50),
    wait_before_close: Duration::from_secs(5),
    batching_time_limit: Duration::from_micros(1),
    queue_alloc: QueueAllocConf {
        mode: QueueAllocMode::Lazy,
    },
};

/// A pipeline with `priorities` queues.
fn pipeline(
    config: TransmissionPipelineConf,
    priorities: usize,
    link_supports_priority: bool,
) -> (TransmissionPipelineProducer, TransmissionPipelineConsumer) {
    let tx: Vec<_> = (0..priorities)
        .map(|_| TransportPriorityTx::make(Bits::from(TransportSn::MAX)).unwrap())
        .collect();
    TransmissionPipeline::make(config, &tx, link_supports_priority)
}

/// A message whose payload starts with `sender` and its `number` there.
fn numbered(
    priority: Priority,
    sender: u32,
    number: u32,
    size: usize,
    congestion_control: CongestionControl,
) -> NetworkMessage {
    let mut payload = vec![0_u8; size.max(8)];
    payload[..4].copy_from_slice(&sender.to_le_bytes());
    payload[4..8].copy_from_slice(&number.to_le_bytes());
    NetworkMessage::from(Push {
        wire_expr: "test".into(),
        ext_qos: ext::QoSType::new(priority, congestion_control, false),
        ..Push::from(payload)
    })
}

/// Reads the batches of one priority, as the peer does.
struct Peer {
    fragments: DefragBuffer,
    next: Vec<u32>,
}

impl Peer {
    fn new(senders: u32) -> Self {
        let resolution = Bits::from(TransportSn::MAX);
        Self {
            fragments: DefragBuffer::make(Reliability::Reliable, resolution, usize::MAX).unwrap(),
            next: vec![0; senders as usize],
        }
    }

    /// Checks that the non droppable messages in `batch` are the next ones of their senders.
    fn read(&mut self, batch: &WBatch, size_of: impl Fn(u32) -> usize) {
        let bytes = batch.as_slice().to_vec();
        let mut reader = bytes.reader();
        while let Ok(message) = Zenoh080::new().read(&mut reader) {
            let message: TransportMessage = message;
            let messages = match message.body {
                TransportBody::Frame(frame) => frame.payload,
                TransportBody::Fragment(fragment) => {
                    // Droppable messages may have ended halfway
                    if fragment.ext_first.is_some() {
                        self.fragments.clear();
                        self.fragments.sync(fragment.sn).unwrap();
                    }
                    // Fails if another message came between the fragments
                    self.fragments.push(fragment.sn, fragment.payload).unwrap();
                    if fragment.more {
                        continue;
                    }
                    vec![self.fragments.defragment().unwrap()]
                }
                _ => panic!("unexpected message"),
            };
            for message in messages {
                let NetworkBody::Push(push) = message.body else {
                    panic!("unexpected message");
                };
                let PushBody::Put(put) = push.payload else {
                    panic!("unexpected payload");
                };
                let payload = put.payload.contiguous().to_vec();
                let sender = u32::from_le_bytes(payload[..4].try_into().unwrap());
                let number = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                if push.ext_qos.get_congestion_control() == CongestionControl::Block {
                    let next = &mut self.next[sender as usize];
                    assert_eq!(number, *next, "of sender {sender}");
                    assert_eq!(payload.len(), size_of(number));
                    *next += 1;
                }
            }
        }
    }
}

/// With a link stuck in its first batch: senders go on until the extra batches are used up, then
/// they all wait together for `wait_before_close`, while nothing else waits for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresponsive() {
    const WAIT_BEFORE_CLOSE: Duration = Duration::from_secs(2);
    // Well below `WAIT_BEFORE_CLOSE`
    const AT_ONCE: Duration = Duration::from_millis(500);
    const SENDERS: u32 = 4;

    let config = TransmissionPipelineConf {
        wait_before_close: WAIT_BEFORE_CLOSE,
        ..CONFIG
    };
    let (producer, mut consumer) = pipeline(config, 1, false);
    let message = numbered(Priority::Data, 0, 0, 8, CongestionControl::Block);
    assert!(producer.push_network_message(message.as_ref()).unwrap());
    let _stuck = consumer.pull().await.unwrap();
    let start = Instant::now();

    // One message is in the middle of its fragments when the batches are used up
    let pushed = Arc::new(AtomicUsize::new(0));
    let senders: Vec<_> = (0..SENDERS)
        .map(|sender| {
            let (producer, pushed) = (producer.clone(), pushed.clone());
            thread::spawn(move || {
                let message =
                    numbered(Priority::Data, sender, 0, 200_000, CongestionControl::Block);
                while let Ok(true) = producer.push_network_message(message.as_ref()) {
                    pushed.fetch_add(200_000, Ordering::Relaxed);
                }
            })
        })
        .collect();
    tokio::time::sleep(AT_ONCE).await;
    let pushed = pushed.load(Ordering::Relaxed);
    assert!(pushed > EXTRA_BATCHES_SIZE / 2, "{pushed}");
    assert!(senders.iter().all(|sender| !sender.is_finished()));

    let now = Instant::now();
    let droppable = numbered(Priority::Data, 0, 0, 8, CongestionControl::Drop);
    assert!(!producer.push_network_message(droppable.as_ref()).unwrap());
    let close = TransportMessage::from(Close {
        reason: 0,
        session: false,
    });
    assert!(producer.push_transport_message(close, Priority::Control));
    let batches = consumer.drain();
    assert!(now.elapsed() < AT_ONCE, "{:?}", now.elapsed());

    for sender in senders {
        sender.join().unwrap();
    }
    let elapsed = start.elapsed();
    assert!(batches.len() * BatchSize::MAX as usize >= EXTRA_BATCHES_SIZE);
    assert!(elapsed >= WAIT_BEFORE_CLOSE, "{elapsed:?}");
    assert!(elapsed < WAIT_BEFORE_CLOSE + AT_ONCE, "{elapsed:?}");
}

/// With a consumer slower than the senders, and slower with what they send than
/// `wait_before_close`: every message arrives whole, in the order of its sender, and the
/// batches used are the queue's again after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_consumer() {
    const SENDERS: u32 = 4;
    const MESSAGES: u32 = 40;
    // Up to a message larger than all the batches
    fn size_of(number: u32) -> usize {
        match number {
            5 => 2 * EXTRA_BATCHES_SIZE,
            _ => [8, 1_000, 60_000, 200_000][number as usize % 4],
        }
    }

    async fn consume(mut consumer: impl PipelineConsumer, mut done: watch::Receiver<bool>) {
        let mut peer = Peer::new(SENDERS);
        loop {
            let (batch, priority) = tokio::select! {
                pulled = consumer.pull() => pulled.unwrap(),
                _ = done.changed() => break,
            };
            tokio::time::sleep(SLOW).await;
            peer.read(&batch, size_of);
            consumer.refill(batch, priority);
        }
        assert_eq!(peer.next, [MESSAGES; SENDERS as usize]);
    }

    for link_supports_priority in [false, true] {
        let config = TransmissionPipelineConf {
            wait_before_close: Duration::from_millis(500),
            ..CONFIG
        };
        let (producer, consumer) = pipeline(config, 1, link_supports_priority);
        let status = consumer.status.clone();
        let (done, is_done) = watch::channel(false);
        let consumer = if link_supports_priority {
            task::spawn(consume(consumer.split().pop().unwrap(), is_done))
        } else {
            task::spawn(consume(consumer, is_done))
        };

        let senders: Vec<_> = (0..SENDERS)
            .map(|sender| {
                let producer = producer.clone();
                task::spawn_blocking(move || {
                    for number in 0..MESSAGES {
                        let size = size_of(number);
                        let message = numbered(
                            Priority::Data,
                            sender,
                            number,
                            size,
                            CongestionControl::Block,
                        );
                        assert!(producer.push_network_message(message.as_ref()).unwrap());
                    }
                })
            })
            .collect();
        // Droppable messages all along: those that are taken must not come between fragments
        let are_sent = Arc::new(AtomicBool::new(false));
        let droppable = thread::spawn({
            let (producer, are_sent) = (producer.clone(), are_sent.clone());
            move || {
                for size in [8, 100_000].into_iter().cycle() {
                    if are_sent.load(Ordering::Relaxed) {
                        break;
                    }
                    let message = numbered(Priority::Data, 0, 0, size, CongestionControl::Drop);
                    producer.push_network_message(message.as_ref()).unwrap();
                    thread::sleep(Duration::from_micros(200));
                }
            }
        });
        for sender in senders {
            timeout(TIMEOUT, sender).await.unwrap().unwrap();
        }
        are_sent.store(true, Ordering::Relaxed);
        droppable.join().unwrap();
        let idle = async {
            while status.extra.load(Ordering::Relaxed) > 0 || status.get_pending().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(TIMEOUT, idle).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        done.send(true).unwrap();
        timeout(TIMEOUT, consumer).await.unwrap().unwrap();
    }
}

/// A consumer driven batch by batch, always slow with the one it holds.
struct Stepped {
    consumer: TransmissionPipelineConsumer,
    held: Option<(BoxedWBatch, Priority)>,
    peer: Peer,
    queue_size: usize,
}

impl Stepped {
    fn new(consumer: TransmissionPipelineConsumer) -> Self {
        Self {
            consumer,
            held: None,
            peer: Peer::new(1),
            queue_size: QUEUE_SIZE,
        }
    }

    fn give_back(&mut self) {
        if let Some((batch, priority)) = self.held.take() {
            thread::sleep(SLOW);
            self.consumer.refill(batch, priority);
        }
    }

    /// Returns `false` if there was no batch to take.
    async fn take(&mut self, size: usize) -> bool {
        let pulled = timeout(Duration::from_millis(100), self.consumer.pull()).await;
        let Ok(Some((batch, priority))) = pulled else {
            return false;
        };
        self.peer.read(&batch, |_| size);
        self.held = Some((batch, priority));
        true
    }

    /// Takes all there is. Then the `count` messages taken by the pipeline must have arrived, every
    /// batch beyond the queue must be gone, and the queue as long as it was.
    async fn check_idle(
        &mut self,
        producer: &TransmissionPipelineProducer,
        count: u32,
        size: usize,
    ) {
        self.give_back();
        while self.take(size).await {
            self.give_back();
        }
        assert_eq!(self.peer.next, [count], "messages lost");
        assert_eq!(self.consumer.status.extra.load(Ordering::Relaxed), 0);
        let droppable = numbered(Priority::Data, 0, 0, size, CongestionControl::Drop);
        let taken = (0..)
            .take_while(|_| producer.push_network_message(droppable.as_ref()).unwrap())
            .count();
        assert_eq!(taken, self.queue_size);
    }
}

/// With small batches, there are many in flight. While the sender of a burst of non droppable messages
/// waits for room, droppable ones of several fragments take the batches that come back, and end
/// halfway for want of another: none of the messages taken may get lost for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_batches() {
    for (mtu, queue_size) in [(2048, 2), (4096, 2), (8192, 2), (2048, RBLEN)] {
        // Some more than there are batches
        let count = (queue_size + EXTRA_BATCHES + 20) as u32;
        // Once until the sender is done, and once cut off when most batches are in the ring buffer
        for is_cut_off in [true, false] {
            let config = TransmissionPipelineConf {
                batch: BatchConfig {
                    mtu,
                    ..CONFIG.batch
                },
                queue_size: [queue_size; Priority::NUM],
                ..CONFIG
            };
            let (producer, consumer) = pipeline(config, 1, false);
            let mut link = Stepped::new(consumer);
            link.queue_size = queue_size;
            // One per batch
            let size = mtu as usize - 200;
            let sender = thread::spawn({
                let producer = producer.clone();
                move || {
                    (0..count).all(|n| {
                        let message =
                            numbered(Priority::Data, 0, n, size, CongestionControl::Block);
                        producer
                            .push_network_message(message.as_ref())
                            .unwrap_or(false)
                    })
                }
            });
            assert!(link.take(size).await);
            thread::sleep(Duration::from_millis(100));
            assert!(!sender.is_finished());

            let droppable = numbered(Priority::Data, 0, 0, 3 * size, CongestionControl::Drop);
            let mut rounds = 0;
            while !sender.is_finished() && !(is_cut_off && rounds == 110) {
                link.give_back();
                producer.push_network_message(droppable.as_ref()).unwrap();
                assert!(link.take(size).await);
                rounds += 1;
                assert!(rounds < 1000, "the sender never gets room");
            }
            if is_cut_off {
                producer.mark_disabled();
                let batches = link.consumer.drain().len();
                println!("{batches} batches of {mtu} in the ring buffer");
                assert!(batches > 128, "{batches}");
            } else {
                assert!(sender.join().unwrap());
                link.check_idle(&producer, count, size).await;
            }
        }
    }
}

/// After a burst, droppable messages that take every batch they can don't keep the extra batches in
/// use: the queue gets as short as it is without them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn droppable_overload_after_burst() {
    const SIZE: usize = 60_000;
    let (producer, consumer) = pipeline(CONFIG, 1, false);
    let status = consumer.status.clone();
    let mut link = Stepped::new(consumer);
    let mut count = 0;
    let mut push = || {
        let message = numbered(Priority::Data, 0, count, SIZE, CongestionControl::Block);
        assert!(producer.push_network_message(message.as_ref()).unwrap());
        count += 1;
    };
    push();
    push();
    assert!(link.take(SIZE).await);
    thread::sleep(SLOW);
    for _ in 0..12 {
        push();
    }
    let extra = status.extra.load(Ordering::Relaxed) / BatchSize::MAX as usize;
    assert!(extra >= 10, "{extra}");

    let droppable = numbered(Priority::Data, 0, 0, SIZE, CongestionControl::Drop);
    let mut taken = 0;
    for _ in 0..4 * extra {
        link.give_back();
        while producer.push_network_message(droppable.as_ref()).unwrap() {
            taken += 1;
        }
        assert!(link.take(SIZE).await);
    }
    assert_eq!(status.extra.load(Ordering::Relaxed), 0);
    // They don't have to wait for that either
    assert!(taken >= extra, "{taken}");
    link.check_idle(&producer, count, SIZE).await;
}

/// With a higher priority that saturates the link, the senders of a lower one still get on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lower_priority() {
    const MESSAGES: u32 = 40;
    // Much more than the link needs for ten times as many
    const SOON: Duration = Duration::from_secs(20);

    async fn consume_stream(mut consumer: SplitTransmissionPipelineConsumer, time: Duration) {
        while let Some((batch, priority)) = consumer.pull().await {
            thread::sleep(time);
            consumer.refill(batch, priority);
        }
    }

    async fn consume(mut consumer: TransmissionPipelineConsumer, time: Duration) {
        loop {
            let has_control = !consumer.stage_out[0].s_in.s_out_r.is_empty();
            let Some((batch, priority)) = consumer.pull().await else {
                break;
            };
            assert!(!has_control || priority == Priority::Control);
            thread::sleep(time);
            consumer.refill(batch, priority);
        }
    }

    // Both a peer that keeps up and one that doesn't
    let keeps_up = CONFIG.wait_before_drop / 2;
    for (time, link_supports_priority) in [
        (keeps_up, false),
        (SLOW, false),
        (keeps_up, true),
        (SLOW, true),
    ] {
        let (producer, consumer) = pipeline(CONFIG, Priority::NUM, link_supports_priority);
        // Not tasks, as they block their thread for each batch
        let runtime = tokio::runtime::Handle::current();
        let links: Vec<_> = if link_supports_priority {
            let streams = consumer.split().into_iter();
            streams
                .map(|stream| {
                    let runtime = runtime.clone();
                    thread::spawn(move || runtime.block_on(consume_stream(stream, time)))
                })
                .collect()
        } else {
            vec![thread::spawn(move || {
                runtime.block_on(consume(consumer, time))
            })]
        };
        let is_done = Arc::new(AtomicBool::new(false));
        let control = thread::spawn({
            let (producer, is_done) = (producer.clone(), is_done.clone());
            move || {
                let message = numbered(Priority::Control, 0, 0, 60_000, CongestionControl::Block);
                while !is_done.load(Ordering::Relaxed) {
                    assert!(producer.push_network_message(message.as_ref()).unwrap());
                    thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let higher: Vec<_> = (0..3)
            .map(|sender| {
                let (producer, is_done) = (producer.clone(), is_done.clone());
                thread::spawn(move || {
                    let message = numbered(
                        Priority::RealTime,
                        sender,
                        0,
                        60_000,
                        CongestionControl::Block,
                    );
                    while !is_done.load(Ordering::Relaxed) {
                        assert!(producer.push_network_message(message.as_ref()).unwrap());
                    }
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut lower: Vec<_> = [Priority::Data, Priority::Background]
            .into_iter()
            .map(|priority| {
                let producer = producer.clone();
                task::spawn_blocking(move || {
                    let message = numbered(priority, 0, 0, 60_000, CongestionControl::Block);
                    (0..MESSAGES).all(|_| {
                        producer
                            .push_network_message(message.as_ref())
                            .unwrap_or(false)
                    })
                })
            })
            .collect();
        let start = Instant::now();
        let are_soon = timeout(SOON, futures::future::join_all(&mut lower)).await;
        println!("with {time:?} per batch: {:?}", start.elapsed());
        is_done.store(true, Ordering::Relaxed);
        let are_sent = match are_soon {
            Ok(are_sent) => are_sent,
            Err(_) => {
                futures::future::join_all(lower).await;
                panic!("held up by a higher priority, with {time:?} per batch");
            }
        };
        assert!(are_sent.into_iter().all(|sent| sent.unwrap()));
        for sender in higher.into_iter().chain([control]) {
            sender.join().unwrap();
        }
        producer.disable();
        for link in links {
            link.join().unwrap();
        }
    }
}

/// Messages rely on the declarations sent before them, at priority Control: however many batches of
/// these there are, none of a lower priority goes first, even if its sender waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declarations_go_first() {
    // As many as leave no extra batch for others, with the default batches
    for (mtu, declarations) in [(2048, 24), (BatchSize::MAX, 18)] {
        let config = TransmissionPipelineConf {
            batch: BatchConfig {
                mtu,
                ..CONFIG.batch
            },
            ..CONFIG
        };
        let (producer, mut consumer) = pipeline(config, Priority::NUM, false);
        // One per batch
        let size = mtu as usize - 200;
        let push = move |producer: &TransmissionPipelineProducer, priority, n| {
            let message = numbered(priority, 0, n, size, CongestionControl::Block);
            producer.push_network_message(message.as_ref())
        };
        assert!(push(&producer, Priority::Control, 0).unwrap());
        let mut held = consumer.pull().await.unwrap();
        thread::sleep(SLOW);
        for n in 1..declarations {
            assert!(push(&producer, Priority::Control, n).unwrap());
        }
        // The first one uses what the last one above declares
        let sender = thread::spawn({
            let producer = producer.clone();
            move || (0..120).all(|n| push(&producer, Priority::Data, n).unwrap())
        });
        thread::sleep(Duration::from_millis(100));
        assert!(!sender.is_finished());

        let mut peers = [Peer::new(1), Peer::new(1)];
        while peers[1].next != [120] {
            let (batch, priority) = held;
            let is_data = priority == Priority::Data;
            peers[usize::from(is_data)].read(&batch, |_| size);
            if is_data {
                assert_eq!(peers[0].next, [declarations], "sent before its declaration");
            }
            thread::sleep(SLOW);
            consumer.refill(batch, priority);
            held = match timeout(Duration::from_millis(100), consumer.pull()).await {
                Ok(pulled) => pulled.unwrap(),
                Err(_) => break,
            };
        }
        assert_eq!(peers[1].next, [120]);
        assert!(sender.join().unwrap());
    }
}

/// Few messages at priority Control, but one during each batch of a priority that saturates the link:
/// each goes first, and the sender of a lower priority still gets on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trickle_of_control() {
    // Without batching, the messages come from the ring buffer rather than from the batch being filled
    for batching_enabled in [true, false] {
        let config = TransmissionPipelineConf {
            batching_enabled,
            ..CONFIG
        };
        let (producer, mut consumer) = pipeline(config, Priority::NUM, false);
        let floods: Vec<_> = [Priority::RealTime, Priority::Data]
            .into_iter()
            .map(|priority| {
                let producer = producer.clone();
                thread::spawn(move || {
                    let message = numbered(priority, 0, 0, 60_000, CongestionControl::Block);
                    while let Ok(true) = producer.push_network_message(message.as_ref()) {}
                })
            })
            .collect();
        let control = numbered(Priority::Control, 0, 0, 8, CongestionControl::Block);
        let mut is_declared = false;
        let mut pull = || {
            let (batch, priority) = futures::executor::block_on(consumer.pull()).unwrap();
            assert_eq!(priority == Priority::Control, is_declared);
            is_declared = priority == Priority::RealTime;
            if is_declared {
                assert!(producer.push_network_message(control.as_ref()).unwrap());
            }
            thread::sleep(SLOW);
            consumer.refill(batch, priority);
            priority
        };
        // Until both senders wait
        for _ in 0..100 {
            pull();
        }
        for _ in 0..10 {
            let passed = (0..100).take_while(|_| pull() != Priority::Data).count();
            assert!(
                passed < 20,
                "passed by {passed} batches, {batching_enabled}"
            );
        }

        producer.mark_disabled();
        drop(consumer);
        for flood in floods {
            flood.join().unwrap();
        }
    }
}

/// A message in between, whose sender doesn't wait, isn't left behind by lower priorities that get
/// their turn because theirs do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn middle_priority() {
    let (producer, mut consumer) = pipeline(CONFIG, Priority::NUM, false);
    let floods: Vec<_> = [Priority::RealTime, Priority::Background]
        .into_iter()
        .map(|priority| {
            let producer = producer.clone();
            thread::spawn(move || {
                let message = numbered(priority, 0, 0, 60_000, CongestionControl::Block);
                while let Ok(true) = producer.push_network_message(message.as_ref()) {}
            })
        })
        .collect();
    let mut pull = || {
        let (batch, priority) = futures::executor::block_on(consumer.pull()).unwrap();
        thread::sleep(SLOW);
        consumer.refill(batch, priority);
        priority
    };
    let warm_up: Vec<_> = (0..60).map(|_| pull()).collect();
    assert!(warm_up[30..].contains(&Priority::Background));

    let message = numbered(Priority::InteractiveHigh, 0, 0, 8, CongestionControl::Block);
    assert!(producer.push_network_message(message.as_ref()).unwrap());
    let before: Vec<_> = (0..60)
        .map(|_| pull())
        .take_while(|priority| *priority != Priority::InteractiveHigh)
        .collect();
    assert!(before.len() < 20, "sent after {} batches", before.len());
    let lower = before.iter().filter(|p| **p == Priority::Background);
    assert!(lower.count() <= 1);

    producer.mark_disabled();
    drop(consumer);
    for flood in floods {
        flood.join().unwrap();
    }
}

/// With one stream per priority, a sender that waits for one that is lost returns at once, whatever
/// the others do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_lost() {
    let (producer, consumer) = pipeline(CONFIG, Priority::NUM, true);
    let mut streams = vec![];
    let mut senders = vec![];
    for mut stream in consumer.split() {
        let priority = stream.priority();
        if [Priority::RealTime, Priority::Data].contains(&priority) {
            let producer = producer.clone();
            senders.push(task::spawn_blocking(move || {
                let message = numbered(priority, 0, 0, 200_000, CongestionControl::Block);
                while let Ok(true) = producer.push_network_message(message.as_ref()) {}
            }));
            stream.pull().await.unwrap();
        }
        streams.push(stream);
    }
    thread::sleep(Duration::from_millis(300));
    assert!(senders.iter().all(|sender| !sender.is_finished()));

    let lost = streams.remove(Priority::Data as usize);
    assert_eq!(lost.priority(), Priority::Data);
    drop(lost);
    let sender = senders.pop().unwrap();
    timeout(Duration::from_millis(500), sender)
        .await
        .expect("still waiting")
        .unwrap();
    assert!(!senders[0].is_finished());
    // Nor is a message taken for it, even with all the extra batches left
    producer.status.extra.store(0, Ordering::Relaxed);
    let batch = zlock!(producer.stage_in[Priority::Data as usize])
        .s_ref
        .pull_extra();
    assert!(batch.is_none());

    producer.mark_disabled();
    drop(streams);
    timeout(TIMEOUT, senders.pop().unwrap())
        .await
        .unwrap()
        .unwrap();
}

/// With one stream per priority, all of them share the extra batches: once one that used them all up
/// gives some back, a sender of another gets on, even if its own stream is still stuck.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extra_batches_shared_by_streams() {
    let config = TransmissionPipelineConf {
        wait_before_close: Duration::from_secs(3),
        ..CONFIG
    };
    let (producer, consumer) = pipeline(config, Priority::NUM, true);
    let status = consumer.status.clone();
    let mut streams = consumer.split();
    let mut start = |priority: Priority, messages: u32| {
        let producer = producer.clone();
        let sender = task::spawn_blocking(move || {
            let message = numbered(priority, 0, 0, 60_000, CongestionControl::Block);
            (0..messages).all(|_| {
                producer
                    .push_network_message(message.as_ref())
                    .unwrap_or(false)
            })
        });
        let at = streams.iter().position(|s| s.priority() == priority);
        (sender, streams.swap_remove(at.unwrap()))
    };

    let (first, mut first_stream) = start(Priority::RealTime, 30);
    let (batch, priority) = first_stream.pull().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let used = status.extra.load(Ordering::Relaxed);
    assert!(used + BatchSize::MAX as usize > EXTRA_BATCHES_SIZE);

    let (second, mut second_stream) = start(Priority::Data, 8);
    let _stuck = second_stream.pull().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!second.is_finished());

    first_stream.refill(batch, priority);
    task::spawn(async move {
        while let Some((batch, priority)) = first_stream.pull().await {
            first_stream.refill(batch, priority);
        }
    });
    assert!(timeout(TIMEOUT, first).await.unwrap().unwrap());
    let sent = timeout(Duration::from_millis(500), second).await;
    assert!(sent.expect("not woken").unwrap());
}

/// A link stuck in one write is noticed after `wait_before_close`, however long the extra batches
/// would last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stuck_write() {
    const WAIT_BEFORE_CLOSE: Duration = Duration::from_millis(500);
    let config = TransmissionPipelineConf {
        wait_before_close: WAIT_BEFORE_CLOSE,
        ..CONFIG
    };
    let (producer, mut consumer) = pipeline(config, 1, false);
    let message = numbered(Priority::Data, 0, 0, 40_000, CongestionControl::Block);
    assert!(producer.push_network_message(message.as_ref()).unwrap());
    let _stuck = consumer.pull().await.unwrap();
    let start = Instant::now();
    // It takes two seconds to use up the extra batches
    while producer.push_network_message(message.as_ref()).unwrap() {
        thread::sleep(Duration::from_millis(100));
    }
    let elapsed = start.elapsed();
    assert!(elapsed >= WAIT_BEFORE_CLOSE, "{elapsed:?}");
    assert!(elapsed < 2 * WAIT_BEFORE_CLOSE, "{elapsed:?}");
}

/// Once the consumer is gone, as when a write failed, nothing is taken for it beyond the queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consumer_gone() {
    for link_supports_priority in [false, true] {
        let (producer, consumer) = pipeline(CONFIG, 1, link_supports_priority);
        let message = numbered(Priority::Data, 0, 0, 40_000, CongestionControl::Block);
        assert!(producer.push_network_message(message.as_ref()).unwrap());
        if link_supports_priority {
            let mut stream = consumer.split().pop().unwrap();
            stream.pull().await.unwrap();
        } else {
            let mut consumer = consumer;
            consumer.pull().await.unwrap();
        }
        thread::sleep(SLOW);
        let taken = (0..)
            .take_while(|_| producer.push_network_message(message.as_ref()).is_ok())
            .count();
        assert!(taken <= QUEUE_SIZE, "{taken}");
    }
}

/// If there is no room for a batch, against all expectations, the pipeline ends and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ring_buffer_full() {
    let (producer, mut consumer) = pipeline(CONFIG, 1, false);
    {
        let mut queue = producer.stage_in[0].lock().unwrap();
        let batch = || Box::new(WBatch::new_ephemeral(CONFIG.batch));
        while queue.s_out.s_out_w.push(batch()).is_none() {}
    }
    let message = numbered(Priority::Data, 0, 0, 40_000, CongestionControl::Block);
    let push = || producer.push_network_message(message.as_ref());
    assert!(push().unwrap());
    // The one before has to move out
    push().unwrap_err();
    push().unwrap_err();
    assert!(consumer.pull().await.is_none());
    assert_eq!(consumer.drain().len(), RBLEN_OUT);
}

/// When the transport is torn down with a sender in the middle of its message and others behind it,
/// all of them return at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn torn_down_with_senders_waiting() {
    for link_supports_priority in [false, true] {
        let (producer, consumer) = pipeline(CONFIG, 1, link_supports_priority);
        let message = numbered(Priority::Data, 0, 0, 8, CongestionControl::Block);
        assert!(producer.push_network_message(message.as_ref()).unwrap());
        let stuck: Box<dyn std::any::Any + Send> = if link_supports_priority {
            let mut stream = consumer.split().pop().unwrap();
            stream.pull().await.unwrap();
            Box::new(stream)
        } else {
            let mut consumer = consumer;
            consumer.pull().await.unwrap();
            Box::new(consumer)
        };
        let senders: Vec<_> = (0..4)
            .map(|sender| {
                let producer = producer.clone();
                task::spawn_blocking(move || {
                    let message =
                        numbered(Priority::Data, sender, 0, 200_000, CongestionControl::Block);
                    while let Ok(true) = producer.push_network_message(message.as_ref()) {}
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(producer.stage_in[0].lock().unwrap().next_fragment.is_some());
        assert!(senders.iter().all(|sender| !sender.is_finished()));

        assert!(producer.mark_disabled());
        drop(stuck);
        for sender in senders {
            timeout(Duration::from_millis(500), sender)
                .await
                .expect("still waiting")
                .unwrap();
        }
    }
}

/// A sender that needs several batches while another has the turn leaves nothing behind for the link
/// to send.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turn_taken() {
    let (producer, mut consumer) = pipeline(CONFIG, 1, false);
    let turn = producer.senders[0].turn.lock().unwrap();
    let sender = thread::spawn({
        let producer = producer.clone();
        move || {
            let message = numbered(Priority::Data, 0, 0, 200_000, CongestionControl::Block);
            producer.push_network_message(message.as_ref()).unwrap()
        }
    });
    thread::sleep(Duration::from_millis(100));
    let pulled = futures::FutureExt::now_or_never(consumer.pull()).flatten();
    drop(turn);
    if let Some((batch, _)) = pulled {
        assert!(!batch.is_empty(), "an empty batch was sent");
    }
    let mut peer = Peer::new(1);
    while peer.next == [0] {
        let (batch, priority) = timeout(TIMEOUT, consumer.pull()).await.unwrap().unwrap();
        peer.read(&batch, |_| 200_000);
        consumer.refill(batch, priority);
    }
    assert!(sender.join().unwrap());
}

/// A multicast link that is stuck isn't closed: its senders wait once, then give up at once until it
/// goes on, and what was taken still arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multicast_stuck() {
    const WAIT_BEFORE_CLOSE: Duration = Duration::from_millis(500);
    const SIZE: usize = 5_000;
    let config = TransmissionPipelineConf {
        batch: BatchConfig {
            mtu: 8192,
            ..CONFIG.batch
        },
        wait_before_close: WAIT_BEFORE_CLOSE,
        ..CONFIG
    };
    let (producer, consumer) = pipeline(config, Priority::NUM, false);
    let mut link = Stepped::new(consumer);
    let mut count = 0;
    let mut push = || {
        let message = numbered(Priority::Data, 0, count, SIZE, CongestionControl::Block);
        let is_taken = producer.push_network_message(message.as_ref()).unwrap();
        count += u32::from(is_taken);
        is_taken
    };
    assert!(push());
    let start = Instant::now();
    assert!(link.take(SIZE).await);
    while push() {}
    assert!(
        start.elapsed() >= WAIT_BEFORE_CLOSE,
        "{:?}",
        start.elapsed()
    );
    for _ in 0..10 {
        let start = Instant::now();
        assert!(!push());
        assert!(
            start.elapsed() < WAIT_BEFORE_CLOSE / 5,
            "{:?}",
            start.elapsed()
        );
    }
    // It goes on
    link.give_back();
    for _ in 0..20 {
        assert!(link.take(SIZE).await);
        link.give_back();
        assert!(push());
    }
    link.check_idle(&producer, count, SIZE).await;
}
