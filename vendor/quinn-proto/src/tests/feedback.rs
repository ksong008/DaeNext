// Local coverage of DaeNext packet feedback, using the Quinn recovery test harness.
use super::*;
use crate::congestion::{Controller, ControllerFactory, PacketOutcome};
use std::{any::Any, collections::HashMap};

#[derive(Default, Debug)]
struct Counters {
    builds: usize,
    acked: usize,
    discarded: usize,
    lost: usize,
    pending: usize,
}

#[derive(Default, Debug)]
struct Factory(Mutex<Counters>);

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn Controller> {
        self.0.lock().unwrap().builds += 1;
        Box::new(Tracker {
            factory: self,
            next: 0,
            sent: HashMap::new(),
        })
    }
}

#[derive(Clone)]
struct Tracker {
    factory: Arc<Factory>,
    next: u64,
    sent: HashMap<u64, u16>,
}

impl Controller for Tracker {
    fn track_packet(&mut self, _: Instant, _: u64, size: u16) -> u64 {
        self.next += 1;
        self.sent.insert(self.next, size);
        self.next
    }
    fn packet_outcome(&mut self, token: u64, size: u16, outcome: PacketOutcome) {
        assert_eq!(
            self.sent.remove(&token),
            Some(size),
            "stale or duplicate feedback"
        );
        let mut counters = self.factory.0.lock().unwrap();
        match outcome {
            PacketOutcome::Discarded => {
                counters.discarded += 1;
                return;
            }
            PacketOutcome::Acked => counters.acked += 1,
            PacketOutcome::Lost => counters.lost += 1,
        }
        counters.pending += 1;
    }
    fn finish_feedback(&mut self, _: Instant, _: u64, _: bool, _: Duration) {
        self.factory.0.lock().unwrap().pending = 0;
    }
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        120_000
    }
    fn initial_window(&self) -> u64 {
        self.window()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

fn connect(pair: &mut Pair) -> (ConnectionHandle, Arc<Factory>) {
    let factory = Arc::new(Factory::default());
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(factory.clone());
    let mut client = client_config();
    client.transport_config(Arc::new(transport));
    let (ch, _) = pair.connect_with(client);
    (ch, factory)
}

#[test]
fn lost_mtu_probes_are_discarded_and_data_loss_is_settled() {
    let mut pair = Pair::default();
    pair.mtu = 1200;
    let (ch, factory) = connect(&mut pair);
    let stats = pair.client_conn_mut(ch).stats();
    assert!(stats.path.lost_plpmtud_probes > 0);
    {
        let counts = factory.0.lock().unwrap();
        assert!(counts.discarded >= stats.path.lost_plpmtud_probes as usize);
        assert_eq!(counts.lost, 0);
    }
    let stream = pair.client_streams(ch).open(Dir::Uni).unwrap();
    pair.client_send(ch, stream).write(&[1; 4096]).unwrap();
    pair.drive_client();
    assert!(!pair.server.inbound.is_empty());
    pair.server.inbound.clear();
    pair.client_send(ch, stream).write(&[2; 8192]).unwrap();
    pair.drive();
    let counts = factory.0.lock().unwrap();
    assert!(counts.acked > 0 && counts.lost > 0);
    assert_eq!(counts.pending, 0);
}

#[test]
fn path_reset_cannot_replay_old_tokens_into_a_new_controller() {
    let mut pair = Pair::default();
    let (ch, factory) = connect(&mut pair);
    let stream = pair.client_streams(ch).open(Dir::Uni).unwrap();
    pair.client_send(ch, stream).write(&[1; 8192]).unwrap();
    pair.drive_client();
    assert!(!pair.server.inbound.is_empty());
    let now = pair.time;
    pair.client_conn_mut(ch).path_changed(now);
    pair.client_send(ch, stream).write(&[2; 1024]).unwrap();
    pair.drive();
    let counts = factory.0.lock().unwrap();
    assert_eq!(counts.builds, 2);
    assert_eq!(counts.pending, 0);
}
