//! A host-local SYN can reuse a pinned handoff from a different socket.
use super::super::{listener_lifecycle_tests::tuple, udp_direction_tests::flow};
use super::{bytes, load, loaded_with_profile, map_fd, packet, run};
use crate::aya_loader::AyaUserspaceLoadedObject;
use crate::runtime_maps::{lookup_map_elem_bytes, update_map_elem_bytes};
use crate::{BpfMatchSet, BpfPidPname, BpfRoutingResult, BpfTuplesKey, RuntimeMapProfile};
use aya::programs::{SchedClassifier, TcAttachType};
use aya::util::KernelVersion;
use socket2::{Domain, SockRef, Socket, Type};
use std::io::{ErrorKind, Read, Write};
use std::mem::{offset_of, size_of};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const WAN: &str = "tproxy_wan_egress_l2";
const NEXT: u32 = u32::MAX;
const SHOT: u32 = 2;
const REDIRECT: u32 = 7;
const DIRECT: u8 = 0;
const BLOCK: u8 = 1;
const PROXY: u8 = 2;

fn wan_object() -> AyaUserspaceLoadedObject {
    let mut obj = loaded_with_profile(None, Some(RuntimeMapProfile::LowMemory));
    load(&mut obj, WAN);
    obj
}

fn fallback(obj: &AyaUserspaceLoadedObject, outbound: u8, mark: u32, must: bool) {
    let rule = BpfMatchSet {
        kind: crate::MATCH_TYPE_FALLBACK,
        outbound,
        mark,
        must: u8::from(must),
        ..Default::default()
    };
    update_map_elem_bytes(map_fd(obj, "routing_map"), bytes(&0u32), bytes(&rule)).unwrap();
}

fn route(obj: &AyaUserspaceLoadedObject, key: &BpfTuplesKey) -> Option<BpfRoutingResult> {
    let mut value = [0; size_of::<BpfRoutingResult>()];
    match lookup_map_elem_bytes(map_fd(obj, "routing_tuples_map"), bytes(key), &mut value) {
        // SAFETY: the ABI contains only integer fields with explicit padding.
        Ok(()) => Some(unsafe {
            std::mem::transmute::<[u8; size_of::<BpfRoutingResult>()], BpfRoutingResult>(value)
        }),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => panic!("read routing result: {err}"),
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn direct_syn_retires_old_handoff_without_socket_identity() {
    let obj = wan_object();
    for ipv6 in [false, true] {
        let (syn, _) = packet(ipv6, 6);
        let mut ack = syn.clone();
        ack[if ipv6 { 54 } else { 34 } + 13] = 0x10;
        let (_, _, mut key) = flow(ipv6);
        key.l4proto = 6;
        for (old, action) in [(BLOCK, SHOT), (PROXY, REDIRECT)] {
            fallback(&obj, old, 42, false);
            assert_eq!(run(&obj, WAN, &syn), action);
            let result = route(&obj, &key).unwrap();
            assert_eq!((result.outbound, result.mark), (old, 42));
            fallback(&obj, DIRECT, 0, false);
            // The existing flow keeps its decision until a fresh SYN arrives.
            assert_eq!(run(&obj, WAN, &ack), action);
            assert_eq!(run(&obj, WAN, &syn), NEXT);
            assert_eq!(run(&obj, WAN, &ack), NEXT);
            assert_eq!(route(&obj, &key), None);
            // A retransmission with no old key must still pass.
            assert_eq!(run(&obj, WAN, &syn), NEXT);
            assert_eq!(route(&obj, &key), None);
        }
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn marked_and_must_direct_syn_replace_old_handoff() {
    let obj = wan_object();
    let (syn, _) = packet(false, 6);
    let mut ack = syn.clone();
    ack[34 + 13] = 0x10;
    for (mark, must, action) in [(42, false, REDIRECT), (0, true, NEXT)] {
        fallback(&obj, BLOCK, 0, false);
        assert_eq!(run(&obj, WAN, &syn), SHOT);
        fallback(&obj, DIRECT, mark, must);
        assert_eq!(run(&obj, WAN, &syn), action);
        assert_eq!(run(&obj, WAN, &ack), action);
        let result = route(&obj, &tuple(6)).unwrap();
        assert_eq!(
            (result.outbound, result.mark, result.must),
            (DIRECT, mark, u8::from(must))
        );
    }
}

#[test]
#[ignore = "requires kernel BPF, private netns, ip and DAE_TEST_NATIVE_BPF_OBJECT"]
fn direct_cookie_and_data_survive_reused_blocked_tuple() {
    // Keep the classifier and loopback traffic inside a disposable thread's netns.
    std::thread::spawn(|| {
        // SAFETY: CLONE_NEWNET affects only the calling thread.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        let mut obj = wan_object();
        let program: &mut SchedClassifier = obj.ebpf.program_mut(WAN).unwrap().try_into().unwrap();
        // Aya uses the netlink TC backend on kernels without TCX.
        if KernelVersion::current().unwrap() < KernelVersion::new(6, 6, 0) {
            super::super::add_clsact_or_accept_existing("lo").unwrap();
        }
        program.attach(c"lo", TcAttachType::Egress).unwrap();
        fallback(&obj, DIRECT, 0, false);

        let timeout = Duration::from_secs(2);
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener = TcpListener::bind(local).unwrap();
        SockRef::from(&listener)
            .set_read_timeout(Some(timeout))
            .unwrap();
        let peer = listener.local_addr().unwrap();
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        socket.bind(&local.into()).unwrap();
        let mut key = tuple(6);
        key.dip = key.sip;
        let source = socket.local_addr().unwrap().as_socket().unwrap();
        key.sport = source.port().to_be();
        key.dport = peer.port().to_be();
        let old = BpfRoutingResult {
            outbound: BLOCK,
            mark: 42,
            ..Default::default()
        };
        update_map_elem_bytes(map_fd(&obj, "routing_tuples_map"), bytes(&key), bytes(&old))
            .unwrap();

        assert_eq!(route(&obj, &key), Some(old));

        // Simulate the connect hook's identity only. The actual SYN must set the hint.
        let cookie = socket.cookie().unwrap();
        assert_ne!(cookie, 0);
        let identity = BpfPidPname {
            connect_epoch: 1,
            ..Default::default()
        };
        let ids = map_fd(&obj, "cookie_pid_map");
        update_map_elem_bytes(
            map_fd(&obj, ".bss.tcp_epoch"),
            bytes(&0u32),
            bytes(&identity.connect_epoch),
        )
        .unwrap();
        update_map_elem_bytes(ids, bytes(&cookie), bytes(&identity)).unwrap();
        socket.connect_timeout(&peer.into(), timeout).unwrap();
        let mut client: TcpStream = socket.into();
        let mut saved = [0; size_of::<BpfPidPname>()];
        lookup_map_elem_bytes(ids, bytes(&cookie), &mut saved).unwrap();
        let start = offset_of!(BpfPidPname, direct_cookie);
        assert_eq!(saved[start..start + 8], cookie.to_ne_bytes());

        // A stale BLOCK drops the final ACK and data even when connect succeeds.
        client.write_all(b"ok").unwrap();
        let (mut server, _) = listener
            .accept()
            .expect("server must receive the final ACK");
        server.set_read_timeout(Some(timeout)).unwrap();
        let mut data = [0; 2];
        server.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ok");
        assert_eq!(route(&obj, &key), None);
    })
    .join()
    .unwrap();
}
