use super::*;

#[test]
fn standard_udp_stream_response_uses_its_bound_target() {
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut session = VlessStandardUdpOverStreamSession::plain();
    session
        .fixed_target
        .bind(target, "VLESS standard UDP-over-stream")
        .unwrap();
    let response = session.response_result(b"response".to_vec());
    assert_eq!(
        response.validate_fixed_target(response.fixed_target_expectation(target)),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn standard_udp_frames_reuse_storage_without_sharing_pending_writes() {
    use super::super::vless::{recycle_send_frame, take_send_frame};
    let a = take_send_frame(&[0x11; 256]).unwrap();
    let b = take_send_frame(b"other").unwrap();
    assert_eq!(a, vless_udp_length_frame(&[0x11; 256]).unwrap());
    let ptr = a.as_ptr();
    recycle_send_frame(a);
    let c = take_send_frame(b"tail").unwrap();
    assert_eq!(ptr, c.as_ptr());
    assert_eq!(c, b"\0\x04tail");
    assert_eq!(b, b"\0\x05other");
    recycle_send_frame(c);
}

#[test]
fn standard_udp_large_or_invalid_frames_do_not_displace_the_small_buffer() {
    use super::super::vless::{recycle_send_frame, take_send_frame};
    let a = take_send_frame(b"first").unwrap();
    let ptr = a.as_ptr();
    recycle_send_frame(a);
    let large = take_send_frame(&vec![1; u16::MAX as usize]).unwrap();
    assert_eq!(large.len(), u16::MAX as usize + 2);
    assert_eq!(&large[..2], &[255, 255]);
    recycle_send_frame(large);
    assert!(take_send_frame(&vec![0; 65536]).is_err());
    let empty = take_send_frame(&[]).unwrap();
    assert_eq!(empty.as_ptr(), ptr);
    assert_eq!(empty, [0, 0]);
}

#[tokio::test]
async fn standard_udp_stream_borrows_only_initialized_bytes_and_keeps_tails() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut session = VlessStandardUdpOverStreamSession::plain();
    session.fixed_target.bind(target, "test").unwrap();
    session.underlay = Some(VlessStandardUdpUnderlay::PlainTcp {
        stream: client.into(),
    });
    assert!(session.poll_response().await.unwrap().is_none());

    // Split the response header, then interleave a complete frame, an empty
    // packet and the start of a frame larger than a single transport read.
    server.write_all(&[0, 1]).await.unwrap();
    assert!(session.wait_response().await.unwrap().is_none());
    server
        .write_all(&[42, 0, 2, 1, 2, 0, 0, 255, 255])
        .await
        .unwrap();
    let large = vec![0xa5; u16::MAX as usize];
    server.write_all(&large).await.unwrap();
    server.write_all(&[0, 1, 7]).await.unwrap();
    for expected in [&[1, 2][..], &[], &large, &[7]] {
        let mut reply = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if let Some(reply) = session.wait_response().await.unwrap() {
                    break reply;
                }
            }
        })
        .await
        .unwrap();
        let UdpFixedTargetPayload::Accepted {
            payload,
            validation: UdpFixedTargetValidation::Validated,
        } = reply.take_fixed_target_payload(reply.fixed_target_expectation(target))
        else {
            panic!("unexpected response identity");
        };
        assert_eq!(payload, expected);
    }
    assert!(session.response_plaintext.is_empty());
    assert!(session.poll_response().await.unwrap().is_none());
}

// Count allocations only on the thread polling the future. Keep the allocator
// in this test binary so production and the other crates are unaffected.
mod wait_budget {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::task::{Context, Waker};

    thread_local! {
        static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
    }

    struct Counting;
    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    // SAFETY: the counter never allocates. Allocation and deallocation use
    // the same System allocator with the caller's pointer and layout.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            ALLOCATIONS.with(|n| n.set(n.get().map(|i| i.saturating_add(1))));
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    fn measure<F: Future>(make: impl FnOnce() -> F, ready: bool) -> (usize, usize) {
        ALLOCATIONS.set(Some(0));
        let future = make();
        let bytes = std::mem::size_of_val(&future);
        let polled = std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()));
        let allocations = ALLOCATIONS.replace(None).unwrap();
        assert_eq!(polled.is_ready(), ready);
        (bytes, allocations)
    }

    #[test]
    fn vless_and_dispatch_wait_budget() {
        let mut session = VlessStandardUdpOverStreamSession::plain();
        let (direct, a) = measure(|| session.wait_response(), false);
        let mut executor = UdpSessionExecutor::VlessStandard(Box::new(session));
        let (dispatch, b) = measure(|| executor.wait_response(), false);
        let UdpSessionExecutor::VlessStandard(session) = &mut executor else {
            unreachable!()
        };
        session.response_header_seen = true;
        session.response_plaintext.extend_from_slice(&[1, 0]);
        session.response_plaintext.extend_from_slice(&[7; 256]);
        let (_, c) = measure(|| executor.wait_response(), true);
        eprintln!("UDP_WAIT direct={direct} dispatch={dispatch} allocations={a},{b},{c}");
        assert_eq!((a, b, c), (0, 0, 1));
        if !cfg!(debug_assertions) {
            assert!(
                direct <= 512 && dispatch <= 5 * 1024,
                "wait sizes {direct}/{dispatch}"
            );
        }
    }
}
