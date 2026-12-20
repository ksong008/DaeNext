use super::*;
use boring::ssl::SslRef;
use dae_outbound_stream::shared_transport::reality::reality_client_version;
use foreign_types::ForeignTypeRef;

unsafe extern "C" {
    fn DAE_SSL_set1_reality_config(
        ssl: *mut boring_sys::SSL,
        server_public_key: *const u8,
        server_public_key_len: usize,
        short_id: *const u8,
        short_id_len: usize,
        client_version: *const u8,
    ) -> libc::c_int;

    fn DAE_SSL_get0_reality_auth_key(
        ssl: *const boring_sys::SSL,
        out_key: *mut *const u8,
        out_key_len: *mut usize,
    ) -> libc::c_int;

    fn DAE_SSL_get0_reality_transcript(
        ssl: *const boring_sys::SSL,
        out_client_hello: *mut *const u8,
        out_client_hello_len: *mut usize,
        out_server_hello: *mut *const u8,
        out_server_hello_len: *mut usize,
    ) -> libc::c_int;

}

pub(super) struct RealityBoringTranscript {
    pub(super) client_hello: Vec<u8>,
    pub(super) server_hello: Vec<u8>,
}

pub(super) fn configure_reality_boring_ssl(
    ssl: &mut SslRef,
    verification: &ResidentPeerVerificationPolicy,
) -> Result<(), String> {
    let (public_key, short_id) = verification.reality_material().ok_or_else(|| {
        "VLESS Reality BoringSSL underlay missing typed Reality verification policy".to_owned()
    })?;
    let short_id_ptr = if short_id.is_empty() {
        std::ptr::null()
    } else {
        short_id.as_ptr()
    };
    let client_version = reality_client_version();
    let ok = unsafe {
        DAE_SSL_set1_reality_config(
            ssl.as_ptr(),
            public_key.as_ptr(),
            public_key.len(),
            short_id_ptr,
            short_id.len(),
            client_version.as_ptr(),
        )
    };
    if ok == 1 {
        Ok(())
    } else {
        Err("configure VLESS Reality BoringSSL underlay".to_owned())
    }
}

pub(super) fn reality_boring_auth_key(ssl: &SslRef) -> Option<[u8; 32]> {
    let mut key_ptr = std::ptr::null();
    let mut key_len = 0_usize;
    let ok = unsafe { DAE_SSL_get0_reality_auth_key(ssl.as_ptr(), &mut key_ptr, &mut key_len) };
    if ok != 1 || key_ptr.is_null() || key_len != 32 {
        return None;
    }
    let mut key = [0_u8; 32];
    let source = unsafe { std::slice::from_raw_parts(key_ptr, key_len) };
    key.copy_from_slice(source);
    Some(key)
}

pub(super) fn reality_boring_transcript(ssl: &SslRef) -> Option<RealityBoringTranscript> {
    let mut client_hello_ptr = std::ptr::null();
    let mut client_hello_len = 0_usize;
    let mut server_hello_ptr = std::ptr::null();
    let mut server_hello_len = 0_usize;
    let ok = unsafe {
        DAE_SSL_get0_reality_transcript(
            ssl.as_ptr(),
            &mut client_hello_ptr,
            &mut client_hello_len,
            &mut server_hello_ptr,
            &mut server_hello_len,
        )
    };
    if ok != 1
        || client_hello_ptr.is_null()
        || client_hello_len < 4
        || server_hello_ptr.is_null()
        || server_hello_len < 4
    {
        return None;
    }
    let client_hello =
        unsafe { std::slice::from_raw_parts(client_hello_ptr, client_hello_len).to_vec() };
    let server_hello =
        unsafe { std::slice::from_raw_parts(server_hello_ptr, server_hello_len).to_vec() };
    Some(RealityBoringTranscript {
        client_hello,
        server_hello,
    })
}

#[cfg(test)]
#[path = "../../tests/unit/tls_client/reality_boring_ffi/tests.rs"]
mod tests;
