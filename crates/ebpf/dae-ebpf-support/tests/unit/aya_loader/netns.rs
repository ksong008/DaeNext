use super::*;
use aya::programs::TcError;

#[test]
fn clsact_accepts_existing_but_preserves_other_failures() {
    assert!(accept_existing_clsact("test0", Ok(())).is_ok());
    assert!(accept_existing_clsact("test0", Err(TcError::AlreadyAttached)).is_ok());
    for errno in [libc::EEXIST, libc::EPERM, libc::ENODEV] {
        let result = accept_existing_clsact(
            "test0",
            Err(TcError::IoError(io::Error::from_raw_os_error(errno))),
        );
        assert_eq!(result.is_ok(), errno == libc::EEXIST);
        if let Err(error) = result {
            assert!(error.contains("test0"));
        }
    }
}
