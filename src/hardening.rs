//! Memory hardening for the process that holds the credentials.
//!
//! - [`harden_process`] makes the process non-dumpable and disables core dumps. Non-dumpable means
//!   other processes running as the same user (e.g. a `kubectl debug` container with the same uid)
//!   can't `ptrace` doorman or read `/proc/<pid>/mem` or `/proc/<pid>/environ`, and the kernel
//!   never writes a core file containing secrets.
//! - [`ZeroizingAlloc`] wipes every heap block before it is freed, so copies of a credential made
//!   by libraries doorman doesn't control (header buffers, URLs, hyper's write buffers) don't
//!   linger in freed memory.
//!
//! Neither protects against root on the host, which can read any process's memory.

use std::alloc::{GlobalAlloc, Layout, System};

use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
use zeroize::Zeroize;

/// Disables core dumps and marks the process non-dumpable. Call first thing in `main`.
pub fn harden_process() -> std::io::Result<()> {
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    Ok(())
}

/// The system allocator, except that memory is zeroed before it is freed.
///
/// `realloc` is deliberately left as `GlobalAlloc`'s default (allocate, copy, free the old block
/// through [`dealloc`](GlobalAlloc::dealloc)): the system `realloc` may move a block and free the
/// old one without wiping it.
pub struct ZeroizingAlloc;

unsafe impl GlobalAlloc for ZeroizingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            wipe(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }
}

/// Zeroes `len` bytes at `ptr` with volatile writes the compiler can't optimise away.
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes.
pub unsafe fn wipe(ptr: *mut u8, len: usize) {
    if len > 0 {
        unsafe { std::slice::from_raw_parts_mut(ptr, len) }.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes_the_buffer() {
        let mut buf = *b"super-secret-credential";
        unsafe { wipe(buf.as_mut_ptr(), buf.len()) };
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn allocator_round_trips_data_through_realloc() {
        let a = ZeroizingAlloc;
        unsafe {
            let layout = Layout::from_size_align(16, 8).unwrap();
            let p = a.alloc(layout);
            std::ptr::copy_nonoverlapping(b"0123456789abcdef".as_ptr(), p, 16);
            let p2 = a.realloc(p, layout, 4096);
            assert_eq!(std::slice::from_raw_parts(p2, 16), b"0123456789abcdef");
            a.dealloc(p2, Layout::from_size_align(4096, 8).unwrap());
        }
    }
}
