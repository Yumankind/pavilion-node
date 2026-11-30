//! Stand-ins for glibc's libc.so.6 and libdl.so.2, only for linking pavilion-h264 (screen-guest/build.sh): they name
//! the functions it uses, so the linker records them as coming from those libraries. They never run: in the sandbox the
//! loader finds the real ones. Built twice, once with `--cfg dl` (libdl.so.2: dlopen and friends, which are in libc.so.6
//! itself since glibc 2.34 and in libdl.so.2 before that; asking for both works with either).
#![no_std]
#![allow(clippy::missing_safety_doc, unexpected_cfgs)]
#[cfg(not(dl))]
use core::ffi::{c_char, c_int, c_void};

macro_rules! stubs { ($($f:ident),*) => { $( #[no_mangle] pub extern "C" fn $f() {} )* } }
#[cfg(dl)]
stubs!(dlopen, dlsym, dlerror);
#[cfg(not(dl))]
stubs!(__libc_start_main, read, write, malloc, free, _exit);

// The memory functions the compiler itself calls: with their real signatures, which rustc checks.
#[cfg(not(dl))]
#[no_mangle]
pub unsafe extern "C" fn memcpy(d: *mut c_void, _: *const c_void, _: usize) -> *mut c_void { d }
#[cfg(not(dl))]
#[no_mangle]
pub unsafe extern "C" fn memmove(d: *mut c_void, _: *const c_void, _: usize) -> *mut c_void { d }
#[cfg(not(dl))]
#[no_mangle]
pub unsafe extern "C" fn memset(d: *mut c_void, _: c_int, _: usize) -> *mut c_void { d }
#[cfg(not(dl))]
#[no_mangle]
pub unsafe extern "C" fn memcmp(_: *const c_void, _: *const c_void, _: usize) -> c_int { 0 }
#[cfg(not(dl))]
#[no_mangle]
pub unsafe extern "C" fn bcmp(_: *const c_void, _: *const c_void, _: usize) -> c_int { 0 }
#[cfg(not(dl))]
#[no_mangle]
pub unsafe extern "C" fn strlen(_: *const c_char) -> usize { 0 }
