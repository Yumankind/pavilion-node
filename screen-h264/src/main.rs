//! `pavilion-h264`: the H.264 side of a live stream of a sandbox's screen (docs/STREAMS.md step 7, D4). It runs inside
//! the sandbox beside `pavilion-screen`, which starts it, and does one thing: it loads Cisco's prebuilt openh264 (the
//! library the machine's owner had the node download from Cisco, see node/src/openh264.rs) and turns frames into H.264.
//!
//!   pavilion-h264 /tmp/.pavilion-screen/libopenh264.so
//!
//! Why a program of its own: `pavilion-screen` is static (musl), and a static program can't load a library. Cisco's
//! library needs the sandbox's own C library (glibc 2.27 or later, libstdc++), so this program is dynamically linked
//! against them and the sandbox's own loader (`ld-linux`) starts it. It has no standard library and no dependencies,
//! so Rust's own linker builds it on any computer (screen-guest/build.sh): it is linked against small stand-ins for
//! libc.so.6 and libdl.so.2 that only name the functions it uses (stub/stubs.rs); the real ones are found when it runs.
//! A sandbox without glibc (Alpine) can't start it, and the stream stays on tiles.
//!
//! Its words, on stdin and stdout (pavilion-screen's h264.rs is the other side):
//!   - first it says `[len u32 = 4]['R'][major][minor][revision]`, or exits 1 with why on stderr;
//!   - then, for each `[W u16][H u16][flags u8: bit 0 = key frame now][ts_ms u32]` and W×H×3/2 bytes of I420 in,
//!     one `[len u32][frame type u8]` and the frame's H.264 out, in Annex B form (start codes): openh264's
//!     EVideoFrameType, 1 IDR, 3 P, 4 skipped (nothing after it).
//!
//! It is as untrusted as everything else in the sandbox: pavilion-screen checks what it says, and the node checks every
//! frame again (node/src/stream.rs `video_msg`) before sealing it.
#![no_std]
#![no_main]

use core::ffi::{c_char, c_int, c_void, CStr};

// The program's entry: what glibc's crt1.o does. The loader has run the libraries' own setup; __libc_start_main
// finishes the C library's and calls `start` with argc and argv.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "xor ebp, ebp",
    "mov r9, rdx",            // what the loader asks to run at exit
    "pop rsi",                // argc
    "mov rdx, rsp",           // argv
    "and rsp, -16",
    "push rax",
    "push rsp",               // the end of the stack
    "xor r8d, r8d",
    "xor ecx, ecx",
    "lea rdi, [rip + {start}]",
    "call qword ptr [rip + __libc_start_main@GOTPCREL]",
    "hlt",
    start = sym start,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    ".type _start,%function",
    "_start:",
    "mov x29, #0",
    "mov x30, #0",
    "mov x5, x0",             // what the loader asks to run at exit
    "ldr x1, [sp]",           // argc
    "add x2, sp, #8",         // argv
    "mov x6, sp",             // the end of the stack
    "mov x3, #0",
    "mov x4, #0",
    "adrp x0, {start}",
    "add x0, x0, :lo12:{start}",
    "bl __libc_start_main",
    "brk #0",
    start = sym start,
);

extern "C" {
    fn dlopen(path: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(lib: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn _exit(code: c_int) -> !;
}
const RTLD_NOW: c_int = 2;

/* ---------- openh264's C interface (codec/api/wels/codec_api.h, codec_app_def.h, codec_def.h of v2.x) ---------- */

#[repr(C)]
struct ParamBase { usage: c_int, w: c_int, h: c_int, bitrate: c_int, rc_mode: c_int, max_fps: f32 }
#[repr(C)]
struct SourcePicture { format: c_int, stride: [c_int; 4], data: [*mut u8; 4], w: c_int, h: c_int, ts: i64, psnr: [bool; 3] }
#[repr(C)]
struct LayerInfo { temporal: u8, spatial: u8, quality: u8, frame_type: c_int, layer_type: u8, sub_seq: c_int, nal_count: c_int, nal_len: *const c_int, buf: *const u8, psnr: [f32; 3] }
#[repr(C)]
struct FrameInfo { layers: c_int, layer: [LayerInfo; 128], frame_type: c_int, size: c_int, ts: i64 }
#[repr(C)]
struct Version { major: u32, minor: u32, revision: u32, reserved: u32 }
/// `ISVCEncoder*`: the C++ object, whose first word points at its table of virtual functions (in this order).
type Enc = *const *const Vtbl;
#[repr(C)]
struct Vtbl {
    initialize: extern "C" fn(Enc, *const ParamBase) -> c_int,
    _initialize_ext: usize,
    _get_default_params: usize,
    uninitialize: extern "C" fn(Enc) -> c_int,
    encode_frame: extern "C" fn(Enc, *const SourcePicture, *mut FrameInfo) -> c_int,
    _encode_parameter_sets: usize,
    force_intra_frame: extern "C" fn(Enc, bool, c_int) -> c_int, // C++: (bool bIDR, int iLayerId = -1)
    set_option: extern "C" fn(Enc, c_int, *mut c_void) -> c_int,
    _get_option: usize,
}
const SCREEN_CONTENT_REAL_TIME: c_int = 1;
const RC_BITRATE_MODE: c_int = 1;
const VIDEO_FORMAT_I420: c_int = 23;
const OPT_DATAFORMAT: c_int = 0;
const OPT_RC_FRAME_SKIP: c_int = 9;
const OPT_SPS_PPS_ID_STRATEGY: c_int = 22;
const OPT_TRACE_LEVEL: c_int = 25;

/* ---------- small helpers: no standard library here ---------- */

fn fail(why: &[u8]) -> ! {
    unsafe {
        let _ = write(2, b"pavilion-h264: ".as_ptr().cast(), 15);
        let _ = write(2, why.as_ptr().cast(), why.len());
        let _ = write(2, b"\n".as_ptr().cast(), 1);
        _exit(1)
    }
}
fn fail_dl(what: &[u8]) -> ! {
    unsafe {
        let e = dlerror();
        let _ = write(2, b"pavilion-h264: ".as_ptr().cast(), 15);
        let _ = write(2, what.as_ptr().cast(), what.len());
        if !e.is_null() { let s = CStr::from_ptr(e).to_bytes(); let _ = write(2, b": ".as_ptr().cast(), 2); let _ = write(2, s.as_ptr().cast(), s.len().min(300)); }
        let _ = write(2, b"\n".as_ptr().cast(), 1);
        _exit(1)
    }
}
/// Reads exactly `n` bytes; false at the end of input or on an error.
fn read_all(buf: *mut u8, n: usize) -> bool {
    let mut got = 0;
    while got < n {
        let r = unsafe { read(0, buf.add(got).cast(), n - got) };
        if r <= 0 { return false; }
        got += r as usize;
    }
    true
}
fn write_all(buf: *const u8, n: usize) {
    let mut put = 0;
    while put < n {
        let r = unsafe { write(1, buf.add(put).cast(), n - put) };
        if r <= 0 { unsafe { _exit(0) } } // pavilion-screen went away
        put += r as usize;
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { fail(b"stopped (a bug)") }

/// The bit rate for a W×H screen: about 3 bits a pixel a second, 1 to 8 Mbps.
fn bitrate(w: usize, h: usize) -> c_int { (w * h * 3).clamp(1_000_000, 8_000_000) as c_int }

unsafe fn init(enc: Enc, w: usize, h: usize) {
    let v = &**enc;
    let mut quiet: u32 = 0;
    (v.set_option)(enc, OPT_TRACE_LEVEL, (&mut quiet as *mut u32).cast());
    let p = ParamBase { usage: SCREEN_CONTENT_REAL_TIME, w: w as c_int, h: h as c_int, bitrate: bitrate(w, h), rc_mode: RC_BITRATE_MODE, max_fps: 30.0 };
    if (v.initialize)(enc, &p) != 0 { fail(b"the encoder didn't start") }
    let mut fmt: c_int = VIDEO_FORMAT_I420;
    (v.set_option)(enc, OPT_DATAFORMAT, (&mut fmt as *mut c_int).cast());
    // Never skip a frame: a screen sends one only when it changed, so a skipped one would leave a stale picture.
    let mut skip = false;
    (v.set_option)(enc, OPT_RC_FRAME_SKIP, (&mut skip as *mut bool).cast());
    // The same SPS/PPS ids at every key frame, so the browser's decoder isn't set up again each time.
    let mut ids: c_int = 0;
    (v.set_option)(enc, OPT_SPS_PPS_ID_STRATEGY, (&mut ids as *mut c_int).cast());
}

extern "C" fn start(argc: c_int, argv: *const *const c_char, _env: *const *const c_char) -> c_int {
    unsafe {
        if argc != 2 { fail(b"usage: pavilion-h264 /path/to/libopenh264.so") }
        let lib = dlopen(*argv.add(1), RTLD_NOW);
        if lib.is_null() { fail_dl(b"loading openh264") }
        let create = dlsym(lib, c"WelsCreateSVCEncoder".as_ptr());
        let version = dlsym(lib, c"WelsGetCodecVersionEx".as_ptr());
        if create.is_null() || version.is_null() { fail_dl(b"that library isn't openh264") }
        let create: extern "C" fn(*mut Enc) -> c_int = core::mem::transmute(create);
        let version: extern "C" fn(*mut Version) = core::mem::transmute(version);
        let mut ver = Version { major: 0, minor: 0, revision: 0, reserved: 0 };
        version(&mut ver);
        // The structures above are those of openh264 2.x.
        if ver.major != 2 { fail(b"an openh264 that isn't version 2") }
        let mut enc: Enc = core::ptr::null();
        if create(&mut enc) != 0 || enc.is_null() { fail(b"the encoder couldn't be made") }
        let v = &**enc;
        write_all([0, 0, 0, 4, b'R', ver.major as u8, ver.minor as u8, ver.revision as u8].as_ptr(), 8);

        let (mut cw, mut ch, mut buf, mut started) = (0usize, 0usize, core::ptr::null_mut::<u8>(), false);
        let mut head = [0u8; 9];
        while read_all(head.as_mut_ptr(), 9) {
            let (w, h) = (u16::from_be_bytes([head[0], head[1]]) as usize, u16::from_be_bytes([head[2], head[3]]) as usize);
            if !(16..=4096).contains(&w) || !(16..=4096).contains(&h) || w % 2 == 1 || h % 2 == 1 { fail(b"a frame of a size this encoder doesn't take") }
            let n = w * h * 3 / 2;
            if (w, h) != (cw, ch) {
                if started { (v.uninitialize)(enc); }
                free(buf.cast());
                buf = malloc(n).cast();
                if buf.is_null() { fail(b"out of memory") }
                init(enc, w, h);
                (cw, ch, started) = (w, h, true);
            }
            if !read_all(buf, n) { fail(b"a frame cut short") }
            if head[4] & 1 == 1 { (v.force_intra_frame)(enc, true, -1); }
            let ts = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) as i64;
            let (y, c) = (w * h, w * h / 4);
            let pic = SourcePicture { format: VIDEO_FORMAT_I420, stride: [w as c_int, (w / 2) as c_int, (w / 2) as c_int, 0], data: [buf, buf.add(y), buf.add(y + c), core::ptr::null_mut()], w: w as c_int, h: h as c_int, ts, psnr: [false; 3] };
            let mut info: FrameInfo = core::mem::zeroed();
            if (v.encode_frame)(enc, &pic, &mut info) != 0 { fail(b"a frame couldn't be encoded") }
            if !(0..=128).contains(&info.layers) { fail(b"the encoder said something odd") }
            // Each layer's bytes are its NAL units, one after the other, each with its start code.
            let mut sizes = [0usize; 128];
            let mut total = 0usize;
            for (l, size) in sizes.iter_mut().enumerate().take(info.layers as usize) {
                let li = &info.layer[l];
                if !(0..=4096).contains(&li.nal_count) || (li.nal_count > 0 && (li.nal_len.is_null() || li.buf.is_null())) { fail(b"the encoder said something odd") }
                for k in 0..li.nal_count as usize {
                    let n = *li.nal_len.add(k);
                    if n < 0 { fail(b"the encoder said something odd") }
                    *size += n as usize;
                }
                total += *size;
            }
            if total > 32 << 20 { fail(b"a frame too big") }
            let len = ((total + 1) as u32).to_be_bytes();
            write_all([len[0], len[1], len[2], len[3], info.frame_type as u8].as_ptr(), 5);
            for (l, size) in sizes.iter().enumerate().take(info.layers as usize) { write_all(info.layer[l].buf, *size); }
        }
        if started { (v.uninitialize)(enc); }
        0
    }
}
