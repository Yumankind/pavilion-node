//! The machine's identity key in the macOS Keychain (security audit 3 Dec 2026, M4): a generic password item in the
//! user's login keychain, service `com.cloudpavilion.node`, account the node's folder, holding the 32 bytes of the
//! Ed25519 key. Built here on the Security framework's C functions (SecItemAdd / SecItemCopyMatching / SecItemDelete),
//! no outside crate.
//!
//! What it gives: the key is no longer a plain file that a backup, a sync tool or anything reading this user's files
//! copies along, and the Keychain hands it only to the program that stored it (its access list names pavilion-node's
//! code signature: Developer ID, `com.cloudpavilion.node`, so a signed update keeps it). Another program asking makes
//! macOS ask the person. What it doesn't: code running as this user can still run pavilion-node itself, which uses the
//! key on this computer (it never prints it); and it is not the Secure Enclave (an Ed25519 key can't live there).
//!
//! Only in release builds on macOS: a development build is signed anew at every build, so the Keychain would ask about
//! it each time (`PAVILION_KEYCHAIN=1` turns it on there to test it). Linux and Windows keep the 0600 file for now.
#![cfg(target_os = "macos")]
use std::ffi::c_void;

type CFTypeRef = *const c_void;
type OSStatus = i32;
#[repr(C)]
struct CFDictionaryCallBacks([usize; 6]);

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CFDictionaryCallBacks;
    static kCFTypeDictionaryValueCallBacks: CFDictionaryCallBacks;
    static kCFBooleanTrue: CFTypeRef;
    fn CFStringCreateWithBytes(alloc: CFTypeRef, bytes: *const u8, len: isize, encoding: u32, external: u8) -> CFTypeRef;
    fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, len: isize) -> CFTypeRef;
    fn CFDataGetLength(d: CFTypeRef) -> isize;
    fn CFDataGetBytePtr(d: CFTypeRef) -> *const u8;
    fn CFDictionaryCreate(alloc: CFTypeRef, keys: *const CFTypeRef, values: *const CFTypeRef, n: isize, kcb: *const CFDictionaryCallBacks, vcb: *const CFDictionaryCallBacks) -> CFTypeRef;
    fn CFRelease(x: CFTypeRef);
    fn CFGetTypeID(x: CFTypeRef) -> usize;
    fn CFDataGetTypeID() -> usize;
}
#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecClass: CFTypeRef;
    static kSecClassGenericPassword: CFTypeRef;
    static kSecAttrService: CFTypeRef;
    static kSecAttrAccount: CFTypeRef;
    static kSecAttrLabel: CFTypeRef;
    static kSecValueData: CFTypeRef;
    static kSecReturnData: CFTypeRef;
    static kSecMatchLimit: CFTypeRef;
    static kSecMatchLimitOne: CFTypeRef;
    fn SecItemAdd(attrs: CFTypeRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemCopyMatching(query: CFTypeRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemDelete(query: CFTypeRef) -> OSStatus;
    // Deprecated, still the one switch for the file-based login keychain: false makes a call that would ask the person
    // fail with errSecInteractionNotAllowed instead of waiting on a dialog nobody may see (a service at login).
    fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> OSStatus;
}

pub const SERVICE: &str = "com.cloudpavilion.node";
const ERR_NOT_FOUND: OSStatus = -25300;
const ERR_DUPLICATE: OSStatus = -25299;
const ERR_INTERACTION_NOT_ALLOWED: OSStatus = -25308;
const ERR_AUTH_FAILED: OSStatus = -25293;
const UTF8: u32 = 0x0800_0100;

/// A CoreFoundation object released when dropped.
struct Cf(CFTypeRef);
impl Drop for Cf { fn drop(&mut self) { if !self.0.is_null() { unsafe { CFRelease(self.0) } } } }
fn string(s: &str) -> Cf { Cf(unsafe { CFStringCreateWithBytes(std::ptr::null(), s.as_ptr(), s.len() as isize, UTF8, 0) }) }
fn data(b: &[u8]) -> Cf { Cf(unsafe { CFDataCreate(std::ptr::null(), b.as_ptr(), b.len() as isize) }) }
fn dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Cf {
    let (k, v): (Vec<CFTypeRef>, Vec<CFTypeRef>) = pairs.iter().copied().unzip();
    Cf(unsafe { CFDictionaryCreate(std::ptr::null(), k.as_ptr(), v.as_ptr(), k.len() as isize, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) })
}

/// Whether to let the Keychain ask the person (only with someone at a terminal: never from the service at login).
fn interactive(on: bool) { unsafe { SecKeychainSetUserInteractionAllowed(on as u8); } }
fn words(code: OSStatus, what: &str) -> String {
    match code {
        ERR_INTERACTION_NOT_ALLOWED => format!("the login keychain is locked or wants to ask first, so {what} (log in at this Mac, or run `security unlock-keychain` in a terminal here)"),
        ERR_AUTH_FAILED => format!("the Keychain refused, so {what}"),
        c => format!("the Keychain said {c}, so {what}"),
    }
}

/// The item for `account`: Ok(None) when there is none.
pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    let (s, a) = (string(service), string(account));
    let q = unsafe { dict(&[(kSecClass, kSecClassGenericPassword), (kSecAttrService, s.0), (kSecAttrAccount, a.0), (kSecReturnData, kCFBooleanTrue), (kSecMatchLimit, kSecMatchLimitOne)]) };
    let mut out: CFTypeRef = std::ptr::null();
    interactive(unsafe { libc::isatty(0) } == 1);
    let code = unsafe { SecItemCopyMatching(q.0, &mut out) };
    let out = Cf(out);
    match code {
        0 => {
            if out.0.is_null() || unsafe { CFGetTypeID(out.0) != CFDataGetTypeID() } { return Err("the Keychain gave back something that isn't data".into()); }
            let n = unsafe { CFDataGetLength(out.0) } as usize;
            let p = unsafe { CFDataGetBytePtr(out.0) };
            Ok(Some(if n == 0 || p.is_null() { vec![] } else { unsafe { std::slice::from_raw_parts(p, n) }.to_vec() }))
        }
        ERR_NOT_FOUND => Ok(None),
        c => Err(words(c, "pavilion-node can't read this machine's key")),
    }
}
/// Adds the item; one already there is an error (it is never overwritten here: a key is replaced only by `delete` first).
pub fn add(service: &str, account: &str, label: &str, secret: &[u8]) -> Result<(), String> {
    let (s, a, l, d) = (string(service), string(account), string(label), data(secret));
    let q = unsafe { dict(&[(kSecClass, kSecClassGenericPassword), (kSecAttrService, s.0), (kSecAttrAccount, a.0), (kSecAttrLabel, l.0), (kSecValueData, d.0)]) };
    interactive(unsafe { libc::isatty(0) } == 1);
    match unsafe { SecItemAdd(q.0, std::ptr::null_mut()) } {
        0 => Ok(()),
        ERR_DUPLICATE => Err("the Keychain already holds a key for this node".into()),
        c => Err(words(c, "pavilion-node couldn't keep this machine's key there")),
    }
}
/// Removes the item. Ok(false) when there was none.
pub fn delete(service: &str, account: &str) -> Result<bool, String> {
    let (s, a) = (string(service), string(account));
    let q = unsafe { dict(&[(kSecClass, kSecClassGenericPassword), (kSecAttrService, s.0), (kSecAttrAccount, a.0)]) };
    interactive(unsafe { libc::isatty(0) } == 1);
    match unsafe { SecItemDelete(q.0) } {
        0 => Ok(true),
        ERR_NOT_FOUND => Ok(false),
        c => Err(words(c, "pavilion-node couldn't remove this machine's old key")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Touches the real login keychain (its own service name, removed after), so it runs only when asked:
    /// `cargo test keychain -- --ignored`. Checked by hand on 3 Dec 2026.
    #[test]
    #[ignore]
    fn a_key_goes_in_comes_back_and_goes_away() {
        let (svc, acct) = ("com.cloudpavilion.node.test", format!("test-{}", std::process::id()));
        let _ = delete(svc, &acct);
        assert_eq!(get(svc, &acct).unwrap(), None);
        add(svc, &acct, "pavilion-node test", &[7u8; 32]).unwrap();
        assert!(add(svc, &acct, "pavilion-node test", &[8u8; 32]).unwrap_err().contains("already holds"));
        assert_eq!(get(svc, &acct).unwrap(), Some(vec![7u8; 32]));
        assert!(delete(svc, &acct).unwrap());
        assert_eq!(get(svc, &acct).unwrap(), None);
        assert!(!delete(svc, &acct).unwrap());
    }
}
