//! A pseudo-terminal for a provider's own sign-in run from the accounts app (accounts_app.rs): `claude setup-token`,
//! `codex login` and the Gemini CLI draw for a terminal and read keys from one, and the app has none. The node runs the
//! CLI here, on a terminal of its own, reads everything it prints (through the token redactor, onboard.rs) and types
//! what the person types in the app. Nothing outside: openpty and setsid on macOS and Linux, ConPTY on Windows.
//!
//! The terminal is wide (`COLS`) so a token is never wrapped across lines by the CLI's own layout.
use anyhow::Result;
#[cfg(unix)]
use anyhow::anyhow;
use std::io::{Read, Write};

pub const COLS: u16 = 500;
pub const ROWS: u16 = 40;

/// A program running on a terminal of its own.
pub struct Pty {
    #[cfg(unix)]
    master: std::fs::File,
    #[cfg(unix)]
    child: std::process::Child,
    #[cfg(windows)]
    win: windows_pty::Con,
}

impl Pty {
    /// A reader for what the program prints (both its output and its errors: a terminal has one stream).
    pub fn reader(&self) -> Result<Box<dyn Read + Send>> {
        #[cfg(unix)]
        return Ok(Box::new(self.master.try_clone()?));
        #[cfg(windows)]
        return self.win.reader();
    }
    /// Types into the program, as keys on its terminal.
    pub fn writer(&self) -> Result<Box<dyn Write + Send>> {
        #[cfg(unix)]
        return Ok(Box::new(self.master.try_clone()?));
        #[cfg(windows)]
        return self.win.writer();
    }
    /// Whether it ended, and how (0 for success); None while it runs.
    pub fn try_wait(&mut self) -> Result<Option<i32>> {
        #[cfg(unix)]
        return Ok(self.child.try_wait()?.map(|s| s.code().unwrap_or(-1)));
        #[cfg(windows)]
        return self.win.try_wait();
    }
    pub fn wait(&mut self) -> Result<i32> {
        #[cfg(unix)]
        return Ok(self.child.wait()?.code().unwrap_or(-1));
        #[cfg(windows)]
        return self.win.wait();
    }
    pub fn kill(&mut self) {
        #[cfg(unix)]
        { let _ = self.child.kill(); let _ = self.child.wait(); }
        #[cfg(windows)]
        self.win.kill();
    }
}
impl Drop for Pty { fn drop(&mut self) { if matches!(self.try_wait(), Ok(None)) { self.kill(); } } }

/// Starts `program args…` with `env` added, on a new terminal. `program` and `args` are the node's own fixed words,
/// never anything a person typed.
#[cfg(unix)]
pub fn spawn(program: &str, args: &[&str], env: &[(String, String)]) -> Result<Pty> {
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    let (mut m, mut s) = (-1, -1);
    let mut ws = libc::winsize { ws_row: ROWS, ws_col: COLS, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: openpty writes two descriptors it opened; the name and terminal settings are not asked for.
    if unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null_mut(), &mut ws) } != 0 { return Err(anyhow!("couldn't open a terminal: {}", std::io::Error::last_os_error())); }
    // SAFETY: both descriptors are ours from here on.
    let (master, slave) = unsafe { (std::fs::File::from_raw_fd(m), std::fs::File::from_raw_fd(s)) };
    // Neither side leaks into another program: ours never, the program's only as its stdio (dup2 clears the flag there).
    unsafe { libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC); libc::fcntl(s, libc::F_SETFD, libc::FD_CLOEXEC); }
    let mut cmd = std::process::Command::new(program);
    // In the node's own folder, which only this user writes: never wherever the node happened to be started.
    let home = crate::state::dir();
    if home.is_dir() { cmd.current_dir(&home); }
    cmd.args(args).envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str()))).env("TERM", "xterm-256color").env_remove("NO_COLOR")
        .stdin(slave.try_clone()?).stdout(slave.try_clone()?).stderr(slave);
    // SAFETY: only async-signal-safe calls between fork and exec: a new session, and this terminal as its own.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 { return Err(std::io::Error::last_os_error()); }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 { return Err(std::io::Error::last_os_error()); }
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| anyhow!("couldn't run {program} ({e})"))?;
    drop(cmd); // closes our copies of the program's side
    Ok(Pty { master, child })
}

/// One argument as Windows programs read their command line (CommandLineToArgvW's rules).
#[cfg(any(windows, test))]
fn quoted(a: &str) -> String {
    let (mut out, mut slashes) = (String::from("\""), 0);
    for c in a.chars() {
        match c { '\\' => slashes += 1, '"' => { out.extend(std::iter::repeat('\\').take(slashes + 1)); slashes = 0; } _ => slashes = 0 }
        out.push(c);
    }
    out.extend(std::iter::repeat('\\').take(slashes));
    out.push('"');
    out
}

#[cfg(windows)]
pub fn spawn(program: &str, args: &[&str], env: &[(String, String)]) -> Result<Pty> { Ok(Pty { win: windows_pty::spawn(program, args, env)? }) }

/// A terminal's output as a reader sees it once the program has ended: Linux answers EIO, which here is the end.
#[cfg(test)]
pub fn ended(e: &std::io::Error) -> bool { e.raw_os_error() == Some(5) || e.kind() == std::io::ErrorKind::BrokenPipe }

#[cfg(windows)]
mod windows_pty {
    //! ConPTY (Windows 10 1809 and later): CreatePseudoConsole with two pipes, the program started on it with
    //! PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE. The program is a full path, started itself: no `cmd.exe` reads its words.
    use anyhow::{anyhow, Result};
    use std::io::{Read, Write};
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Console::{ClosePseudoConsole, CreatePseudoConsole, COORD, HPCON};
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
        WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTUPINFOEXW,
    };

    pub struct Con { pc: HPCON, process: HANDLE, out: std::fs::File, input: std::fs::File, done: Option<i32> }
    // SAFETY: the handles are used from one thread at a time (the reader and writer are separate files).
    unsafe impl Send for Con {}

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    pub fn spawn(program: &str, args: &[&str], env: &[(String, String)]) -> Result<Con> {
        unsafe {
            let (mut in_r, mut in_w, mut out_r, mut out_w): (HANDLE, HANDLE, HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
            if CreatePipe(&mut in_r, &mut in_w, std::ptr::null(), 0) == 0 || CreatePipe(&mut out_r, &mut out_w, std::ptr::null(), 0) == 0 { return Err(anyhow!("couldn't make the terminal's pipes")); }
            let mut pc: HPCON = 0;
            let hr = CreatePseudoConsole(COORD { X: super::COLS as i16, Y: super::ROWS as i16 }, in_r, out_w, 0, &mut pc);
            CloseHandle(in_r); CloseHandle(out_w);
            if hr != 0 { CloseHandle(in_w); CloseHandle(out_r); return Err(anyhow!("couldn't open a terminal (ConPTY {hr:#x}); Windows 10 1809 or later is needed")); }
            let mut size = 0usize;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
            let mut attrs = vec![0u8; size];
            let list = attrs.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
            if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0
                || UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize, pc as *const core::ffi::c_void, std::mem::size_of::<HPCON>(), std::ptr::null_mut(), std::ptr::null()) == 0 {
                ClosePseudoConsole(pc); return Err(anyhow!("couldn't attach the terminal"));
            }
            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.lpAttributeList = list;
            let mut line = wide(&std::iter::once(&program).chain(args).map(|a| super::quoted(a)).collect::<Vec<_>>().join(" "));
            // The environment: ours, with the slot's own folders added (UTF-16, each NAME=value, ending in two zeros).
            let mut vars: Vec<(String, String)> = std::env::vars().filter(|(k, _)| !env.iter().any(|(e, _)| e.eq_ignore_ascii_case(k)) && !["WSLENV", "WSL_UTF8"].iter().any(|x| x.eq_ignore_ascii_case(k))).collect();
            vars.extend(env.iter().cloned());
            vars.push(("WSL_UTF8".into(), "1".into())); // wsl.exe's own messages; nothing of Windows' environment crosses
            let mut block: Vec<u16> = vars.iter().flat_map(|(k, v)| format!("{k}={v}").encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>()).collect();
            block.push(0);
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            // It starts in the node's own folder (owner-only), never wherever the node happened to be started.
            let home = crate::state::dir();
            let cwd = if home.is_dir() { Some(wide(&home.to_string_lossy())) } else { None };
            let ok = CreateProcessW(wide(program).as_ptr(), line.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0, EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                block.as_ptr() as *const core::ffi::c_void, cwd.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()), &si.StartupInfo, &mut pi);
            DeleteProcThreadAttributeList(list);
            if ok == 0 { ClosePseudoConsole(pc); return Err(anyhow!("couldn't run {program}: {}", std::io::Error::last_os_error())); }
            CloseHandle(pi.hThread);
            Ok(Con { pc, process: pi.hProcess, out: std::fs::File::from_raw_handle(out_r as _), input: std::fs::File::from_raw_handle(in_w as _), done: None })
        }
    }
    impl Con {
        pub fn reader(&self) -> Result<Box<dyn Read + Send>> { Ok(Box::new(self.out.try_clone()?)) }
        pub fn writer(&self) -> Result<Box<dyn Write + Send>> { Ok(Box::new(self.input.try_clone()?)) }
        fn finish(&mut self) -> i32 {
            if let Some(c) = self.done { return c; }
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(self.process, &mut code); ClosePseudoConsole(self.pc); CloseHandle(self.process); }
            self.done = Some(code as i32);
            code as i32
        }
        pub fn try_wait(&mut self) -> Result<Option<i32>> {
            if let Some(c) = self.done { return Ok(Some(c)); }
            Ok(if unsafe { WaitForSingleObject(self.process, 0) } == WAIT_OBJECT_0 { Some(self.finish()) } else { None })
        }
        pub fn wait(&mut self) -> Result<i32> {
            if self.done.is_none() { unsafe { WaitForSingleObject(self.process, INFINITE); } }
            Ok(self.finish())
        }
        pub fn kill(&mut self) { if self.done.is_none() { unsafe { TerminateProcess(self.process, 1); } let _ = self.wait(); } }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn windows_arguments_are_quoted() {
        for (a, b) in [("a b", r#""a b""#), (r#"say "hi""#, r#""say \"hi\"""#), (r"C:\x\", r#""C:\x\\""#), (r#"a\"b"#, r#""a\\\"b""#), ("", r#""""#)] { assert_eq!(quoted(a), b, "{a}"); }
    }
    /// A program on its own terminal: it sees a terminal (not a pipe) as wide as asked, prints, and reads what is typed.
    #[test]
    fn a_program_gets_a_terminal_and_reads_what_is_typed() {
        let mut p = spawn("/bin/sh", &["-c", "[ -t 0 ] && echo tty; stty size; read x; echo got:$x"], &[]).unwrap();
        let mut r = p.reader().unwrap();
        let mut w = p.writer().unwrap();
        w.write_all(b"hello\r").unwrap();
        let mut all = String::new();
        let mut buf = [0u8; 1024];
        loop { match r.read(&mut buf) { Ok(0) => break, Ok(n) => all.push_str(&String::from_utf8_lossy(&buf[..n])), Err(e) if ended(&e) => break, Err(e) => panic!("{e}") } if all.contains("got:hello") { break; } }
        assert!(all.contains("tty"), "{all}");
        assert!(all.contains(&format!("{ROWS} {COLS}")), "{all}");
        assert!(all.contains("got:hello"), "{all}");
        assert_eq!(p.wait().unwrap(), 0);
    }
}
