//! Pavilion Accounts on Windows (docs/ACCOUNTS-APP.md): one window over pavilion-node's own JSON, drawn with GDI on
//! Win32 through windows-sys and nothing else. The model (model.rs) makes every word, meter and order change; this file
//! only draws them, takes clicks and keys, and asks the node (node.rs) on worker threads, whose answers come back to the
//! window as posted messages. No credential is held here longer than it takes to hand an API key to the node's stdin.
//!
//! The main window is drawn by hand (flat: hairlines, no boxes), double buffered, Per-Monitor-V2 DPI aware, light or
//! dark as the system is. Add a plan and Add an API key are small owned windows of edit controls and owner-drawn
//! buttons, run modally (the main window is disabled while one is open) with IsDialogMessageW for Tab, Enter and Esc.
//! State lives in thread-locals on the UI thread. A handler never calls a Win32 function that can send a message back
//! to our own windows while it holds that state: such calls are queued as effects and run once it is let go.
use crate::model::{self, Action, Key, Node, Place, Row, Tone, View};
use crate::node::{self, Flow};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{COLORREF, ERROR_SUCCESS, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
use windows_sys::Win32::UI::Controls::{
    SetWindowTheme, DRAWITEMSTRUCT, EM_EMPTYUNDOBUFFER, EM_REPLACESEL, EM_SETLIMITTEXT, EM_SETMARGINS, EM_SETSEL, ODS_DISABLED, ODS_FOCUS,
    ODS_SELECTED, WM_MOUSELEAVE,
};
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, GetKeyState, IsWindowEnabled, ReleaseCapture, SetCapture, SetFocus, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    VK_DOWN, VK_END, VK_ESCAPE, VK_F5, VK_HOME, VK_NEXT, VK_PRIOR, VK_RETURN, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_APP_MSG: u32 = WM_APP + 1;
const T_LIST: usize = 1;
const T_ORDER: usize = 2;
const T_NOTICE: usize = 3;
const T_DRAG: usize = 4;
/// "Now" for snapshots from fixtures (2026-12-01T14:00:00Z), the time the fixtures are written for.
const SNAPSHOT_NOW: u64 = 1_796_133_600_000;
const IDOK_: i32 = 1;
const IDCANCEL_: i32 = 2;

/* ---------------------------------------------------------------- small helpers */

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
fn w16(s: &str) -> Vec<u16> { s.encode_utf16().collect() }
fn scale(v: i32, dpi: u32) -> i32 { ((v as i64 * dpi as i64 + if v >= 0 { 48 } else { -48 }) / 96) as i32 }
fn lo(l: isize) -> i32 { (l & 0xffff) as u16 as i16 as i32 }
fn hi(l: isize) -> i32 { ((l >> 16) & 0xffff) as u16 as i16 as i32 }
fn rect(l: i32, t: i32, r: i32, b: i32) -> RECT { RECT { left: l, top: t, right: r, bottom: b } }

/// Overwrites bytes so the compiler can't skip it (SecureZeroMemory's way).
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() { unsafe { std::ptr::write_volatile(x, 0) } }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
fn wipe16(b: &mut [u16]) {
    for x in b.iter_mut() { unsafe { std::ptr::write_volatile(x, 0) } }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
fn wipe_string(s: &mut str) { unsafe { wipe(s.as_bytes_mut()) } }

/// Seconds east of UTC now: the zone's bias, with the daylight or standard bias that applies at this moment.
pub fn utc_offset_s() -> i64 {
    let mut tz: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    let r = unsafe { GetTimeZoneInformation(&mut tz) };
    let bias = match r {
        1 => tz.Bias + tz.StandardBias, // TIME_ZONE_ID_STANDARD
        2 => tz.Bias + tz.DaylightBias, // TIME_ZONE_ID_DAYLIGHT
        0 => tz.Bias,                   // TIME_ZONE_ID_UNKNOWN: no daylight saving here
        _ => return 0,                  // TIME_ZONE_ID_INVALID
    };
    -(bias as i64) * 60
}

/// Whether apps should be dark (`AppsUseLightTheme` = 0).
fn system_dark() -> bool {
    let (key, name) = (wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"), wide("AppsUseLightTheme"));
    let (mut v, mut n) = (1u32, 4u32);
    let r = unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, null_mut(), &mut v as *mut u32 as *mut _, &mut n) };
    r == ERROR_SUCCESS && v == 0
}
fn set_dark_title(hwnd: HWND, dark: bool) {
    let v: BOOL = dark as BOOL;
    unsafe { DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE as u32, &v as *const BOOL as *const _, 4) };
}
/// WM_SETTINGCHANGE's lParam is "ImmersiveColorSet" when light/dark changed.
unsafe fn is_color_change(lp: LPARAM) -> bool {
    if lp == 0 { return false; }
    let p = lp as *const u16;
    let want = w16("ImmersiveColorSet");
    for (i, c) in want.iter().enumerate() { if *p.add(i) != *c { return false; } }
    *p.add(want.len()) == 0
}
unsafe fn text_of(h: HWND) -> String {
    if h.is_null() { return String::new(); }
    let n = GetWindowTextLengthW(h).max(0) as usize;
    let mut b = vec![0u16; n + 1];
    let got = GetWindowTextW(h, b.as_mut_ptr(), (n + 1) as i32).max(0) as usize;
    String::from_utf16_lossy(&b[..got.min(n)])
}

/* ---------------------------------------------------------------- colours and fonts */

const fn rgb(c: u32) -> COLORREF { ((c >> 16) & 0xff) | (c & 0xff00) | ((c & 0xff) << 16) }
fn mix(a: COLORREF, b: COLORREF, t: f32) -> COLORREF {
    let ch = |c: COLORREF, s: u32| ((c >> s) & 0xff) as f32;
    let one = |s: u32| ((ch(a, s) + (ch(b, s) - ch(a, s)) * t).round().clamp(0.0, 255.0) as u32) << s;
    one(0) | one(8) | one(16)
}

/// The pavilion's look: warm paper or near-black, one accent, hairlines at about 12 % of the text colour.
#[derive(Clone, Copy)]
struct Pal { bg: COLORREF, text: COLORREF, dim: COLORREF, faint: COLORREF, line: COLORREF, field: COLORREF, sel: COLORREF, accent: COLORREF, link: COLORREF, on_accent: COLORREF, ok: COLORREF, warn: COLORREF, bad: COLORREF, busy: COLORREF }
fn palette(dark: bool) -> Pal {
    let (bg, text, dim) = if dark { (rgb(0x0f1012), rgb(0xf2f0ea), rgb(0xa29e95)) } else { (rgb(0xf6f4ef), rgb(0x17171a), rgb(0x5f5b55)) };
    let accent = rgb(0xff5a36);
    Pal {
        bg, text, dim, accent,
        faint: mix(bg, dim, 0.55),
        line: mix(bg, text, 0.12),
        field: mix(bg, text, 0.05),
        sel: mix(bg, accent, if dark { 0.12 } else { 0.08 }),
        // The accent as text: a shade darker on paper so small words stay readable.
        link: if dark { accent } else { rgb(0xc8401f) },
        on_accent: rgb(0xffffff),
        ok: if dark { rgb(0x4cc38a) } else { rgb(0x1f8a4c) },
        warn: if dark { rgb(0xe2a93b) } else { rgb(0xb36d00) },
        bad: if dark { rgb(0xff6b55) } else { rgb(0xd1432b) },
        busy: if dark { rgb(0x6ea8fe) } else { rgb(0x2b6cb0) },
    }
}
fn tone_c(p: &Pal, t: Tone) -> COLORREF { match t { Tone::Ok => p.ok, Tone::Busy => p.busy, Tone::Warn => p.warn, Tone::Bad => p.bad, Tone::Off => p.dim } }

/// Segoe UI Variable Text where it is (Windows 11), else Segoe UI.
fn face() -> &'static [u16] {
    static FACE: OnceLock<Vec<u16>> = OnceLock::new();
    FACE.get_or_init(|| unsafe {
        let want = "Segoe UI Variable Text";
        let f = CreateFontW(-16, 0, 0, 0, FW_NORMAL as i32, 0, 0, 0, DEFAULT_CHARSET as u32, OUT_DEFAULT_PRECIS as u32, CLIP_DEFAULT_PRECIS as u32, CLEARTYPE_QUALITY as u32, (DEFAULT_PITCH | FF_DONTCARE) as u32, wide(want).as_ptr());
        let dc = CreateCompatibleDC(null_mut());
        let old = SelectObject(dc, f);
        let mut buf = [0u16; 64];
        let n = GetTextFaceW(dc, 64, buf.as_mut_ptr()).clamp(0, 64) as usize;
        SelectObject(dc, old);
        DeleteObject(f);
        DeleteDC(dc);
        let got = String::from_utf16_lossy(&buf[..n]);
        wide(if got.trim_end_matches('\0').eq_ignore_ascii_case(want) { want } else { "Segoe UI" })
    })
}

#[derive(Clone, Copy)]
enum F { Title, Strong, Body, Small }
struct Fonts { title: HFONT, strong: HFONT, body: HFONT, small: HFONT }
impl Fonts {
    fn new(dpi: u32) -> Fonts {
        let mk = |px: i32, weight: u32| unsafe {
            CreateFontW(-scale(px, dpi), 0, 0, 0, weight as i32, 0, 0, 0, DEFAULT_CHARSET as u32, OUT_DEFAULT_PRECIS as u32, CLIP_DEFAULT_PRECIS as u32, CLEARTYPE_QUALITY as u32, (DEFAULT_PITCH | FF_DONTCARE) as u32, face().as_ptr())
        };
        Fonts { title: mk(24, FW_SEMIBOLD), strong: mk(14, FW_SEMIBOLD), body: mk(14, FW_NORMAL), small: mk(12, FW_NORMAL) }
    }
    fn get(&self, f: F) -> HFONT { match f { F::Title => self.title, F::Strong => self.strong, F::Body => self.body, F::Small => self.small } }
}
impl Drop for Fonts {
    fn drop(&mut self) { unsafe { for f in [self.title, self.strong, self.body, self.small] { DeleteObject(f); } } }
}

/* ---------------------------------------------------------------- talking to the node off the UI thread */

/// A window handle that can cross threads (only ever used to post to it).
#[derive(Clone, Copy)]
struct Win(usize);

/// What a worker hands back to the window.
enum Msg {
    List(Result<Value, String>),
    Order(u64, Result<Value, String>),
    Saved(Result<Value, String>),
    Changed(Key, &'static str, Result<Value, String>),
    SignedOut(Result<Value, String>),
    FlowStarted(u64, Result<Flow, String>),
    FlowEvent(u64, Value),
    KeySaved(Result<Value, String>),
    /// Pavilion credits for this computer turned on or off (WORK-ROUTING §21e), and what the node said.
    Credits(bool, Result<Value, String>),
    /// A node button's commands finished (model::Action::steps), and what they said.
    Control(Action, Result<String, String>),
}
/// Answers wait here; the window is only rung (WM_APP_MSG carries nothing), so a message another program posts to the
/// window can't hand it a pointer.
static INBOX: std::sync::Mutex<std::collections::VecDeque<Msg>> = std::sync::Mutex::new(std::collections::VecDeque::new());
fn post(to: Win, m: Msg) {
    INBOX.lock().unwrap_or_else(|e| e.into_inner()).push_back(m);
    // If the window is gone what waits is dropped (a Flow in it cancels its sign-in).
    if unsafe { PostMessageW(to.0 as HWND, WM_APP_MSG, 0, 0) } == 0 { drop(take_inbox()); }
}
fn take_inbox() -> Vec<Msg> { INBOX.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect() }
fn bg(to: Win, f: impl FnOnce() -> Msg + Send + 'static) { std::thread::spawn(move || post(to, f())); }
/// Starts a sign-in on a worker; its events are posted one by one, tagged with `id` so a cancelled one is ignored.
fn bg_flow(to: Win, id: u64, start: impl FnOnce() -> Result<Flow, String> + Send + 'static) {
    std::thread::spawn(move || match start() {
        Err(e) => post(to, Msg::FlowStarted(id, Err(e))),
        Ok(mut flow) => {
            let rx = std::mem::replace(&mut flow.events, std::sync::mpsc::channel::<Value>().1);
            post(to, Msg::FlowStarted(id, Ok(flow)));
            for v in rx { post(to, Msg::FlowEvent(id, v)); }
        }
    });
}
/// A finished sign-in's process is left a moment to exit by itself before its Flow is dropped (which would stop it).
fn drop_later(f: Flow) { std::thread::spawn(move || { std::thread::sleep(std::time::Duration::from_secs(5)); drop(f); }); }

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    static DLG: RefCell<Option<Dlg>> = const { RefCell::new(None) };
    static DLG_HWND: Cell<usize> = const { Cell::new(0) };
    static NEXT_ID: Cell<u64> = const { Cell::new(1) };
    /// The main window's background, for a paint that can't reach its state.
    static MAIN_BG: Cell<COLORREF> = const { Cell::new(0) };
    static CTL: Cell<Ctl> = const { Cell::new(Ctl { bg: 0, field: 0, text: 0, dim: 0, bg_brush: 0, field_brush: 0, out: 0, out_dim: true }) };
}
fn next_id() -> u64 { NEXT_ID.with(|c| { let v = c.get(); c.set(v + 1); v }) }

/* ---------------------------------------------------------------- the main window's state */

#[derive(Clone, Debug, PartialEq)]
enum Act { Retry, SignIn, SignInLink, SignInCancel, SignOut, SignOutYes, Keep, UsualOrder, Row(Key), Toggle(Key, bool), Remove(Key), RemoveYes(Key), Credits, AddPlan, AddKey, Node(Action), NodeYes(Action) }
#[derive(Clone, PartialEq)]
enum Confirm { SignOut, Remove(Key), Node(Action) }
/// Something clickable, in document coordinates.
struct Hit { r: RECT, act: Act }
struct RowBox { key: Key, top: i32, bottom: i32, drag: bool }
struct Drag { key: Key, y0: i32, y: i32, moving: bool, gap: Option<usize> }
struct SignIn { id: u64, flow: Option<Flow>, url: Option<String>, words: Option<String>, error: Option<String> }
/// Win32 calls that send messages back to our windows: run after the state is let go.
enum Fx { Capture, Release, Dialog(DlgKind), Title(bool) }

struct App {
    hwnd: HWND,
    win: Win,
    dpi: u32,
    dark: bool,
    pal: Pal,
    fonts: Fonts,
    w: i32,
    h: i32,
    scroll: i32,
    doc_h: i32,
    local: Option<Value>,
    order: Option<Value>,
    view: Option<View>,
    list_err: Option<String>,
    order_err: Option<String>,
    listing: bool,
    list_again: bool,
    ordering: bool,
    order_again: bool,
    /// Bumped by each change of the order here, so an answer asked for before it can't undo it on screen.
    order_gen: u64,
    saving: bool,
    save_next: Option<Option<Vec<Key>>>,
    busy: Vec<Key>,
    person_busy: bool,
    confirm: Option<Confirm>,
    notice: Option<(String, bool)>,
    signin: Option<SignIn>,
    /// The node's button: the command running now, and why the last one failed.
    control: Option<Action>,
    control_error: Option<String>,
    dialog: bool,
    hits: Vec<Hit>,
    rows: Vec<RowBox>,
    focus: Option<Act>,
    cues: bool,
    has_focus: bool,
    hover: Option<Act>,
    pressed: Option<Act>,
    drag: Option<Drag>,
    thumb: Option<(i32, i32)>,
    tracking: bool,
    reveal: bool,
    fixed_now: Option<u64>,
    offset: i64,
    fx: Vec<Fx>,
}

impl App {
    fn new(hwnd: HWND, dpi: u32, dark: bool) -> App {
        App {
            hwnd, win: Win(hwnd as usize), dpi, dark, pal: palette(dark), fonts: Fonts::new(dpi), w: 0, h: 0, scroll: 0, doc_h: 0,
            local: None, order: None, view: None, list_err: None, order_err: None, listing: false, list_again: false, ordering: false, order_again: false,
            order_gen: 0, saving: false, save_next: None, busy: vec![], person_busy: false, confirm: None, notice: None, signin: None, control: None, control_error: None, dialog: false,
            hits: vec![], rows: vec![], focus: None, cues: false, has_focus: false, hover: None, pressed: None, drag: None, thumb: None, tracking: false,
            reveal: false, fixed_now: None, offset: utc_offset_s(), fx: vec![],
        }
    }
    fn s(&self, v: i32) -> i32 { scale(v, self.dpi) }
    fn dirty(&self) { if !self.hwnd.is_null() { unsafe { InvalidateRect(self.hwnd, null(), 0) }; } }
    fn now(&self) -> u64 { self.fixed_now.unwrap_or_else(crate::now_ms) }
    fn rebuild(&mut self) {
        self.view = self.local.as_ref().map(|l| model::build(l, self.order.as_ref(), self.now(), self.offset));
        self.dirty();
    }
    fn person(&self) -> bool { self.local.as_ref().is_some_and(|l| l["person"].is_object()) }
    fn ordered(&self) -> bool { self.view.as_ref().is_some_and(|v| v.ordered) }
    fn say(&mut self, t: impl Into<String>, err: bool) {
        self.notice = Some((t.into(), err));
        if !err && !self.hwnd.is_null() { unsafe { SetTimer(self.hwnd, T_NOTICE, 4000, None) }; }
        self.dirty();
    }
    fn set_dpi(&mut self, dpi: u32) { self.dpi = dpi; self.fonts = Fonts::new(dpi); self.dirty(); }
    fn set_dark(&mut self, dark: bool) {
        if dark == self.dark { return; }
        self.dark = dark;
        self.pal = palette(dark);
        MAIN_BG.with(|c| c.set(self.pal.bg));
        self.fx.push(Fx::Title(dark));
        self.dirty();
    }

    /* -------- asking the node */

    fn refresh_list(&mut self) {
        if self.hwnd.is_null() { return; }
        if self.listing { self.list_again = true; return; }
        self.listing = true;
        bg(self.win, || Msg::List(node::list()));
    }
    fn refresh_order(&mut self) {
        if self.hwnd.is_null() || !self.person() { return; }
        if self.ordering { self.order_again = true; return; }
        self.ordering = true;
        let g = self.order_gen;
        bg(self.win, move || Msg::Order(g, node::order()));
    }
    /// This person's accounts in the order, as it is saved: the ones the pavilion has seen.
    fn seen_keys(&self) -> Vec<Key> {
        self.view.as_ref().map(|v| v.places.iter().filter_map(|p| match p { Place::Account(r) if !r.unseen => Some(r.key()), _ => None }).collect()).unwrap_or_default()
    }
    fn credits_in(&self) -> bool { self.view.as_ref().is_some_and(View::credits_in) }
    /// Shows the new order at once and saves it (`None`: back to the usual order). Saves go one at a time.
    fn save(&mut self, keys: Option<Vec<Key>>) {
        self.order_gen += 1;
        if let Some(o) = self.order.as_mut() {
            match &keys { Some(k) => reorder_json(o, k), None => o["order"]["set"] = Value::Bool(false) }
        }
        self.rebuild();
        if self.saving { self.save_next = Some(keys); return; }
        self.send_order(keys);
    }
    fn send_order(&mut self, keys: Option<Vec<Key>>) {
        if self.hwnd.is_null() { return; }
        self.saving = true;
        let body = model::order_body(keys.as_deref());
        bg(self.win, move || Msg::Saved(node::set_order(&body)));
    }
    fn move_row(&mut self, from: usize, to: usize) {
        if !self.ordered() { return; }
        let mut k = self.seen_keys();
        if from >= k.len() || to >= k.len() || from == to { return; }
        model::move_key(&mut k, from, to);
        model::set_credits(&mut k, self.credits_in());
        self.save(Some(k));
    }
    /// Credits are this computer's setting (the node keeps it); turned on, they also go last in the order if missing.
    fn toggle_credits(&mut self) {
        let Some(here) = self.view.as_ref().map(|v| v.credits_here) else { return };
        if self.hwnd.is_null() { return; }
        bg(self.win, move || Msg::Credits(!here, node::set_local_credits(!here)));
    }
    fn change(&mut self, k: Key, op: &'static str) {
        let Key::Account { harness, label } = k.clone() else { return };
        if self.busy.contains(&k) || self.hwnd.is_null() { return; }
        self.busy.push(k.clone());
        bg(self.win, move || Msg::Changed(k, op, node::change(op, &harness, &label)));
    }
    /// Runs a node button's commands on a worker: fixed argument lists of pavilion-node (model::Step), one at a time.
    fn control(&mut self, act: Action) {
        if self.control.is_some() || self.hwnd.is_null() { return; }
        self.control = Some(act);
        self.control_error = None;
        let steps = act.steps(self.view.as_ref().is_some_and(|v| v.node == Node::Running));
        bg(self.win, move || Msg::Control(act, node::control(&steps)));
    }
    fn start_sign_in(&mut self) {
        if self.hwnd.is_null() { return; }
        let id = next_id();
        self.signin = Some(SignIn { id, flow: None, url: None, words: None, error: None });
        bg_flow(self.win, id, node::sign_in);
    }

    /// A worker's answer. What belongs to an open dialog is handed back.
    fn on_msg(&mut self, m: Msg) -> Option<Msg> {
        match m {
            Msg::List(r) => {
                self.listing = false;
                match r {
                    Ok(v) => {
                        self.list_err = None;
                        self.offset = utc_offset_s();
                        self.local = Some(v);
                        if !self.person() { self.order = None; self.order_err = None; } else if self.order.is_none() { self.refresh_order(); }
                    }
                    Err(e) => self.list_err = Some(e),
                }
                if std::mem::take(&mut self.list_again) { self.refresh_list(); }
                self.rebuild();
            }
            Msg::Order(g, r) => {
                self.ordering = false;
                match r {
                    Ok(v) if g == self.order_gen && !self.saving && self.person() => { self.order = Some(v); self.order_err = None; }
                    Ok(_) => {}
                    Err(e) => self.order_err = Some(e),
                }
                if std::mem::take(&mut self.order_again) { self.refresh_order(); }
                self.rebuild();
            }
            Msg::Saved(r) => {
                self.saving = false;
                if let Some(next) = self.save_next.take() { self.send_order(next); }
                match r { Ok(_) => self.say("Saved", false), Err(e) => self.say(format!("Couldn't save the order: {e}"), true) }
                if !self.saving {
                    self.order_gen += 1;
                    self.refresh_order();
                }
            }
            Msg::Credits(on, r) => {
                match r {
                    Err(e) => self.say(format!("Couldn't change credits on this computer: {e}"), true),
                    Ok(_) if on && self.ordered() && !self.credits_in() => { let mut k = self.seen_keys(); model::set_credits(&mut k, true); self.save(Some(k)); }
                    Ok(_) => self.say(if on { "Credits on for this computer" } else { "Credits off for this computer" }, false),
                }
                self.refresh_list();
            }
            Msg::Control(act, r) => {
                self.control = None;
                if let Err(e) = r { self.control_error = Some(model::failure(act, &e)); }
                self.refresh_list();
            }
            Msg::Changed(k, op, r) => {
                self.busy.retain(|b| *b != k);
                let t = match &k { Key::Account { harness, label } => format!("{} · {label}", model::provider_name(harness)), Key::Credits => String::new() };
                match (op, r) {
                    ("remove", Ok(_)) => self.say(format!("Signed out of {t} on this computer"), false),
                    (_, Ok(_)) => {}
                    ("remove", Err(e)) => self.say(format!("Couldn't sign out of {t}: {e}"), true),
                    ("enable", Err(e)) => self.say(format!("Couldn't turn on {t}: {e}"), true),
                    (_, Err(e)) => self.say(format!("Couldn't turn off {t}: {e}"), true),
                }
                self.refresh_list();
                self.refresh_order();
            }
            Msg::SignedOut(r) => {
                self.person_busy = false;
                match r {
                    Ok(_) => { self.order = None; self.say("Signed out here", false); }
                    Err(e) => self.say(format!("Couldn't sign out: {e}"), true),
                }
                self.refresh_list();
            }
            Msg::FlowStarted(id, r) if self.signin.as_ref().is_some_and(|s| s.id == id) => {
                let si = self.signin.as_mut().expect("checked");
                match r { Ok(f) => si.flow = Some(f), Err(e) => si.error = Some(e) }
                self.dirty();
            }
            Msg::FlowEvent(id, v) if self.signin.as_ref().is_some_and(|s| s.id == id) => {
                let si = self.signin.as_mut().expect("checked");
                match v["t"].as_str().unwrap_or("") {
                    "url" => { si.url = v["url"].as_str().map(String::from); si.words = v["words"].as_str().map(String::from); }
                    "done" => {
                        if let Some(f) = si.flow.take() { drop_later(f); }
                        self.signin = None;
                        self.order = None;
                        self.say("Signed in", false);
                        self.refresh_list();
                    }
                    "failed" => { si.flow = None; si.error = Some(v["error"].as_str().unwrap_or("it didn't work").to_string()); }
                    "ended" if si.error.is_none() => {
                        si.flow = None;
                        let said = v["said"].as_str().unwrap_or("").trim();
                        si.error = Some(if said.is_empty() { "The sign-in stopped before it finished.".into() } else { said.to_string() });
                    }
                    _ => {}
                }
                self.dirty();
            }
            other => return Some(other),
        }
        None
    }

    /* -------- input */

    fn activate(&mut self, act: Act) {
        match act {
            Act::Retry => { self.refresh_list(); self.refresh_order(); }
            Act::SignIn => self.start_sign_in(),
            Act::SignInLink => { if let Some(u) = self.signin.as_ref().and_then(|s| s.url.clone()) { std::thread::spawn(move || node::open_link(&u)); } }
            Act::SignInCancel => self.signin = None,
            // From the keyboard, the focus goes to Keep: the safe answer is the one under Enter.
            Act::SignOut => { self.confirm = Some(Confirm::SignOut); if self.cues { self.focus = Some(Act::Keep); } }
            Act::SignOutYes => {
                self.close_confirm();
                if !self.hwnd.is_null() { self.person_busy = true; bg(self.win, || Msg::SignedOut(node::sign_out())); }
            }
            Act::Keep => self.close_confirm(),
            Act::UsualOrder => self.save(None),
            Act::Row(k) => self.focus = Some(Act::Row(k)),
            Act::Toggle(k, on) => self.change(k, if on { "enable" } else { "disable" }),
            Act::Remove(k) => { self.confirm = Some(Confirm::Remove(k)); if self.cues { self.focus = Some(Act::Keep); } }
            Act::RemoveYes(k) => { self.close_confirm(); self.change(k, "remove"); }
            Act::Credits => self.toggle_credits(),
            // Pause and Restart ask first, here in the window; the focus goes to Keep running, the safe answer under Enter.
            Act::Node(act) if act.asks_first() => { self.confirm = Some(Confirm::Node(act)); if self.cues { self.focus = Some(Act::Keep); } }
            Act::Node(act) => self.control(act),
            Act::NodeYes(act) => { self.close_confirm(); self.control(act); }
            Act::AddPlan | Act::AddKey => {
                if !self.dialog { self.dialog = true; self.fx.push(Fx::Dialog(if act == Act::AddPlan { DlgKind::Plan } else { DlgKind::Key })); }
            }
        }
        self.dirty();
    }
    /// Closes a "Sign out?" question; a keyboard focus inside it goes back to what asked it.
    fn close_confirm(&mut self) {
        let Some(c) = self.confirm.take() else { return };
        if matches!(self.focus, Some(Act::Keep) | Some(Act::SignOutYes) | Some(Act::RemoveYes(_)) | Some(Act::NodeYes(_))) {
            self.focus = Some(match c { Confirm::SignOut => Act::SignOut, Confirm::Remove(k) => Act::Row(k), Confirm::Node(a) => Act::Node(a) });
        }
    }
    fn hit(&self, x: i32, y: i32) -> Option<Act> {
        let dy = y + self.scroll;
        self.hits.iter().rev().find(|h| x >= h.r.left && x < h.r.right && dy >= h.r.top && dy < h.r.bottom).map(|h| h.act.clone())
    }
    fn thumb_h(&self) -> i32 { if self.doc_h <= self.h || self.doc_h == 0 { self.h } else { (self.h * self.h / self.doc_h).max(self.s(32)) } }
    fn on_down(&mut self, x: i32, y: i32) {
        self.cues = false;
        if self.doc_h > self.h && x >= self.w - self.s(12) {
            self.thumb = Some((y, self.scroll));
            self.fx.push(Fx::Capture);
            return;
        }
        match self.hit(x, y) {
            Some(Act::Row(k)) => {
                let can = self.rows.iter().any(|r| r.key == k && r.drag);
                self.focus = Some(Act::Row(k.clone()));
                if can { self.drag = Some(Drag { key: k, y0: y, y, moving: false, gap: None }); self.fx.push(Fx::Capture); }
            }
            Some(a) => {
                if a == Act::Credits { self.focus = Some(Act::Credits); }
                self.pressed = Some(a);
                self.fx.push(Fx::Capture);
            }
            None => {}
        }
        self.dirty();
    }
    fn on_move(&mut self, x: i32, y: i32) {
        if let Some((y0, s0)) = self.thumb {
            let track = self.h - self.thumb_h();
            if track > 0 { self.scroll = s0 + (y - y0) * (self.doc_h - self.h) / track; }
            self.dirty();
            return;
        }
        let slop = self.s(4);
        if let Some(d) = self.drag.as_mut() {
            if !d.moving && (y - d.y0).abs() > slop {
                d.moving = true;
                if !self.hwnd.is_null() { unsafe { SetTimer(self.hwnd, T_DRAG, 30, None) }; }
            }
            if d.moving { d.y = y; self.update_gap(); self.dirty(); return; }
        }
        let hv = self.hit(x, y).filter(|a| !matches!(a, Act::Row(_)));
        if hv != self.hover { self.hover = hv; self.dirty(); }
        if !self.tracking && !self.hwnd.is_null() {
            let mut t = TRACKMOUSEEVENT { cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: self.hwnd, dwHoverTime: 0 };
            unsafe { TrackMouseEvent(&mut t) };
            self.tracking = true;
        }
    }
    fn on_up(&mut self, x: i32, y: i32) {
        self.fx.push(Fx::Release);
        if self.thumb.take().is_some() { return; }
        if let Some(d) = self.drag.take() {
            if d.moving { self.drop_drag(d); }
            self.dirty();
            return;
        }
        if let Some(p) = self.pressed.take() { if self.hit(x, y).as_ref() == Some(&p) { self.activate(p); } }
        self.dirty();
    }
    fn lost_capture(&mut self) {
        self.drag = None;
        self.pressed = None;
        self.thumb = None;
        if !self.hwnd.is_null() { unsafe { KillTimer(self.hwnd, T_DRAG) }; }
        self.dirty();
    }
    fn update_gap(&mut self) {
        let Some(d) = self.drag.as_mut() else { return };
        let doc_y = d.y + self.scroll;
        d.gap = Some(self.rows.iter().filter(|r| r.drag && (r.top + r.bottom) / 2 < doc_y).count());
    }
    fn drag_tick(&mut self) {
        let Some(y) = self.drag.as_ref().filter(|d| d.moving).map(|d| d.y) else { return };
        let (edge, step, max) = (self.s(36), self.s(14), (self.doc_h - self.h).max(0));
        let before = self.scroll;
        if y < edge { self.scroll = (self.scroll - step).max(0); } else if y > self.h - edge { self.scroll = (self.scroll + step).min(max); }
        if self.scroll != before { self.update_gap(); self.dirty(); }
    }
    fn drop_drag(&mut self, d: Drag) {
        let Some(gap) = d.gap else { return };
        let Some(from) = self.seen_keys().iter().position(|k| *k == d.key) else { return };
        if gap == from || gap == from + 1 { return; }
        let to = if gap > from { gap - 1 } else { gap };
        self.move_row(from, to);
    }
    fn on_key(&mut self, vk: u16, alt: bool) -> bool {
        let shift = unsafe { GetKeyState(VK_SHIFT as i32) } < 0;
        match vk {
            VK_TAB if !alt => { self.cues = true; self.step(if shift { -1 } else { 1 }); }
            VK_RETURN | VK_SPACE if !alt => { if let Some(f) = self.focus.clone() { self.cues = true; self.activate(f); } }
            VK_UP | VK_DOWN => {
                let up = vk == VK_UP;
                match self.focus.clone() {
                    Some(Act::Row(k)) if alt => self.move_by_key(&k, up),
                    Some(Act::Row(_)) | Some(Act::Credits) if !alt => self.row_step(up),
                    _ if !alt => self.scroll += if up { -self.s(40) } else { self.s(40) },
                    _ => return false,
                }
                self.cues = true;
            }
            VK_PRIOR if !alt => self.scroll -= self.h - self.s(40),
            VK_NEXT if !alt => self.scroll += self.h - self.s(40),
            VK_HOME if !alt => self.scroll = 0,
            VK_END if !alt => self.scroll = self.doc_h,
            VK_ESCAPE => {
                if self.drag.take().is_some() { self.fx.push(Fx::Release); }
                else if self.confirm.is_some() { self.close_confirm(); }
                else if self.signin.as_ref().is_some_and(|s| s.error.is_some()) { self.signin = None; }
            }
            VK_F5 => { self.refresh_list(); self.refresh_order(); }
            _ => return false,
        }
        self.dirty();
        true
    }
    fn step(&mut self, dir: i32) {
        let n = self.hits.len();
        if n == 0 { return; }
        let cur = self.focus.as_ref().and_then(|f| self.hits.iter().position(|h| &h.act == f));
        let i = match cur { Some(i) => (i as i32 + dir).rem_euclid(n as i32) as usize, None if dir > 0 => 0, None => n - 1 };
        self.focus = Some(self.hits[i].act.clone());
        self.reveal = true;
    }
    fn row_step(&mut self, up: bool) {
        let rows: Vec<Act> = self.hits.iter().filter(|h| matches!(h.act, Act::Row(_) | Act::Credits)).map(|h| h.act.clone()).collect();
        let Some(i) = self.focus.as_ref().and_then(|f| rows.iter().position(|a| a == f)) else { return };
        let j = if up { i.checked_sub(1) } else { (i + 1 < rows.len()).then_some(i + 1) };
        if let Some(j) = j { self.focus = Some(rows[j].clone()); self.reveal = true; }
    }
    fn move_by_key(&mut self, k: &Key, up: bool) {
        let keys = self.seen_keys();
        let Some(i) = keys.iter().position(|x| x == k) else { return };
        let j = if up { if i == 0 { return; } i - 1 } else { if i + 1 >= keys.len() { return; } i + 1 };
        self.move_row(i, j);
        self.reveal = true;
    }

    /* -------- painting */

    /// Draws the whole window into `dc` (client size `w`×`h`), keeping the scroll in range and the focus in view.
    fn render(&mut self, dc: HDC, w: i32, h: i32) {
        self.w = w;
        self.h = h;
        for _ in 0..3 {
            let (hits, rows, doc_h) = {
                let mut g = Gc { dc, p: self.pal, f: &self.fonts, dpi: self.dpi, w, h, scroll: self.scroll, hits: vec![], rows: vec![], hover: self.hover.clone(), focus: self.focus.clone(), cues: self.cues && (self.has_focus || self.hwnd.is_null()) };
                unsafe {
                    let saved = SaveDC(dc);
                    SetBkMode(dc, TRANSPARENT as i32);
                    let doc_h = draw(self, &mut g);
                    if doc_h > h {
                        let th = if doc_h == 0 { h } else { (h * h / doc_h).max(g.s(32)) };
                        let ty = if doc_h > h { self.scroll.clamp(0, doc_h - h) * (h - th) / (doc_h - h) } else { 0 };
                        g.fill(w - g.s(6), g.scroll + ty, g.s(4), th, mix(g.p.bg, g.p.dim, 0.45));
                    }
                    RestoreDC(dc, saved);
                    (g.hits, g.rows, doc_h)
                }
            };
            self.hits = hits;
            self.rows = rows;
            self.doc_h = doc_h;
            let max = (doc_h - h).max(0);
            let mut want = self.scroll.clamp(0, max);
            if self.reveal {
                if let Some(r) = self.focus.as_ref().and_then(|f| self.hits.iter().find(|x| &x.act == f)).map(|x| x.r) {
                    let m = self.s(12);
                    if r.top - m < want { want = r.top - m; } else if r.bottom + m > want + h { want = (r.bottom + m - h).min(r.top - m); }
                    want = want.clamp(0, max);
                }
            }
            if want == self.scroll { self.reveal = false; break; }
            self.scroll = want;
        }
    }
}

/// Puts the order's entries (with what the pavilion said about each) in the new order, so the view can show it at once.
fn reorder_json(o: &mut Value, keys: &[Key]) {
    let old = o["order"]["order"].as_array().cloned().unwrap_or_default();
    let new: Vec<Value> = keys.iter().map(|k| match k {
        Key::Credits => old.iter().find(|e| e["credits"] == true).cloned().unwrap_or_else(|| serde_json::json!({ "credits": true })),
        Key::Account { harness, label } => old.iter().find(|e| e["harness"] == harness.as_str() && e["label"] == label.as_str()).cloned()
            .unwrap_or_else(|| serde_json::json!({ "harness": harness, "label": label })),
    }).collect();
    o["order"]["order"] = Value::Array(new);
    o["order"]["set"] = Value::Bool(true);
}

/* ---------------------------------------------------------------- drawing */

/// A paint pass: the DC, the colours, and what was made clickable (document coordinates; `scroll` maps them to the DC).
struct Gc<'a> { dc: HDC, p: Pal, f: &'a Fonts, dpi: u32, w: i32, h: i32, scroll: i32, hits: Vec<Hit>, rows: Vec<RowBox>, hover: Option<Act>, focus: Option<Act>, cues: bool }
impl Gc<'_> {
    fn s(&self, v: i32) -> i32 { scale(v, self.dpi) }
    fn lh(&self, f: F) -> i32 { self.s(match f { F::Title => 32, F::Strong | F::Body => 20, F::Small => 17 }) }
    fn sel(&self, f: F) { unsafe { SelectObject(self.dc, self.f.get(f)) }; }
    fn measure(&self, f: F, t: &str) -> i32 {
        self.sel(f);
        let s = w16(t);
        let mut sz = SIZE { cx: 0, cy: 0 };
        unsafe { GetTextExtentPoint32W(self.dc, s.as_ptr(), s.len() as i32, &mut sz) };
        sz.cx
    }
    /// One line, vertically centred in its line box, cut with … when wider than `maxw`. Returns the width drawn.
    fn text(&self, f: F, c: COLORREF, x: i32, y: i32, maxw: i32, t: &str) -> i32 {
        if maxw <= 0 || t.is_empty() { return 0; }
        self.sel(f);
        let s = w16(t);
        let mut r = rect(x, y - self.scroll, x + maxw, y - self.scroll + self.lh(f));
        unsafe {
            SetTextColor(self.dc, c);
            DrawTextW(self.dc, s.as_ptr(), s.len() as i32, &mut r, DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS | DT_VCENTER | DT_LEFT);
        }
        self.measure(f, t).min(maxw)
    }
    /// Right-aligned at `right`; returns its left edge.
    fn text_r(&self, f: F, c: COLORREF, right: i32, y: i32, t: &str) -> i32 {
        let w = self.measure(f, t);
        self.text(f, c, right - w, y, w + 1, t);
        right - w
    }
    /// Wrapped to `w`; returns the height used.
    fn wrap(&self, f: F, c: COLORREF, x: i32, y: i32, w: i32, t: &str) -> i32 {
        if t.is_empty() || w <= 0 { return 0; }
        self.sel(f);
        let s = w16(t);
        let mut m = rect(x, 0, x + w, 0);
        unsafe { DrawTextW(self.dc, s.as_ptr(), s.len() as i32, &mut m, DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT) };
        let h = (m.bottom - m.top).max(self.lh(f));
        let mut r = rect(x, y - self.scroll, x + w, y - self.scroll + h);
        unsafe {
            SetTextColor(self.dc, c);
            DrawTextW(self.dc, s.as_ptr(), s.len() as i32, &mut r, DT_WORDBREAK | DT_NOPREFIX);
        }
        h
    }
    fn fill(&self, x: i32, y: i32, w: i32, h: i32, c: COLORREF) {
        if w <= 0 || h <= 0 { return; }
        let r = rect(x, y - self.scroll, x + w, y - self.scroll + h);
        unsafe {
            SetDCBrushColor(self.dc, c);
            FillRect(self.dc, &r, GetStockObject(DC_BRUSH));
        }
    }
    /// A hairline: one device pixel at any scale.
    fn hline(&self, x: i32, y: i32, w: i32) { self.fill(x, y, w, 1, self.p.line); }
    fn frame(&self, x: i32, y: i32, w: i32, h: i32, c: COLORREF) {
        self.fill(x, y, w, 1, c);
        self.fill(x, y + h - 1, w, 1, c);
        self.fill(x, y, 1, h, c);
        self.fill(x + w - 1, y, 1, h, c);
    }
    fn dot(&self, cx: i32, cy: i32, d: i32, c: COLORREF) {
        let (l, t) = (cx - d / 2, cy - d / 2 - self.scroll);
        unsafe {
            SetDCBrushColor(self.dc, c);
            SetDCPenColor(self.dc, c);
            SelectObject(self.dc, GetStockObject(DC_BRUSH));
            SelectObject(self.dc, GetStockObject(DC_PEN));
            Ellipse(self.dc, l, t, l + d, t + d);
        }
    }
    /// Words that do something: underlined on hover, ringed when focused from the keyboard. Returns the right edge.
    fn link(&mut self, f: F, c: COLORREF, x: i32, y: i32, t: &str, act: Act) -> i32 {
        let w = self.measure(f, t);
        let lh = self.lh(f);
        self.text(f, c, x, y, w + 1, t);
        let ring = self.cues && self.focus.as_ref() == Some(&act);
        if ring || self.hover.as_ref() == Some(&act) { self.fill(x, y + lh - self.s(3), w, self.s(1).max(1), c); }
        if ring { self.frame(x - self.s(4), y - self.s(1), w + self.s(8), lh + self.s(2), self.p.accent); }
        let pad = self.s(4);
        self.hits.push(Hit { r: rect(x - pad, y, x + w + pad, y + lh), act });
        x + w
    }
    /// The same, right-aligned at `right`; returns its left edge.
    fn link_r(&mut self, f: F, c: COLORREF, right: i32, y: i32, t: &str, act: Act) -> i32 {
        let w = self.measure(f, t);
        self.link(f, c, right - w, y, t, act);
        right - w
    }
    /// A flat on/off switch ending at `right`, centred on `cy`.
    fn switch(&self, right: i32, cy: i32, on: bool) {
        let (w, h) = (self.s(34), self.s(18));
        let (x, y) = (right - w, cy - h / 2 - self.scroll);
        let track = if on { self.p.accent } else { mix(self.p.bg, self.p.dim, 0.45) };
        unsafe {
            SetDCBrushColor(self.dc, track);
            SetDCPenColor(self.dc, track);
            SelectObject(self.dc, GetStockObject(DC_BRUSH));
            SelectObject(self.dc, GetStockObject(DC_PEN));
            RoundRect(self.dc, x, y, x + w, y + h, h, h);
        }
        let k = h - self.s(6);
        let kx = if on { right - self.s(3) - k } else { x + self.s(3) };
        self.dot(kx + k / 2, cy, k, rgb(0xffffff));
        if self.cues && self.focus.as_ref() == Some(&Act::Credits) { self.frame(x - self.s(3), cy - h / 2 - self.s(3), w + self.s(6), h + self.s(6), self.p.accent); }
    }
    /// Six dots: a row can be dragged.
    fn handle(&self, x: i32, cy: i32) {
        let (d, gap) = (self.s(2).max(2), self.s(3));
        let top = cy - (3 * d + 2 * gap) / 2;
        for col in 0..2 { for row in 0..3 { self.fill(x + col * (d + gap), top + row * (d + gap), d, d, self.p.faint); } }
    }
}

/// The window, top to bottom; returns the document's height.
fn draw(a: &App, g: &mut Gc) -> i32 {
    let p = g.p;
    g.fill(0, g.scroll, g.w, g.h, p.bg);
    let pad = g.s(24);
    let right = g.w - pad;
    let cw = right - pad;
    let (ls, lb, lst) = (g.lh(F::Small), g.lh(F::Body), g.lh(F::Strong));
    let mut y = g.s(18);

    // Header: "Accounts", the node's state, where this is.
    let (dot, words) = match (&a.view, &a.list_err) {
        (Some(v), _) if v.paused && v.node != Node::NotJoined => (p.warn, "Paused"),
        (Some(v), _) => match v.node { Node::Running => (p.ok, "Running"), Node::NotRunning => (p.warn, "Not running"), Node::NotJoined => (p.dim, "Not joined") },
        (None, Some(_)) => (p.bad, "Can't reach pavilion-node"),
        (None, None) => (p.dim, "Reading…"),
    };
    let lt = g.lh(F::Title);
    let sx = g.text_r(F::Small, p.text, right, y + (lt - ls) / 2, words);
    g.dot(sx - g.s(10), y + lt / 2, g.s(8), dot);
    g.text(F::Title, p.text, pad, y, sx - g.s(24) - pad, "Accounts");
    y += lt + g.s(2);
    if let Some(v) = &a.view {
        g.text(F::Small, p.dim, pad, y, cw, &v.where_line);
        y += ls;
        // The node's button for its state (model::actions): Start, Resume, or a quiet Pause and Restart.
        let (main, beside) = model::actions(v.node, v.paused);
        y += g.s(6);
        if let Some(act) = a.control {
            g.text(F::Small, p.dim, pad, y, cw, act.busy());
            y += ls;
        } else if let Some((act, (q, body, yes))) = match &a.confirm { Some(Confirm::Node(act)) => act.question().map(|w| (*act, w)), _ => None } {
            let l = g.link_r(F::Body, p.text, right, y, "Keep running", Act::Keep);
            let l = g.link_r(F::Body, p.bad, l - g.s(16), y, yes, Act::NodeYes(act));
            g.text(F::Body, p.text, pad, y, l - g.s(16) - pad, q);
            y += lb;
            y += g.wrap(F::Small, p.dim, pad, y, cw, body);
        } else if v.node == Node::NotJoined {
            y += g.wrap(F::Small, p.dim, pad, y, cw, model::node_words(v.node, v.paused).1);
            g.text(F::Strong, p.text, pad, y, cw, model::JOIN_COMMAND);
            y += lst;
        } else {
            let mut x = pad;
            if let Some(act) = main {
                let quiet = act == Action::Pause;
                x = g.link(if quiet { F::Body } else { F::Strong }, if quiet { p.dim } else { p.link }, x, y, act.label(), Act::Node(act));
            }
            if let Some(act) = beside { g.link(F::Body, p.dim, x + g.s(20), y, act.label(), Act::Node(act)); }
            if main.is_some() || beside.is_some() { y += lst; }
            if v.paused { y += g.wrap(F::Small, p.dim, pad, y, cw, "Agents can't use this computer until you resume."); }
        }
        if let Some(e) = &a.control_error { y += g.s(2); y += g.wrap(F::Small, p.bad, pad, y, cw, e); }
    }
    if let Some(e) = &a.list_err {
        y += g.s(6);
        y += g.wrap(F::Small, p.bad, pad, y, cw, &format!("Couldn't read this computer's accounts: {e}"));
        g.link(F::Small, p.link, pad, y, "Try again", Act::Retry);
        y += ls;
    }
    y += g.s(16);
    g.hline(pad, y, cw);
    y += g.s(16);

    let Some(v) = &a.view else {
        if a.list_err.is_none() { g.text(F::Body, p.dim, pad, y, cw, "Reading this computer's accounts…"); y += lb; }
        return y + g.s(24);
    };

    // The person signed in here for the order.
    if let Some(si) = &a.signin {
        if let Some(e) = &si.error {
            let l = g.link_r(F::Body, p.link, right, y, "Try again", Act::SignIn);
            g.text(F::Body, p.bad, pad, y, l - g.s(16) - pad, "Didn't sign in");
            y += lb;
            y += g.wrap(F::Small, p.dim, pad, y, cw, e);
        } else {
            let mut l = g.link_r(F::Body, p.link, right, y, "Cancel", Act::SignInCancel);
            if si.url.is_some() { l = g.link_r(F::Body, p.link, l - g.s(16), y, "Open the page", Act::SignInLink); }
            g.text(F::Body, p.text, pad, y, l - g.s(16) - pad, si.words.as_deref().unwrap_or("Allow it in your browser…"));
            y += lb;
        }
    } else {
        match &v.person {
            Some((name, _)) if a.person_busy => { g.text(F::Body, p.dim, pad, y, cw, &format!("Signing {name} out…")); y += lb; }
            Some(_) if a.confirm == Some(Confirm::SignOut) => {
                let l = g.link_r(F::Body, p.text, right, y, "Keep", Act::Keep);
                let l = g.link_r(F::Body, p.bad, l - g.s(16), y, "Sign out", Act::SignOutYes);
                g.text(F::Body, p.text, pad, y, l - g.s(16) - pad, "Sign out here?");
                y += lb;
                y += g.wrap(F::Small, p.dim, pad, y, cw, "This computer stops reading and setting your order. Your accounts stay.");
            }
            Some((name, role)) => {
                let l = g.link_r(F::Body, p.link, right, y, "Sign out", Act::SignOut);
                let who = if role.is_empty() { format!("Signed in as {name}") } else { format!("Signed in as {name} ({role})") };
                g.text(F::Body, p.text, pad, y, l - g.s(16) - pad, &who);
                y += lb;
            }
            None if v.node == Node::NotJoined => { g.text(F::Body, p.dim, pad, y, cw, "Join this computer to a pavilion to set your order"); y += lb; }
            None => {
                let l = g.link_r(F::Strong, p.link, right, y, "Sign in", Act::SignIn);
                g.text(F::Body, p.text, pad, y, l - g.s(16) - pad, "Sign in to set your order");
                y += lb;
            }
        }
    }
    y += g.s(16);
    g.hline(pad, y, cw);
    y += g.s(16);

    // What there is, and how the order works.
    g.text(F::Strong, p.text, pad, y, cw, &v.summary);
    y += lst;
    if v.ordered {
        y += g.s(2);
        y += g.wrap(F::Small, p.dim, pad, y, cw, "Drag to set the order. Work uses the first that's ready; when one runs out it moves to the next.");
        if v.order_set { y += g.s(4); g.link(F::Small, p.link, pad, y, "Back to the usual order", Act::UsualOrder); y += ls; }
    }
    if let Some(e) = a.order_err.as_ref().filter(|_| v.person.is_some()) { y += g.s(4); y += g.wrap(F::Small, p.dim, pad, y, cw, &format!("Couldn't read your order: {e}")); }
    if let Some((t, err)) = &a.notice { y += g.s(6); y += g.wrap(F::Small, if *err { p.bad } else { p.ok }, pad, y, cw, t); }
    y += g.s(14);

    // The places, in order.
    if v.places.is_empty() {
        g.hline(pad, y, cw);
        y += g.s(16);
        y += g.wrap(F::Body, p.dim, pad, y, cw, "No accounts yet. Add a plan or an API key below.");
        y += g.s(16);
    }
    let mut n = 0;
    for place in &v.places {
        match place {
            Place::Account(r) => {
                let num = if v.ordered && !r.unseen { n += 1; Some(n) } else { None };
                y = account_row(a, g, r, num, v.ordered, y);
            }
            Place::Credits => { n += 1; y = credits_row(g, Some(n), v.credits_here, y); }
        }
    }
    if !v.credits_in() { y = credits_row(g, None, v.credits_here, y); }
    g.hline(pad, y, cw);
    // Where a dragged row would land.
    if let Some(gap) = a.drag.as_ref().filter(|d| d.moving).and_then(|d| d.gap) {
        let ds: Vec<(i32, i32)> = g.rows.iter().filter(|r| r.drag).map(|r| (r.top, r.bottom)).collect();
        if !ds.is_empty() {
            let ly = if gap < ds.len() { ds[gap].0 } else { ds[ds.len() - 1].1 };
            g.fill(pad, ly - g.s(1), cw, g.s(2).max(2), p.accent);
        }
    }
    y += g.s(14);

    // Adding.
    let x1 = g.link(F::Body, p.link, pad, y, "+ Add a plan", Act::AddPlan);
    g.link(F::Body, p.link, x1 + g.s(24), y, "+ Add an API key", Act::AddKey);
    y += lb + g.s(18);

    // Footer.
    g.hline(pad, y, cw);
    y += g.s(14);
    y += g.wrap(F::Small, p.dim, pad, y, cw, &v.terms);
    y += g.s(2);
    y += g.wrap(F::Small, p.dim, pad, y, cw, "Sign-ins and keys stay on this computer; the pavilion sees labels, states and usage only.");
    y + g.s(20)
}

/// The height `account_row` will take (it paints its band before its words).
fn row_h(g: &Gc, r: &Row, confirming: bool) -> i32 {
    let (ls, lst, lb) = (g.lh(F::Small), g.lh(F::Strong), g.lh(F::Body));
    let mut h = g.s(14) + lst + g.s(2) + ls;
    if r.unseen { h += ls; }
    h += r.meters.len() as i32 * (g.s(8) + ls + g.s(3) + g.s(4));
    if !r.detail.is_empty() { h += g.s(8) + ls; }
    if confirming { h += g.s(10) + lb; }
    h + g.s(14)
}

fn account_row(a: &App, g: &mut Gc, r: &Row, num: Option<usize>, ordered: bool, y0: i32) -> i32 {
    let p = g.p;
    let (ls, lst, lb) = (g.lh(F::Small), g.lh(F::Strong), g.lh(F::Body));
    let pad = g.s(24);
    let right = g.w - pad;
    let key = r.key();
    let confirming = a.confirm == Some(Confirm::Remove(key.clone()));
    let h = row_h(g, r, confirming);
    let drag_ok = ordered && !r.unseen;
    let selected = a.focus == Some(Act::Row(key.clone()));
    let lifted = a.drag.as_ref().is_some_and(|d| d.moving && d.key == key);
    g.hline(pad, y0, right - pad);
    if selected || lifted { g.fill(0, y0 + 1, g.w, h - 1, p.sel); }
    if selected && g.cues { g.fill(0, y0 + 1, g.s(3), h - 1, p.accent); }
    g.hits.push(Hit { r: rect(0, y0, g.w, y0 + h), act: Act::Row(key.clone()) });
    g.rows.push(RowBox { key: key.clone(), top: y0, bottom: y0 + h, drag: drag_ok });

    let mut y = y0 + g.s(14);
    let tx = if ordered { pad + g.s(40) } else { pad };
    if ordered {
        if drag_ok { g.handle(pad, y + lst / 2); }
        if let Some(n) = num { g.text(F::Small, p.dim, pad + g.s(14), y + (lst - ls) / 2, g.s(24), &n.to_string()); }
    }
    // Title, and its state in words with a coloured dot.
    let sx = g.text_r(F::Small, p.text, right, y + (lst - ls) / 2, &r.words);
    g.dot(sx - g.s(10), y + lst / 2, g.s(8), tone_c(&p, r.tone));
    g.text(F::Strong, if lifted { p.dim } else { p.text }, tx, y, sx - g.s(24) - tx, &r.title());
    y += lst + g.s(2);
    // What it is and where, and what can be done with it here.
    let mut ax = right;
    if r.here {
        if a.busy.contains(&key) {
            ax = g.text_r(F::Small, p.dim, right, y, "Working…");
        } else {
            let l = g.link_r(F::Small, p.dim, right, y, "Sign out", Act::Remove(key.clone()));
            let off = r.state == "disabled";
            ax = g.link_r(F::Small, p.link, l - g.s(16), y, if off { "Turn on" } else { "Turn off" }, Act::Toggle(key.clone(), off));
        }
    }
    g.text(F::Small, p.dim, tx, y, ax - g.s(16) - tx, &r.kind_line());
    y += ls;
    if r.unseen { g.text(F::Small, p.warn, tx, y, right - tx, "Not seen by the pavilion yet"); y += ls; }
    // Meters: name, share used and when it resets, then a thin bar.
    for m in &r.meters {
        y += g.s(8);
        let rl = if m.resets.is_empty() { right } else { g.text_r(F::Small, p.dim, right, y, &m.resets) - g.s(10) };
        let pl = match m.pct {
            Some(pct) => {
                let shown = if pct >= 100.0 { 100 } else { pct.floor() as i64 };
                g.text_r(F::Small, if m.tone == Tone::Ok { p.text } else { tone_c(&p, m.tone) }, rl, y, &format!("{shown} %"))
            }
            None => rl,
        };
        g.text(F::Small, p.dim, tx, y, pl - g.s(12) - tx, &m.name);
        y += ls + g.s(3);
        let bw = right - tx;
        g.fill(tx, y, bw, g.s(4), p.line);
        if let Some(pct) = m.pct {
            let fw = (bw as f64 * pct.clamp(0.0, 100.0) / 100.0).round() as i32;
            g.fill(tx, y, fw, g.s(4), tone_c(&p, m.tone));
        }
        y += g.s(4);
    }
    if !r.detail.is_empty() { y += g.s(8); g.text(F::Small, p.dim, tx, y, right - tx, &r.detail); y += ls; }
    if confirming {
        y += g.s(10);
        let l = g.link_r(F::Body, p.text, right, y, "Keep", Act::Keep);
        let l = g.link_r(F::Body, p.bad, l - g.s(16), y, "Sign out", Act::RemoveYes(key.clone()));
        g.text(F::Body, p.text, tx, y, l - g.s(16) - tx, &format!("Sign out of {} on this computer?", r.title()));
        y += lb;
    }
    debug_assert_eq!(y + g.s(14), y0 + h, "row_h must follow account_row");
    y0 + h
}

/// "Then pavilion credits", last in the order, with its switch: on or off for this computer (WORK-ROUTING §21e).
fn credits_row(g: &mut Gc, num: Option<usize>, on: bool, y0: i32) -> i32 {
    let p = g.p;
    let (ls, lb) = (g.lh(F::Small), g.lh(F::Body));
    let pad = g.s(24);
    let right = g.w - pad;
    let h = g.s(14) + lb + ls + g.s(14);
    g.hline(pad, y0, right - pad);
    let selected = g.focus == Some(Act::Credits);
    if selected { g.fill(0, y0 + 1, g.w, h - 1, p.sel); }
    g.hits.push(Hit { r: rect(0, y0, g.w, y0 + h), act: Act::Credits });
    let y = y0 + g.s(14);
    let tx = pad + g.s(40);
    if let Some(n) = num { g.text(F::Small, p.dim, pad + g.s(14), y + (lb - ls) / 2, g.s(24), &n.to_string()); }
    g.switch(right, y0 + h / 2, on);
    g.text(F::Body, if on { p.text } else { p.dim }, tx, y, right - g.s(50) - tx, "Then pavilion credits");
    g.text(F::Small, p.dim, tx, y + lb, right - g.s(50) - tx, if on { "On for this computer, when every account above is out" } else { "Off for this computer: work here waits for yours" });
    y0 + h
}

/* ---------------------------------------------------------------- the main window's procedure */

/// Runs `f` on the window's state, then the Win32 calls it queued.
fn act<R>(hwnd: HWND, f: impl FnOnce(&mut App) -> R) -> Option<R> {
    let r = APP.with(|c| {
        let mut b = c.try_borrow_mut().ok()?;
        let a = b.as_mut()?;
        let r = f(a);
        Some((r, std::mem::take(&mut a.fx)))
    });
    r.map(|(r, fx)| { unsafe { run_fx(hwnd, fx) }; r })
}
unsafe fn run_fx(hwnd: HWND, fx: Vec<Fx>) {
    for f in fx {
        match f {
            Fx::Capture => { SetCapture(hwnd); }
            Fx::Release => { ReleaseCapture(); }
            Fx::Dialog(k) => open_dialog(hwnd, k),
            Fx::Title(d) => set_dark_title(hwnd, d),
        }
    }
}

/// Paints a window double buffered: `draw` gets an off-screen DC of the client's size.
unsafe fn paint_buffered(hwnd: HWND, draw: impl FnOnce(HDC, i32, i32) -> bool, bg: COLORREF) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let dc = BeginPaint(hwnd, &mut ps);
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut rc);
    let (w, h) = (rc.right - rc.left, rc.bottom - rc.top);
    if w > 0 && h > 0 {
        let mem = CreateCompatibleDC(dc);
        let bmp = CreateCompatibleBitmap(dc, w, h);
        let old = SelectObject(mem, bmp);
        if !draw(mem, w, h) {
            SetDCBrushColor(mem, bg);
            FillRect(mem, &rc, GetStockObject(DC_BRUSH));
        }
        BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
    }
    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn main_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            let bgc = MAIN_BG.with(Cell::get);
            paint_buffered(hwnd, |dc, w, h| act(hwnd, |a| a.render(dc, w, h)).is_some(), bgc);
            0
        }
        WM_ERASEBKGND => 1,
        WM_SIZE => { act(hwnd, |a| { a.w = lo(lp); a.h = hi(lp); a.dirty(); }); 0 }
        WM_TIMER => {
            act(hwnd, |a| match wp {
                T_LIST => a.refresh_list(),
                T_ORDER => a.refresh_order(),
                T_NOTICE => { KillTimer(hwnd, T_NOTICE); if a.notice.as_ref().is_some_and(|n| !n.1) { a.notice = None; a.dirty(); } }
                T_DRAG => a.drag_tick(),
                _ => {}
            });
            0
        }
        WM_APP_MSG => {
            for m in take_inbox() {
                // Whatever isn't the main window's goes to the open dialog (or is dropped, cancelling a stale sign-in).
                let rest = act(hwnd, move |a| a.on_msg(m)).flatten();
                if let Some(m) = rest { dlg_msg(m); }
            }
            0
        }
        WM_MOUSEMOVE => { act(hwnd, |a| a.on_move(lo(lp), hi(lp))); 0 }
        WM_MOUSELEAVE => { act(hwnd, |a| { a.tracking = false; if a.hover.take().is_some() { a.dirty(); } }); 0 }
        WM_LBUTTONDOWN => { act(hwnd, |a| a.on_down(lo(lp), hi(lp))); 0 }
        WM_LBUTTONUP => { act(hwnd, |a| a.on_up(lo(lp), hi(lp))); 0 }
        WM_CAPTURECHANGED => { act(hwnd, |a| a.lost_capture()); 0 }
        WM_MOUSEWHEEL => {
            let delta = hi(wp as isize);
            let mut lines: u32 = 3;
            SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &mut lines as *mut u32 as *mut _, 0);
            let lines = if lines == u32::MAX { 12 } else { lines.clamp(1, 12) as i32 };
            act(hwnd, |a| { a.scroll -= delta * lines * a.s(18) / 120; if a.drag.is_some() { a.update_gap(); } a.dirty(); });
            0
        }
        WM_SETCURSOR if (lp & 0xffff) as u32 == HTCLIENT => {
            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            ScreenToClient(hwnd, &mut pt);
            let c = act(hwnd, |a| {
                if a.drag.as_ref().is_some_and(|d| d.moving) { return IDC_SIZENS; }
                match a.hit(pt.x, pt.y) {
                    Some(Act::Row(k)) if pt.x < a.s(24 + 40) && a.rows.iter().any(|r| r.key == k && r.drag) => IDC_SIZENS,
                    Some(Act::Row(_)) | None => IDC_ARROW,
                    Some(_) => IDC_HAND,
                }
            }).unwrap_or(IDC_ARROW);
            SetCursor(LoadCursorW(null_mut(), c));
            1
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            let alt = msg == WM_SYSKEYDOWN;
            if act(hwnd, |a| a.on_key(wp as u16, alt)).unwrap_or(false) { 0 } else { DefWindowProcW(hwnd, msg, wp, lp) }
        }
        WM_SETFOCUS | WM_KILLFOCUS => { act(hwnd, |a| { a.has_focus = msg == WM_SETFOCUS; a.dirty(); }); 0 }
        WM_DPICHANGED => {
            let dpi = (wp & 0xffff) as u32;
            let r = *(lp as *const RECT);
            act(hwnd, |a| a.set_dpi(dpi));
            SetWindowPos(hwnd, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            0
        }
        WM_GETMINMAXINFO => {
            let dpi = GetDpiForWindow(hwnd).max(96);
            let mm = &mut *(lp as *mut MINMAXINFO);
            mm.ptMinTrackSize = POINT { x: scale(420, dpi), y: scale(480, dpi) };
            0
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED => {
            if msg == WM_THEMECHANGED || is_color_change(lp) { act(hwnd, |a| a.set_dark(system_dark())); }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_DESTROY => {
            KillTimer(hwnd, T_LIST);
            KillTimer(hwnd, T_ORDER);
            // Dropping the state cancels a sign-in still going on (its Flow stops the node's command).
            let app = APP.with(|c| c.try_borrow_mut().ok().and_then(|mut b| b.take()));
            drop(app);
            let dlg = DLG.with(|c| c.try_borrow_mut().ok().and_then(|mut b| b.take()));
            drop(dlg);
            drop(take_inbox());
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/* ---------------------------------------------------------------- Add a plan / Add an API key */

#[derive(Clone, Copy, PartialEq, Debug)]
enum DlgKind { Plan, Key }
#[derive(Clone, Copy, PartialEq)]
enum Phase { Edit, Starting, Running, Saving }
const ID_SEG: i32 = 100;
const ID_LABEL: i32 = 110;
const ID_KEY: i32 = 111;
const ID_OUT: i32 = 112;
const ID_CODE: i32 = 113;
const ID_LINK: i32 = 120;
const ID_SEND: i32 = 121;
const ID_OK: i32 = 122;
const ID_CANCEL: i32 = 123;
const DLG_W: i32 = 480;
const OUT_H: i32 = 146;

/// Colours for the edit controls (WM_CTLCOLOR* can arrive while the dialog's state is held, so they live apart).
#[derive(Clone, Copy)]
struct Ctl { bg: COLORREF, field: COLORREF, text: COLORREF, dim: COLORREF, bg_brush: usize, field_brush: usize, out: usize, out_dim: bool }

/// Where things go, in 96-dpi pixels from the top of the client area.
struct Geo { seg: i32, note: i32, label_lbl: i32, label: i32, label_note: i32, out: i32, link: i32, code_lbl: i32, code: i32, key_lbl: i32, key: i32, key_note: i32, err: i32, btns: i32, terms: i32, h: i32 }
fn geo(k: DlgKind) -> Geo {
    match k {
        DlgKind::Plan => Geo { seg: 90, note: 128, label_lbl: 156, label: 178, label_note: 208, out: 240, link: 394, code_lbl: 428, code: 450, key_lbl: 0, key: 0, key_note: 0, err: 486, btns: 528, terms: 578, h: 612 },
        DlgKind::Key => Geo { seg: 90, note: 128, label_lbl: 156, label: 178, label_note: 208, out: 0, link: 0, code_lbl: 0, code: 0, key_lbl: 240, key: 262, key_note: 292, err: 324, btns: 366, terms: 416, h: 450 },
    }
}

enum DFx { Append(String), Clear, Empty(HWND), Enable(HWND, bool), Show(HWND, bool), Focus(HWND), Close(Option<String>), SaveKey(String, String) }

struct Dlg {
    hwnd: HWND,
    owner: HWND,
    kind: DlgKind,
    dpi: u32,
    dark: bool,
    pal: Pal,
    fonts: Fonts,
    choice: usize,
    installed: [bool; 3],
    terms: String,
    seg: [HWND; 3],
    label: HWND,
    key: HWND,
    out: HWND,
    link: HWND,
    code: HWND,
    send: HWND,
    ok: HWND,
    cancel: HWND,
    phase: Phase,
    flow: Option<Flow>,
    flow_id: u64,
    url: Option<String>,
    started: String,
    error: Option<String>,
    label_bad: bool,
    retry: bool,
    focus_edit: HWND,
    fx: Vec<DFx>,
}

fn dact<R>(f: impl FnOnce(&mut Dlg) -> R) -> Option<R> {
    let r = DLG.with(|c| {
        let mut b = c.try_borrow_mut().ok()?;
        let d = b.as_mut()?;
        let r = f(d);
        Some((r, std::mem::take(&mut d.fx), d.out))
    });
    r.map(|(r, fx, out)| { unsafe { run_dfx(fx, out) }; r })
}
fn dlg_ref<R>(f: impl FnOnce(&Dlg) -> R) -> Option<R> { DLG.with(|c| c.try_borrow().ok().and_then(|b| b.as_ref().map(f))) }

unsafe fn run_dfx(fx: Vec<DFx>, out: HWND) {
    for f in fx {
        match f {
            DFx::Append(t) => {
                if out.is_null() { continue; }
                let n = GetWindowTextLengthW(out).max(0) as usize;
                SendMessageW(out, EM_SETSEL, n, n as LPARAM);
                let w = wide(&t);
                SendMessageW(out, EM_REPLACESEL, 0, w.as_ptr() as LPARAM);
            }
            DFx::Clear => {
                if out.is_null() { continue; }
                CTL.with(|c| { let mut v = c.get(); v.out_dim = false; c.set(v); });
                let e = [0u16];
                SetWindowTextW(out, e.as_ptr());
            }
            DFx::Empty(h) => {
                if h.is_null() { continue; }
                let e = [0u16];
                SetWindowTextW(h, e.as_ptr());
                SendMessageW(h, EM_EMPTYUNDOBUFFER, 0, 0);
            }
            DFx::Enable(h, on) => { if !h.is_null() { EnableWindow(h, on as BOOL); InvalidateRect(h, null(), 1); } }
            DFx::Show(h, on) => { if !h.is_null() { ShowWindow(h, if on { SW_SHOW } else { SW_HIDE }); } }
            DFx::Focus(h) => { if !h.is_null() { SetFocus(h); } }
            // The dialog and its controls are gone after this: nothing queued behind it may touch them.
            DFx::Close(added) => { close_dialog(added); return; }
            DFx::SaveKey(harness, label) => save_key(harness, label),
        }
    }
}

/// Reads the API key out of its field and overwrites the field at once; the copy goes to the node on a worker and is
/// overwritten there as soon as the node has it. Nothing else ever sees it: no log, no message, no title.
unsafe fn save_key(harness: String, label: String) {
    let Some((field, owner)) = dlg_ref(|d| (d.key, d.owner)) else { return };
    let mut key = take_secret(field);
    if key.trim().is_empty() {
        wipe_string(&mut key);
        dact(|d| d.key_failed("Paste the key first.".into()));
        return;
    }
    bg(Win(owner as usize), move || {
        let mut key = key;
        let r = node::add_key(&harness, &label, &key);
        wipe_string(&mut key);
        Msg::KeySaved(r)
    });
}
/// The edit's text as a String that never reallocated (so no stray copy is left behind), then the edit emptied: first
/// overwritten with as many x's, then cleared, then its undo buffer dropped.
unsafe fn take_secret(h: HWND) -> String {
    let n = GetWindowTextLengthW(h).max(0) as usize;
    let mut buf = vec![0u16; n + 1];
    let got = (GetWindowTextW(h, buf.as_mut_ptr(), (n + 1) as i32).max(0) as usize).min(n);
    let mut out: Vec<u8> = Vec::with_capacity(got * 3 + 4);
    let mut tmp = [0u8; 4];
    for c in char::decode_utf16(buf[..got].iter().copied()) {
        let c = c.unwrap_or('\u{fffd}');
        out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
    }
    wipe(&mut tmp);
    wipe16(&mut buf);
    let filler: Vec<u16> = std::iter::repeat_n(b'x' as u16, n).chain(std::iter::once(0)).collect();
    SetWindowTextW(h, filler.as_ptr());
    let e = [0u16];
    SetWindowTextW(h, e.as_ptr());
    SendMessageW(h, EM_EMPTYUNDOBUFFER, 0, 0);
    String::from_utf8(out).unwrap_or_default()
}

impl Dlg {
    fn s(&self, v: i32) -> i32 { scale(v, self.dpi) }
    fn harness(&self) -> &'static str { model::PROVIDERS[self.choice] }
    fn redraw(&self) { unsafe { InvalidateRect(self.hwnd, null(), 0) }; }
    fn redraw_buttons(&self) {
        for h in self.seg.iter().chain([&self.ok, &self.send, &self.link, &self.cancel]) { if !h.is_null() { unsafe { InvalidateRect(*h, null(), 0) }; } }
    }
    /// Child windows and where they go, at this DPI.
    fn layout(&self) -> Vec<(HWND, RECT)> {
        let s = |v| self.s(v);
        let g = geo(self.kind);
        let (x, right) = (s(24), s(DLG_W - 24));
        let cw = right - x;
        let mut v = vec![];
        for i in 0..3 {
            let l = x + cw * i as i32 / 3;
            let r = x + cw * (i as i32 + 1) / 3;
            v.push((self.seg[i], rect(l, s(g.seg), r, s(g.seg + 34))));
        }
        v.push((self.label, rect(x, s(g.label + 2), right, s(g.label + 22))));
        match self.kind {
            DlgKind::Plan => {
                v.push((self.out, rect(x + s(10), s(g.out + 10), right - s(10), s(g.out + OUT_H - 10))));
                v.push((self.link, rect(x, s(g.link), x + s(300), s(g.link + 28))));
                v.push((self.code, rect(x, s(g.code + 2), right - s(104), s(g.code + 22))));
                v.push((self.send, rect(right - s(88), s(g.code - 6), right, s(g.code + 26))));
            }
            DlgKind::Key => v.push((self.key, rect(x, s(g.key + 2), right, s(g.key + 22)))),
        }
        v.push((self.ok, rect(right - s(120), s(g.btns), right, s(g.btns + 34))));
        v.push((self.cancel, rect(right - s(120 + 8 + 96), s(g.btns), right - s(128), s(g.btns + 34))));
        v
    }
    fn paint(&self, dc: HDC, w: i32, h: i32) {
        let g = Gc { dc, p: self.pal, f: &self.fonts, dpi: self.dpi, w, h, scroll: 0, hits: vec![], rows: vec![], hover: None, focus: None, cues: false };
        let p = self.pal;
        let ge = geo(self.kind);
        let s = |v| self.s(v);
        let (x, right) = (s(24), s(DLG_W - 24).min(w - s(24)));
        let cw = right - x;
        unsafe {
            let saved = SaveDC(dc);
            SetBkMode(dc, TRANSPARENT as i32);
            g.fill(0, 0, w, h, p.bg);
            let plan = self.kind == DlgKind::Plan;
            g.text(F::Title, p.text, x, s(20), cw, if plan { "Add a plan" } else { "Add an API key" });
            g.text(F::Small, p.dim, x, s(68), cw, if plan { "Provider" } else { "From" });
            g.hline(x, s(ge.seg + 34) - 1, cw);
            if plan {
                let missing: Vec<&str> = (0..3).filter(|i| !self.installed[*i]).map(|i| model::provider_name(model::PROVIDERS[i])).collect();
                if !missing.is_empty() {
                    let t = format!("{}: install {} first", missing.join(", "), if missing.len() == 1 { "it" } else { "them" });
                    g.text(F::Small, p.dim, x, s(ge.note), cw, &t);
                }
            }
            g.text(F::Small, p.dim, x, s(ge.label_lbl), cw, "Label");
            self.underline(&g, self.label, x, s(ge.label + 25), cw);
            let (hint, hc) = if self.label_bad { ("Use lower-case letters, digits, - and _ (up to 31)", p.bad) } else { ("A short name, like work or personal", p.dim) };
            g.text(F::Small, hc, x, s(ge.label_note), cw, hint);
            if plan {
                g.fill(x, s(ge.out), cw, s(OUT_H), p.field);
                g.text(F::Small, p.dim, x, s(ge.code_lbl), cw, "If it asks for a code, paste it here");
                self.underline(&g, self.code, x, s(ge.code + 25), cw - s(104));
            } else {
                g.text(F::Small, p.dim, x, s(ge.key_lbl), cw, "API key");
                self.underline(&g, self.key, x, s(ge.key + 25), cw);
                g.text(F::Small, p.dim, x, s(ge.key_note), cw, "Handed to pavilion-node and kept on this computer only");
            }
            if let Some(e) = &self.error { g.wrap(F::Small, p.bad, x, s(ge.err), cw, e); }
            g.wrap(F::Small, p.dim, x, s(ge.terms), cw, &self.terms);
            RestoreDC(dc, saved);
        }
    }
    fn underline(&self, g: &Gc, edit: HWND, x: i32, y: i32, w: i32) {
        if !edit.is_null() && self.focus_edit == edit { g.fill(x, y - 1, w, self.s(2).max(2), self.pal.accent); } else { g.hline(x, y, w); }
    }
    /// Owner-drawn buttons: segments, the primary button, the quiet ones, and the sign-in link.
    fn draw_item(&self, di: &DRAWITEMSTRUCT) {
        let p = self.pal;
        let (dc, r) = (di.hDC, di.rcItem);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let id = di.CtlID as i32;
        let disabled = di.itemState & ODS_DISABLED != 0;
        let focus = di.itemState & ODS_FOCUS != 0;
        let pressed = di.itemState & ODS_SELECTED != 0;
        let g = Gc { dc, p, f: &self.fonts, dpi: self.dpi, w, h, scroll: 0, hits: vec![], rows: vec![], hover: None, focus: None, cues: false };
        unsafe {
            let saved = SaveDC(dc);
            SetBkMode(dc, TRANSPARENT as i32);
            g.fill(0, 0, w, h, p.bg);
            let center = |f: F, c: COLORREF, t: &str| {
                let tw = g.measure(f, t);
                g.text(f, c, (w - tw) / 2, (h - g.lh(f)) / 2, tw + 1, t);
            };
            match id {
                ID_OK => {
                    let fillc = if disabled { mix(p.bg, p.accent, 0.4) } else if pressed { mix(p.accent, rgb(0), 0.15) } else { p.accent };
                    g.fill(0, 0, w, h, fillc);
                    center(F::Strong, p.on_accent, &self.ok_words());
                }
                ID_CANCEL | ID_SEND => {
                    if pressed { g.fill(0, 0, w, h, p.field); }
                    g.frame(0, 0, w, h, p.line);
                    center(F::Body, if disabled { p.faint } else { p.text }, if id == ID_SEND { "Send" } else { "Cancel" });
                }
                ID_LINK => {
                    let t = "Open the sign-in page";
                    let tw = g.text(F::Body, p.link, 0, (h - g.lh(F::Body)) / 2, w, t);
                    g.fill(0, (h + g.lh(F::Body)) / 2 - g.s(3), tw, 1, p.link);
                }
                _ if (ID_SEG..ID_SEG + 3).contains(&id) => {
                    let i = (id - ID_SEG) as usize;
                    let on = self.choice == i;
                    let names = if self.kind == DlgKind::Plan { model::provider_name(model::PROVIDERS[i]) } else { model::vendor_name(model::PROVIDERS[i]) };
                    center(if on { F::Strong } else { F::Body }, if disabled { p.faint } else if on { p.text } else { p.dim }, names);
                    if on { g.fill(0, h - g.s(2).max(2), w, g.s(2).max(2), if disabled { p.faint } else { p.accent }); }
                }
                _ => {}
            }
            if focus { g.frame(g.s(1), g.s(1), w - g.s(2), h - g.s(2) - if (ID_SEG..ID_SEG + 3).contains(&id) { g.s(2) } else { 0 }, p.accent); }
            RestoreDC(dc, saved);
        }
    }
    fn ok_words(&self) -> String {
        match (self.kind, self.phase) {
            (DlgKind::Plan, Phase::Edit) => if self.retry { "Try again" } else { "Start" }.into(),
            (DlgKind::Plan, _) => "Signing in…".into(),
            (DlgKind::Key, Phase::Saving) => "Saving…".into(),
            (DlgKind::Key, _) => "Save".into(),
        }
    }

    fn command(&mut self, id: i32, code: u32, from: HWND) {
        match id {
            IDOK_ => {
                // Enter: on a button, that button; in the code field, Send; otherwise Start or Save.
                let f = unsafe { GetFocus() };
                if f == self.cancel { self.cancel(); }
                else if !f.is_null() && (f == self.send || f == self.code) { self.send_code(); }
                else if !f.is_null() && f == self.link { self.open_link(); }
                else if let Some(i) = self.seg.iter().position(|h| *h == f) { self.choose(i); }
                else { self.primary(); }
            }
            IDCANCEL_ => self.cancel(),
            ID_CANCEL if code == BN_CLICKED => self.cancel(),
            ID_OK if code == BN_CLICKED => self.primary(),
            ID_SEND if code == BN_CLICKED => self.send_code(),
            ID_LINK if code == BN_CLICKED => self.open_link(),
            _ if (ID_SEG..ID_SEG + 3).contains(&id) && code == BN_CLICKED => self.choose((id - ID_SEG) as usize),
            ID_LABEL | ID_KEY | ID_CODE => match code {
                EN_SETFOCUS => { self.focus_edit = from; self.redraw(); }
                EN_KILLFOCUS => { if self.focus_edit == from { self.focus_edit = null_mut(); } self.redraw(); }
                EN_CHANGE if id == ID_LABEL && self.label_bad && model::label_ok(unsafe { text_of(self.label) }.trim()) => { self.label_bad = false; self.redraw(); }
                _ => {}
            },
            _ => {}
        }
    }
    fn choose(&mut self, i: usize) {
        if self.phase != Phase::Edit || i > 2 || (self.kind == DlgKind::Plan && !self.installed[i]) { return; }
        self.choice = i;
        self.redraw_buttons();
    }
    fn open_link(&self) { if let Some(u) = self.url.clone() { std::thread::spawn(move || node::open_link(&u)); } }
    fn editing(&mut self, on: bool) {
        for i in 0..3 { self.fx.push(DFx::Enable(self.seg[i], on && (self.kind == DlgKind::Key || self.installed[i]))); }
        self.fx.push(DFx::Enable(self.label, on));
        if !self.key.is_null() { self.fx.push(DFx::Enable(self.key, on)); }
        self.fx.push(DFx::Enable(self.ok, on));
    }
    fn label_checked(&mut self) -> Option<String> {
        let label = unsafe { text_of(self.label) }.trim().to_string();
        if model::label_ok(&label) { return Some(label); }
        self.label_bad = true;
        self.redraw();
        self.fx.push(DFx::Focus(self.label));
        None
    }
    fn primary(&mut self) {
        if self.phase != Phase::Edit { return; }
        let Some(label) = self.label_checked() else { return };
        let harness = self.harness();
        self.error = None;
        match self.kind {
            DlgKind::Plan => {
                if !self.installed[self.choice] { self.error = Some(format!("Install {} on this computer first.", model::provider_name(harness))); self.redraw(); return; }
                self.phase = Phase::Starting;
                self.flow_id = next_id();
                self.url = None;
                self.started = format!("{} · {label}", model::provider_name(harness));
                self.fx.push(DFx::Focus(self.cancel));
                self.editing(false);
                self.fx.push(DFx::Show(self.link, false));
                self.fx.push(DFx::Clear);
                self.fx.push(DFx::Append(format!("Starting {}'s own sign-in…\r\n", model::provider_name(harness))));
                let (owner, id, h) = (Win(self.owner as usize), self.flow_id, harness.to_string());
                bg_flow(owner, id, move || node::add_plan(&h, &label));
            }
            DlgKind::Key => {
                self.phase = Phase::Saving;
                self.started = format!("{} API key · {label}", model::vendor_name(harness));
                self.fx.push(DFx::Focus(self.cancel));
                self.editing(false);
                self.fx.push(DFx::SaveKey(harness.to_string(), label));
            }
        }
        self.redraw();
        self.redraw_buttons();
    }
    fn key_failed(&mut self, e: String) {
        self.phase = Phase::Edit;
        self.error = Some(e);
        self.editing(true);
        self.fx.push(DFx::Focus(self.key));
        self.redraw();
        self.redraw_buttons();
    }
    fn fail(&mut self, e: String) {
        self.flow = None;
        self.phase = Phase::Edit;
        self.retry = true;
        self.error = Some(e);
        self.editing(true);
        self.fx.push(DFx::Enable(self.code, false));
        self.fx.push(DFx::Enable(self.send, false));
        self.fx.push(DFx::Focus(self.ok));
        self.redraw();
        self.redraw_buttons();
    }
    fn send_code(&mut self) {
        if self.phase != Phase::Running { return; }
        let Some(f) = self.flow.as_mut() else { return };
        let c = unsafe { text_of(self.code) };
        let c = c.trim();
        if c.is_empty() { return; }
        f.send(c);
        // The code was typed into the sign-in; it isn't kept here or shown again.
        self.fx.push(DFx::Empty(self.code));
        self.fx.push(DFx::Append("Code sent.\r\n".into()));
    }
    fn cancel(&mut self) {
        self.flow = None; // dropping it stops the node's sign-in and keeps nothing
        self.fx.push(DFx::Close(None));
    }
    fn on_msg(&mut self, m: Msg) {
        match m {
            Msg::FlowStarted(id, r) if id == self.flow_id && self.phase == Phase::Starting => match r {
                Ok(f) => {
                    self.flow = Some(f);
                    self.phase = Phase::Running;
                    self.fx.push(DFx::Enable(self.code, true));
                    self.fx.push(DFx::Enable(self.send, true));
                }
                Err(e) => self.fail(e),
            },
            Msg::FlowEvent(id, v) if id == self.flow_id && matches!(self.phase, Phase::Starting | Phase::Running) => match v["t"].as_str().unwrap_or("") {
                "text" => {
                    let t = v["text"].as_str().unwrap_or("").replace("\r\n", "\n").replace('\r', "\n");
                    let t = t.trim_end_matches('\n');
                    if !t.is_empty() { self.fx.push(DFx::Append(format!("{}\r\n", t.replace('\n', "\r\n")))); }
                }
                "url" => {
                    if let Some(u) = v["url"].as_str().filter(|u| u.starts_with("https://")) {
                        self.url = Some(u.to_string());
                        self.fx.push(DFx::Show(self.link, true));
                        self.fx.push(DFx::Append("The sign-in page is ready: open it below.\r\n".into()));
                    }
                }
                "done" => {
                    if let Some(f) = self.flow.take() { drop_later(f); }
                    self.fx.push(DFx::Close(Some(format!("Added {}", self.started))));
                }
                "failed" => self.fail(v["error"].as_str().unwrap_or("It didn't work.").to_string()),
                "ended" => {
                    let said = v["said"].as_str().unwrap_or("").trim();
                    self.fail(if said.is_empty() { "The sign-in stopped before it finished.".into() } else { format!("The sign-in stopped: {said}") });
                }
                _ => {}
            },
            Msg::KeySaved(r) if self.phase == Phase::Saving => match r {
                Ok(_) => self.fx.push(DFx::Close(Some(format!("Added {}", self.started)))),
                Err(e) => self.key_failed(format!("{e}. Paste the key again.")),
            },
            _ => {} // stale: dropping it cancels a sign-in nobody is waiting for
        }
    }
}

/// A worker's answer for the dialog (if it is still open).
fn dlg_msg(m: Msg) { dact(move |d| d.on_msg(m)); }

fn set_ctl(pal: &Pal, out: HWND) {
    CTL.with(|c| {
        let old = c.get();
        unsafe {
            if old.bg_brush != 0 { DeleteObject(old.bg_brush as HGDIOBJ); }
            if old.field_brush != 0 { DeleteObject(old.field_brush as HGDIOBJ); }
        }
        c.set(Ctl {
            bg: pal.bg, field: pal.field, text: pal.text, dim: pal.dim,
            bg_brush: unsafe { CreateSolidBrush(pal.bg) } as usize, field_brush: unsafe { CreateSolidBrush(pal.field) } as usize,
            out: out as usize, out_dim: if out.is_null() { true } else { old.out_dim || old.out != out as usize },
        });
    });
}
fn clear_ctl() {
    CTL.with(|c| {
        let old = c.get();
        unsafe {
            if old.bg_brush != 0 { DeleteObject(old.bg_brush as HGDIOBJ); }
            if old.field_brush != 0 { DeleteObject(old.field_brush as HGDIOBJ); }
        }
        c.set(Ctl { bg: 0, field: 0, text: 0, dim: 0, bg_brush: 0, field_brush: 0, out: 0, out_dim: true });
    });
}
unsafe fn theme_children(out: HWND, dark: bool) {
    if out.is_null() { return; }
    let t = wide(if dark { "DarkMode_Explorer" } else { "Explorer" });
    SetWindowTheme(out, t.as_ptr(), null());
}

unsafe fn open_dialog(owner: HWND, kind: DlgKind) {
    if DLG_HWND.with(Cell::get) != 0 { return; }
    let Some((dark, installed, terms, dpi)) = APP.with(|c| c.try_borrow().ok().and_then(|b| b.as_ref().map(|a| (
        a.dark,
        a.view.as_ref().map(|v| v.installed).unwrap_or([true; 3]),
        a.view.as_ref().map(|v| v.terms.clone()).unwrap_or_else(|| "Use your own accounts, within each plan's terms.".into()),
        a.dpi,
    )))) else { return };
    let hinst = GetModuleHandleW(null());
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let ex = WS_EX_DLGMODALFRAME;
    let mut r = rect(0, 0, scale(DLG_W, dpi), scale(geo(kind).h, dpi));
    AdjustWindowRectExForDpi(&mut r, style, 0, ex, dpi);
    let (ww, wh) = (r.right - r.left, r.bottom - r.top);
    let mut o: RECT = std::mem::zeroed();
    GetWindowRect(owner, &mut o);
    let (x, y) = (o.left + ((o.right - o.left) - ww) / 2, o.top + scale(48, dpi));
    let class = wide("PavilionAccountsDialog");
    let title = wide(if kind == DlgKind::Plan { "Add a plan" } else { "Add an API key" });
    let hwnd = CreateWindowExW(ex, class.as_ptr(), title.as_ptr(), style, x, y, ww, wh, owner, null_mut(), hinst, null());
    if hwnd.is_null() { act(owner, |a| a.dialog = false); return; }
    set_dark_title(hwnd, dark);
    let child = |cls: &str, st: u32, id: i32, visible: bool| {
        let (c, e) = (wide(cls), [0u16]);
        CreateWindowExW(0, c.as_ptr(), e.as_ptr(), WS_CHILD | if visible { WS_VISIBLE } else { 0 } | st, 0, 0, 0, 0, hwnd, id as usize as HMENU, hinst, null())
    };
    let button = |id: i32, visible: bool| child("BUTTON", WS_TABSTOP | BS_OWNERDRAW as u32, id, visible);
    let seg = [button(ID_SEG, true), button(ID_SEG + 1, true), button(ID_SEG + 2, true)];
    let label = child("EDIT", WS_TABSTOP | (ES_AUTOHSCROLL | ES_LOWERCASE) as u32, ID_LABEL, true);
    let plan = kind == DlgKind::Plan;
    let key = if plan { null_mut() } else { child("EDIT", WS_TABSTOP | (ES_AUTOHSCROLL | ES_PASSWORD) as u32, ID_KEY, true) };
    let out = if plan { child("EDIT", WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32, ID_OUT, true) } else { null_mut() };
    let link = if plan { button(ID_LINK, false) } else { null_mut() };
    let code = if plan { child("EDIT", WS_TABSTOP | WS_DISABLED | ES_AUTOHSCROLL as u32, ID_CODE, true) } else { null_mut() };
    let send = if plan { child("BUTTON", WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32, ID_SEND, true) } else { null_mut() };
    let ok = button(ID_OK, true);
    let cancel = button(ID_CANCEL, true);
    for (h, limit) in [(label, 31usize), (key, 4096), (code, 512), (out, 0)] {
        if h.is_null() { continue; }
        SendMessageW(h, EM_SETLIMITTEXT, limit, 0);
        SendMessageW(h, EM_SETMARGINS, (EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize, 0);
    }
    let pal = palette(dark);
    set_ctl(&pal, out);
    theme_children(out, dark);
    if !out.is_null() { let t = wide("What the sign-in says shows here."); SetWindowTextW(out, t.as_ptr()); }
    let choice = if plan { (0..3).find(|i| installed[*i]).unwrap_or(0) } else { 0 };
    for (i, h) in seg.iter().enumerate() { if plan && !installed[i] { EnableWindow(*h, 0); } }
    if plan && !installed.iter().any(|b| *b) { EnableWindow(ok, 0); EnableWindow(label, 0); }
    let real_dpi = GetDpiForWindow(hwnd).max(96);
    let d = Dlg {
        hwnd, owner, kind, dpi: real_dpi, dark, pal, fonts: Fonts::new(real_dpi), choice, installed, terms, seg, label, key, out, link, code, send, ok, cancel,
        phase: Phase::Edit, flow: None, flow_id: 0, url: None, started: String::new(), error: None, label_bad: false, retry: false, focus_edit: null_mut(), fx: vec![],
    };
    DLG.with(|c| *c.borrow_mut() = Some(d));
    DLG_HWND.with(|c| c.set(hwnd as usize));
    if real_dpi != dpi {
        let mut r = rect(0, 0, scale(DLG_W, real_dpi), scale(geo(kind).h, real_dpi));
        AdjustWindowRectExForDpi(&mut r, style, 0, ex, real_dpi);
        SetWindowPos(hwnd, null_mut(), 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE);
    }
    dlg_relayout();
    EnableWindow(owner, 0);
    ShowWindow(hwnd, SW_SHOW);
    SetFocus(if label.is_null() || IsWindowEnabled(label) == 0 { cancel } else { label });
}
/// Moves the children to where they go at the dialog's DPI and gives them its font.
fn dlg_relayout() {
    let Some((items, font)) = dlg_ref(|d| (d.layout(), d.fonts.body)) else { return };
    for (h, r) in items {
        if h.is_null() { continue; }
        unsafe {
            MoveWindow(h, r.left, r.top, r.right - r.left, r.bottom - r.top, 1);
            SendMessageW(h, WM_SETFONT, font as WPARAM, 1);
        }
    }
}
unsafe fn close_dialog(added: Option<String>) {
    let Some(d) = DLG.with(|c| c.try_borrow_mut().ok().and_then(|mut b| b.take())) else { return };
    DLG_HWND.with(|c| c.set(0));
    let owner = d.owner;
    // A key typed but never saved is overwritten before its field goes away.
    if !d.key.is_null() { let mut k = take_secret(d.key); wipe_string(&mut k); }
    // Enabling the owner first lets Windows hand the activation back to it.
    EnableWindow(owner, 1);
    DestroyWindow(d.hwnd);
    clear_ctl();
    drop(d); // its fonts go after its controls; a sign-in still going on is cancelled
    act(owner, move |a| {
        a.dialog = false;
        if let Some(t) = added { a.say(t, false); a.refresh_list(); a.refresh_order(); }
    });
}

unsafe extern "system" fn dlg_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            let bgc = CTL.with(Cell::get).bg;
            paint_buffered(hwnd, |dc, w, h| dlg_ref(|d| d.paint(dc, w, h)).is_some(), bgc);
            0
        }
        WM_ERASEBKGND => 1,
        WM_DRAWITEM => {
            let di = &*(lp as *const DRAWITEMSTRUCT);
            if dlg_ref(|d| d.draw_item(di)).is_none() {
                let c = CTL.with(Cell::get);
                if c.bg_brush != 0 { FillRect(di.hDC, &di.rcItem, c.bg_brush as HBRUSH); }
            }
            1
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let c = CTL.with(Cell::get);
            if c.bg_brush == 0 { return DefWindowProcW(hwnd, msg, wp, lp); }
            let dc = wp as HDC;
            if lp as usize == c.out && c.out != 0 {
                SetTextColor(dc, if c.out_dim { c.dim } else { c.text });
                SetBkColor(dc, c.field);
                return c.field_brush as LRESULT;
            }
            SetTextColor(dc, if IsWindowEnabled(lp as HWND) == 0 { c.dim } else { c.text });
            SetBkColor(dc, c.bg);
            c.bg_brush as LRESULT
        }
        WM_COMMAND => {
            let (id, code) = ((wp & 0xffff) as i32, ((wp >> 16) & 0xffff) as u32);
            dact(|d| d.command(id, code, lp as HWND));
            0
        }
        WM_CLOSE => { dact(|d| d.cancel()); 0 }
        WM_DPICHANGED => {
            let dpi = (wp & 0xffff) as u32;
            let r = *(lp as *const RECT);
            // The old fonts stay alive until every control has been given the new one.
            let old = dact(|d| { d.dpi = dpi; std::mem::replace(&mut d.fonts, Fonts::new(dpi)) });
            SetWindowPos(hwnd, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            dlg_relayout();
            drop(old);
            InvalidateRect(hwnd, null(), 0);
            0
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED => {
            if msg == WM_THEMECHANGED || is_color_change(lp) {
                let dark = system_dark();
                if let Some(out) = dact(|d| { d.dark = dark; d.pal = palette(dark); set_ctl(&d.pal, d.out); d.out }) {
                    set_dark_title(hwnd, dark);
                    theme_children(out, dark);
                    RedrawWindow(hwnd, null(), null_mut(), RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_ERASE);
                }
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/* ---------------------------------------------------------------- start */

pub fn main(args: &[String]) -> i32 {
    if args.first().map(String::as_str) == Some("--snapshot") { return snapshot(args); }
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let hinst = GetModuleHandleW(null());
        let (cls, dcls) = (wide("PavilionAccounts"), wide("PavilionAccountsDialog"));
        let mut wc: WNDCLASSEXW = std::mem::zeroed();
        wc.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = Some(main_proc);
        wc.hInstance = hinst;
        wc.hIcon = LoadIconW(null_mut(), IDI_APPLICATION);
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.lpszClassName = cls.as_ptr();
        if RegisterClassExW(&wc) == 0 { return 1; }
        wc.lpfnWndProc = Some(dlg_proc);
        wc.lpszClassName = dcls.as_ptr();
        if RegisterClassExW(&wc) == 0 { return 1; }

        let dpi = GetDpiForSystem().max(96);
        let style = WS_OVERLAPPEDWINDOW;
        let mut r = rect(0, 0, scale(560, dpi), scale(760, dpi));
        AdjustWindowRectExForDpi(&mut r, style, 0, 0, dpi);
        let title = wide("Pavilion Accounts");
        let hwnd = CreateWindowExW(0, cls.as_ptr(), title.as_ptr(), style, CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, null_mut(), null_mut(), hinst, null());
        if hwnd.is_null() { return 1; }
        let wdpi = GetDpiForWindow(hwnd).max(96);
        let dark = system_dark();
        APP.with(|c| *c.borrow_mut() = Some(App::new(hwnd, wdpi, dark)));
        MAIN_BG.with(|c| c.set(palette(dark).bg));
        set_dark_title(hwnd, dark);
        if wdpi != dpi {
            let mut r = rect(0, 0, scale(560, wdpi), scale(760, wdpi));
            AdjustWindowRectExForDpi(&mut r, style, 0, 0, wdpi);
            SetWindowPos(hwnd, null_mut(), 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE);
        }
        ShowWindow(hwnd, SW_SHOWDEFAULT);
        UpdateWindow(hwnd);
        act(hwnd, |a| a.refresh_list());
        SetTimer(hwnd, T_LIST, 5_000, None);
        SetTimer(hwnd, T_ORDER, 30_000, None);

        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            let dlg = DLG_HWND.with(Cell::get) as HWND;
            if !dlg.is_null() && IsDialogMessageW(dlg, &m) != 0 { continue; }
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        m.wParam as i32
    }
}

/* ---------------------------------------------------------------- snapshots */

/// `--snapshot out.png|out.bmp [--width 560] [--scale 1.5] [--dark] [--from local.json [--order order.json]]`: the
/// window drawn off screen. From files, "now" is the fixtures' (2026-12-01T14:00Z) and the clock is UTC.
fn snapshot(args: &[String]) -> i32 {
    let Some(out) = args.get(1).filter(|a| !a.starts_with("--")) else {
        eprintln!("pavilion-accounts --snapshot out.png [--width 560] [--scale 1] [--dark] [--from local.json [--order order.json]] [--busy start] [--failed <why>]");
        return 2;
    };
    let (mut width, mut zoom, mut dark, mut from, mut order_f) = (560i32, 1.0f64, false, None::<String>, None::<String>);
    let (mut busy, mut failed) = (false, None::<String>);
    let mut i = 2;
    while i < args.len() {
        let next = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--width" => { width = next.and_then(|v| v.parse().ok()).unwrap_or(560).clamp(320, 2000); i += 1; }
            "--scale" => { zoom = next.and_then(|v| v.parse().ok()).unwrap_or(1.0f64).clamp(1.0, 4.0); i += 1; }
            "--dark" => dark = true,
            "--from" => { from = next; i += 1; }
            "--order" => { order_f = next; i += 1; }
            // The node's button mid-command, or after one failed.
            "--busy" => { busy = true; if next.as_deref() == Some("start") { i += 1; } }
            "--failed" => { failed = next; i += 1; }
            other => { eprintln!("unknown option {other}"); return 2; }
        }
        i += 1;
    }
    let read = |p: &str| -> Result<Value, String> { serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?).map_err(|e| format!("{p}: {e}")) };
    let got = match &from {
        Some(f) => read(f).and_then(|l| Ok((l, match &order_f { Some(o) => Some(read(o)?), None => None }))),
        None => node::list().map(|l| { let o = if l["person"].is_object() { node::order().ok() } else { None }; (l, o) }),
    };
    let (local, order) = match got { Ok(v) => v, Err(e) => { eprintln!("{e}"); return 1; } };
    unsafe {
        let dpi = (96.0 * zoom).round() as u32;
        let mut app = App::new(null_mut(), dpi, dark);
        if from.is_some() { app.fixed_now = Some(SNAPSHOT_NOW); app.offset = 0; }
        app.local = Some(local);
        app.order = order;
        if busy { app.control = Some(Action::Start); }
        app.control_error = failed.map(|e| model::failure(Action::Start, &model::plain_error(&e)));
        app.rebuild();
        let w = scale(width, dpi);
        let dc = CreateCompatibleDC(null_mut());
        // Once to learn the height, then the whole document at once.
        let (b1, _) = dib(dc, w, 1);
        let old = SelectObject(dc, b1);
        app.render(dc, w, 1);
        SelectObject(dc, old);
        DeleteObject(b1);
        let h = app.doc_h.max(1);
        let (bmp, bits) = dib(dc, w, h);
        if bmp.is_null() || bits.is_null() { DeleteDC(dc); eprintln!("couldn't make a {w}×{h} picture"); return 1; }
        let old = SelectObject(dc, bmp);
        app.scroll = 0;
        app.render(dc, w, h);
        GdiFlush();
        let px = std::slice::from_raw_parts(bits as *const u8, (w * h * 4) as usize);
        let bytes = if out.to_ascii_lowercase().ends_with(".bmp") { bmp_file(w as u32, h as u32, px) } else { png_file(w as u32, h as u32, px) };
        SelectObject(dc, old);
        DeleteObject(bmp);
        DeleteDC(dc);
        match std::fs::write(out, bytes) { Ok(()) => 0, Err(e) => { eprintln!("{out}: {e}"); 1 } }
    }
}
/// A top-down 32-bit DIB section (BGRX) selected into nothing yet.
unsafe fn dib(dc: HDC, w: i32, h: i32) -> (HBITMAP, *mut core::ffi::c_void) {
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    let mut bits = null_mut();
    let b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
    (b, bits)
}
fn bmp_file(w: u32, h: u32, bgrx: &[u8]) -> Vec<u8> {
    let size = 54 + bgrx.len() as u32;
    let mut o = Vec::with_capacity(size as usize);
    o.extend_from_slice(b"BM");
    o.extend_from_slice(&size.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&54u32.to_le_bytes());
    o.extend_from_slice(&40u32.to_le_bytes());
    o.extend_from_slice(&(w as i32).to_le_bytes());
    o.extend_from_slice(&(-(h as i32)).to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&32u16.to_le_bytes());
    o.extend_from_slice(&[0u8; 24]);
    o.extend_from_slice(bgrx);
    o
}
/// A PNG with stored (uncompressed) deflate blocks: no compressor needed, readable everywhere.
fn png_file(w: u32, h: u32, bgrx: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((h * (w * 3 + 1)) as usize);
    for row in bgrx.chunks_exact((w * 4) as usize) {
        raw.push(0);
        for px in row.chunks_exact(4) { raw.extend_from_slice(&[px[2], px[1], px[0]]); }
    }
    let mut z = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, b) in blocks.iter().enumerate() {
        z.push((i + 1 == blocks.len()) as u8);
        z.extend_from_slice(&(b.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(b.len() as u16)).to_le_bytes());
        z.extend_from_slice(b);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for x in &raw { a = (a + *x as u32) % 65_521; b = (b + a) % 65_521; }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut o = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], data: &[u8]| {
        o.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut c = kind.to_vec();
        c.extend_from_slice(data);
        o.extend_from_slice(&c);
        o.extend_from_slice(&crc32(&c).to_be_bytes());
    };
    let mut ihdr = vec![];
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &z);
    chunk(b"IEND", &[]);
    o
}
fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &x in data {
        c ^= x as u32;
        for _ in 0..8 { c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 }; }
    }
    !c
}
