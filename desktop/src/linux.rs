//! Pavilion Accounts on Linux (docs/ACCOUNTS-APP.md §1): a GTK 4 window over pavilion-node's JSON.
//!
//! GTK, GDK, GSK, GLib, GObject and GIO are reached through our own `extern "C"` bindings below (no crates), only the
//! calls this window makes, all of them in GTK since 4.0 (built and tried on 4.18, Debian trixie: linux-build.sh).
//! What the window shows is made in model.rs; here it is only drawn. Every call to the node runs on a thread of its own
//! and comes back to GTK's main thread through `g_idle_add`, so the window never waits on the node. The window never
//! holds a credential: an API key goes from its password field to the node's stdin and is wiped here at once.
//!
//!   pavilion-accounts                       the window
//!   pavilion-accounts --snapshot out.png [--width 560] [--height 800] [--dark] [--scale 1] --from local.json
//!                     [--order order.json] [--dialog plan|plan-form|key] [--busy start] [--failed "<why>"]
//!                                           the window (or a dialog) drawn from fixtures to a PNG: no node calls, the
//!                                           clock fixed at the fixtures' 2026-12-01T14:00:00Z, in UTC.
#![allow(non_camel_case_types, clippy::missing_safety_doc)]

use crate::model::{self, Action, Key, Meter, Node, Place, Row, Tone, View};
use crate::node::{self, Flow};
use serde_json::Value;
use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr, CString};
use std::rc::Rc;
use std::sync::Mutex;

/* ================================================================ bindings */

type P = *mut c_void;
type Gbool = c_int;
const FALSE: Gbool = 0;
const TRUE: Gbool = 1;
// GtkOrientation, GtkAlign, GtkPolicyType, PangoEllipsizeMode, PangoWrapMode, GtkWrapMode
const H: c_int = 0;
const V: c_int = 1;
const START: c_int = 1;
const END: c_int = 2;
const CENTER: c_int = 3;
const POLICY_AUTOMATIC: c_int = 1;
const POLICY_NEVER: c_int = 2;
const ELLIPSIZE_END: c_int = 3;
const PANGO_WRAP_WORD_CHAR: c_int = 2;
const GTK_WRAP_WORD_CHAR: c_int = 3;
const G_TYPE_STRING: usize = 16 << 2;
const ACTION_MOVE: c_uint = 1 << 1;
const ALT_MASK: c_uint = 1 << 3;
const KEY_UP: c_uint = 0xff52;
const KEY_DOWN: c_uint = 0xff54;
const KEY_ESCAPE: c_uint = 0xff1b;
const PRIORITY_APPLICATION: c_uint = 600;
const ACCESSIBLE_PROPERTY_LABEL: c_int = 4;
const PHASE_CAPTURE: c_int = 1;

#[repr(C)]
struct Rect { x: f32, y: f32, w: f32, h: f32 }
/// GtkTextIter is a struct the caller allocates; 256 bytes is more than any GTK 4 has used.
#[repr(C, align(16))]
struct TextIter([u8; 256]);

#[link(name = "glib-2.0")]
extern "C" {
    fn g_main_loop_new(ctx: P, running: Gbool) -> P;
    fn g_main_loop_run(l: P);
    fn g_main_loop_quit(l: P);
    fn g_main_context_iteration(ctx: P, may_block: Gbool) -> Gbool;
    fn g_idle_add(f: *const c_void, data: P) -> c_uint;
    fn g_idle_add_full(priority: c_int, f: *const c_void, data: P, notify: *const c_void) -> c_uint;
    fn g_timeout_add_full(priority: c_int, ms: c_uint, f: *const c_void, data: P, notify: *const c_void) -> c_uint;
    fn g_free(p: P);
}
#[link(name = "gobject-2.0")]
extern "C" {
    fn g_signal_connect_data(inst: P, sig: *const c_char, handler: *const c_void, data: P, destroy: *const c_void, flags: c_uint) -> c_ulong;
    fn g_object_unref(o: P);
    fn g_object_set(o: P, first: *const c_char, ...);
    fn g_object_get(o: P, first: *const c_char, ...);
}
#[link(name = "gio-2.0")]
extern "C" {
    fn g_settings_schema_source_get_default() -> P;
    fn g_settings_schema_source_lookup(src: P, id: *const c_char, recursive: Gbool) -> P;
    fn g_settings_schema_has_key(s: P, name: *const c_char) -> Gbool;
    fn g_settings_schema_unref(s: P);
    fn g_settings_new(id: *const c_char) -> P;
    fn g_settings_get_string(s: P, key: *const c_char) -> *mut c_char;
}
#[link(name = "gtk-4")]
extern "C" {
    fn gtk_init_check() -> Gbool;
    fn gtk_settings_get_default() -> P;
    fn gdk_display_get_default() -> P;
    fn gtk_css_provider_new() -> P;
    fn gtk_css_provider_load_from_data(p: P, data: *const c_char, len: isize);
    fn gtk_style_context_add_provider_for_display(d: P, p: P, priority: c_uint);
    fn gtk_style_context_remove_provider_for_display(d: P, p: P);

    fn gtk_window_new() -> P;
    fn gtk_window_set_title(w: P, t: *const c_char);
    fn gtk_window_set_default_size(w: P, width: c_int, height: c_int);
    fn gtk_window_set_child(w: P, c: P);
    fn gtk_window_set_titlebar(w: P, c: P);
    fn gtk_window_set_transient_for(w: P, parent: P);
    fn gtk_window_set_modal(w: P, m: Gbool);
    fn gtk_window_set_decorated(w: P, d: Gbool);
    fn gtk_window_set_icon_name(w: P, n: *const c_char);
    fn gtk_window_present(w: P);
    fn gtk_window_close(w: P);
    fn gtk_window_destroy(w: P);
    fn gtk_header_bar_new() -> P;
    fn gtk_header_bar_set_title_widget(h: P, w: P);
    fn gtk_root_get_focus(r: P) -> P;

    fn gtk_widget_set_hexpand(w: P, e: Gbool);
    fn gtk_widget_set_vexpand(w: P, e: Gbool);
    fn gtk_widget_set_halign(w: P, a: c_int);
    fn gtk_widget_set_valign(w: P, a: c_int);
    fn gtk_widget_set_margin_top(w: P, m: c_int);
    fn gtk_widget_set_margin_bottom(w: P, m: c_int);
    fn gtk_widget_set_margin_start(w: P, m: c_int);
    fn gtk_widget_set_margin_end(w: P, m: c_int);
    fn gtk_widget_add_css_class(w: P, c: *const c_char);
    fn gtk_widget_remove_css_class(w: P, c: *const c_char);
    fn gtk_widget_set_sensitive(w: P, s: Gbool);
    fn gtk_widget_set_visible(w: P, v: Gbool);
    fn gtk_widget_set_focusable(w: P, f: Gbool);
    fn gtk_widget_grab_focus(w: P) -> Gbool;
    fn gtk_widget_set_tooltip_text(w: P, t: *const c_char);
    fn gtk_widget_set_cursor_from_name(w: P, n: *const c_char);
    fn gtk_widget_add_controller(w: P, c: P);
    fn gtk_widget_get_first_child(w: P) -> P;
    fn gtk_widget_get_parent(w: P) -> P;
    fn gtk_widget_set_size_request(w: P, width: c_int, height: c_int);
    fn gtk_widget_get_width(w: P) -> c_int;
    fn gtk_widget_get_height(w: P) -> c_int;
    fn gtk_widget_get_mapped(w: P) -> Gbool;
    fn gtk_widget_get_native(w: P) -> P;
    fn gtk_accessible_update_property(a: P, first: c_int, ...);

    fn gtk_box_new(o: c_int, spacing: c_int) -> P;
    fn gtk_box_append(b: P, c: P);
    fn gtk_box_remove(b: P, c: P);
    fn gtk_box_set_homogeneous(b: P, h: Gbool);
    fn gtk_separator_new(o: c_int) -> P;
    fn gtk_label_new(t: *const c_char) -> P;
    fn gtk_label_set_text(l: P, t: *const c_char);
    fn gtk_label_set_xalign(l: P, x: f32);
    fn gtk_label_set_wrap(l: P, w: Gbool);
    fn gtk_label_set_selectable(l: P, on: Gbool);
    fn gtk_spinner_new() -> P;
    fn gtk_spinner_start(s: P);
    fn gtk_label_set_wrap_mode(l: P, m: c_int);
    fn gtk_label_set_ellipsize(l: P, m: c_int);
    fn gtk_button_new_with_label(t: *const c_char) -> P;
    fn gtk_button_set_label(b: P, t: *const c_char);
    fn gtk_button_set_child(b: P, c: P);
    fn gtk_toggle_button_new() -> P;
    fn gtk_toggle_button_set_group(b: P, g: P);
    fn gtk_toggle_button_set_active(b: P, a: Gbool);
    fn gtk_toggle_button_get_active(b: P) -> Gbool;
    fn gtk_switch_new() -> P;
    fn gtk_switch_set_active(s: P, a: Gbool);
    fn gtk_switch_get_active(s: P) -> Gbool;
    fn gtk_entry_new() -> P;
    fn gtk_entry_set_placeholder_text(e: P, t: *const c_char);
    fn gtk_password_entry_new() -> P;
    fn gtk_password_entry_set_show_peek_icon(e: P, s: Gbool);
    fn gtk_editable_get_text(e: P) -> *const c_char;
    fn gtk_editable_set_text(e: P, t: *const c_char);
    fn gtk_progress_bar_new() -> P;
    fn gtk_progress_bar_set_fraction(p: P, f: f64);
    fn gtk_scrolled_window_new() -> P;
    fn gtk_scrolled_window_set_child(s: P, c: P);
    fn gtk_scrolled_window_set_policy(s: P, h: c_int, v: c_int);
    fn gtk_scrolled_window_set_min_content_height(s: P, h: c_int);
    fn gtk_text_view_new() -> P;
    fn gtk_text_view_get_buffer(v: P) -> P;
    fn gtk_text_view_set_editable(v: P, e: Gbool);
    fn gtk_text_view_set_cursor_visible(v: P, c: Gbool);
    fn gtk_text_view_set_monospace(v: P, m: Gbool);
    fn gtk_text_view_set_wrap_mode(v: P, m: c_int);
    fn gtk_text_view_set_left_margin(v: P, m: c_int);
    fn gtk_text_view_set_right_margin(v: P, m: c_int);
    fn gtk_text_view_set_top_margin(v: P, m: c_int);
    fn gtk_text_view_set_bottom_margin(v: P, m: c_int);
    fn gtk_text_view_scroll_to_mark(v: P, mark: P, margin: f64, use_align: Gbool, x: f64, y: f64);
    fn gtk_text_buffer_get_end_iter(b: P, it: *mut TextIter);
    fn gtk_text_buffer_insert(b: P, it: *mut TextIter, t: *const c_char, len: c_int);
    fn gtk_text_buffer_set_text(b: P, t: *const c_char, len: c_int);
    fn gtk_text_buffer_create_mark(b: P, name: *const c_char, it: *const TextIter, left_gravity: Gbool) -> P;

    fn gtk_event_controller_key_new() -> P;
    fn gtk_event_controller_set_propagation_phase(c: P, phase: c_int);
    fn gtk_drag_source_new() -> P;
    fn gtk_drag_source_set_actions(s: P, a: c_uint);
    fn gtk_drag_source_set_icon(s: P, paintable: P, x: c_int, y: c_int);
    fn gtk_drop_target_new(t: usize, a: c_uint) -> P;
    fn gdk_content_provider_new_typed(t: usize, ...) -> P;

    fn gtk_widget_paintable_new(w: P) -> P;
    fn gdk_paintable_snapshot(p: P, s: P, w: f64, h: f64);
    fn gtk_snapshot_new() -> P;
    fn gtk_snapshot_scale(s: P, x: f32, y: f32);
    fn gtk_snapshot_free_to_node(s: P) -> P;
    fn gtk_native_get_renderer(n: P) -> P;
    fn gsk_renderer_render_texture(r: P, node: P, viewport: *const Rect) -> P;
    fn gsk_render_node_unref(n: P);
    fn gdk_texture_save_to_png(t: P, path: *const c_char) -> Gbool;
}

/* ================================================================ small helpers over the bindings */

fn cs(s: &str) -> CString { CString::new(s.replace('\0', "")).unwrap_or_default() }
fn class(w: P, c: &str) { unsafe { gtk_widget_add_css_class(w, cs(c).as_ptr()) } }
fn unclass(w: P, c: &str) { unsafe { gtk_widget_remove_css_class(w, cs(c).as_ptr()) } }
fn classes(w: P, cs_: &[&str]) -> P { for c in cs_ { class(w, c) } w }
fn bx(o: c_int, spacing: c_int, cl: &[&str]) -> P { unsafe { classes(gtk_box_new(o, spacing), cl) } }
fn add(b: P, c: P) { unsafe { gtk_box_append(b, c) } }
fn clear(b: P) { unsafe { loop { let c = gtk_widget_get_first_child(b); if c.is_null() { break; } gtk_box_remove(b, c); } } }
fn label(t: &str, cl: &[&str]) -> P { unsafe { let l = gtk_label_new(cs(t).as_ptr()); gtk_label_set_xalign(l, 0.0); classes(l, cl) } }
/// A label that wraps at word boundaries (and inside a word too long for the line).
fn para(t: &str, cl: &[&str]) -> P { let l = label(t, cl); unsafe { gtk_label_set_wrap(l, TRUE); gtk_label_set_wrap_mode(l, PANGO_WRAP_WORD_CHAR); } l }
fn set_text(l: P, t: &str) { unsafe { gtk_label_set_text(l, cs(t).as_ptr()) } }
fn button(t: &str, cl: &[&str]) -> P { unsafe { classes(gtk_button_new_with_label(cs(t).as_ptr()), cl) } }
fn hexpand(w: P) -> P { unsafe { gtk_widget_set_hexpand(w, TRUE) } w }
fn halign(w: P, a: c_int) -> P { unsafe { gtk_widget_set_halign(w, a) } w }
fn valign(w: P, a: c_int) -> P { unsafe { gtk_widget_set_valign(w, a) } w }
fn margins(w: P, t: c_int, r: c_int, b: c_int, l: c_int) -> P {
    unsafe { gtk_widget_set_margin_top(w, t); gtk_widget_set_margin_end(w, r); gtk_widget_set_margin_bottom(w, b); gtk_widget_set_margin_start(w, l); }
    w
}
fn sensitive(w: P, on: bool) { unsafe { gtk_widget_set_sensitive(w, on as Gbool) } }
fn visible(w: P, on: bool) { unsafe { gtk_widget_set_visible(w, on as Gbool) } }
fn hairline() -> P { unsafe { gtk_separator_new(H) } }
fn a11y_label(w: P, t: &str) { let c = cs(t); unsafe { gtk_accessible_update_property(w, ACCESSIBLE_PROPERTY_LABEL, c.as_ptr(), -1 as c_int) } }
fn editable_text(e: P) -> String { unsafe { let p = gtk_editable_get_text(e); if p.is_null() { String::new() } else { CStr::from_ptr(p).to_string_lossy().into_owned() } } }
fn editable_empty(e: P) -> bool { unsafe { let p = gtk_editable_get_text(e); p.is_null() || *p == 0 } }
fn set_editable(e: P, t: &str) { unsafe { gtk_editable_set_text(e, cs(t).as_ptr()) } }
fn entry(placeholder: &str) -> P { unsafe { let e = gtk_entry_new(); gtk_entry_set_placeholder_text(e, cs(placeholder).as_ptr()); e } }
fn dot(t: Tone) -> P {
    let d = bx(H, 0, &["dot", tone_class(t)]);
    unsafe { gtk_widget_set_size_request(d, 8, 8); }
    valign(halign(d, CENTER), CENTER)
}
fn tone_class(t: Tone) -> &'static str { match t { Tone::Ok => "ok", Tone::Busy => "busy", Tone::Warn => "warn", Tone::Bad => "bad", Tone::Off => "off" } }

/* ---------------------------------------------------------------- signals: a boxed Rust closure per handler */

extern "C" fn free_closure<F>(data: P, _closure: P) { unsafe { drop(Box::from_raw(data as *mut F)) } }
fn connect<F: 'static>(obj: P, sig: &str, f: F, handler: *const c_void) {
    let s = cs(sig);
    let data = Box::into_raw(Box::new(f)) as P;
    unsafe { g_signal_connect_data(obj, s.as_ptr(), handler, data, free_closure::<F> as *const c_void, 0); }
}
// One trampoline per signal shape; each calls the closure `data` points at.
extern "C" fn tr_0<F: Fn()>(_: P, d: P) { unsafe { (*(d as *const F))() } }
extern "C" fn tr_1<F: Fn()>(_: P, _: P, d: P) { unsafe { (*(d as *const F))() } }
extern "C" fn tr_close<F: Fn() -> bool>(_: P, d: P) -> Gbool { unsafe { (*(d as *const F))() as Gbool } }
extern "C" fn tr_key<F: Fn(c_uint, c_uint) -> bool>(_: P, keyval: c_uint, _code: c_uint, state: c_uint, d: P) -> Gbool { unsafe { (*(d as *const F))(keyval, state) as Gbool } }
extern "C" fn tr_prepare<F: Fn(f64, f64) -> P>(_: P, x: f64, y: f64, d: P) -> P { unsafe { (*(d as *const F))(x, y) } }
extern "C" fn tr_begin<F: Fn(P)>(src: P, _drag: P, d: P) { unsafe { (*(d as *const F))(src) } }
extern "C" fn tr_end<F: Fn()>(_: P, _drag: P, _delete: Gbool, d: P) { unsafe { (*(d as *const F))() } }
extern "C" fn tr_motion<F: Fn(f64, f64) -> c_uint>(_: P, x: f64, y: f64, d: P) -> c_uint { unsafe { (*(d as *const F))(x, y) } }
extern "C" fn tr_drop<F: Fn(f64, f64) -> bool>(_: P, _value: P, x: f64, y: f64, d: P) -> Gbool { unsafe { (*(d as *const F))(x, y) as Gbool } }

/// `clicked`, `activate`, `changed`, `toggled`, `destroy`, `leave`: (instance, data).
fn on<F: Fn() + 'static>(obj: P, sig: &str, f: F) { connect(obj, sig, f, tr_0::<F> as *const c_void) }
/// `notify::…`, `changed::…` on GSettings: (instance, one pointer, data).
fn on1<F: Fn() + 'static>(obj: P, sig: &str, f: F) { connect(obj, sig, f, tr_1::<F> as *const c_void) }
fn on_click<F: Fn() + 'static>(b: P, f: F) { on(b, "clicked", f) }
/// Keys pressed anywhere in `w` (or its children): `f(keyval, modifiers)` → handled.
fn on_key<F: Fn(c_uint, c_uint) -> bool + 'static>(w: P, capture: bool, f: F) {
    unsafe {
        let c = gtk_event_controller_key_new();
        if capture { gtk_event_controller_set_propagation_phase(c, PHASE_CAPTURE); }
        connect(c, "key-pressed", f, tr_key::<F> as *const c_void);
        gtk_widget_add_controller(w, c);
    }
}

/* ---------------------------------------------------------------- the main loop: timers, idles, work off the main thread */

extern "C" fn tr_source<F: FnMut() -> bool>(d: P) -> Gbool { unsafe { (*(d as *mut F))() as Gbool } }
extern "C" fn free_source<F>(d: P) { unsafe { drop(Box::from_raw(d as *mut F)) } }
/// Runs `f` every `ms` on the main thread while it returns true.
fn every<F: FnMut() -> bool + 'static>(ms: u32, f: F) {
    unsafe { g_timeout_add_full(0, ms, tr_source::<F> as *const c_void, Box::into_raw(Box::new(f)) as P, free_source::<F> as *const c_void); }
}
/// Runs `f` once on the main thread, after the current event is handled.
fn idle<F: FnOnce() + 'static>(f: F) {
    let mut once = Some(f);
    let g = move || { if let Some(f) = once.take() { f() } false };
    let (t, f) = (tr_source_of(&g), free_source_of(&g));
    unsafe { g_idle_add_full(200, t, Box::into_raw(Box::new(g)) as P, f); }
}
fn tr_source_of<F: FnMut() -> bool>(_: &F) -> *const c_void { tr_source::<F> as *const c_void }
fn free_source_of<F>(_: &F) -> *const c_void { free_source::<F> as *const c_void }

type Done = Box<dyn FnOnce(Box<dyn Any + Send>)>;
thread_local! {
    static WAITING: RefCell<HashMap<u64, Done>> = RefCell::new(HashMap::new());
    static NEXT: Cell<u64> = const { Cell::new(1) };
}
static FINISHED: Mutex<Vec<(u64, Box<dyn Any + Send>)>> = Mutex::new(Vec::new());
/// Runs `work` on a thread of its own, then `done` with its answer on GTK's main thread.
fn bg<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(T) + 'static) {
    let id = NEXT.with(|n| { let i = n.get(); n.set(i + 1); i });
    WAITING.with(|w| w.borrow_mut().insert(id, Box::new(move |a: Box<dyn Any + Send>| { if let Ok(t) = a.downcast::<T>() { done(*t) } })));
    std::thread::spawn(move || {
        let r = work();
        FINISHED.lock().unwrap_or_else(|e| e.into_inner()).push((id, Box::new(r)));
        unsafe { g_idle_add(drain as *const c_void, std::ptr::null_mut()); }
    });
}
extern "C" fn drain(_: P) -> Gbool {
    let finished = std::mem::take(&mut *FINISHED.lock().unwrap_or_else(|e| e.into_inner()));
    for (id, r) in finished { if let Some(f) = WAITING.with(|w| w.borrow_mut().remove(&id)) { f(r) } }
    FALSE
}

/* ================================================================ the look */

struct Palette { bg: &'static str, text: &'static str, dim: &'static str, hair: &'static str, field: &'static str, tint: &'static str,
    ok: &'static str, busy: &'static str, warn: &'static str, warn_text: &'static str, bad: &'static str, off: &'static str }
const LIGHT: Palette = Palette { bg: "#f6f4ef", text: "#17171a", dim: "#5f5b55", hair: "rgba(0,0,0,0.12)", field: "rgba(0,0,0,0.28)", tint: "rgba(0,0,0,0.035)",
    ok: "#1f9d55", busy: "#2f74d0", warn: "#e0a100", warn_text: "#9a6700", bad: "#d6362a", off: "#a29e95" };
const DARK: Palette = Palette { bg: "#0f1012", text: "#f2f0ea", dim: "#a29e95", hair: "rgba(255,255,255,0.12)", field: "rgba(255,255,255,0.3)", tint: "rgba(255,255,255,0.045)",
    ok: "#3ccf7a", busy: "#6aa5ff", warn: "#f2b632", warn_text: "#f2b632", bad: "#ff5a4c", off: "#6e6a63" };
const ACCENT: &str = "#ff5a36";

fn css(p: &Palette) -> String {
    let rules = r#"
window.pav { background-color: BG; color: TEXT; }
headerbar.pav-bar, headerbar.pav-bar:backdrop { background: none; background-color: BG; background-image: none; color: TEXT; box-shadow: none; border: none; min-height: 34px; }
.page { background-color: BG; color: TEXT; font-size: 10.5pt; }
.page .title { font-size: 18pt; font-weight: 600; }
.page .title2 { font-size: 13.5pt; font-weight: 600; }
.page .strong { font-weight: 600; }
.page .rowtitle { font-size: 11.25pt; font-weight: 600; }
.page .dim { color: DIM; }
.page .small { font-size: 9.5pt; }
.page .tiny { font-size: 8.75pt; }
.page .num { font-size: 9pt; font-weight: 600; color: DIM; font-feature-settings: "tnum"; }
.page .tnum { font-feature-settings: "tnum"; }
.page .mono { font-family: "DejaVu Sans Mono", monospace; font-size: 9.5pt; }
.page .handle { color: DIM; font-size: 11pt; }
.page .heading { font-size: 8.75pt; font-weight: 600; color: DIM; letter-spacing: 0.04em; }
.page separator { background-color: HAIR; min-height: 1px; margin: 0; }
.page .dot { border-radius: 4px; min-width: 8px; min-height: 8px; background-color: OFF; }
.page .dot.ok { background-color: OK; } .page .dot.busy { background-color: BUSY; } .page .dot.warn { background-color: WARN; }
.page .dot.bad { background-color: BAD; } .page .dot.off { background-color: OFF; }
.page .t-busy { color: BUSY; } .page .t-warn { color: WARN_TEXT; } .page .t-bad { color: BAD; } .page .t-ok { color: OK; }
.page progressbar.horizontal > trough { min-width: 40px; min-height: 4px; border-radius: 2px; border: none; background-color: HAIR; box-shadow: none; }
.page progressbar.horizontal > trough > progress { min-height: 4px; min-width: 0; margin: 0; border-radius: 2px; border: none; background-color: OK; box-shadow: none; }
.page progressbar.warn > trough > progress { background-color: WARN; }
.page progressbar.bad > trough > progress { background-color: BAD; }
.page .row { padding: 14px 6px 14px 4px; }
.page .row:focus-visible { outline: none; box-shadow: inset 2px 0 ACCENT; background-color: TINT; }
.page .row.dragging { background-color: TINT; }
.page .row.drop-before { box-shadow: inset 0 2px ACCENT; }
.page .row.drop-after { box-shadow: inset 0 -2px ACCENT; }
.page .row.off .rowtitle { color: DIM; }
.page button { background: none; background-color: transparent; background-image: none; border: none; box-shadow: none; outline-color: alpha(ACCENT, 0.6);
  color: ACCENT; font-weight: 600; min-height: 0; min-width: 0; padding: 6px 10px; border-radius: 6px; }
.page button:hover { background-color: alpha(ACCENT, 0.09); }
.page button:active { background-color: alpha(ACCENT, 0.16); }
.page button:disabled { color: alpha(DIM, 0.6); }
.page button.primary { background-color: ACCENT; color: #ffffff; padding: 7px 14px; }
.page button.primary:hover { background-color: shade(ACCENT, 0.93); }
.page button.primary:disabled { background-color: alpha(ACCENT, 0.35); color: alpha(#ffffff, 0.9); }
.page button.secondary { padding: 7px 12px; }
.page button.quiet { color: DIM; }
.page button.quiet:hover { background-color: TINT; color: TEXT; }
.page button.danger { color: BAD; }
.page button.danger:hover { background-color: alpha(BAD, 0.09); }
.page button.primary.danger { background-color: BAD; color: #ffffff; }
.page button.inline { padding: 2px 0; font-weight: 600; }
.page button.inline:hover, .page button.inline:active { background: none; background-color: transparent; }
.page button.inline:hover label { text-decoration-line: underline; }
.page button.small { font-size: 9.5pt; }
.page .seg button { color: DIM; border-radius: 0; padding: 8px 6px; box-shadow: inset 0 -1px HAIR; font-weight: 600; }
.page .seg button:hover { background-color: TINT; }
.page .seg button:checked { color: TEXT; box-shadow: inset 0 -2px ACCENT; background-color: transparent; }
.page .seg button:disabled { color: alpha(DIM, 0.55); }
.page .seg button .tiny { font-weight: 400; }
.page entry { background-color: transparent; background-image: none; border: none; border-radius: 0; box-shadow: inset 0 -1px FIELD; outline: none;
  min-height: 34px; padding: 0 2px; color: TEXT; }
.page entry:focus-within { box-shadow: inset 0 -2px ACCENT; outline: none; }
.page entry > text > placeholder { color: alpha(DIM, 0.8); }
.page entry image { color: DIM; }
.page textview.mono, .page textview.mono > text { background-color: TINT; color: TEXT; font-family: "DejaVu Sans Mono", monospace; font-size: 9pt; }
.page switch { border: none; box-shadow: none; outline-color: alpha(ACCENT, 0.6); }
.page switch:checked { background-color: ACCENT; }
.page switch > slider { box-shadow: 0 1px 2px rgba(0,0,0,0.25); }
"#;
    rules.replace("WARN_TEXT", p.warn_text).replace("BG", p.bg).replace("TEXT", p.text).replace("DIM", p.dim).replace("HAIR", p.hair).replace("FIELD", p.field)
        .replace("TINT", p.tint).replace("ACCENT", ACCENT).replace("OK", p.ok).replace("BUSY", p.busy).replace("WARN", p.warn).replace("BAD", p.bad).replace("OFF", p.off)
}

/// Whether the desktop asks for dark: `GTK_THEME=…:dark`, GNOME's `color-scheme` (prefer-dark), or a dark GTK theme.
fn system_dark() -> bool {
    if std::env::var("GTK_THEME").is_ok_and(|t| t.ends_with(":dark")) { return true; }
    unsafe {
        let src = g_settings_schema_source_get_default();
        if !src.is_null() {
            let id = cs("org.gnome.desktop.interface");
            let schema = g_settings_schema_source_lookup(src, id.as_ptr(), TRUE);
            if !schema.is_null() {
                let key = cs("color-scheme");
                let has = g_settings_schema_has_key(schema, key.as_ptr()) != 0;
                g_settings_schema_unref(schema);
                if has {
                    let s = g_settings_new(id.as_ptr());
                    let v = g_settings_get_string(s, key.as_ptr());
                    let dark = !v.is_null() && CStr::from_ptr(v).to_bytes() == b"prefer-dark";
                    g_free(v as P);
                    g_object_unref(s);
                    if dark { return true; }
                }
            }
        }
        let mut name: *mut c_char = std::ptr::null_mut();
        g_object_get(gtk_settings_get_default(), c"gtk-theme-name".as_ptr(), &mut name as *mut *mut c_char, std::ptr::null::<c_char>());
        let dark = !name.is_null() && CStr::from_ptr(name).to_string_lossy().to_lowercase().ends_with("dark");
        if !name.is_null() { g_free(name as P); }
        dark
    }
}

thread_local! { static PROVIDER: Cell<P> = const { Cell::new(std::ptr::null_mut()) }; }
fn apply_style(dark: bool) {
    unsafe {
        g_object_set(gtk_settings_get_default(), c"gtk-application-prefer-dark-theme".as_ptr(), dark as Gbool, std::ptr::null::<c_char>());
        let display = gdk_display_get_default();
        let old = PROVIDER.with(|p| p.get());
        if !old.is_null() { gtk_style_context_remove_provider_for_display(display, old); g_object_unref(old); }
        let p = gtk_css_provider_new();
        let text = css(if dark { &DARK } else { &LIGHT });
        gtk_css_provider_load_from_data(p, text.as_ptr() as *const c_char, text.len() as isize);
        gtk_style_context_add_provider_for_display(display, p, PRIORITY_APPLICATION);
        PROVIDER.with(|c| c.set(p));
    }
}

/* ================================================================ the window's state */

struct App {
    win: P,
    /// The page's box: its children are made again whenever what it shows changes.
    page: P,
    snapshot: bool,
    now_fixed: Option<u64>,
    offset_s: Cell<i64>,
    s: RefCell<S>,
}
#[derive(Default)]
struct S {
    local: Option<Value>,
    order: Option<Value>,
    /// pavilion-node couldn't be read (not installed, …).
    problem: Option<String>,
    view: Option<View>,
    shown: Option<View>,
    /// A word under the summary: "Saved", or what went wrong (true).
    note: Option<(String, bool)>,
    note_gen: u64,
    listing: bool,
    ordering: bool,
    /// An order is being saved: the view shows it already and isn't made again from the node's older answers.
    saving: bool,
    /// The place being dragged, and whether the page must be drawn again once the drag ends.
    dragging: Option<Key>,
    pending: bool,
    rows: Vec<(P, Key)>,
    focus: Option<Key>,
    signin: Option<SignIn>,
    /// The node's button: the command running now, and why the last one failed.
    control: Option<Action>,
    control_error: Option<String>,
}
struct SignIn { flow: Option<Flow>, url: Option<String>, error: Option<String> }

impl App {
    fn now(&self) -> u64 { self.now_fixed.unwrap_or_else(crate::now_ms) }
}

/* ---------------------------------------------------------------- reading the node */

fn refresh_list(app: &Rc<App>) {
    if app.snapshot { return; }
    { let mut s = app.s.borrow_mut(); if s.listing { return; } s.listing = true; }
    let a = app.clone();
    bg(node::list, move |r| {
        {
            let mut s = a.s.borrow_mut();
            s.listing = false;
            match r {
                Ok(v) => { if v["person"].is_null() { s.order = None; } s.local = Some(v); s.problem = None; }
                Err(e) => s.problem = Some(e),
            }
        }
        update(&a);
        // Signed in since the last read (here, or with `pavilion-node accounts person sign-in`): read the order now.
        let first = { let s = a.s.borrow(); s.order.is_none() && s.local.as_ref().is_some_and(|l| !l["person"].is_null()) };
        if first { refresh_order(&a); }
    });
}
fn refresh_order(app: &Rc<App>) {
    if app.snapshot { return; }
    {
        let mut s = app.s.borrow_mut();
        if s.ordering || s.local.as_ref().is_none_or(|l| l["person"].is_null()) { return; }
        s.ordering = true;
    }
    let a = app.clone();
    bg(node::order, move |r| {
        {
            let mut s = a.s.borrow_mut();
            s.ordering = false;
            match r {
                Ok(v) => s.order = Some(v),
                Err(e) => { if s.note.is_none() { s.note = Some((format!("Couldn't read your order: {e}"), true)); } }
            }
        }
        a.offset_s.set(crate::utc_offset_s());
        update(&a);
    });
}
fn refresh_all(app: &Rc<App>) { refresh_list(app); refresh_order(app); }

/// Builds the view from what was read last, and draws the page again if it changed.
fn update(app: &Rc<App>) {
    let changed = {
        let mut s = app.s.borrow_mut();
        if !s.saving {
            s.view = s.local.as_ref().map(|l| {
                let order = if l["person"].is_null() { None } else { s.order.as_ref() };
                model::build(l, order, app.now(), app.offset_s.get())
            });
        }
        s.view != s.shown
    };
    if changed { render(app); }
}

fn note(app: &Rc<App>, text: &str, bad: bool) {
    let gen = { let mut s = app.s.borrow_mut(); s.note = Some((text.to_string(), bad)); s.note_gen += 1; s.note_gen };
    render(app);
    if !bad && !app.snapshot {
        let a = app.clone();
        every(3000, move || { let clear = { let mut s = a.s.borrow_mut(); if s.note_gen == gen { s.note = None; true } else { false } }; if clear { render(&a); } false });
    }
}

/* ---------------------------------------------------------------- changing things */

/// Saves `keys` as the order (None: back to the usual order). `shown` is the view to show meanwhile.
fn save_order(app: &Rc<App>, keys: Option<Vec<Key>>, shown: Option<View>) {
    {
        let mut s = app.s.borrow_mut();
        if let Some(v) = shown { s.view = Some(v); s.saving = true; }
        s.note = Some(("Saving…".into(), false));
        s.note_gen += 1;
    }
    render(app);
    let body = model::order_body(keys.as_deref());
    let a = app.clone();
    bg(move || node::set_order(&body), move |r| {
        {
            let mut s = a.s.borrow_mut();
            s.saving = false;
            if let (Ok(ans), Some(old)) = (&r, s.order.as_mut()) { merge_order(old, ans); }
        }
        match r {
            Ok(_) => note(&a, "Saved", false),
            Err(e) => note(&a, &format!("Not saved: {e}"), true),
        }
        update(&a);
        a.s.borrow_mut().ordering = false;
        refresh_order(&a);
    });
}
/// The answer to `order set` is the saved order: its places, in the order read before (which has each place's
/// machines), so the page shows it at once; the next `order` read brings everything else.
fn merge_order(old: &mut Value, ans: &Value) {
    let saved = &ans["order"];
    let Some(entries) = saved["order"].as_array() else { return };
    let before = old["order"]["order"].as_array().cloned().unwrap_or_default();
    let merged: Vec<Value> = entries.iter().map(|e| {
        if e["credits"] == true { return e.clone(); }
        before.iter().find(|b| b["harness"] == e["harness"] && b["label"] == e["label"]).cloned().unwrap_or_else(|| e.clone())
    }).collect();
    old["order"]["order"] = Value::Array(merged);
    old["order"]["set"] = saved.get("set").cloned().unwrap_or(Value::Bool(true));
}

/// What is saved for a view: its places, less this computer's accounts the pavilion hasn't seen yet.
fn saved_keys(v: &View) -> Vec<Key> {
    v.places.iter().filter(|p| !matches!(p, Place::Account(r) if r.unseen)).map(Place::key).collect()
}

fn move_place(app: &Rc<App>, from: usize, to: usize) {
    let Some(mut v) = app.s.borrow().view.clone() else { return };
    if from >= v.places.len() || to >= v.places.len() || from == to { return; }
    let unseen: Vec<Key> = v.places.iter().filter(|p| matches!(p, Place::Account(r) if r.unseen)).map(Place::key).collect();
    let mut keys = v.keys();
    model::move_key(&mut keys, from, to);
    let p = v.places.remove(from);
    v.places.insert(to, p);
    v.order_set = true;
    keys.retain(|k| !unseen.contains(k));
    save_order(app, Some(keys), Some(v));
}
/// Pavilion credits for this computer (WORK-ROUTING §21e): the node keeps the setting; turned on, credits also go last
/// in the order when they aren't there yet. Turned off, the order stays (credits there mean the machines where they're on).
fn set_credits(app: &Rc<App>, on: bool) {
    let a = app.clone();
    bg(move || node::set_local_credits(on), move |res| {
        if let Err(e) = res { note(&a, &e, true); refresh_all(&a); return; }
        let v = a.s.borrow().view.clone();
        match v {
            Some(mut v) if on && v.ordered && !v.credits_in() => {
                v.places.push(Place::Credits);
                v.order_set = true;
                v.credits_here = true;
                let mut keys = saved_keys(&v);
                model::set_credits(&mut keys, true);
                save_order(&a, Some(keys), Some(v));
            }
            _ => { note(&a, if on { "Credits on for this computer" } else { "Credits off for this computer" }, false); refresh_all(&a); }
        }
    });
}

/// Turns one of this computer's accounts off or on, or signs it out ("remove").
fn change(app: &Rc<App>, op: &'static str, r: &Row) {
    let (h, l, title) = (r.harness.clone(), r.label.clone(), r.title());
    let a = app.clone();
    bg(move || node::change(op, &h, &l), move |res| {
        match res {
            Ok(_) => note(&a, match op { "disable" => "Turned off", "enable" => "Turned on", _ => "Signed out" }, false),
            Err(e) => note(&a, &format!("{title}: {e}"), true),
        }
        a.s.borrow_mut().ordering = false;
        refresh_all(&a);
    });
}

/* ---------------------------------------------------------------- the person on this computer */

fn person_sign_in(app: &Rc<App>) {
    match node::sign_in() {
        Err(e) => { app.s.borrow_mut().signin = Some(SignIn { flow: None, url: None, error: Some(e) }); render(app); }
        Ok(flow) => {
            app.s.borrow_mut().signin = Some(SignIn { flow: Some(flow), url: None, error: None });
            render(app);
            let a = app.clone();
            every(200, move || {
                let events: Vec<Value> = {
                    let s = a.s.borrow();
                    match s.signin.as_ref().and_then(|x| x.flow.as_ref()) { Some(f) => f.events.try_iter().collect(), None => return false }
                };
                let mut go_on = true;
                for e in events {
                    let mut s = a.s.borrow_mut();
                    let Some(si) = s.signin.as_mut() else { return false };
                    match e["t"].as_str() {
                        Some("url") => si.url = e["url"].as_str().map(String::from),
                        Some("done") => { s.signin = None; go_on = false; }
                        Some("failed") => { si.flow = None; si.error = Some(e["error"].as_str().unwrap_or("it didn't work").into()); go_on = false; }
                        Some("ended") => { si.flow = None; let said = e["said"].as_str().unwrap_or("").trim(); si.error = Some(if said.is_empty() { "The sign-in stopped.".into() } else { said.into() }); go_on = false; }
                        _ => {}
                    }
                    drop(s);
                    if !go_on { break; }
                }
                render(&a);
                if !go_on { refresh_all(&a); }
                go_on
            });
        }
    }
}
fn person_cancel(app: &Rc<App>) {
    let flow = app.s.borrow_mut().signin.take().and_then(|mut s| s.flow.take());
    if let Some(mut f) = flow { f.cancel(); }
    render(app);
}
fn person_sign_out(app: &Rc<App>) {
    let a = app.clone();
    bg(node::sign_out, move |r| {
        match r { Ok(_) => { a.s.borrow_mut().order = None; note(&a, "Signed out of the pavilion here", false); } Err(e) => note(&a, &e, true) }
        refresh_list(&a);
    });
}

/* ---------------------------------------------------------------- the node itself: start, pause, resume, restart */

/// Runs a node button's commands on a thread of its own (fixed argument lists, model::Step); Pause asks first.
fn control(app: &Rc<App>, act: Action, asked: bool) {
    if let (Some((q, body, yes)), false) = (act.question(), asked) {
        let a = app.clone();
        confirm(app, q, body, yes, false, move || control(&a, act, true));
        return;
    }
    let running = {
        let mut s = app.s.borrow_mut();
        if s.control.is_some() { return; }
        s.control = Some(act);
        s.control_error = None;
        s.view.as_ref().is_some_and(|v| v.node == Node::Running)
    };
    render(app);
    let steps = act.steps(running);
    let a = app.clone();
    bg(move || node::control(&steps), move |r| {
        {
            let mut s = a.s.borrow_mut();
            s.control = None;
            if let Err(e) = r { s.control_error = Some(model::failure(act, &e)); }
        }
        render(&a);
        refresh_list(&a);
    });
}

/* ================================================================ drawing the page */

fn render(app: &Rc<App>) {
    {
        let mut s = app.s.borrow_mut();
        if s.dragging.is_some() { s.pending = true; return; }
        s.pending = false;
        // Keyboard focus on a row (or inside one) comes back to the same place after the page is made again.
        if s.focus.is_none() && !app.snapshot {
            let mut w = unsafe { gtk_root_get_focus(app.win) };
            while !w.is_null() {
                if let Some((_, k)) = s.rows.iter().find(|(r, _)| *r == w) { s.focus = Some(k.clone()); break; }
                w = unsafe { gtk_widget_get_parent(w) };
            }
        }
    }
    clear(app.page);
    let mut rows: Vec<(P, Key)> = vec![];
    {
        let s = app.s.borrow();
        let v = s.view.as_ref();
        add(app.page, header(app, &s, v));
        add(app.page, hairline());
        match v {
            None => {
                let words = match &s.problem { Some(p) => format!("Couldn't read this computer's accounts: {p}"), None => "Reading this computer's accounts…".into() };
                add(app.page, margins(para(&words, &[if s.problem.is_some() { "t-bad" } else { "dim" }]), 20, 0, 20, 0));
            }
            Some(v) => {
                add(app.page, person_line(app, &s, v));
                add(app.page, hairline());
                add(app.page, summary(app, &s, v));
                list(app, v, &mut rows);
                add(app.page, footer(v));
            }
        }
    }
    let focus = {
        let mut s = app.s.borrow_mut();
        s.shown = s.view.clone();
        s.rows = rows;
        s.focus.take().and_then(|k| s.rows.iter().find(|(_, r)| *r == k).map(|(w, _)| *w))
    };
    if let Some(w) = focus { unsafe { gtk_widget_grab_focus(w); } }
}

fn header(app: &Rc<App>, s: &S, v: Option<&View>) -> P {
    let h = margins(bx(V, 4, &[]), 18, 0, 16, 0);
    add(h, label("Accounts", &["title"]));
    let (tone, words) = match v {
        Some(v) => { let (t, w) = model::node_words(v.node, v.paused); (t, w.to_string()) }
        None if s.problem.is_some() => (Tone::Bad, "pavilion-node didn't answer".into()),
        None => (Tone::Off, "…".into()),
    };
    if let Some(v) = v { if v.node != Node::NotJoined { add(h, label(&v.where_line, &["dim"])); } }
    // The node's state, and the button that fits it (model::actions): Start, Resume, or a quiet Pause and Restart.
    let st = bx(H, 7, &[]);
    match s.control {
        Some(act) => {
            let sp = unsafe { gtk_spinner_new() };
            unsafe { gtk_spinner_start(sp) };
            add(st, valign(sp, CENTER));
            add(st, hexpand(para(act.busy(), &["small", "dim"])));
        }
        None => {
            add(st, valign(dot(tone), CENTER));
            add(st, hexpand(para(&words, &["small", "dim"])));
            let (main, beside) = v.map_or((None, None), |v| model::actions(v.node, v.paused));
            if let Some(act) = main {
                let b = button(act.label(), if act == Action::Pause { &["quiet", "small"] } else { &["primary", "small"] });
                if act == Action::Pause { unsafe { gtk_widget_set_tooltip_text(b, cs(model::PAUSE_BODY).as_ptr()) }; }
                let a = app.clone();
                on_click(b, move || control(&a, act, false));
                add(st, valign(b, CENTER));
            }
            if let Some(act) = beside {
                let b = button(act.label(), &["quiet", "small"]);
                let a = app.clone();
                on_click(b, move || control(&a, act, false));
                add(st, valign(b, CENTER));
            }
        }
    }
    add(h, margins(st, 2, 0, 0, 0));
    if v.is_some_and(|v| v.node == Node::NotJoined) {
        let cmd = label(model::JOIN_COMMAND, &["mono"]);
        // Selectable to copy, but not a keyboard stop: a focused label would select itself whole when the window opens.
        unsafe { gtk_label_set_selectable(cmd, TRUE); gtk_widget_set_focusable(cmd, FALSE); }
        add(h, margins(cmd, 2, 0, 0, 15));
    }
    if let Some(e) = &s.control_error { add(h, margins(para(e, &["small", "t-bad"]), 4, 0, 0, 0)); }
    let buttons = margins(bx(H, 6, &[]), 14, 0, 0, 0);
    let plan = button("Add a plan", &["primary"]);
    let key = button("Add an API key", &["secondary"]);
    let joined = v.is_some_and(|v| v.node != Node::NotJoined);
    sensitive(plan, joined);
    sensitive(key, joined);
    let a = app.clone();
    on_click(plan, move || { add_plan_dialog(&a, false); });
    let a = app.clone();
    on_click(key, move || { add_key_dialog(&a); });
    add(buttons, plan);
    add(buttons, key);
    add(h, buttons);
    h
}

fn person_line(app: &Rc<App>, s: &S, v: &View) -> P {
    let outer = margins(bx(V, 4, &[]), 12, 0, 12, 0);
    let line = bx(H, 10, &[]);
    add(outer, line);
    match (&s.signin, &v.person) {
        (Some(si), _) if si.flow.is_some() => {
            add(line, valign(hexpand(para("Allow it in your browser…", &[])), CENTER));
            if let Some(u) = si.url.clone() {
                let b = button("Open the sign-in page", &["inline"]);
                on_click(b, move || node::open_link(&u));
                add(line, valign(b, CENTER));
            }
            let c = button("Cancel", &["quiet", "small"]);
            let a = app.clone();
            on_click(c, move || person_cancel(&a));
            add(line, valign(c, CENTER));
        }
        (_, Some((name, role))) => {
            let who = if role.is_empty() { format!("Signed in as {name}") } else { format!("Signed in as {name} ({role})") };
            add(line, valign(hexpand(para(&who, &[])), CENTER));
            let b = button("Sign out", &["inline", "quiet"]);
            let a = app.clone();
            on_click(b, move || person_sign_out(&a));
            add(line, valign(b, CENTER));
        }
        (_, None) => {
            add(line, valign(hexpand(para("Sign in to set your order", &["dim"])), CENTER));
            let b = button("Sign in", &["inline"]);
            sensitive(b, v.node != Node::NotJoined);
            let a = app.clone();
            on_click(b, move || person_sign_in(&a));
            add(line, valign(b, CENTER));
        }
    }
    if let Some(e) = s.signin.as_ref().and_then(|x| x.error.as_ref()) { add(outer, para(e, &["small", "t-bad"])); }
    outer
}

fn summary(app: &Rc<App>, s: &S, v: &View) -> P {
    let b = margins(bx(V, 6, &[]), 16, 0, 8, 0);
    add(b, para(&v.summary, &["strong"]));
    if v.ordered {
        add(b, para("Drag to set the order. Work uses the first that's ready; when one runs out it moves to the next.", &["small", "dim"]));
        if v.order_set {
            let back = halign(button("Back to the usual order", &["inline", "small"]), START);
            let a = app.clone();
            on_click(back, move || {
                let a2 = a.clone();
                confirm(&a, "Back to the usual order?", "Your accounts by provider (Claude, Codex, Gemini), and no pavilion credits.", "Use the usual order", false,
                    move || save_order(&a2, None, None));
            });
            add(b, back);
        }
    }
    if let Some((n, bad)) = &s.note { add(b, para(n, &["small", if *bad { "t-bad" } else { "t-ok" }])); }
    b
}

fn list(app: &Rc<App>, v: &View, rows: &mut Vec<(P, Key)>) {
    let list = bx(V, 0, &[]);
    if v.places.is_empty() {
        let e = margins(bx(V, 4, &[]), 14, 0, 14, 0);
        add(e, para("No accounts on this computer yet.", &[]));
        add(e, para("Add your Claude, Codex or Gemini plan, or your own API key.", &["small", "dim"]));
        add(list, hairline());
        add(list, e);
    }
    for (i, p) in v.places.iter().enumerate() {
        add(list, hairline());
        let w = match p {
            Place::Account(r) => account_row(app, v, i, r),
            Place::Credits => credits_row(app, v, Some(i), true),
        };
        add(list, w);
        rows.push((w, p.key()));
    }
    if !v.credits_in() {
        add(list, hairline());
        add(list, credits_row(app, v, None, false));
    }
    add(list, hairline());
    add(app.page, list);
}

/// The left column of an ordered row: the drag handle and the place's number.
fn place_column(i: Option<usize>, handle: bool) -> P {
    let c = bx(V, 3, &[]);
    unsafe { gtk_widget_set_size_request(c, 16, -1); }
    let hd = halign(label(if handle { "⠿" } else { " " }, &["handle"]), CENTER);
    if handle { unsafe { gtk_widget_set_cursor_from_name(hd, c"grab".as_ptr()); gtk_widget_set_tooltip_text(hd, c"Drag to move, or Alt+Up and Alt+Down".as_ptr()); } }
    add(c, hd);
    add(c, halign(label(&i.map(|i| (i + 1).to_string()).unwrap_or_default(), &["num"]), CENTER));
    c
}

fn account_row(app: &Rc<App>, v: &View, i: usize, r: &Row) -> P {
    let row = bx(H, 12, &["row"]);
    if r.state == "disabled" { class(row, "off"); }
    let movable = v.ordered && !r.unseen;
    if v.ordered { add(row, valign(place_column(Some(i), movable), START)); }
    let main = hexpand(bx(V, 6, &[]));
    add(row, main);

    // The title and the state share a line (the state keeps its words; a long title gives way), the kind under them.
    let names = bx(V, 2, &[]);
    let top = bx(H, 10, &[]);
    let title = hexpand(label(&r.title(), &["rowtitle"]));
    unsafe { gtk_label_set_ellipsize(title, ELLIPSIZE_END); }
    add(top, title);
    let state = valign(bx(H, 7, &[]), CENTER);
    add(state, dot(r.tone));
    add(state, label(&r.words, &["small", match r.tone { Tone::Busy => "t-busy", Tone::Warn => "t-warn", Tone::Bad => "t-bad", _ => "dim" }]));
    add(top, state);
    add(names, top);
    add(names, para(&r.kind_line(), &["small", "dim"]));
    add(main, names);

    if !r.meters.is_empty() {
        let ms = margins(bx(V, 9, &[]), 4, 0, 0, 0);
        for m in &r.meters { add(ms, meter(m)); }
        add(main, ms);
    }
    if !r.detail.is_empty() { add(main, para(&r.detail, &["tiny", "dim"])); }
    if r.unseen { add(main, para("Not seen by the pavilion yet", &["tiny", "t-warn"])); }
    if r.here {
        let acts = margins(bx(H, 18, &[]), 2, 0, 0, 0);
        let off = r.state == "disabled";
        let t = button(if off { "Turn on" } else { "Turn off" }, &["inline", "small", "quiet"]);
        let (a, row_c) = (app.clone(), r.clone());
        on_click(t, move || change(&a, if off { "enable" } else { "disable" }, &row_c));
        add(acts, t);
        let so = button("Sign out", &["inline", "small", "danger"]);
        let (a, row_c) = (app.clone(), r.clone());
        on_click(so, move || {
            let body = if row_c.auth == "api-key" { "Its key is deleted here." } else { "Its sign-in is deleted here." };
            let (a2, r2) = (a.clone(), row_c.clone());
            confirm(&a, &format!("Sign out of {} on this computer?", row_c.title()), body, "Sign out", true, move || change(&a2, "remove", &r2));
        });
        add(acts, so);
        add(main, acts);
    }
    if movable { orderable(app, row, r.key(), &r.title()); }
    row
}

fn credits_row(app: &Rc<App>, v: &View, i: Option<usize>, on: bool) -> P {
    let row = bx(H, 12, &["row"]);
    if v.ordered { add(row, valign(place_column(i, on), START)); }
    let main = hexpand(bx(V, 3, &[]));
    add(main, label("Then pavilion credits", &["rowtitle"]));
    add(main, para(&v.credits_words(), &["small", "dim"]));
    add(row, main);
    let sw = valign(unsafe { gtk_switch_new() }, CENTER);
    unsafe { gtk_switch_set_active(sw, v.credits_here as Gbool); }
    a11y_label(sw, "Pavilion credits on this computer");
    let a = app.clone();
    // Connected after the switch is set, so only the person's own change saves.
    on1(sw, "notify::active", move || { let on = unsafe { gtk_switch_get_active(sw) } != 0; let a2 = a.clone(); idle(move || set_credits(&a2, on)); });
    add(row, sw);
    if on && i.is_some() { orderable(app, row, Key::Credits, "Then pavilion credits"); }
    row
}

/// A row that can be moved: dragged onto another row (above or below its middle), or Alt+Up / Alt+Down while it (or
/// something in it) has the keyboard focus. Either saves the order at once.
fn orderable(app: &Rc<App>, row: P, key: Key, title: &str) {
    unsafe { gtk_widget_set_focusable(row, TRUE); }
    a11y_label(row, &format!("{title}: Alt+Up or Alt+Down to move it"));
    let index_of = |app: &Rc<App>, k: &Key| app.s.borrow().view.as_ref().and_then(|v| v.places.iter().position(|p| p.key() == *k));

    let (a, k) = (app.clone(), key.clone());
    on_key(row, false, move |kv, state| {
        if state & ALT_MASK == 0 || !(kv == KEY_UP || kv == KEY_DOWN) { return false; }
        let Some(i) = index_of(&a, &k) else { return true };
        let n = a.s.borrow().view.as_ref().map(|v| v.places.len()).unwrap_or(0);
        let to = if kv == KEY_UP { i.checked_sub(1) } else { (i + 1 < n).then_some(i + 1) };
        if let Some(to) = to {
            let unseen = matches!(a.s.borrow().view.as_ref().map(|v| &v.places[to]), Some(Place::Account(r)) if r.unseen);
            if !unseen {
                a.s.borrow_mut().focus = Some(k.clone());
                let a2 = a.clone();
                idle(move || move_place(&a2, i, to));
            }
        }
        true
    });

    unsafe {
        let src = gtk_drag_source_new();
        gtk_drag_source_set_actions(src, ACTION_MOVE);
        let grab = Rc::new(Cell::new((0.0f64, 0.0f64)));
        let (a, k, g) = (app.clone(), key.clone(), grab.clone());
        let prepare: Box<dyn Fn(f64, f64) -> P> = Box::new(move |x: f64, y: f64| -> P {
            g.set((x, y));
            a.s.borrow_mut().dragging = Some(k.clone());
            gdk_content_provider_new_typed(G_TYPE_STRING, c"pavilion-accounts-row".as_ptr())
        });
        connect(src, "prepare", prepare, tr_prepare::<Box<dyn Fn(f64, f64) -> P>> as *const c_void);
        let g = grab.clone();
        let begin: Box<dyn Fn(P)> = Box::new(move |src: P| {
            let p = gtk_widget_paintable_new(row);
            let (x, y) = g.get();
            gtk_drag_source_set_icon(src, p, x as c_int, y as c_int);
            g_object_unref(p);
            class(row, "dragging");
        });
        connect(src, "drag-begin", begin, tr_begin::<Box<dyn Fn(P)>> as *const c_void);
        let a = app.clone();
        let end: Box<dyn Fn()> = Box::new(move || {
            unclass(row, "dragging");
            let pending = { let mut s = a.s.borrow_mut(); s.dragging = None; s.pending };
            if pending { let a2 = a.clone(); idle(move || render(&a2)); }
        });
        connect(src, "drag-end", end, tr_end::<Box<dyn Fn()>> as *const c_void);
        gtk_widget_add_controller(row, src);

        let target = gtk_drop_target_new(G_TYPE_STRING, ACTION_MOVE);
        let a = app.clone();
        let motion: Box<dyn Fn(f64, f64) -> c_uint> = Box::new(move |_x: f64, y: f64| {
            if a.s.borrow().dragging.is_none() { return 0; }
            let before = y < gtk_widget_get_height(row) as f64 / 2.0;
            unclass(row, if before { "drop-after" } else { "drop-before" });
            class(row, if before { "drop-before" } else { "drop-after" });
            ACTION_MOVE
        });
        let motion = Rc::new(motion);
        let m2 = motion.clone();
        let enter: Box<dyn Fn(f64, f64) -> c_uint> = Box::new(move |x, y| m2(x, y));
        connect(target, "enter", enter, tr_motion::<Box<dyn Fn(f64, f64) -> c_uint>> as *const c_void);
        let m3 = motion.clone();
        let mv: Box<dyn Fn(f64, f64) -> c_uint> = Box::new(move |x, y| m3(x, y));
        connect(target, "motion", mv, tr_motion::<Box<dyn Fn(f64, f64) -> c_uint>> as *const c_void);
        on(target, "leave", move || { unclass(row, "drop-before"); unclass(row, "drop-after"); });
        let (a, k) = (app.clone(), key);
        let drop_: Box<dyn Fn(f64, f64) -> bool> = Box::new(move |_x: f64, y: f64| {
            unclass(row, "drop-before");
            unclass(row, "drop-after");
            let Some(from_key) = a.s.borrow().dragging.clone() else { return false };
            let (Some(from), Some(at)) = (index_of(&a, &from_key), index_of(&a, &k)) else { return false };
            let after = y >= gtk_widget_get_height(row) as f64 / 2.0;
            let p = if after { at + 1 } else { at };
            let to = if p > from { p - 1 } else { p };
            if to != from {
                // The page is drawn again when the drag ends (the dragged row must live until then).
                let a2 = a.clone();
                idle(move || move_place(&a2, from, to));
            }
            true
        });
        connect(target, "drop", drop_, tr_drop::<Box<dyn Fn(f64, f64) -> bool>> as *const c_void);
        gtk_widget_add_controller(row, target);
    }
}

fn pct(p: f64) -> String { if p >= 99.95 || (p.round() - p).abs() < 0.05 { format!("{:.0}\u{a0}%", p) } else { format!("{:.1}\u{a0}%", p) } }

fn meter(m: &Meter) -> P {
    let b = bx(V, 5, &[]);
    let top = bx(H, 8, &[]);
    add(top, hexpand(label(&m.name, &["small"])));
    if let Some(p) = m.pct {
        add(top, valign(label(&pct(p), &["small", "strong", "tnum", match m.tone { Tone::Warn => "t-warn", Tone::Bad => "t-bad", _ => "x" }]), END));
    }
    if !m.resets.is_empty() {
        let r = label(&m.resets, &["small", "dim"]);
        unsafe { gtk_label_set_ellipsize(r, ELLIPSIZE_END); }
        add(top, r);
    }
    add(b, top);
    let bar = unsafe { gtk_progress_bar_new() };
    unsafe { gtk_progress_bar_set_fraction(bar, m.pct.unwrap_or(0.0).clamp(0.0, 100.0) / 100.0); }
    class(bar, tone_class(m.tone));
    a11y_label(bar, &format!("{}: {}", m.name, m.pct.map(pct).unwrap_or_else(|| m.resets.clone())));
    add(b, hexpand(bar));
    b
}

fn footer(v: &View) -> P {
    let f = margins(bx(V, 4, &[]), 16, 0, 22, 0);
    add(f, para(&v.terms, &["tiny", "dim"]));
    add(f, para("Sign-ins and keys stay on this computer; the pavilion sees labels, states and usage only.", &["tiny", "dim"]));
    f
}

/* ================================================================ dialogs */

/// A modal window over the main one, with a flat page in it. Escape closes it.
fn dialog(app: &Rc<App>, title: &str, width: c_int) -> (P, P) {
    unsafe {
        let w = gtk_window_new();
        gtk_window_set_title(w, cs(title).as_ptr());
        gtk_window_set_transient_for(w, app.win);
        gtk_window_set_modal(w, TRUE);
        gtk_window_set_default_size(w, width, -1);
        class(w, "pav");
        if app.snapshot { gtk_window_set_decorated(w, FALSE); } else { flat_titlebar(w); }
        // The outer box is what a snapshot draws (a widget's margins are outside it).
        let outer = bx(V, 0, &["page"]);
        let page = margins(bx(V, 14, &[]), 22, 24, 22, 24);
        add(outer, page);
        gtk_window_set_child(w, outer);
        on_key(w, true, move |kv, _| { if kv == KEY_ESCAPE { gtk_window_close(w); true } else { false } });
        (w, page)
    }
}
fn flat_titlebar(w: P) {
    unsafe {
        let hb = gtk_header_bar_new();
        gtk_header_bar_set_title_widget(hb, gtk_label_new(c"".as_ptr()));
        class(hb, "pav-bar");
        gtk_window_set_titlebar(w, hb);
    }
}
fn buttons_row() -> P { halign(margins(bx(H, 8, &[]), 6, 0, 0, 0), END) }

fn confirm(app: &Rc<App>, question: &str, body: &str, yes: &str, danger: bool, on_yes: impl Fn() + 'static) {
    let (w, page) = dialog(app, question, 400);
    add(page, para(question, &["title2"]));
    add(page, para(body, &["dim"]));
    let row = buttons_row();
    let no = button("Cancel", &["quiet"]);
    on_click(no, move || unsafe { gtk_window_destroy(w) });
    let ok = button(yes, if danger { &["primary", "danger"] } else { &["primary"] });
    on_click(ok, move || { on_yes(); unsafe { gtk_window_destroy(w) } });
    add(row, no);
    add(row, ok);
    add(page, row);
    unsafe { gtk_window_present(w); gtk_widget_grab_focus(no); }
}

/// Three choices side by side, one of them chosen (Claude / Codex / Gemini, or the API keys' vendors). Returns the box
/// and the buttons; `enabled[i]` false greys one out with `why` under its name.
fn segmented(names: &[&str; 3], enabled: [bool; 3], why: &str, chosen: &Rc<Cell<usize>>, changed: impl Fn() + 'static) -> P {
    let seg = bx(H, 0, &["seg"]);
    unsafe { gtk_box_set_homogeneous(seg, TRUE); }
    let changed = Rc::new(changed);
    let mut first: P = std::ptr::null_mut();
    for (i, n) in names.iter().enumerate() {
        let b = unsafe { gtk_toggle_button_new() };
        let inner = bx(V, 1, &[]);
        add(inner, halign(label(n, &[]), CENTER));
        if !enabled[i] { add(inner, halign(label(why, &["tiny"]), CENTER)); }
        unsafe {
            gtk_button_set_child(b, inner);
            if first.is_null() { first = b } else { gtk_toggle_button_set_group(b, first) }
            if chosen.get() == i { gtk_toggle_button_set_active(b, TRUE); }
        }
        sensitive(b, enabled[i]);
        let (c, ch) = (chosen.clone(), changed.clone());
        on(b, "toggled", move || { if unsafe { gtk_toggle_button_get_active(b) } != 0 { c.set(i); ch(); } });
        add(seg, b);
    }
    seg
}

struct PlanDialog {
    win: P,
    closed: Cell<bool>,
    flow: RefCell<Option<Flow>>,
    form: P,
    run: P,
    run_title: P,
    buffer: P,
    view: P,
    end_mark: P,
    url_button: P,
    url: RefCell<Option<String>>,
    error: P,
    again: P,
    cancel: P,
    code: P,
    send: P,
    done: Cell<bool>,
}
impl PlanDialog {
    fn append(self: &Rc<Self>, text: &str) {
        let mut t = text.trim_end_matches(['\r', '\n']).to_string();
        t.push('\n');
        let c = cs(&t);
        unsafe {
            let mut it = TextIter([0; 256]);
            gtk_text_buffer_get_end_iter(self.buffer, &mut it);
            gtk_text_buffer_insert(self.buffer, &mut it, c.as_ptr(), -1);
        }
        // To the last line once GTK has laid the new text out (an idle after its layout pass).
        let d = self.clone();
        idle(move || if !d.closed.get() { unsafe { gtk_text_view_scroll_to_mark(d.view, d.end_mark, 0.0, FALSE, 0.0, 0.0) } });
    }
    fn failed(&self, why: &str) {
        set_text(self.error, why);
        visible(self.error, true);
        visible(self.again, true);
        unsafe { gtk_button_set_label(self.cancel, c"Close".as_ptr()); }
        sensitive(self.code, false);
        sensitive(self.send, false);
    }
}

fn add_plan_dialog(app: &Rc<App>, sample: bool) -> P {
    let installed = app.s.borrow().view.as_ref().map(|v| v.installed).unwrap_or([true; 3]);
    let (w, page) = dialog(app, "Add a plan", 460);
    let chosen = Rc::new(Cell::new(installed.iter().position(|x| *x).unwrap_or(0)));

    // The form: provider and label.
    let form = bx(V, 14, &[]);
    add(form, para("Add a plan", &["title2"]));
    add(form, para("Sign in to your Claude, Codex or Gemini plan. The sign-in runs here and stays on this computer.", &["dim"]));
    let label_entry = entry("work");
    let hint = para("A short lower-case name: letters, digits, - and _.", &["tiny", "dim"]);
    let start = button("Start", &["primary"]);
    let check = Rc::new(move |chosen: usize| {
        let l = editable_text(label_entry);
        let bad = !l.is_empty() && !model::label_ok(&l);
        if bad { class(hint, "t-bad"); unclass(hint, "dim"); } else { unclass(hint, "t-bad"); class(hint, "dim"); }
        sensitive(start, model::label_ok(&l) && installed[chosen]);
    });
    let pf = bx(V, 8, &[]);
    add(pf, label("PROVIDER", &["heading"]));
    let (c2, ch) = (chosen.clone(), check.clone());
    add(pf, segmented(&["Claude", "Codex", "Gemini"], installed, "install it first", &chosen, move || ch(c2.get())));
    add(form, pf);
    let lf = bx(V, 6, &[]);
    add(lf, label("LABEL", &["heading"]));
    add(lf, label_entry);
    add(lf, hint);
    add(form, lf);
    if !installed.iter().any(|x| *x) { add(form, para("Install Claude Code, Codex or the Gemini CLI on this computer first.", &["small", "t-warn"])); }
    let row = buttons_row();
    let cancel1 = button("Cancel", &["quiet"]);
    on_click(cancel1, move || unsafe { gtk_window_destroy(w) });
    add(row, cancel1);
    add(row, start);
    add(form, row);
    add(page, form);
    check(chosen.get());
    let (c2, ch) = (chosen.clone(), check.clone());
    on(label_entry, "changed", move || ch(c2.get()));

    // The sign-in, once started: what the provider says, its link, a field for a code.
    let run = bx(V, 12, &[]);
    let run_title = para("", &["title2"]);
    add(run, run_title);
    add(run, para("The provider's own sign-in, running on this computer.", &["small", "dim"]));
    let tv = unsafe { gtk_text_view_new() };
    let buffer = unsafe { gtk_text_view_get_buffer(tv) };
    let end_mark = unsafe {
        gtk_text_view_set_editable(tv, FALSE);
        gtk_text_view_set_cursor_visible(tv, FALSE);
        gtk_text_view_set_monospace(tv, TRUE);
        gtk_text_view_set_wrap_mode(tv, GTK_WRAP_WORD_CHAR);
        gtk_text_view_set_left_margin(tv, 10);
        gtk_text_view_set_right_margin(tv, 10);
        gtk_text_view_set_top_margin(tv, 8);
        gtk_text_view_set_bottom_margin(tv, 8);
        let mut it = TextIter([0; 256]);
        gtk_text_buffer_get_end_iter(buffer, &mut it);
        gtk_text_buffer_create_mark(buffer, std::ptr::null(), &it, FALSE)
    };
    class(tv, "mono");
    a11y_label(tv, "What the sign-in says");
    let scroll = unsafe { gtk_scrolled_window_new() };
    unsafe {
        gtk_scrolled_window_set_policy(scroll, POLICY_NEVER, POLICY_AUTOMATIC);
        gtk_scrolled_window_set_min_content_height(scroll, 190);
        gtk_scrolled_window_set_child(scroll, tv);
    }
    add(run, scroll);
    let url_button = halign(button("Open the sign-in page", &["primary"]), START);
    visible(url_button, false);
    add(run, url_button);
    let code_row = bx(H, 8, &[]);
    let code = hexpand(entry("Paste a code here, if it asks for one"));
    let send = button("Send", &["secondary"]);
    sensitive(send, false);
    add(code_row, code);
    add(code_row, valign(send, CENTER));
    add(run, code_row);
    let error = para("", &["small", "t-bad"]);
    visible(error, false);
    add(run, error);
    let row = buttons_row();
    let again = button("Try again", &["quiet"]);
    visible(again, false);
    let cancel = button("Cancel", &["quiet"]);
    add(row, again);
    add(row, cancel);
    add(run, row);
    visible(run, false);
    add(page, run);

    let terms = app.s.borrow().view.as_ref().map(|v| v.terms.clone()).unwrap_or_default();
    add(page, margins(para(&terms, &["tiny", "dim"]), 4, 0, 0, 0));

    let d = Rc::new(PlanDialog { win: w, closed: Cell::new(false), flow: RefCell::new(None), form, run, run_title, buffer, view: tv, end_mark, url_button,
        url: RefCell::new(None), error, again, cancel, code, send, done: Cell::new(false) });

    let d2 = d.clone();
    on(w, "destroy", move || { d2.closed.set(true); let f = d2.flow.borrow_mut().take(); drop(f); });
    let d2 = d.clone();
    on_click(cancel, move || {
        let f = d2.flow.borrow_mut().take();
        if let Some(mut f) = f { f.cancel(); }
        unsafe { gtk_window_destroy(d2.win) }
    });
    let d2 = d.clone();
    on_click(url_button, move || { if let Some(u) = d2.url.borrow().clone() { node::open_link(&u) } });
    let d2 = d.clone();
    on(code, "changed", move || sensitive(d2.send, !editable_empty(d2.code)));
    let d2 = d.clone();
    let send_code = Rc::new(move || {
        if editable_empty(d2.code) { return; }
        let line = editable_text(d2.code);
        set_editable(d2.code, "");
        if let Some(f) = d2.flow.borrow_mut().as_mut() { f.send(&line); }
    });
    let sc = send_code.clone();
    on_click(send, move || sc());
    on(code, "activate", move || send_code());
    let d2 = d.clone();
    on_click(again, move || {
        visible(d2.run, false);
        visible(d2.form, true);
        unsafe { gtk_text_buffer_set_text(d2.buffer, c"".as_ptr(), 0); }
    });

    let (a, d2, c2) = (app.clone(), d.clone(), chosen.clone());
    let begin = Rc::new(move || {
        let (h, l) = (model::PROVIDERS[c2.get()], editable_text(label_entry));
        if !model::label_ok(&l) { return; }
        set_text(d2.run_title, &format!("Signing in to {} · {l}", model::provider_name(h)));
        visible(d2.form, false);
        visible(d2.run, true);
        visible(d2.error, false);
        visible(d2.again, false);
        visible(d2.url_button, false);
        unsafe { gtk_button_set_label(d2.cancel, c"Cancel".as_ptr()); }
        sensitive(d2.code, true);
        unsafe { gtk_widget_grab_focus(d2.code); }
        match node::add_plan(h, &l) {
            Err(e) => d2.failed(&e),
            Ok(f) => {
                *d2.flow.borrow_mut() = Some(f);
                let (a, d3, title) = (a.clone(), d2.clone(), format!("{} · {l}", model::provider_name(h)));
                every(150, move || {
                    if d3.closed.get() { return false; }
                    let events: Vec<Value> = match d3.flow.borrow().as_ref() { Some(f) => f.events.try_iter().collect(), None => return false };
                    for e in events { if !plan_event(&a, &d3, &e, &title) { return false; } }
                    true
                });
            }
        }
    });
    let b2 = begin.clone();
    on_click(start, move || b2());
    on(label_entry, "activate", move || { if unsafe { gtk_widget_get_mapped(start) } != 0 && editable_text(label_entry).len() > 0 { begin() } });

    if sample {
        set_editable(label_entry, "work");
        set_text(d.run_title, "Signing in to Claude · work");
        visible(form, false);
        visible(run, true);
        unsafe { gtk_window_present(w); }
        for e in [
            serde_json::json!({ "t": "text", "text": "Claude Code can be used with your Claude subscription or billed based on API usage." }),
            serde_json::json!({ "t": "text", "text": "Opening the browser to sign in…" }),
            serde_json::json!({ "t": "text", "text": "Browser didn't open? Use the url below to sign in:\n\nhttps://claude.ai/oauth/authorize?code=true&client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_type=code&redirect_uri=…" }),
            serde_json::json!({ "t": "url", "url": "https://claude.ai/oauth/authorize?code=true" }),
            serde_json::json!({ "t": "text", "text": "\nPaste code here if prompted >" }),
        ] { plan_event(app, &d, &e, "Claude · work"); }
    } else {
        unsafe { gtk_window_present(w); gtk_widget_grab_focus(label_entry); }
    }
    w
}
/// One line from `accounts add … --app`; false once the sign-in is over.
fn plan_event(app: &Rc<App>, d: &Rc<PlanDialog>, e: &Value, title: &str) -> bool {
    match e["t"].as_str() {
        Some("text") => { d.append(e["text"].as_str().unwrap_or("")); true }
        Some("url") => { *d.url.borrow_mut() = e["url"].as_str().map(String::from); visible(d.url_button, true); true }
        Some("done") => {
            d.done.set(true);
            d.flow.borrow_mut().take();
            unsafe { gtk_window_destroy(d.win) }
            note(app, &format!("Added {title}"), false);
            app.s.borrow_mut().ordering = false;
            refresh_all(app);
            false
        }
        Some("failed") => { d.flow.borrow_mut().take(); d.failed(e["error"].as_str().unwrap_or("It didn't work.")); false }
        Some("ended") => {
            d.flow.borrow_mut().take();
            if !d.done.get() { let said = e["said"].as_str().unwrap_or("").trim(); d.failed(if said.is_empty() { "The sign-in stopped." } else { said }); }
            false
        }
        _ => true,
    }
}

fn add_key_dialog(app: &Rc<App>) -> P {
    let (w, page) = dialog(app, "Add an API key", 460);
    let closed = Rc::new(Cell::new(false));
    let c2 = closed.clone();
    on(w, "destroy", move || c2.set(true));
    add(page, para("Add an API key", &["title2"]));
    let chosen = Rc::new(Cell::new(0usize));
    let used_by = |i: usize| format!("Used by {} for your work, in your order. Each use is billed to your key.", ["Claude Code", "Codex", "the Gemini CLI"][i]);
    let usage = para(&used_by(0), &["small", "dim"]);
    let name = entry("work");
    let hint = para("A short lower-case name: letters, digits, - and _.", &["tiny", "dim"]);
    let key = unsafe { gtk_password_entry_new() };
    unsafe { gtk_password_entry_set_show_peek_icon(key, TRUE); }
    a11y_label(key, "API key");
    let save = button("Save", &["primary"]);
    let check = Rc::new(move || {
        let l = editable_text(name);
        let bad = !l.is_empty() && !model::label_ok(&l);
        if bad { class(hint, "t-bad"); unclass(hint, "dim"); } else { unclass(hint, "t-bad"); class(hint, "dim"); }
        sensitive(save, model::label_ok(&l) && !editable_empty(key));
    });
    let vf = bx(V, 8, &[]);
    add(vf, label("VENDOR", &["heading"]));
    let (c3, u2) = (chosen.clone(), usage);
    add(vf, segmented(&["Anthropic", "OpenAI", "Google"], [true; 3], "", &chosen, move || set_text(u2, &used_by(c3.get()))));
    add(vf, usage);
    add(page, vf);
    let lf = bx(V, 6, &[]);
    add(lf, label("LABEL", &["heading"]));
    add(lf, name);
    add(lf, hint);
    add(page, lf);
    let kf = bx(V, 6, &[]);
    add(kf, label("KEY", &["heading"]));
    add(kf, key);
    add(kf, para("Kept on this computer only. The pavilion never sees it.", &["tiny", "dim"]));
    add(page, kf);
    let error = para("", &["small", "t-bad"]);
    visible(error, false);
    add(page, error);
    let row = buttons_row();
    let cancel = button("Cancel", &["quiet"]);
    on_click(cancel, move || unsafe { gtk_window_destroy(w) });
    add(row, cancel);
    add(row, save);
    add(page, row);
    check();
    let ch = check.clone();
    on(name, "changed", move || ch());
    let ch = check.clone();
    on(key, "changed", move || ch());

    let a = app.clone();
    let go = Rc::new(move || {
        let l = editable_text(name);
        if !model::label_ok(&l) || editable_empty(key) { return; }
        let h = model::PROVIDERS[chosen.get()];
        // The key leaves the field at once; this copy goes to the node's stdin and is wiped (node::add_key wipes its own).
        let secret = editable_text(key);
        set_editable(key, "");
        sensitive(save, false);
        visible(error, false);
        let (a, closed, title) = (a.clone(), closed.clone(), format!("{} · {l}", model::provider_name(h)));
        bg(move || { let r = node::add_key(h, &l, &secret); wipe(secret); r }, move |r| match r {
            Ok(_) => {
                if !closed.get() { unsafe { gtk_window_destroy(w) } }
                note(&a, &format!("Added {title}"), false);
                a.s.borrow_mut().ordering = false;
                refresh_all(&a);
            }
            Err(e) => { if !closed.get() { set_text(error, &e); visible(error, true); } }
        });
    });
    let g = go.clone();
    on_click(save, move || g());
    on(key, "activate", move || go());
    unsafe { gtk_window_present(w); gtk_widget_grab_focus(name); }
    w
}
fn wipe(s: String) {
    let mut b = s.into_bytes();
    for x in b.iter_mut() { unsafe { std::ptr::write_volatile(x, 0) } }
}

/* ================================================================ main */

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> { args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str) }

pub fn main(args: &[String]) -> i32 {
    let snapshot = arg(args, "--snapshot").map(String::from);
    let forced_dark = args.iter().any(|a| a == "--dark");
    let read = |p: &str| -> Result<Value, String> { serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?).map_err(|e| format!("{p}: {e}")) };
    let (mut local, mut order) = (None, None);
    if snapshot.is_some() {
        let Some(from) = arg(args, "--from") else { eprintln!("--snapshot needs --from local.json [--order order.json]"); return 2 };
        match read(from) { Ok(v) => local = Some(v), Err(e) => { eprintln!("{e}"); return 2 } }
        if let Some(o) = arg(args, "--order") { match read(o) { Ok(v) => order = Some(v), Err(e) => { eprintln!("{e}"); return 2 } } }
    }
    if unsafe { gtk_init_check() } == 0 {
        eprintln!("No display to open a window on. Run it in a desktop session, or: pavilion-accounts --text");
        return 1;
    }
    let width = arg(args, "--width").and_then(|w| w.parse().ok()).unwrap_or(560);
    let height = arg(args, "--height").and_then(|w| w.parse().ok()).unwrap_or(if snapshot.is_some() { 800 } else { 760 });
    let dark = forced_dark || system_dark();
    if snapshot.is_some() {
        // Pictures for the docs look the same everywhere: the pavilion's sans, whatever this desktop uses.
        unsafe { g_object_set(gtk_settings_get_default(), c"gtk-font-name".as_ptr(), c"Inter 10.5".as_ptr(), std::ptr::null::<c_char>()); }
    }
    apply_style(dark);

    let win = unsafe { gtk_window_new() };
    unsafe {
        gtk_window_set_title(win, c"Accounts".as_ptr());
        gtk_window_set_icon_name(win, c"pavilion-accounts".as_ptr());
        gtk_window_set_default_size(win, width, height);
        gtk_widget_set_size_request(win, 340, 360);
    }
    class(win, "pav");
    if snapshot.is_some() { unsafe { gtk_window_set_decorated(win, FALSE) } } else { flat_titlebar(win); }
    let root = bx(V, 0, &["page"]);
    let scroll = unsafe { gtk_scrolled_window_new() };
    unsafe {
        gtk_scrolled_window_set_policy(scroll, POLICY_NEVER, POLICY_AUTOMATIC);
        gtk_widget_set_vexpand(scroll, TRUE);
    }
    let side = if width < 480 { 18 } else { 26 };
    let page = margins(bx(V, 0, &[]), 0, side, 0, side);
    unsafe { gtk_scrolled_window_set_child(scroll, page); }
    add(root, scroll);
    unsafe { gtk_window_set_child(win, root); }

    let fixed = snapshot.is_some().then_some(1_796_133_600_000u64); // 2026-12-01T14:00:00Z, the fixtures' time
    let app = Rc::new(App { win, page, snapshot: snapshot.is_some(), now_fixed: fixed, offset_s: Cell::new(if fixed.is_some() { 0 } else { crate::utc_offset_s() }), s: RefCell::new(S::default()) });

    if let Some(out) = snapshot {
        {
            let mut s = app.s.borrow_mut();
            s.local = local;
            s.order = order;
            // The node's button mid-command, or after one failed: `--busy start`, `--failed "<why>"`.
            if arg(args, "--busy").is_some() { s.control = Some(Action::Start); }
            if let Some(e) = arg(args, "--failed") { s.control_error = Some(model::failure(Action::Start, &model::plain_error(e))); }
        }
        update(&app);
        unsafe { gtk_window_present(win); }
        let target = match arg(args, "--dialog") {
            Some("plan") => { let d = add_plan_dialog(&app, true); unsafe { gtk_window_present(d) }; d }
            Some("plan-form") => add_plan_dialog(&app, false),
            Some("key") => add_key_dialog(&app),
            _ => root,
        };
        let shot = if target == root { root } else { unsafe { gtk_widget_get_first_child(target) } };
        let scale = arg(args, "--scale").and_then(|s| s.parse::<f32>().ok()).unwrap_or(1.0).clamp(1.0, 3.0);
        return match picture(win, if target == root { win } else { target }, shot, &out, scale) {
            Ok(()) => { println!("{out}"); 0 }
            Err(e) => { eprintln!("{e}"); 1 }
        };
    }

    // The window: follows the desktop's light or dark unless --dark, and reads the node now and then.
    if !forced_dark {
        unsafe {
            let src = g_settings_schema_source_get_default();
            let id = c"org.gnome.desktop.interface";
            let schema = if src.is_null() { std::ptr::null_mut() } else { g_settings_schema_source_lookup(src, id.as_ptr(), TRUE) };
            if !schema.is_null() {
                g_settings_schema_unref(schema);
                let settings = g_settings_new(id.as_ptr()); // kept for the window's life
                on1(settings, "changed::color-scheme", || apply_style(system_dark()));
                on1(settings, "changed::gtk-theme", || apply_style(system_dark()));
            }
        }
    }
    let lp = unsafe { g_main_loop_new(std::ptr::null_mut(), FALSE) };
    let close: Box<dyn Fn() -> bool> = Box::new(move || { unsafe { g_main_loop_quit(lp) }; false });
    connect(win, "close-request", close, tr_close::<Box<dyn Fn() -> bool>> as *const c_void);
    render(&app);
    refresh_all(&app);
    let a = app.clone();
    every(5_000, move || { refresh_list(&a); update(&a); true });
    let a = app.clone();
    every(30_000, move || { refresh_order(&a); true });
    unsafe {
        gtk_window_present(win);
        g_main_loop_run(lp);
    }
    // Leaving with a sign-in still going cancels it (Flow's drop), so nothing is kept half done.
    app.s.borrow_mut().signin.take();
    0
}

/// Draws `widget` (shown in `window`, a toplevel) to a PNG, once GTK has laid it out.
fn picture(main: P, window: P, widget: P, path: &str, scale: f32) -> Result<(), String> {
    unsafe {
        let start = std::time::Instant::now();
        let mut mapped_at: Option<std::time::Instant> = None;
        while start.elapsed() < std::time::Duration::from_secs(10) {
            while g_main_context_iteration(std::ptr::null_mut(), FALSE) != 0 {}
            if mapped_at.is_none() && gtk_widget_get_mapped(window) != 0 && gtk_widget_get_mapped(main) != 0 { mapped_at = Some(std::time::Instant::now()); }
            if mapped_at.is_some_and(|t| t.elapsed() > std::time::Duration::from_millis(600)) { break; }
            std::thread::sleep(std::time::Duration::from_millis(8));
        }
        if mapped_at.is_none() { return Err("the window never showed (no display?)".into()); }
        let (w, h) = (gtk_widget_get_width(widget), gtk_widget_get_height(widget));
        if w <= 0 || h <= 0 { return Err("nothing to draw".into()); }
        let paintable = gtk_widget_paintable_new(widget);
        let snap = gtk_snapshot_new();
        gtk_snapshot_scale(snap, scale, scale);
        gdk_paintable_snapshot(paintable, snap, w as f64, h as f64);
        g_object_unref(paintable);
        let node = gtk_snapshot_free_to_node(snap);
        if node.is_null() { return Err("nothing was drawn".into()); }
        let renderer = gtk_native_get_renderer(gtk_widget_get_native(widget));
        let rect = Rect { x: 0.0, y: 0.0, w: w as f32 * scale, h: h as f32 * scale };
        let tex = gsk_renderer_render_texture(renderer, node, &rect);
        gsk_render_node_unref(node);
        if tex.is_null() { return Err("couldn't render".into()); }
        let ok = gdk_texture_save_to_png(tex, cs(path).as_ptr()) != 0;
        g_object_unref(tex);
        if ok { Ok(()) } else { Err(format!("couldn't write {path}")) }
    }
}
