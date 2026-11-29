//! Native Win32 window for `tapetum ui`.
//!
//! The window asks the same engine as the command line and the MCP server
//! (`crate::session`): the functions, names, strings and listings shown are
//! what `tapetum functions`, `strings` and `disasm` print, and "Pseudo-C" is
//! the decompiler's C.
//!
//! List-view notifications are delivered with `SendMessage` while a refill
//! still holds the window state. `FILLING` makes that re-entry skip the state
//! pointer so the outer borrow stays unique.

use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use windows_sys::core::w;
use windows_sys::Win32::Foundation::{
    GetLastError, HWND, LPARAM, LRESULT, RECT, WPARAM, HINSTANCE,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, GetStockObject, COLOR_BTNFACE, DEFAULT_GUI_FONT, HBRUSH, HFONT,
    HGDIOBJ,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_BAR_CLASSES, ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX,
    LVCF_FMT, LVCF_SUBITEM, LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_PARAM, LVIF_TEXT, LVITEMW,
    LVM_DELETEALLITEMS, LVM_DELETECOLUMN, LVM_GETITEMW, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW,
    LVM_INSERTITEMW, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMTEXTW, LVNI_SELECTED, LVN_ITEMCHANGED,
    LVIS_SELECTED, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_NOSORTHEADER, LVS_REPORT,
    LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMLISTVIEW, SB_SETPARTS, SB_SETTEXTW, STATUSCLASSNAMEW,
    WC_LISTVIEWW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowLongPtrW, LoadCursorW, MessageBoxW, MoveWindow, PostQuitMessage, RegisterClassW,
    SendMessageW, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage, CS_HREDRAW,
    CS_VREDRAW, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, GWLP_USERDATA, HMENU,
    IDC_ARROW, MB_OK, MSG, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_COMMAND, WM_CREATE,
    WM_DESTROY, WM_NOTIFY, WM_SETFONT, WM_SIZE, WNDCLASSW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN,
    WS_EX_CLIENTEDGE, WS_HSCROLL, WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::session::{self, List, OpenOptions, Session};

const MAX_ROWS: usize = 4000;
const EM_SETLIMITTEXT: u32 = 0x00C5;
const ID_OPEN: u16 = 101;
const ID_FUNCS: u16 = 102;
const ID_STRINGS: u16 = 103;
const ID_SECTIONS: u16 = 104;
const ID_DISASM: u16 = 105;
const ID_PSEUDO: u16 = 106;

static PENDING: AtomicPtr<UiState> = AtomicPtr::new(null_mut());
static FILLING: AtomicBool = AtomicBool::new(false);

struct Filling;
impl Drop for Filling {
    fn drop(&mut self) {
        FILLING.store(false, Ordering::SeqCst);
    }
}
/// The outer guard wins. A nested call must not clear the flag early.
fn filling() -> Option<Filling> {
    if FILLING.swap(true, Ordering::SeqCst) {
        None
    } else {
        Some(Filling)
    }
}

struct Row {
    va: u64,
    cells: Vec<String>,
}

struct UiState {
    hwnd: HWND,
    path: String,
    /// The open binary and its analysis; `None` until one is opened, or
    /// after a file that is not a binary, or a DEX (shown as metadata).
    session: Option<Session>,
    list: HWND,
    edit: HWND,
    status: HWND,
    status_text: String,
    buttons: [HWND; 6],
    font: HFONT,
}

/// The listing of `count` instructions from `va`: the address, the bytes,
/// the text, and what a branch or an addressed datum is called.
fn listing(s: &Session, va: u64, count: usize) -> String {
    let mut out = String::new();
    if let Some(sec) = s.img.section_of(va) {
        out.push_str(&format!("; section {}\n", sec.name));
    }
    match s.disasm(va, count.max(1)) {
        Ok(list) => {
            for i in &list {
                // (a name is worth a comment: `sub_…` is not)
                let comment = i.comment.as_deref().filter(|c| !c.starts_with("sub_")).map(|c| format!("  ; {c}")).unwrap_or_default();
                if i.bytes.is_empty() {
                    out.push_str(&format!("{:#018x}  {}{}\n", i.address, i.text, comment));
                } else {
                    out.push_str(&format!("{:#018x}  {:<24} {}{}\n", i.address, session::hex_bytes(&i.bytes), i.text, comment));
                }
            }
        }
        Err(e) => out.push_str(&format!("{e}\n")),
    }
    out
}

/// C for the function at `va` (x86, x86-64, x86-16); what went wrong otherwise.
fn decompiled(s: &Session, va: u64) -> String {
    let prog = match s.program() {
        Ok(prog) => prog,
        Err(e) => return e,
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prog.decompile(va))) {
        Ok(Ok(d)) => format!("; decompiled by tapetum: {} instructions, {} goto\r\n{}", d.stats.instructions, d.stats.gotos, d.text),
        Ok(Err(e)) => format!("error: {e}"),
        Err(_) => "internal error while decompiling this function".to_string(),
    }
}

/// The name of what is at `va`, as it is read (a C++ name demangled).
fn named(s: &Session, va: u64) -> Option<String> {
    s.names.get(&va).map(|n| crate::symbols_ext::demangle(n).unwrap_or_else(|| n.clone()))
}

/// Open the window. `path` loads immediately; an empty argument waits for Open.
pub fn run(path: Option<String>) -> Result<(), String> {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES,
        };
        InitCommonControlsEx(&icc);
        let instance = GetModuleHandleW(null()) as HINSTANCE;
        let class = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
            lpszClassName: w!("ReaRsMain"),
            ..WNDCLASSW::default()
        };
        if RegisterClassW(&class) == 0 && GetLastError() != 1410 {
            return Err(format!("RegisterClassW failed ({})", GetLastError()));
        }
        let state = Box::new(UiState {
            hwnd: null_mut(),
            path: path.unwrap_or_default(),
            session: None,
            list: null_mut(),
            edit: null_mut(),
            status: null_mut(),
            status_text: String::new(),
            buttons: [null_mut(); 6],
            font: null_mut(),
        });
        PENDING.store(Box::into_raw(state), Ordering::SeqCst);
        let hwnd = CreateWindowExW(
            0,
            w!("ReaRsMain"),
            w!("tapetum"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            80,
            80,
            1100,
            720,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            let p = PENDING.swap(null_mut(), Ordering::SeqCst);
            if !p.is_null() {
                drop(Box::from_raw(p));
            }
            return Err(format!("CreateWindowExW failed ({})", GetLastError()));
        }
        ShowWindow(hwnd, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Ok(())
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_CREATE {
        return on_create(hwnd);
    }
    let p = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut UiState;
    // A modal dialog or a list refill pumps messages while the caller holds state.
    if p.is_null() || FILLING.load(Ordering::SeqCst) {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    match msg {
        WM_DESTROY => {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let state = Box::from_raw(p);
            if !state.font.is_null() {
                DeleteObject(state.font as HGDIOBJ);
            }
            drop(state);
            PostQuitMessage(0);
            0
        }
        WM_SIZE => {
            place(&*p, hwnd);
            0
        }
        WM_COMMAND => {
            on_command(&mut *p, wp);
            0
        }
        WM_NOTIFY => {
            on_notify(&*p, lp);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn on_create(hwnd: HWND) -> LRESULT {
    let p = PENDING.swap(null_mut(), Ordering::SeqCst);
    if p.is_null() {
        return -1;
    }
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, p as isize) };
    let state = unsafe { &mut *p };
    state.hwnd = hwnd;
    // Child creation and the first load pump window messages.
    let _guard = filling();
    if let Err(e) = build(state) {
        complain(hwnd, &e);
        return -1;
    }
    if state.path.is_empty() {
        set_text(state.edit, "Open a binary.\r\ntapetum ui [path]");
        set_status(state, "no file");
    } else {
        let path = state.path.clone();
        load_path(state, &path);
    }
    place(state, hwnd);
    0
}

fn build(state: &mut UiState) -> Result<(), String> {
    let instance = unsafe { GetModuleHandleW(null()) as HINSTANCE };
    let parent = state.hwnd;
    let labels: [(u16, *const u16); 6] = [
        (ID_OPEN, w!("Open")),
        (ID_FUNCS, w!("Functions")),
        (ID_STRINGS, w!("Strings")),
        (ID_SECTIONS, w!("Sections")),
        (ID_DISASM, w!("Disasm")),
        (ID_PSEUDO, w!("Pseudo-C")),
    ];
    for (i, (id, text)) in labels.iter().enumerate() {
        state.buttons[i] = child(parent, instance, w!("BUTTON"), *text, child_style(0), 0, *id);
    }
    let list_style = WS_CHILD
        | WS_VISIBLE
        | WS_BORDER
        | WS_TABSTOP
        | LVS_REPORT
        | LVS_SINGLESEL
        | LVS_SHOWSELALWAYS
        | LVS_NOSORTHEADER;
    state.list = child(parent, instance, WC_LISTVIEWW, null(), list_style, WS_EX_CLIENTEDGE, 201);
    let edit_style = WS_CHILD
        | WS_VISIBLE
        | WS_VSCROLL
        | WS_HSCROLL
        | WS_BORDER
        | WS_TABSTOP
        | ES_MULTILINE as u32
        | ES_READONLY as u32
        | ES_AUTOVSCROLL as u32
        | ES_AUTOHSCROLL as u32;
    state.edit = child(parent, instance, w!("EDIT"), null(), edit_style, WS_EX_CLIENTEDGE, 202);
    state.status = child(parent, instance, STATUSCLASSNAMEW, null(), WS_CHILD | WS_VISIBLE, 0, 203);
    if state.list.is_null() || state.edit.is_null() || state.status.is_null() {
        return Err("a child window failed to create".into());
    }
    unsafe {
        SendMessageW(
            state.list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as WPARAM,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as LPARAM,
        );
        SendMessageW(state.edit, EM_SETLIMITTEXT, 0, 0);
    }
    state.font = unsafe {
        CreateFontW(
            -16,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            w!("Consolas"),
        )
    };
    let ui_font = if state.font.is_null() {
        unsafe { GetStockObject(DEFAULT_GUI_FONT) as HFONT }
    } else {
        state.font
    };
    for hwnd in state.buttons.iter().copied().chain([state.list, state.edit]) {
        apply_font(hwnd, ui_font);
    }
    Ok(())
}

fn child(
    parent: HWND,
    instance: HINSTANCE,
    class: *const u16,
    title: *const u16,
    style: WINDOW_STYLE,
    ex: WINDOW_EX_STYLE,
    id: u16,
) -> HWND {
    unsafe {
        CreateWindowExW(
            ex,
            class,
            title,
            style,
            0,
            0,
            10,
            10,
            parent,
            id as usize as HMENU,
            instance,
            null(),
        )
    }
}

fn child_style(extra: u32) -> WINDOW_STYLE {
    WS_CHILD | WS_VISIBLE | WS_TABSTOP | extra
}

fn place(state: &UiState, hwnd: HWND) {
    let mut rc = RECT::default();
    unsafe { GetClientRect(hwnd, &mut rc) };
    let w = (rc.right - rc.left).max(1);
    let h = (rc.bottom - rc.top).max(1);
    let top = 40;
    let body = (h - top - 22).max(1);
    let list_w = (w * 42 / 100).max(80).min((w - 40).max(80));
    unsafe {
        for (i, b) in state.buttons.iter().enumerate() {
            MoveWindow(*b, 8 + i as i32 * 112, 6, 104, 28, 1);
        }
        MoveWindow(state.list, 0, top, list_w, body, 1);
        MoveWindow(state.edit, list_w, top, (w - list_w).max(1), body, 1);
        SendMessageW(state.status, WM_SIZE, 0, 0);
    }
    paint_status(state.status, &state.status_text);
}

fn on_command(state: &mut UiState, wp: WPARAM) {
    let id = (wp & 0xffff) as u16;
    let code = ((wp >> 16) & 0xffff) as u16;
    if code != 0 {
        return;
    }
    match id {
        ID_OPEN => {
            let _guard = filling();
            let picked = open_dialog(state.hwnd);
            drop(_guard);
            if let Some(path) = picked {
                load_path(state, &path);
            }
        }
        ID_FUNCS => fill_functions(state),
        ID_STRINGS => fill_strings(state),
        ID_SECTIONS => fill_sections(state),
        ID_DISASM => {
            let va = selected_va(state.list).or_else(|| state.session.as_ref().map(|s| s.img.entry));
            if let Some(va) = va {
                show_listing(state, va, 80);
            }
        }
        ID_PSEUDO => show_pseudo(state),
        _ => {}
    }
}

fn on_notify(state: &UiState, lp: LPARAM) {
    let nm = unsafe { &*(lp as *const NMLISTVIEW) };
    if nm.hdr.hwndFrom != state.list || nm.hdr.code != LVN_ITEMCHANGED {
        return;
    }
    if nm.uNewState & LVIS_SELECTED == 0 {
        return;
    }
    show_listing(state, nm.lParam as u64, 24);
}

fn load_path(state: &mut UiState, path: &str) {
    state.path = path.to_string();
    if crate::dex::looks_like(path) {
        state.session = None;
        let text = crate::dex::report(path).unwrap_or_else(|e| format!("dex: {e}"));
        set_text(state.edit, &(text + "\r\n(metadata, not a Dalvik decompiler)"));
        set_status(state, "DEX metadata");
        refill(state.list, &[("DEX", 420)], &[]);
        return;
    }
    let session = match Session::open(path, &OpenOptions::default()) {
        Ok(s) => s,
        Err(e) => {
            state.session = None;
            set_text(state.edit, &format!("error: {e}"));
            set_status(state, "load failed");
            return;
        }
    };
    let i = session.info();
    // (what this window can show of this ISA)
    let note = match (i.abilities.functions, i.abilities.discovery) {
        (true, _) => "loaded",
        (_, true) => "loaded; function starts only",
        _ => "loaded; no function discovery for this ISA (Sections and Disasm work)",
    };
    set_status(
        state,
        &format!("{note}  {}  {}  base {:#x}  entry {:#x}  {} functions", file_name(&i.path), i.arch, i.image_base, i.entry, i.functions),
    );
    let mut text = banner(&session, i.functions);
    text.push_str(&listing(&session, i.entry, 40));
    state.session = Some(session);
    fill_functions(state);
    set_text(state.edit, &text);
}

fn banner(s: &Session, nfn: usize) -> String {
    let img = &s.img;
    let mut text = format!(
        "{}  {}  base {:#x}  entry {:#x}  {} sections  {nfn} functions\r\n",
        file_name(&img.path),
        img.arch(),
        img.image_base,
        img.entry,
        img.sections.len()
    );
    if let Some(clr) = crate::dotnet::summary(&img.data) {
        text.push_str(&clr);
        text.push_str("(metadata, not a C# decompiler)\r\n");
    }
    text
}

fn fill_functions(state: &mut UiState) {
    let headers = &[("VA", 160), ("Size", 80), ("Calls", 60), ("Name", 280)][..];
    let Some(s) = state.session.as_ref() else {
        set_text(state.edit, "Open a binary.");
        refill(state.list, headers, &[]);
        return;
    };
    if !s.abilities.discovery {
        set_text(state.edit, "No function discovery for this ISA: Sections and Disasm still work.");
        refill(state.list, headers, &[]);
        return;
    }
    let page = s.functions(&List { limit: Some(MAX_ROWS), ..List::default() });
    let rows: Vec<Row> = page.rows.iter().map(|f| Row {
        va: f.address,
        cells: vec![
            format!("{:#x}", f.address),
            format!("{}", f.size),
            format!("{}", f.callers),
            format!("{}{}", crate::symbols_ext::demangle(&f.name).unwrap_or_else(|| f.name.clone()), if f.incomplete { " incomplete" } else { "" }),
        ],
    }).collect();
    let total = page.total;
    refill(state.list, headers, &rows);
    if total > rows.len() {
        set_status(state, &format!("functions {total}, showing {}", rows.len()));
    }
}

fn fill_strings(state: &mut UiState) {
    let headers = &[("VA", 160), ("Text", 460)][..];
    let Some(s) = state.session.as_ref() else {
        set_text(state.edit, "Open a binary.");
        refill(state.list, headers, &[]);
        return;
    };
    let strings = s.strings();
    let mut rows: Vec<Row> = strings.iter().map(|st| {
        // one line, at most 200 characters (cut between characters, never inside one)
        let mut text: String = session::one_line(&st.text).chars().take(200).collect();
        if st.utf16 {
            text.insert_str(0, "utf16 ");
        }
        Row { va: st.address, cells: vec![format!("{:#x}", st.address), text] }
    }).collect();
    let total = rows.len();
    rows.truncate(MAX_ROWS);
    refill(state.list, headers, &rows);
    if total > rows.len() {
        set_status(state, &format!("strings {total}, showing {}", rows.len()));
    }
}

fn fill_sections(state: &UiState) {
    let Some(s) = state.session.as_ref() else {
        set_text(state.edit, "Open a binary.");
        return;
    };
    // the file's own sections where it declares them (with their rights), else what is loaded
    let regions = s.img.regions();
    let rows: Vec<Row> = if regions.is_empty() {
        s.img.sections.iter().map(|sec| Row {
            va: sec.va_start,
            cells: vec![sec.name.clone(), format!("{:#x}", sec.va_start), format!("{:#x}", sec.va_end), if sec.executable { "r-x".into() } else { "r--".into() }],
        }).collect()
    } else {
        regions.iter().map(|r| Row {
            va: r.va_start,
            cells: vec![r.name.clone(), format!("{:#x}", r.va_start), format!("{:#x}", r.va_end),
                format!("{}{}{}", if r.read { "r" } else { "-" }, if r.write { "w" } else { "-" }, if r.execute { "x" } else { "-" })],
        }).collect()
    };
    refill(
        state.list,
        &[("Name", 150), ("Start", 150), ("End", 150), ("Rights", 60)],
        &rows,
    );
}

fn show_listing(state: &UiState, va: u64, count: usize) {
    let Some(s) = state.session.as_ref() else {
        return;
    };
    let mut text = String::new();
    if let Some(name) = named(s, va) {
        text.push_str(&name);
        text.push('\n');
    }
    text.push_str(&listing(s, va, count));
    set_text(state.edit, &text);
}

fn show_pseudo(state: &UiState) {
    let Some(s) = state.session.as_ref() else {
        set_text(state.edit, "Open a binary.");
        return;
    };
    let va = selected_va(state.list).unwrap_or(s.img.entry);
    // (the decompiler recurses deeply through prototype inference: a thread with a large stack)
    let text = std::thread::scope(|scope| {
        std::thread::Builder::new().stack_size(512 << 20).spawn_scoped(scope, || decompiled(s, va))
            .map(|worker| worker.join().unwrap_or_else(|_| "internal error while decompiling".to_string()))
            .unwrap_or_else(|e| format!("error: {e}"))
    });
    set_text(state.edit, &text);
}

fn refill(list: HWND, headers: &[(&str, i32)], rows: &[Row]) {
    if list.is_null() {
        return;
    }
    let _guard = filling();
    unsafe {
        while SendMessageW(list, LVM_DELETECOLUMN, 0, 0) != 0 {}
        SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
        for (i, (name, width)) in headers.iter().enumerate() {
            let mut text = wide(name);
            let col = LVCOLUMNW {
                mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
                fmt: 0,
                cx: *width,
                pszText: text.as_mut_ptr(),
                cchTextMax: text.len() as i32,
                iSubItem: i as i32,
                ..LVCOLUMNW::default()
            };
            SendMessageW(list, LVM_INSERTCOLUMNW, i as WPARAM, &col as *const LVCOLUMNW as LPARAM);
        }
        for (i, row) in rows.iter().enumerate() {
            let mut text = wide(row.cells.first().map(String::as_str).unwrap_or(""));
            let mut item = LVITEMW {
                mask: LVIF_TEXT | LVIF_PARAM,
                iItem: i as i32,
                pszText: text.as_mut_ptr(),
                lParam: row.va as isize,
                ..LVITEMW::default()
            };
            SendMessageW(list, LVM_INSERTITEMW, 0, &mut item as *mut LVITEMW as LPARAM);
            for (col, cell) in row.cells.iter().enumerate().skip(1) {
                let mut sub = wide(cell);
                let mut sub_item = LVITEMW {
                    mask: LVIF_TEXT,
                    iSubItem: col as i32,
                    pszText: sub.as_mut_ptr(),
                    ..LVITEMW::default()
                };
                SendMessageW(list, LVM_SETITEMTEXTW, i as WPARAM, &mut sub_item as *mut LVITEMW as LPARAM);
            }
        }
    }
}

fn selected_va(list: HWND) -> Option<u64> {
    if list.is_null() {
        return None;
    }
    let i = unsafe { SendMessageW(list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM) };
    if i < 0 {
        return None;
    }
    let mut item = LVITEMW {
        mask: LVIF_PARAM,
        iItem: i as i32,
        ..LVITEMW::default()
    };
    let ok = unsafe { SendMessageW(list, LVM_GETITEMW, 0, &mut item as *mut LVITEMW as LPARAM) };
    if ok == 0 {
        None
    } else {
        Some(item.lParam as u64)
    }
}

fn open_dialog(owner: HWND) -> Option<String> {
    let mut file = vec![0u16; 1024];
    let filter: Vec<u16> = "Binaries\0*.exe;*.dll;*.so;*.bin;*.dex\0All\0*.*\0"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let title = wide("Open binary");
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        lpstrTitle: title.as_ptr(),
        Flags: OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST,
        ..OPENFILENAMEW::default()
    };
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    Some(String::from_utf16_lossy(&file[..len]))
}

fn file_name(path: &str) -> &str {
    std::path::Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_text(hwnd: HWND, text: &str) {
    if hwnd.is_null() {
        return;
    }
    let crlf = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let w = wide(&crlf);
    unsafe { SetWindowTextW(hwnd, w.as_ptr()) };
}

fn set_status(state: &mut UiState, text: &str) {
    state.status_text = text.to_string();
    paint_status(state.status, text);
}

fn paint_status(hwnd: HWND, text: &str) {
    if hwnd.is_null() || text.is_empty() {
        return;
    }
    let w = wide(text);
    let edge = [-1i32];
    unsafe {
        SendMessageW(hwnd, SB_SETPARTS, 1, edge.as_ptr() as LPARAM);
        SendMessageW(hwnd, SB_SETTEXTW, 0, w.as_ptr() as LPARAM);
    }
}

fn apply_font(hwnd: HWND, font: HFONT) {
    if hwnd.is_null() || font.is_null() {
        return;
    }
    unsafe { SendMessageW(hwnd, WM_SETFONT, font as usize, 1) };
}

fn complain(owner: HWND, text: &str) {
    let w = wide(text);
    let c = wide("tapetum");
    unsafe { MessageBoxW(owner, w.as_ptr(), c.as_ptr(), MB_OK) };
}

#[cfg(test)]
mod tests {
    use super::{decompiled, listing};
    use crate::image::{Image, Section};
    use crate::session::{OpenOptions, Session};

    /// `nop; ret` at 0, decoded as x86-64.
    fn session(arch: &str, code: Vec<u8>) -> Session {
        let img = Image {
            architecture: Some(arch.into()),
            path: "fixture.bin".into(),
            image_base: 0,
            entry: 0,
            sections: vec![Section { name: ".text".into(), va_start: 0, va_end: code.len() as u64, executable: true, file_offset: 0 }],
            exports: Vec::new(),
            imports: Vec::new(),
            data: code.clone(),
            mapped: code,
            is_pe: false,
            symbols: Vec::new(),
        };
        Session::new(img, &OpenOptions::default())
    }

    #[test]
    fn listing_lists_the_instructions() {
        let text = listing(&session("x64", vec![0x90, 0xc3]), 0, 2);
        assert!(text.contains("; section .text") && text.contains("nop") && text.contains("ret") && text.contains("90"), "{text}");
        // an ARM64 word the session names: `ret` is `c0 03 5f d6`
        let text = listing(&session("arm64", vec![0xc0, 0x03, 0x5f, 0xd6]), 0, 1);
        assert!(text.contains("ret") && text.contains("c0035fd6"), "{text}");
        // (where there are no bytes, it says so; fewer instructions than asked is fine)
        assert!(listing(&session("x64", vec![0x90]), 4, 4).contains("no bytes at 0x4"));
        assert_eq!(listing(&session("x64", vec![0x90]), 0, 4).lines().count(), 2);
    }

    #[test]
    fn decompiled_gives_c_or_the_reason() {
        let s = session("x64", vec![0xb8, 0x2a, 0, 0, 0, 0xc3]);
        let text = decompiled(&s, 0);
        assert!(text.contains("decompiled by tapetum") && text.contains("return 0x2a;"), "{text}");
        let why = decompiled(&session("arm64", vec![0xc0, 0x03, 0x5f, 0xd6]), 0);
        assert!(why.contains("x86"), "{why}");
    }
}
