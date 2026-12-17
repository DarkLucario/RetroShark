use crate::scan::{Filter, Scanner};
use crate::byte_scan::{Address as ByteAddress, ByteScan, Comparison, Kind as ScanKind, Number as ScanNumber};
use crate::cwcheat::{self, Section as CheatSection};
use crate::cheat_profile::{Profile, Rule, MAX_RULES};
use crate::script;

use crate::local_tools::{self, Fill, MaskedBytes, PointerFilter, ResultFilter};
use crate::saved_entries::{self, Entry as SavedEntry, Freeze};
use ab_glyph::{Font, FontArc, PxScale, ScaleFont, point};
use std::{path::PathBuf, time::Duration};

const WIDTH: f32 = 1000.0;
const HEIGHT: f32 = 660.0;
const BG: [u8; 3] = [32, 32, 32];
const PANEL: [u8; 3] = BG;
const KEY: [u8; 3] = [58, 58, 58];
const TOOLBAR: [u8; 3] = [49, 49, 49];
const DIVIDER: [u8; 3] = [65, 65, 65];
const FG: [u8; 3] = [255, 255, 255];
const MUTED: [u8; 3] = [218, 218, 215];
const ACCENT: [u8; 3] = [218, 218, 215];
const SELECTED_TEXT: [u8; 3] = [0, 0, 0];
const CORNER_RADIUS_DP: f32 = 5.0;
const GRID_GAP: f32 = 12.0;
const PAGE: usize = 6;

#[derive(Clone, Copy)]
struct Rect(f32, f32, f32, f32);

impl Rect {
    fn contains(self, x: f32, y: f32) -> bool {
        x >= self.0 && x < self.0 + self.2 && y >= self.1 && y < self.1 + self.3
    }
}

struct Canvas<'a> {
    pixels: &'a mut [u8],
    width: usize,
    height: usize,
    stride: usize,
    scale_x: f32,
    scale_y: f32,
    corner_radius_px: f32,
    #[cfg(test)]
    captions: Vec<(String,Rect)>,
    #[cfg(test)]
    painting_buttons: bool,
}

impl Canvas<'_> {
    fn fill(&mut self, rect: Rect, color: [u8; 3]) {
        let x0 = (rect.0 * self.scale_x).round().max(0.0) as usize;
        let y0 = (rect.1 * self.scale_y).round().max(0.0) as usize;
        let x1 = (((rect.0 + rect.2) * self.scale_x).round() as usize).min(self.width);
        let y1 = (((rect.1 + rect.3) * self.scale_y).round() as usize).min(self.height);
        if x0 >= x1 { return; }
        for y in y0..y1 {
            let start = (y * self.stride + x0) * 4;
            let end = (y * self.stride + x1) * 4;
            for pixel in self.pixels[start..end].chunks_exact_mut(4) {
                pixel.copy_from_slice(&[color[0], color[1], color[2], 255]);
            }
        }
    }

    fn rounded_fill(&mut self, rect: Rect, color: [u8; 3], radius_px: f32) {
        let x0f = (rect.0 * self.scale_x).round().max(0.0);
        let y0f = (rect.1 * self.scale_y).round().max(0.0);
        let x1f = ((rect.0 + rect.2) * self.scale_x).round().min(self.width as f32);
        let y1f = ((rect.1 + rect.3) * self.scale_y).round().min(self.height as f32);
        let (x0, y0, x1, y1) = (x0f as usize, y0f as usize, x1f as usize, y1f as usize);
        if x0 >= x1 || y0 >= y1 { return; }
        let rect_width = (x1 - x0) as f32;
        let rect_height = (y1 - y0) as f32;
        let radius = radius_px.max(0.0).min(rect_width.min(rect_height) * 0.5);
        for y in y0..y1 {
            let py = y as f32 + 0.5 - y0 as f32;
            let dy = if py < radius { radius - py }
                else if py > rect_height - radius { py - (rect_height - radius) }
                else { 0.0 };
            for x in x0..x1 {
                let px = x as f32 + 0.5 - x0 as f32;
                let dx = if px < radius { radius - px }
                    else if px > rect_width - radius { px - (rect_width - radius) }
                    else { 0.0 };
                let coverage = if dx > 0.0 && dy > 0.0 {
                    (radius + 0.5 - dx.hypot(dy)).clamp(0.0, 1.0)
                } else { 1.0 };
                if coverage == 0.0 { continue; }
                let offset = (y * self.stride + x) * 4;
                for (dst, src) in self.pixels[offset..offset + 3].iter_mut().zip(color) {
                    *dst = (f32::from(*dst) * (1.0 - coverage) + f32::from(src) * coverage) as u8;
                }
            }
        }
    }

    fn centered_text(&mut self, font: &FontArc, text: &str, rect: Rect, size: f32, color: [u8; 3]) {
        let scaled = font.as_scaled(PxScale::from(size * self.scale_x.min(self.scale_y)));
        let measured: f32 = text.chars().map(|character| scaled.h_advance(scaled.glyph_id(character))).sum();
        let size = size * (((rect.2-12.0)*self.scale_x)/measured.max(1.0)).min(1.0);
        let scaled = font.as_scaled(PxScale::from(size * self.scale_x.min(self.scale_y)));
        let text_width = text.chars().map(|ch|scaled.h_advance(scaled.glyph_id(ch))).sum::<f32>() / self.scale_x;
        let line_height = (scaled.ascent() - scaled.descent()) / self.scale_y;
        let x = rect.0 + (rect.2 - text_width) * 0.5;
        let baseline = rect.1 + (rect.3 - line_height) * 0.5 + scaled.ascent() / self.scale_y;
        self.text(font, text, x, baseline, size, color);
    }

    fn text(&mut self, font: &FontArc, text: &str, x: f32, y: f32, size: f32, color: [u8; 3]) {
        let metrics = font.as_scaled(PxScale::from(size * self.scale_x.min(self.scale_y)));
        let line_width = text.chars().map(|c|metrics.h_advance(metrics.glyph_id(c))).sum::<f32>();
        let size = size * (((WIDTH-x-12.0)*self.scale_x)/line_width.max(1.0)).min(1.0);
        let scaled = font.as_scaled(PxScale::from(size * self.scale_x.min(self.scale_y)));
        #[cfg(test)]
        if !self.painting_buttons {
            let width = text.chars().map(|ch|scaled.h_advance(scaled.glyph_id(ch))).sum::<f32>()/self.scale_x;
            self.captions.push((text.into(),Rect(x,y-scaled.ascent()/self.scale_y,width,scaled.height()/self.scale_y)));
        }
        let mut pen = x * self.scale_x;
        let baseline = y * self.scale_y;
        for char in text.chars() {
            let id = scaled.glyph_id(char);
            let glyph = id.with_scale_and_position(scaled.scale(), point(pen, baseline));
            pen += scaled.h_advance(id);
            if let Some(outline) = font.outline_glyph(glyph) {
                let bounds = outline.px_bounds();
                outline.draw(|x, y, coverage| {
                    let x = bounds.min.x as i32 + x as i32;
                    let y = bounds.min.y as i32 + y as i32;
                    if x < 0 || y < 0 || x as usize >= self.width || y as usize >= self.height {
                        return;
                    }
                    let offset = (y as usize * self.stride + x as usize) * 4;
                    for (dst, src) in self.pixels[offset..offset+3].iter_mut().zip(color) {
                        *dst = (f32::from(*dst) * (1.0-coverage) + f32::from(src) * coverage) as u8;
                    }
                });
            }
        }
    }

}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    First, Refine, UndoScan, Mode(usize), Digit(char), Clear, Backspace, Cancel,
    Select(usize), Write, Tick, Previous, Next, Reset,
    OpenHex, HexField(usize), HexWidth(u8), HexRead, HexWrite, HexFind, HexFormat,
    QueryKind, ToggleSaved, ToggleFreeze, ShowSaved, BulkWrite, EditRegion,
    SetRegion, DemoSpeed, BrowseBytes, ByteCell(usize), TypedSearch, SearchType,
    SearchKeys, RefineBytes, ScanBits(u8), ScanEndian, ByteFilter(usize),
    InspectByteMatch(ByteAddress), RemoveByteMatch, SetByteMatch, StepDemoBytes,
    OpenCw, LoadCw(bool), CwSection(i32), CwEntry(usize), ApplyCw, UndoCw,
    ToggleFile, UndoBytes, CaptureBytes, ClearByteComparison, HexJump,
    OpenProfile, ProfileRule(usize), ApplyProfile, ProfileInterval, SaveByteRule, ToggleBookmark,
    NextBookmark, OpenLua, LuaSource(bool), LuaPreview, LuaApply, CwFindGame, ExportCw,
    BrowserTools, EditResultFilter, ToolMode(ToolKind), RunTool, OpenToolMatch, ClearMask,
    OpenEntries, EntryType, AddEntry, SelectEntry(usize), RenameEntry, SaveEntryName, ShowEntry,
    FreezeEntry, RestoreEntries, RemoveEntries,
    RecordLuaPatch,
    ScanType, FilterPointer, ScanAlignment, ToggleXorKey, FreezeInterval,
    DemoTiming, AutoPauseDemo, DemoJump(u32), ToggleDemoRandom, GgExample, LuaEditRecording,
    SaveByteMatch, SystemInput, StartQuery, RefineQuery, ExportList, ImportList, BatchEdit, CompareQuery(bool), QueryResult(usize), CycleQueryWidth, WriteQueryResult,
}

struct Control {
    area: Rect,
    label: String,
    action: Action,
    accent: bool,
    style: ControlStyle,
}

#[derive(Clone, Copy)]
enum ControlStyle { Key, Toolbar, Field, Result }

struct HexEditor {
    input: [String; 2],
    field: usize,
    width: u8,
    bytes: Vec<u8>,
    preview: Option<(usize, u8)>,
    format: usize,
    find: Option<(String, u8, usize)>,
    browser: Option<ByteBrowser>,
    typed: Option<TypedQuery>,
    hits: Option<std::sync::Arc<crate::query::Hits>>,
    job: Option<QueryJob>,
    query_history: (usize,String),
    input_request: Option<String>,
    live: Option<crate::live::Target>,
    byte_search: ByteSearch,
    byte_search_open: bool,
}

const BYTES_PER_PAGE: usize = 64;
const BYTE_RESULTS_PER_PAGE: usize = 5;
const BYTE_FILTERS: [&str; 9] = [
    "Exact", "Changed", "Unchanged", "Increased", "Decreased",
    "Same or up", "Same or down", "Up by N", "Down by N",
];

struct ByteSearch {
    width: u8,
    kind: ScanKind,
    aligned: bool,
    big_endian: bool,
    filter: usize,
    query: String,
    scan: Option<ByteScan>,
    undo: Option<ByteScan>,
    page: usize,
    row_action: ByteRowAction,
    write_query: String,
    filter_text: String,
    display_filter: Option<ResultFilter>,
    filtered: Vec<ByteAddress>,
    xor_key: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ByteRowAction { Browse, Remove, Write, Save }

impl ByteSearch {
    fn new() -> Self {
        Self { width: 8, kind: ScanKind::Unsigned, aligned: true, big_endian: false, filter: 1, query: String::new(),
            scan: None, undo: None, page: 0, row_action: ByteRowAction::Browse,
            write_query: String::new(), filter_text: String::new(), display_filter: None, filtered: Vec::new(),
            xor_key: false }
    }

    fn clear_scan(&mut self) {
        self.scan = None;
        self.undo = None;
        self.page = 0;
        self.row_action = ByteRowAction::Browse;
        self.filtered.clear();
    }

    fn operand(&self, input: &str) -> Result<ScanNumber, &'static str> {
        self.kind.parse(self.width, &crate::query::number(input,self.width)?, false)
    }

    fn comparison(&self) -> Result<Comparison, &'static str> {
        let operand = || self.operand(&self.query);
        Ok(match self.filter {
            0 if self.xor_key && self.kind == ScanKind::Unsigned => {
                let (value, key) = self.query.split_once(':').ok_or("Enter plaintext:key (both decimal).")?;
                let (ScanNumber::Unsigned(value), ScanNumber::Unsigned(key)) =
                    (self.operand(value)?, self.operand(key)?) else { unreachable!() };
                Comparison::Exact(ScanNumber::Unsigned(value ^ key))
            }
            0 => Comparison::Exact(operand()?),
            1 => Comparison::Changed,
            2 => Comparison::Same,
            3 => Comparison::Increased,
            4 => Comparison::Decreased,
            5 => Comparison::AtLeastPrevious,
            6 => Comparison::AtMostPrevious,
            7 => Comparison::IncreasedBy(self.kind.parse(self.width, &crate::query::number(&self.query,self.width)?, true)?),
            _ => Comparison::DecreasedBy(self.kind.parse(self.width, &crate::query::number(&self.query,self.width)?, true)?),
        })
    }

    fn rows(&self) -> &[ByteAddress] {
        if self.display_filter.is_some() {
            &self.filtered
        } else {
            self.scan.as_ref().map_or(&[], ByteScan::rows)
        }
    }

    fn update_display_filter(&mut self) {
        self.filtered.clear();
        if let (Some(scan), Some(filter)) = (&self.scan, &self.display_filter) {
            self.filtered.extend(scan.rows().iter().copied()
                .filter(|&address| filter.accepts(address.byte(), scan.values(address).1)));
        }
        self.page = self.page.min(self.rows().len().saturating_sub(1) / BYTE_RESULTS_PER_PAGE);
    }

    fn input_mut(&mut self) -> &mut String {
        if self.row_action == ByteRowAction::Write { &mut self.write_query } else { &mut self.query }
    }

    fn show_input(&self) -> bool {
        self.row_action == ByteRowAction::Write || matches!(self.filter, 0 | 7 | 8)
    }

    fn saved_kind(&self) -> Option<usize> {
        let order = if self.big_endian && self.width > 8 { 10 } else { 0 };
        let index = [8, 16, 32, 64].iter().position(|&width| self.width == width)?;
        Some(order + match self.kind {
            ScanKind::Unsigned => index,
            ScanKind::Signed => index + 4,
            ScanKind::Float => if self.width == 32 { 8 } else { 9 },
        })
    }
}

struct ByteBrowser {
    selected: usize,
    replacement: String,
    replace_on_digit: bool,
    jump: Option<String>,
}

impl ByteBrowser {
    fn at(address: usize, value: u8) -> Self {
        Self { selected: address, replacement: format!("{value:02X}"), replace_on_digit: true, jump: None }
    }
}

struct QueryJob {
    result: std::sync::mpsc::Receiver<Result<(crate::query::Hits,Vec<u8>),String>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    command: String,
}
impl Drop for QueryJob {
    fn drop(&mut self) { self.stop.store(true,std::sync::atomic::Ordering::Relaxed); }
}

struct TypedQuery {
    kind: usize,
    text: String,
    key_page: usize,
    previous: Option<usize>,
    result_index: usize,
}

impl HexEditor {
    fn new() -> Self {
        Self {
            input: ["00".into(), String::new()],
            field: 0,
            width: 32,
            bytes: (0..=255).collect(),
            preview: None,
            format: 0,
            find: None,
            browser: None,
            typed: None, hits: None, job: None, query_history: (0,String::new()), input_request: None, live:None,
            byte_search: ByteSearch::new(),
            byte_search_open: false,
        }
    }

    fn apply(&mut self, action: Action) -> Option<String> {
        if self.typed.is_some() {
            return self.apply_typed(action);
        }
        if let Some(browser) = &mut self.browser {
            if let Some(jump) = browser.jump.as_mut() {
                match action {
                    Action::HexJump => {
                        let Some(address) = usize::from_str_radix(jump, 16).ok()
                            .filter(|&address| address < self.bytes.len()) else {
                            return Some("Enter a hex address inside this buffer.".into());
                        };
                        *browser = ByteBrowser::at(address, self.bytes[address]);
                        return Some(format!("Opened address 0x{address:02X}."));
                    }
                    Action::Cancel | Action::BrowseBytes => { browser.jump = None; }
                    Action::Digit(digit) if digit.is_ascii_hexdigit() && jump.len() < 8 => jump.push(digit),
                    Action::Clear => jump.clear(),
                    Action::Backspace => { jump.pop(); }
                    _ => {}
                }
                return None;
            }
            match action {
                Action::HexJump => {
                    browser.jump = Some(String::new());
                    return Some("Enter a hex address and choose Go to address.".into());
                }
                Action::BrowseBytes | Action::Cancel => {
                    self.browser = None;
                    return Some(if self.byte_search_open {
                        "Returned to byte scan. Refine to compare your changes."
                    } else { "Returned to the hex editor." }.into());
                }
                Action::ByteCell(address) => {
                    *browser = ByteBrowser::at(address, self.bytes[address]);
                }
                Action::Previous | Action::Next => {
                    let page = browser.selected / BYTES_PER_PAGE;
                    let page = if action == Action::Previous { page.saturating_sub(1) }
                        else { (page + 1).min(self.bytes.len().div_ceil(BYTES_PER_PAGE) - 1) };
                    let address = page * BYTES_PER_PAGE;
                    if page != browser.selected / BYTES_PER_PAGE {
                        *browser = ByteBrowser::at(address, self.bytes[address]);
                    }
                }
                Action::Digit(digit) if digit.is_ascii_hexdigit() => {
                    if browser.replace_on_digit {
                        browser.replacement.clear();
                        browser.replace_on_digit = false;
                    }
                    if browser.replacement.len() < 2 {
                        browser.replacement.push(digit);
                    }
                }
                Action::Clear => {
                    browser.replacement.clear();
                    browser.replace_on_digit = false;
                }
                Action::Backspace => {
                    browser.replacement.pop();
                    browser.replace_on_digit = false;
                }
                Action::Write | Action::HexWrite => {
                    let Ok(value) = u8::from_str_radix(&browser.replacement, 16) else {
                        return Some("Enter one or two hex digits for the selected byte.".into());
                    };
                    self.bytes[browser.selected] = value;
                    self.preview = None;
                    self.find = None;
                    *browser = ByteBrowser::at(browser.selected, value);
                    return Some(format!("Stored 0x{value:02X} at 0x{:02X}.", browser.selected));
                }
                _ => {}
            }
            return None;
        }
        if self.byte_search_open {
            return self.apply_byte_search(action);
        }
        if !matches!(action, Action::HexFind | Action::HexFormat) {
            self.find = None;
        }
        match action {
            Action::RefineBytes => {
                self.byte_search_open = true;
                return Some("Take a snapshot, change demo bytes, then refine.".into());
            }
            Action::BrowseBytes => {
                let selected = usize::from_str_radix(&self.input[0], 16).ok()
                    .filter(|&address| address < self.bytes.len()).unwrap_or(0);
                self.open_byte(selected);
                return Some("Select a byte, enter its replacement, then choose Write byte or press Y.".into());
            }
            Action::TypedSearch => {
                self.typed = Some(TypedQuery { kind: self.query_history.0, text: self.query_history.1.clone(), key_page: 0, previous: None, result_index:0 });
                return Some(crate::query::HINTS[self.query_history.0].into());
            }
            Action::HexField(field) => self.field = field,
            Action::HexWidth(width) => {
                self.width = width;
                self.preview = None;
            }
            Action::Digit(digit) if self.input[self.field].len() < 16 && digit.is_ascii_hexdigit() => {
                self.input[self.field].push(digit);
            }
            Action::Clear => self.input[self.field].clear(),
            Action::Backspace => { self.input[self.field].pop(); }
            Action::HexRead | Action::HexWrite => return Some(self.edit(action)),
            Action::HexFind => return Some(self.find_next()),
            Action::HexFormat => {
                self.format = (self.format + 1) % 4;
                return self.inspect();
            }
            _ => {}
        }
        None
    }

    fn open_byte(&mut self, selected: usize) {
        self.browser = Some(ByteBrowser::at(selected, self.bytes[selected]));
    }

    fn apply_byte_search(&mut self, action: Action) -> Option<String> {
        let search = &mut self.byte_search;
        match action {
            Action::Cancel if search.row_action != ByteRowAction::Browse => {
                search.row_action = ByteRowAction::Browse;
                return Some("Choose a result to open it in the byte browser.".into());
            }
            Action::RefineBytes | Action::Cancel => {
                search.row_action = ByteRowAction::Browse;
                self.byte_search_open = false;
                return Some("Returned to the hex editor.".into());
            }
            Action::ScanBits(width) if search.width != width => {
                search.width = width;
                search.clear_scan();
                search.filter_text.clear();
                search.display_filter = None;
                return Some("Bit width changed. Take a new snapshot.".into());
            }
            Action::ScanType => {
                search.kind = search.kind.next();
                search.xor_key = false;
                if !search.kind.widths().contains(&search.width) {
                    search.width = search.kind.widths()[0];
                }
                search.clear_scan();
                search.query.clear();
                search.filter_text.clear();
                search.display_filter = None;
                return Some("Value type changed. Take a new snapshot.".into());
            }
            Action::ToggleXorKey => {
                search.xor_key = !search.xor_key;
                search.row_action = ByteRowAction::Browse;
                search.filter = 0;
                search.query.clear();
                return Some(if search.xor_key { "Known XOR key. Enter plaintext:key using decimal numbers." }
                    else { "Search for a plain decimal value." }.into());
            }
            Action::ScanAlignment => {
                search.aligned = !search.aligned;
                search.clear_scan();
                return Some("Alignment changed. Take a new snapshot.".into());
            }
            Action::ScanEndian if search.width > 8 => {
                search.big_endian = !search.big_endian;
                search.clear_scan();
                return Some("Byte order changed. Take a new snapshot.".into());
            }
            Action::ByteFilter(filter) => {
                search.filter = filter;
                search.row_action = ByteRowAction::Browse;
                return Some(match filter {
                    0 => "Enter the decimal value to match.",
                    7 | 8 => "Enter the exact amount of change in decimal.",
                    _ => "Refine against the previous snapshot.",
                }.into());
            }
            Action::Digit(digit) if digit.is_ascii_digit() || matches!(digit, '-' | '.' | 'e' | ':') => {
                let input = search.input_mut();
                if input.len() < 42 { input.push(digit); }
            }
            Action::Clear => search.input_mut().clear(),
            Action::Backspace => { search.input_mut().pop(); }
            Action::First => {
                search.clear_scan();
                let start = 0;
                let end = self.bytes.len();
                search.scan = Some(ByteScan::in_range(&self.bytes, search.kind, search.width,
                    search.big_endian, search.aligned, start..end));
                search.update_display_filter();
                if self.bytes.len() > 256 {
                    return Some(format!("Snapshot 0x{start:X}–0x{:X}. {} candidates.", end - 1, search.rows().len()));
                }
                return Some(format!("Snapshot taken. {} candidates.", search.rows().len()));
            }
            Action::Refine => {
                let comparison = match search.comparison() {
                    Ok(comparison) => comparison,
                    Err(message) => return Some(message.into()),
                };
                let Some(scan) = &mut search.scan else {
                    return Some("Take a snapshot before refining.".into());
                };
                search.undo = Some(scan.clone());
                scan.refine(&self.bytes, comparison);
                search.page = 0;
                search.row_action = ByteRowAction::Browse;
                search.update_display_filter();
                return Some(format!("{} matches. Values show the last two scans.", search.rows().len()));
            }
            Action::UndoScan => {
                if let Some(previous) = search.undo.take() {
                    search.scan = Some(previous);
                    search.page = 0;
                    search.row_action = ByteRowAction::Browse;
                    search.update_display_filter();
                    return Some(format!("Restored {} candidates.", search.rows().len()));
                }
            }
            Action::Previous => search.page = search.page.saturating_sub(1),
            Action::Next if (search.page + 1) * BYTE_RESULTS_PER_PAGE < search.rows().len() => {
                search.page += 1;
            }
            Action::RemoveByteMatch => {
                search.row_action = if search.row_action == ByteRowAction::Remove { ByteRowAction::Browse }
                    else { ByteRowAction::Remove };
                return Some(if search.row_action == ByteRowAction::Remove { "Choose a result to remove from this scan." }
                    else { "Choose a result to open it in the byte browser." }.into());
            }
            Action::SetByteMatch => {
                if search.row_action == ByteRowAction::Write {
                    search.row_action = ByteRowAction::Browse;
                    return Some("Canceled the write.".into());
                }
                search.row_action = ByteRowAction::Write;
                search.write_query.clear();
                return Some("Enter a decimal replacement, then choose the result to write.".into());
            }
            Action::SaveByteMatch => {
                search.row_action = if search.row_action == ByteRowAction::Save { ByteRowAction::Browse }
                    else { ByteRowAction::Save };
                return Some(if search.row_action == ByteRowAction::Save { "Choose a result to save its current typed value." }
                    else { "Choose a result to open in the byte browser." }.into());
            }
            Action::InspectByteMatch(address) => {
                if search.row_action == ByteRowAction::Remove {
                    let scan = search.scan.as_mut()?;
                    search.undo = Some(scan.clone());
                    scan.remove(address);
                    search.update_display_filter();
                    search.row_action = ByteRowAction::Browse;
                    return Some("Removed the result from this scan.".into());
                }
                if search.row_action == ByteRowAction::Write {
                    let value = match search.operand(&search.write_query) {
                        Ok(value) => value,
                        Err(error) => return Some(error.into()),
                    };
                    let scan = search.scan.as_ref()?;
                    if !scan.write_match(&mut self.bytes, address, value) {
                        return Some("Choose a current result with a value that fits its width.".into());
                    }
                    search.row_action = ByteRowAction::Browse;
                    self.preview = None;
                    self.find = None;
                    return Some(format!("Stored {value} at 0x{:02X}. Refine to update results.", address.byte()));
                }
                self.open_byte(address.byte());
                return Some(format!("Opened 0x{:02X} in the byte browser.", address.byte()));
            }
            Action::StepDemoBytes => {
                if self.bytes.len() < 0x12 {
                    return Some("This buffer is too short for the demo step.".into());
                }
                self.bytes[0x10] = self.bytes[0x10].wrapping_add(1);
                self.bytes[0x11] = self.bytes[0x11].wrapping_sub(1);
                self.preview = None;
                self.find = None;
                return Some("Stepped demo bytes at 0x10 (+1) and 0x11 (-1).".into());
            }
            _ => {}
        }
        None
    }

    fn apply_typed(&mut self, action: Action) -> Option<String> {
        let query = self.typed.as_mut()?;
        if matches!(action,Action::Digit(_)|Action::Backspace|Action::Clear|Action::HexWidth(_)) { self.job=None; }
        match action {
            Action::TypedSearch | Action::Cancel => {
                self.query_history = (query.kind,query.text.clone());
                self.job = None;
                self.typed = None;
                return Some("Returned to the hex editor.".into());
            }
            Action::BrowseBytes => {
                if let Some(address) = query.previous {
                    self.query_history = (query.kind,query.text.clone());
                self.job = None;
                self.typed = None;
                    self.open_byte(address);
                    return Some(format!("Selected the first byte of the match at 0x{address:02X}."));
                }
                return Some("Find a match first.".into());
            }
            Action::SearchType => {
                query.kind = (query.kind + 1) % crate::query::LABELS.len();
                query.key_page = 0;
                query.text.clear();
                query.previous = None;
                self.job = None;
                if query.kind == 1 && self.width < 32 { self.width = 32; }
                return Some(crate::query::HINTS[query.kind].into());
            }
            Action::SystemInput => self.input_request = Some(query.text.clone()),
            Action::SearchKeys => query.key_page = (query.key_page + 1) % 7,
            Action::HexWidth(width) => {
                self.width = width;
                self.preview = None;
                query.previous = None;
            }
            Action::Digit(digit) if query.text.len() < 512 => {
                query.text.push(digit);
                query.previous = None;
            }
            Action::Clear => {
                query.text.clear();
                query.previous = None;
            }
            Action::Backspace => {
                query.text.pop();
                query.previous = None;
            }
            Action::QueryResult(index) => {
                if let Some(hits)=&self.hits {
                    query.previous=hits.offsets.get(index).map(|&p|p as usize);
                    query.result_index=index;
                }
            }
            Action::CycleQueryWidth => {
                self.width=match self.width {8=>16,16=>32,32=>64,_=>8};
                if query.kind==1 && self.width<32 {self.width=32;}
            }
            Action::HexFind if self.hits.is_some() && query.previous.is_some() => {
                let hits = &self.hits.as_ref()?.offsets;
                if hits.is_empty() { return Some("No matches.".into()); }
                let next = (query.result_index+1) % hits.len();
                query.result_index=next;
                query.previous = Some(hits[next] as usize);
                return Some(format!("Match {} of {} at 0x{:X}",next+1,hits.len(),hits[next]));
            }
            Action::StartQuery | Action::RefineQuery | Action::CompareQuery(_) | Action::HexFind => {
                if matches!(action,Action::RefineQuery|Action::CompareQuery(_)) && self.hits.is_none() { return Some("Start a scan first.".into()); }
                self.job = None;
                let prev = if matches!(action,Action::RefineQuery|Action::CompareQuery(_)) { self.hits.clone() } else { None };
                let (kind,width,text) = (query.kind,self.width,query.text.clone());
                let command = if let Action::CompareQuery(changed)=action {format!("dsCompare({changed})")}
                    else {format!("dsQuery({kind},{width},{},{})", crate::query::lua_string(&text),prev.is_some())};
                let bytes = self.bytes.clone();
                let live=self.live.clone();
                let (tx,rx) = std::sync::mpsc::channel();
                let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let cancel = stop.clone();
                std::thread::spawn(move || {
                    let result=(|| {
                    let bytes=if let Some(live)=live {live.read()?} else {bytes};
                    let canceled=|| cancel.load(std::sync::atomic::Ordering::Relaxed);
                    let result = if let Action::CompareQuery(changed)=action {
                        prev.as_ref().unwrap().compare(&bytes,changed,canceled)
                    } else {crate::query::run(kind,width,&text,&bytes,prev.as_deref(),canceled)};
                    result.map(|hits|(hits,bytes)).map_err(String::from)
                    })();
                    let _ = tx.send(result);
                });
                self.job = Some(QueryJob { result: rx, stop, command });
                return Some("Searching the whole buffer...".into());
            }
            _ => {}
        }
        None
    }

    fn special_controls(&self) -> Vec<Control> {
        let mut items = Vec::new();
        let mut add = |area, label: String, action, accent, style| items.push(Control { area, label, action, accent, style });
        let keys = if let Some(browser) = &self.browser {
            let start = browser.selected / BYTES_PER_PAGE * BYTES_PER_PAGE;
            let end = self.bytes.len().min(start + BYTES_PER_PAGE);
            for address in start..end {
                let index = address - start;
                add(Rect(95.0 + (index % 8) as f32 * 47.0, 175.0 + (index / 8) as f32 * 39.0, 42.0, 33.0),
                    format!("{:02X}", self.bytes[address]), Action::ByteCell(address),
                    browser.selected == address, ControlStyle::Key);
            }
            add(Rect(42.0, 506.0, 117.0, 45.0), "Previous".into(), Action::Previous, false, ControlStyle::Toolbar);
            add(Rect(171.0, 506.0, 92.0, 45.0), "Next".into(), Action::Next, false, ControlStyle::Toolbar);
            add(Rect(275.0, 506.0, 191.0, 45.0), "Write byte".into(), Action::HexWrite, false, ControlStyle::Toolbar);
            add(Rect(275.0, 564.0, 191.0, 42.0),
                if browser.jump.is_some() { "Go to address" } else { "Jump to address" }.into(),
                Action::HexJump, browser.jump.is_some(), ControlStyle::Toolbar);
            add(Rect(797.0, 35.0, 160.0, 43.0),
                if self.byte_search_open { "Byte scan" } else { "Hex editor" }.into(),
                Action::BrowseBytes, false, ControlStyle::Toolbar);
            "0123456789ABCDEF".to_owned()
        } else if let Some(query) = &self.typed {
            add(Rect(42.0, 155.0, 205.0, 48.0), crate::query::LABELS[query.kind].into(),
                Action::SearchType, false, ControlStyle::Toolbar);
            add(Rect(260.0,155.0,206.0,48.0),if query.kind==10 {"All numeric types".into()}else{format!("Width: {} bits",self.width)},Action::CycleQueryWidth,false,ControlStyle::Toolbar);
            if let Some(hits)=&self.hits {
                let page=query.result_index/3;
                for i in page*3..hits.offsets.len().min(page*3+3) {
                    let base=self.live.as_ref().map_or(0,|t|t.base);
                    add(Rect(42.0,405.0+(i%3) as f32*31.0,424.0,27.0),hits.row_label(i,base),Action::QueryResult(i),query.result_index==i,ControlStyle::Result);
                }
            }
            add(Rect(42.0, 506.0, 206.0, 45.0), "Find next".into(), Action::HexFind, false, ControlStyle::Toolbar);
            if query.previous.is_some() {
                add(Rect(260.0, 506.0, 206.0, 45.0), "Open match".into(), Action::BrowseBytes, false, ControlStyle::Toolbar);
            }
            add(Rect(797.0, 35.0, 160.0, 43.0), "Hex editor".into(), Action::TypedSearch, false, ControlStyle::Toolbar);
            add(Rect(42.0, 313.0, 205.0, 46.0), "New scan".into(), Action::StartQuery, false, ControlStyle::Toolbar);
            add(Rect(260.0, 313.0, 206.0, 46.0), "Refine matches".into(), Action::RefineQuery, false, ControlStyle::Toolbar);
            if self.hits.is_some() {
                add(Rect(42.0,367.0,205.0,31.0),"Changed".into(),Action::CompareQuery(true),false,ControlStyle::Toolbar);
                add(Rect(260.0,367.0,206.0,31.0),"Unchanged".into(),Action::CompareQuery(false),false,ControlStyle::Toolbar);
            }
            add(Rect(538.0, 95.0, 204.0, 44.0), "Keyboard / paste".into(), Action::SystemInput, false, ControlStyle::Toolbar);
            add(Rect(754.0, 95.0, 204.0, 44.0), "More keys".into(), Action::SearchKeys, false, ControlStyle::Toolbar);
            if query.key_page == 0 { "0123456789-+.=;:".into() }
            else { (32u8..=126).skip((query.key_page-1)*16).take(16).map(char::from).collect() }
        } else {
            return items;
        };
        for (i, key) in keys.chars().enumerate() {
            let label = if key == ' ' { "Space".into() } else { key.to_string() };
            add(Rect(538.0 + (i % 4) as f32 * 108.0, 155.0 + (i / 4) as f32 * 76.0, 96.0, 64.0),
                label, Action::Digit(key), false, ControlStyle::Key);
        }
        add(Rect(538.0, 506.0, 204.0, 47.0), "Clear field".into(), Action::Clear, false, ControlStyle::Toolbar);
        add(Rect(754.0, 506.0, 204.0, 47.0), "Delete digit".into(), Action::Backspace, false, ControlStyle::Toolbar);
        items
    }

    fn byte_scan_controls(&self) -> Vec<Control> {
        let search = &self.byte_search;
        let mut items = Vec::new();
        let mut add = |area, label: String, action, accent| items.push(Control {
            area, label, action, accent, style: ControlStyle::Toolbar,
        });
        add(Rect(797.0, 35.0, 160.0, 43.0), "Hex editor".into(), Action::RefineBytes, false);
        if search.scan.is_some() {
            add(Rect(426.0, 35.0, 187.0, 43.0), "Result filters".into(),
                Action::EditResultFilter, search.display_filter.is_some());
        }
        if !search.rows().is_empty() {
            if search.saved_kind().is_some() {
                let saving = search.row_action == ByteRowAction::Save;
                add(Rect(222.0, 35.0, 192.0, 43.0), if saving { "Cancel save" } else { "Save result" }.into(),
                    Action::SaveByteMatch, saving);
            }
            let writing = search.row_action == ByteRowAction::Write;
            add(Rect(625.0, 35.0, 160.0, 43.0), if writing { "Cancel write" } else { "Set result" }.into(),
                Action::SetByteMatch, writing);
        }
        add(Rect(42.0, 99.0, 154.0, 42.0), search.kind.label().into(), Action::ScanType, false);
        if search.width > 8 {
            add(Rect(204.0, 105.0, 128.0, 37.0),
                if search.aligned { "Aligned" } else { "Unaligned" }.into(), Action::ScanAlignment, false);
            let order = if search.big_endian { "Big endian" } else { "Little endian" };
            add(Rect(342.0, 105.0, 122.0, 37.0), order.into(), Action::ScanEndian, false);
        }
        if search.kind == ScanKind::Unsigned {
            add(Rect(784.0, 104.0, 170.0, 37.0), "Known XOR key".into(),
                Action::ToggleXorKey, search.xor_key && search.filter == 0);
        }
        for (i, &width) in search.kind.widths().iter().enumerate() {
            add(Rect(42.0 + i as f32 * 61.0, 153.0, 54.0, 41.0), format!("{width}"),
                Action::ScanBits(width), search.width == width);
        }
        add(Rect(42.0, 210.0, 205.0, 46.0), "Take snapshot".into(), Action::First, search.scan.is_none());
        add(Rect(259.0, 210.0, 205.0, 46.0), "Refine results".into(), Action::Refine, search.scan.is_some());
        if let Some(scan) = &search.scan {
            for (i, &address) in search.rows().iter().skip(search.page * BYTE_RESULTS_PER_PAGE)
                .take(BYTE_RESULTS_PER_PAGE).enumerate() {
                let (before, after) = scan.values(address);
                let bit = if search.width < 8 { format!(":{}", address.bit()) } else { String::new() };
                let label = format!("0x{:02X}{bit}      {before}  /  {after}", address.byte());
                add(Rect(42.0, 302.0 + i as f32 * 47.0, 422.0, 39.0),
                    label, Action::InspectByteMatch(address), false);
            }
        }
        if search.page > 0 {
            add(Rect(42.0, 557.0, 123.0, 44.0), "Previous".into(), Action::Previous, false);
        }
        if (search.page + 1) * BYTE_RESULTS_PER_PAGE < search.rows().len() {
            add(Rect(341.0, 557.0, 123.0, 44.0), "Next".into(), Action::Next, false);
        }
        for (i, label) in BYTE_FILTERS.into_iter().enumerate() {
            add(Rect(538.0 + (i % 3) as f32 * 142.0, 153.0 + (i / 3) as f32 * 48.0, 132.0, 39.0),
                label.into(), Action::ByteFilter(i), search.filter == i);
        }
        if search.show_input() {
            add(Rect(538.0,103.0,207.0,38.0),"Keyboard / formula".into(),Action::SystemInput,false);
            let keys = match search.kind {
                ScanKind::Unsigned if search.xor_key && search.filter == 0 && search.row_action != ByteRowAction::Write => "1234567890:",
                ScanKind::Unsigned => "1234567890",
                ScanKind::Signed => "1234567890-",
                ScanKind::Float => "1234567890-.e",
            };
            for (i, digit) in keys.chars().enumerate() {
                add(Rect(538.0 + (i % 4) as f32 * 106.0, 353.0 + (i / 4) as f32 * 46.0, 98.0, 37.0),
                    digit.to_string(), Action::Digit(digit), false);
            }
            add(Rect(644.0, 491.0, 98.0, 37.0), "Clear".into(), Action::Clear, false);
            add(Rect(750.0, 491.0, 98.0, 37.0), "Delete".into(), Action::Backspace, false);
        }
        add(Rect(538.0, 557.0, 132.0, 44.0), "Step demo".into(), Action::StepDemoBytes, false);
        if !search.rows().is_empty() {
            let removing = search.row_action == ByteRowAction::Remove;
            add(Rect(680.0, 557.0, 132.0, 44.0),
                if removing { "Cancel remove" } else { "Remove row" }.into(),
                Action::RemoveByteMatch, removing);
        }
        if search.undo.is_some() {
            add(Rect(822.0, 557.0, 132.0, 44.0), "Undo".into(), Action::UndoScan, false);
        }
        items
    }

    fn inspect(&self) -> Option<String> {
        let (address, width) = self.preview?;
        let size = usize::from(width / 8);
        let bytes = &self.bytes[address..address + size];
        let mut raw = [0; 8];
        raw[..size].copy_from_slice(bytes);
        let value = u64::from_le_bytes(raw);
        let shown = match self.format {
            0 => format!("0x{value:0digits$X}", digits = size * 2),
            1 => {
                let shift = 64 - width;
                (((value << shift) as i64) >> shift).to_string()
            }
            2 if width == 32 => format!("{:e}", f32::from_bits(value as u32)),
            2 if width == 64 => format!("{:e}", f64::from_bits(value)),
            2 => return Some("Select 32 or 64 bits for floating-point values.".into()),
            _ => bytes.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { char::from(b) } else { '·' }).collect(),
        };
        Some(format!("0x{address:02X} reads {shown}"))
    }

    fn find_next(&mut self) -> String {
        let size = usize::from(self.width / 8);
        let Ok(value) = u64::from_str_radix(&self.input[1], 16) else {
            return "Enter a hex value to find.".into();
        };
        if self.width < 64 && value >> self.width != 0 {
            return "Value exceeds the selected width.".into();
        }
        let pattern = value.to_le_bytes();
        let Some(positions) = self.bytes.len().checked_sub(size).map(|count| count + 1) else {
            return "The selected width exceeds the active buffer.".into();
        };
        let first = self.find.as_ref()
            .filter(|(query, width, _)| *query == self.input[1] && *width == self.width)
            .map_or(0, |(_, _, previous)| (previous + 1) % positions);
        let match_at = (0..positions).map(|step| (first + step) % positions)
            .find(|&address| self.bytes[address..address + size] == pattern[..size]);
        if let Some(address) = match_at {
            self.find = Some((self.input[1].clone(), self.width, address));
            self.input[0] = format!("{address:02X}");
            self.preview = Some((address, self.width));
            self.inspect().unwrap_or_default()
        } else {
            "No matching bytes in the local buffer.".into()
        }
    }

    fn edit(&mut self, action: Action) -> String {
        let size = usize::from(self.width / 8);
        let Ok(start) = usize::from_str_radix(&self.input[0], 16) else {
            return "Enter a hex address.".into();
        };
        let Some(end) = start.checked_add(size).filter(|&end| end <= self.bytes.len()) else {
            return "Select an address that fits in the demo buffer.".into();
        };
        if action == Action::HexRead {
            let mut value = [0; 8];
            value[..size].copy_from_slice(&self.bytes[start..end]);
            self.input[1] = format!("{:0size$X}", u64::from_le_bytes(value), size = size * 2);
            self.preview = Some((start, self.width));
            self.field = 1;
            return self.inspect().unwrap_or_default();
        }
        if self.preview != Some((start, self.width)) {
            return "Read this address before writing.".into();
        }
        let Ok(value) = u64::from_str_radix(&self.input[1], 16) else {
            return "Enter a hex value.".into();
        };
        if self.width < 64 && value >> self.width != 0 {
            return "Value exceeds the selected width.".into();
        }
        self.bytes[start..end].copy_from_slice(&value.to_le_bytes()[..size]);
        format!("Stored 0x{value:X} at 0x{start:02X}.")
    }

    fn controls(&self) -> Vec<Control> {
        if self.browser.is_some() || self.typed.is_some() {
            return self.special_controls();
        }
        if self.byte_search_open {
            return self.byte_scan_controls();
        }
        let mut items = Vec::new();
        let mut add = |area, label: String, action, accent, style| items.push(Control { area, label, action, accent, style });
        for (index, label) in ["Address (hex)", "Value (hex)"].iter().enumerate() {
            let text = if self.input[index].is_empty() { "-"} else { &self.input[index] };
            add(Rect(42.0, 155.0 + index as f32 * 86.0, 425.0, 58.0),
                format!("{label}   {text}"), Action::HexField(index), self.field == index, ControlStyle::Field);
        }
        for (i,width) in [8u8,16,32,64].into_iter().enumerate() {
            add(Rect(42.0 + i as f32*(97.0 + GRID_GAP), 417.0, 97.0, 50.0),
                format!("{width} bits"), Action::HexWidth(width), self.width == width, ControlStyle::Toolbar);
        }
        add(Rect(42.0, 330.0, 206.0, 50.0), ["View as hex", "View as signed", "View as float", "View as text"][self.format].into(),
            Action::HexFormat, false, ControlStyle::Toolbar);
        add(Rect(260.0, 330.0, 206.0, 50.0), "Find next".into(),
            Action::HexFind, false, ControlStyle::Toolbar);
        add(Rect(42.0, 506.0, 206.0, 58.0), "Read bytes".into(), Action::HexRead, true, ControlStyle::Toolbar);
        add(Rect(42.0 + 206.0 + GRID_GAP, 506.0, 206.0, 58.0), "Write bytes".into(), Action::HexWrite, self.preview.is_some(), ControlStyle::Toolbar);
        add(Rect(797.0, 35.0, 160.0, 43.0), "Value scanner".into(), Action::Reset, false, ControlStyle::Toolbar);
        add(Rect(440.0, 35.0, 165.0, 43.0), "Browse bytes".into(), Action::BrowseBytes, false, ControlStyle::Toolbar);
        add(Rect(617.0, 35.0, 168.0, 43.0), "Typed search".into(), Action::TypedSearch, false, ControlStyle::Toolbar);
        add(Rect(797.0, 99.0, 160.0, 42.0), "Scan bytes".into(), Action::RefineBytes, false, ControlStyle::Toolbar);
        add(Rect(617.0, 99.0, 168.0, 42.0), "CWCheat".into(), Action::OpenCw, false, ControlStyle::Toolbar);
        for (i,key) in "0123456789ABCDEF".chars().enumerate() {
            add(Rect(538.0+(i%4) as f32*(96.0 + GRID_GAP), 155.0+(i/4) as f32*(64.0 + GRID_GAP), 96.0, 64.0),
                key.to_string(), Action::Digit(key), false, ControlStyle::Key);
        }
        add(Rect(538.0, 506.0, 204.0, 58.0), "Clear field".into(), Action::Clear, false, ControlStyle::Toolbar);
        add(Rect(538.0 + 204.0 + GRID_GAP, 506.0, 204.0, 58.0), "Delete digit".into(), Action::Backspace, false, ControlStyle::Toolbar);
        items
    }
}

struct Lab {
    values: Box<[i32]>,
    scanner: Option<Scanner>,
    undo_scan: Option<Scanner>,
    input: String,
    mode: usize,
    page: usize,
    selected: Option<usize>,
    focus: Option<Action>,
    status: String,
    hex: HexEditor,
    hex_open: bool,
    query_kind: usize,
    saved: Vec<usize>,
    frozen: std::collections::BTreeSet<usize>,
    show_saved: bool,
    confirm_bulk: bool,
    confirm_reset: bool,
    storage: Option<PathBuf>,
    region: std::ops::Range<usize>,
    region_input: Option<String>,
    speed: usize,
    last_step: std::time::Instant,
    cw: Option<CwView>,
    demo_backup: Option<Vec<u8>>,
    hex_history: Vec<Vec<u8>>,
    hex_snapshot: Option<Vec<u8>>,
    browser_bookmarks: std::collections::BTreeSet<usize>,
    profile: Option<ProfileView>,
    lua_view: Option<LuaView>,
    tools: Option<ToolPanel>,
    browser_mask: Option<MaskedBytes>,
    entries: Vec<SavedEntry>,
    entries_view: Option<SavedView>,
    last_freeze: std::time::Instant,
    demo_timing: bool,
    auto_pause_demo: bool,
    random_demo: bool,
    demo_ticks: u32,
    edit_recording: Option<String>,
    live_original: Option<Vec<u8>>,
    query_write: bool,
}

const SAVED_PAGE: usize = 6;

struct SavedView {
    anchor: usize,
    kind: usize,
    page: usize,
    active: Option<usize>,
    selected: std::collections::BTreeSet<usize>,
    rename: Option<String>,
    confirm: Option<Action>,
}

impl SavedView {
    fn controls(&self, entries: &[SavedEntry]) -> Vec<Control> {
        let mut items = Vec::new();
        let mut add = |area, label: String, action, accent| items.push(Control {
            area, label, action, accent, style: ControlStyle::Toolbar,
        });
        add(Rect(756.0, 35.0, 200.0, 43.0), "Byte browser".into(), Action::Cancel, false);
        if self.rename.is_some() {
            for (i, key) in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_".chars().enumerate() {
                add(Rect(42.0 + (i % 10) as f32 * 92.0, 230.0 + (i / 10) as f32 * 60.0, 82.0, 50.0),
                    if key == ' ' { "Space".into() } else { key.to_string() }, Action::Digit(key), false);
            }
            add(Rect(42.0, 510.0, 190.0, 43.0), "Save name".into(), Action::SaveEntryName, true);
            add(Rect(244.0, 510.0, 140.0, 43.0), "Clear".into(), Action::Clear, false);
            add(Rect(396.0, 510.0, 140.0, 43.0), "Delete".into(), Action::Backspace, false);
            return items;
        }
        for (index, entry) in entries.iter().enumerate().skip(self.page * SAVED_PAGE).take(SAVED_PAGE) {
            let focus = if self.active == Some(index) { "> " } else { "" };
            let label = format!("{focus}{}  [{}]", clip_label(&entry.name, 23), saved_entries::KINDS[entry.kind]);
            add(Rect(42.0, 154.0 + (index % SAVED_PAGE) as f32 * 53.0, 443.0, 45.0), label,
                Action::SelectEntry(index), self.selected.contains(&index));
        }
        if self.page > 0 {
            add(Rect(42.0, 503.0, 140.0, 43.0), "Previous".into(), Action::Previous, false);
        }
        if (self.page + 1) * SAVED_PAGE < entries.len() {
            add(Rect(345.0, 503.0, 140.0, 43.0), "Next".into(), Action::Next, false);
        }
        add(Rect(530.0, 154.0, 200.0, 43.0), format!("Type: {}", saved_entries::KINDS[self.kind]), Action::EntryType, false);
        add(Rect(742.0, 154.0, 215.0, 43.0), "Save this value".into(), Action::AddEntry, false);
        if let Some(entry) = self.active.and_then(|i| entries.get(i)) {
            add(Rect(530.0, 342.0, 200.0, 43.0), "Rename".into(), Action::RenameEntry, false);
            add(Rect(742.0, 342.0, 215.0, 43.0), "Open address".into(), Action::ShowEntry, false);
            add(Rect(530.0, 397.0, 214.0, 43.0), format!("Freeze: {}", entry.freeze.label()),
                Action::FreezeEntry, entry.freeze.active());
            add(Rect(756.0, 397.0, 201.0, 43.0), format!("Every {} ms", entry.interval_ms),
                Action::FreezeInterval, false);
        }
        add(Rect(530.0,557.0,200.0,40.0),"Load imported list".into(),Action::ImportList,false);
        if !self.selected.is_empty() {
            add(Rect(742.0,557.0,215.0,40.0),"Stage list export".into(),Action::ExportList,false);
            add(Rect(530.0,449.0,427.0,40.0),"Edit selected values".into(),Action::BatchEdit,false);
            add(Rect(530.0, 503.0, 200.0, 43.0),
                if self.confirm == Some(Action::RestoreEntries) { "Confirm restore" } else { "Restore selected" }.into(),
                Action::RestoreEntries, self.confirm == Some(Action::RestoreEntries));
            add(Rect(742.0, 503.0, 215.0, 43.0),
                if self.confirm == Some(Action::RemoveEntries) { "Confirm removal" } else { "Remove selected" }.into(),
                Action::RemoveEntries, self.confirm == Some(Action::RemoveEntries));
        }
        items
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToolKind { Filter, Nearby, Masked, MaskView, Relative, Export, Fill }

struct ToolPanel {
    kind: ToolKind,
    input: String,
    anchor: usize,
    found: Option<usize>,
    confirmed: bool,
    pointer: PointerFilter,
}

const BROWSER_TOOLS: [(ToolKind, &str); 6] = [
    (ToolKind::Nearby, "Find nearby"), (ToolKind::Masked, "Find in buffer"),
    (ToolKind::MaskView, "Filter grid"), (ToolKind::Relative, "Relative jump"),
    (ToolKind::Export, "Export range"), (ToolKind::Fill, "Stepped fill"),
];

impl ToolPanel {
    fn new(kind: ToolKind, anchor: usize) -> Self {
        let input = if matches!(kind, ToolKind::Export | ToolKind::Fill) { format!("{anchor:X}~") }
            else { String::new() };
        Self { kind, input, anchor, found: None, confirmed: false, pointer: PointerFilter::Any }
    }

    fn title(&self) -> &'static str {
        if self.kind == ToolKind::Filter { "RESULT FILTERS" } else { "BROWSER TOOLS" }
    }

    fn help(&self) -> (&'static str, &'static str) {
        match self.kind {
            ToolKind::Filter => ("Hex address range ; decimal after-value range ; fractional range",
                "Leave any field blank to ignore it. Pointer choices refer to offsets in this buffer."),
            ToolKind::Nearby => ("Search within 256 bytes on either side of the starting address",
                "Use two hex digits per byte. A? matches A0–AF. ?? matches any byte."),
            ToolKind::Masked => ("Search the entire active buffer for a masked hex pattern",
                "Use two hex digits per byte. A? matches A0–AF. ?? matches any byte."),
            ToolKind::MaskView => ("Show bytes matching one hex byte or wildcard pattern",
                "Example: F? shows bytes from F0 to FF. An empty filter restores every byte."),
            ToolKind::Relative => ("Jump relative to the selected address",
                "Enter a hex displacement, for example +20 or -10."),
            ToolKind::Export => ("Prepare an inclusive hex range for export",
                "Example: 10~2F. The launcher exports it as a separate binary."),
            ToolKind::Fill => ("Fill range ; start byte ; byte increment ; address stride",
                "All fields are hex. 10~1F;00;02;01 writes 00, 02, 04, and so on."),
        }
    }

    fn run_label(&self) -> &'static str {
        match self.kind {
            ToolKind::Filter | ToolKind::MaskView => "Apply filter",
            ToolKind::Nearby | ToolKind::Masked => "Find next",
            ToolKind::Export => "Prepare export",
            ToolKind::Relative => "Go to address",
            ToolKind::Fill if self.confirmed => "Confirm fill",
            ToolKind::Fill => "Preview fill",
        }
    }

    fn controls(&self) -> Vec<Control> {
        let mut controls = Vec::new();
        let mut add = |area, label: &str, action, accent| controls.push(Control {
            area, label: label.into(), action, accent, style: ControlStyle::Toolbar,
        });
        add(Rect(800.0, 35.0, 158.0, 43.0), "Back", Action::Cancel, false);
        if self.kind != ToolKind::Filter {
            for (i, (kind, label)) in BROWSER_TOOLS.into_iter().enumerate() {
                add(Rect(42.0 + i as f32 * 153.0, 115.0, 143.0, 43.0), label,
                    Action::ToolMode(kind), self.kind == kind);
            }
        } else {
            add(Rect(42.0, 115.0, 292.0, 43.0), self.pointer.label(), Action::FilterPointer,
                self.pointer != PointerFilter::Any);
        }
        for (i, key) in "0123456789ABCDEF?~;+-.".chars().enumerate() {
            add(Rect(42.0 + (i % 8) as f32 * 114.0, 318.0 + (i / 8) as f32 * 61.0, 104.0, 51.0),
                &key.to_string(), Action::Digit(key), false);
        }
        add(Rect(42.0, 515.0, 194.0, 46.0), self.run_label(), Action::RunTool, true);
        add(Rect(248.0, 515.0, 124.0, 46.0), "Clear", Action::Clear, false);
        add(Rect(384.0, 515.0, 124.0, 46.0), "Delete", Action::Backspace, false);
        if self.found.is_some() {
            add(Rect(520.0, 515.0, 190.0, 46.0), "Open match", Action::OpenToolMatch, false);
        }
        controls
    }
}

struct LuaView {
    source: Option<String>,
    imported: bool,
    preview: Option<Vec<u8>>,
}

impl LuaView {
    fn controls(&self, bytes: &[u8]) -> Vec<Control> {
        let mut controls = Vec::new();
        let mut add = |area, label: &str, action, accent| controls.push(Control {
            area, label: label.into(), action, accent, style: ControlStyle::Toolbar,
        });
        add(Rect(798.0, 35.0, 160.0, 43.0), "Hex editor", Action::OpenLua, false);
        add(Rect(42.0, 155.0, 203.0, 46.0), "Example", Action::LuaSource(false), !self.imported);
        add(Rect(257.0, 155.0, 209.0, 46.0), "Imported script", Action::LuaSource(true), self.imported);
        add(Rect(42.0, 211.0, 424.0, 37.0), "gg API example", Action::GgExample, false);
        if self.source.is_some() {
            add(Rect(42.0, 510.0, 424.0, 45.0), "Run preview", Action::LuaPreview, true);
        }
        if self.preview.as_ref().is_some_and(|after| after != bytes) {
            add(Rect(530.0, 510.0, 424.0, 45.0), "Apply changes", Action::LuaApply, true);
        }
        controls
    }
}

struct ProfileView {
    profile: Profile,
    page: usize,
    interval: usize,
    last_run: std::time::Instant,
}

impl ProfileView {
    fn controls(&self, can_undo: bool) -> Vec<Control> {
        let mut controls = Vec::new();
        let mut add = |area, label: String, action, accent| controls.push(Control {
            area, label, action, accent, style: ControlStyle::Toolbar,
        });
        add(Rect(798.0, 35.0, 160.0, 43.0), "Hex editor".into(), Action::OpenProfile, false);
        for (index, rule) in self.profile.rules.iter().enumerate().skip(self.page * 12).take(12) {
            let col = (index % 12) / 6;
            let row = index % 6;
            add(Rect(42.0 + col as f32 * 490.0, 164.0 + row as f32 * 52.0, 426.0, 43.0),
                format!("{}  0x{:X}", clip_label(&rule.name, 27), rule.address),
                Action::ProfileRule(index), rule.enabled);
        }
        if self.page > 0 {
            add(Rect(42.0, 515.0, 136.0, 43.0), "Previous".into(), Action::Previous, false);
        }
        if (self.page + 1) * 12 < self.profile.rules.len() {
            add(Rect(190.0, 515.0, 136.0, 43.0), "Next".into(), Action::Next, false);
        }
        if !self.profile.rules.is_empty() {
            add(Rect(532.0, 515.0, 201.0, 43.0), "Apply enabled".into(), Action::ApplyProfile, true);
            add(Rect(745.0, 515.0, 213.0, 43.0),
                ["Repeat: off", "Repeat: 2 sec", "Repeat: 5 sec", "Repeat: 10 sec"][self.interval].into(),
                Action::ProfileInterval, self.interval != 0);
        }
        if can_undo && self.interval == 0 {
            add(Rect(532.0, 568.0, 201.0, 38.0), "Undo batch".into(), Action::UndoBytes, false);
        }
        controls
    }
}

struct CwView {
    sections: Vec<CheatSection>,
    section: usize,
    page: usize,
    selected: Option<usize>,
    imported: bool,
    undo: Option<Vec<u8>>,
    search: Option<String>,
}

const CW_PAGE: usize = 6;

fn clip_label(text: &str, length: usize) -> String {
    let mut chars = text.chars();
    let mut clipped: String = chars.by_ref().take(length).collect();
    if chars.next().is_some() {
        clipped.push_str("...");
    }
    clipped
}

impl CwView {
    fn section(&self) -> Option<&CheatSection> { self.sections.get(self.section) }

    fn preview(&self, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        let section = self.section().ok_or("Import a CWCheat file or select Examples.")?;
        let entry = self.selected.and_then(|index| section.entries.get(index)).ok_or("Select an entry to preview.")?;
        entry.preview(bytes)
    }

    fn controls(&self, bytes: &[u8]) -> Vec<Control> {
        let mut controls = Vec::new();
        let mut add = |area, label: String, action, accent| controls.push(Control {
            area, label, action, accent, style: ControlStyle::Toolbar,
        });
        if self.search.is_some() {
            for (i, key) in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -".chars().enumerate() {
                let label = if key == ' ' { "Space".into() } else { key.to_string() };
                add(Rect(42.0 + (i % 10) as f32 * 92.0, 235.0 + (i / 10) as f32 * 62.0, 82.0, 51.0),
                    label, Action::Digit(key), false);
            }
            add(Rect(42.0, 510.0, 194.0, 44.0), "Find game".into(), Action::CwFindGame, true);
            add(Rect(248.0, 510.0, 146.0, 44.0), "Clear".into(), Action::Clear, false);
            add(Rect(406.0, 510.0, 146.0, 44.0), "Delete".into(), Action::Backspace, false);
            add(Rect(564.0, 510.0, 146.0, 44.0), "Cancel".into(), Action::Cancel, false);
            return controls;
        }
        add(Rect(798.0, 35.0, 160.0, 43.0), "Hex editor".into(), Action::OpenCw, false);
        if !self.sections.is_empty() {
            add(Rect(263.0, 35.0, 175.0, 43.0), "Find game".into(), Action::CwFindGame, false);
        }
        add(Rect(450.0, 35.0, 158.0, 43.0), "Examples".into(), Action::LoadCw(false), !self.imported);
        add(Rect(620.0, 35.0, 166.0, 43.0), "Imported file".into(), Action::LoadCw(true), self.imported);
        if let Some(section) = self.section() {
            if self.sections.len() > 1 {
                for (index, (label, step)) in [
                    ("-25 games", -25), ("Prev game", -1), ("Next game", 1), ("+25 games", 25),
                ].into_iter().enumerate() {
                    add(Rect(42.0 + index as f32 * 109.0, 150.0, 101.0, 41.0), label.into(),
                        Action::CwSection(step), false);
                }
            }
            for (index, entry) in section.entries.iter().enumerate().skip(self.page * CW_PAGE).take(CW_PAGE) {
                add(Rect(42.0, 210.0 + (index % CW_PAGE) as f32 * 47.0, 430.0, 40.0),
                    clip_label(&entry.name, 29), Action::CwEntry(index),
                    self.selected == Some(index));
            }
            if self.page > 0 {
                add(Rect(42.0, 503.0, 132.0, 43.0), "Previous page".into(), Action::Previous, false);
            }
            if (self.page + 1) * CW_PAGE < section.entries.len() {
                add(Rect(340.0, 503.0, 132.0, 43.0), "Next page".into(), Action::Next, false);
            }
        }
        if self.preview(bytes).is_ok_and(|after| after != *bytes) {
            add(Rect(530.0, 503.0, 210.0, 43.0), "Apply entry".into(), Action::ApplyCw, true);
        }
        if self.undo.is_some() {
            add(Rect(752.0, 503.0, 206.0, 43.0), "Undo applied entry".into(), Action::UndoCw, false);
        }
        if self.preview(bytes).is_ok() {
            add(Rect(530.0, 560.0, 210.0, 43.0), "Prepare .ini export".into(), Action::ExportCw, false);
        }
        controls
    }
}

impl Lab {
    fn new() -> Self {
        let mut values: Box<[i32]> = (0..512).map(|n| ((n * 119 + 31) % 401) - 180).collect();
        for index in [17, 121, 397] { values[index] = 100; }
        Self { values, scanner: None, undo_scan: None, input: "100".into(), mode: 0, page: 0, selected: None,
            focus: None, status: "Search for 100, then change the demo and refine.".into(),
            hex: HexEditor::new(), hex_open: false, query_kind: 0,
            saved: Vec::new(), frozen: Default::default(), show_saved: false, confirm_bulk: false,
            confirm_reset: false, storage: None, region: 0..512, region_input: None,
            speed: 0, last_step: std::time::Instant::now(), cw: None,
            demo_backup: None, hex_history: Vec::new(), hex_snapshot: None,
            browser_bookmarks: Default::default(), profile: None, lua_view: None,
            tools: None, browser_mask: None, entries: Vec::new(), entries_view: None,
            last_freeze: std::time::Instant::now(), demo_timing: false, auto_pause_demo: false,
            random_demo: false, demo_ticks: 0, edit_recording: None, live_original:None, query_write:false }
    }

    fn open(storage: Option<PathBuf>) -> Self {
        let mut lab = Self::new();
        let bytes = storage.as_ref().and_then(|path| std::fs::read(path).ok());
        lab.storage = storage;
        if let Some(bytes) = bytes {
            let expected = 4 + lab.values.len() * 5 + lab.hex.bytes.len();
            if bytes.len() != expected || !bytes.starts_with(b"CD01") {
                lab.status = "The saved demo could not be loaded.".into();
                return lab;
            }
            let (rows, hex) = bytes[4..].split_at(lab.values.len() * 5);
            for (index, (value, row)) in lab.values.iter_mut().zip(rows.chunks_exact(5)).enumerate() {
                *value = i32::from_le_bytes([row[0], row[1], row[2], row[3]]);
                if row[4] & 1 != 0 { lab.saved.push(index); }
                if row[4] & 2 != 0 { lab.frozen.insert(index); }
            }
            lab.hex.bytes.copy_from_slice(hex);
            lab.status = "Loaded this editor's demo and saved results.".into();
        }
        lab.load_bookmarks();
        lab.load_saved_entries();
        if let Some(folder)=lab.storage.as_ref().and_then(|p|p.parent()) {
            let flag=folder.join("retroshark-open-live");
            if flag.is_file() {
                let _=std::fs::remove_file(flag);
                match crate::live::Target::load(folder).and_then(|target|
                    std::fs::read(folder.join("retroshark-live.bin")).map(|bytes|(target,bytes)).map_err(|e|e.to_string())) {
                    Ok((target,bytes)) if bytes.len()==target.size=>{
                        lab.hex.live=Some(target);lab.live_original=Some(bytes.clone());lab.hex.bytes=bytes;
                        lab.hex_open=true;lab.hex.query_history.0=10;lab.hex.apply(Action::TypedSearch);
                        lab.status="Live target. New scan and Refine read fresh process memory.".into();
                    }
                    _=>lab.status="Could not open the live target.".into(),
                }
            }
        }
        lab
    }

    fn persist(&mut self) {
        if let Some(target)=self.hex.live.as_ref() {
            if let Some(before)=self.live_original.as_ref() {
                if before!=&self.hex.bytes {
                    match target.patch(before,&self.hex.bytes) {
                        Ok(())=>{self.live_original=Some(self.hex.bytes.clone());self.status="Live write confirmed by readback.".into();}
                        Err(e)=>{self.status=e;self.hex.bytes=before.clone();self.hex_history.clear();self.live_original=None;}
                    }
                }
            }
            if self.live_original.is_none() {self.status.push_str(" Refresh the live scan before another write.");}
            return;
        }
        if self.demo_backup.is_some() {
            let Some(path) = self.file_path() else { return; };
            let temporary = path.with_extension("tmp");
            if std::fs::write(&temporary, &self.hex.bytes).and_then(|()| std::fs::rename(&temporary, path)).is_err() {
                self.status = "Could not save the working file.".into();
            }
            return;
        }
        let Some(path) = &self.storage else { return; };
        let mut bytes = Vec::from(*b"CD01");
        for (index, value) in self.values.iter().enumerate() {
            bytes.extend(value.to_le_bytes());
            let saved = u8::from(self.saved.binary_search(&index).is_ok());
            let frozen = u8::from(self.frozen.contains(&index));
            bytes.push(saved | (frozen << 1));
        }
        bytes.extend_from_slice(&self.hex.bytes);
        let temporary = path.with_extension("tmp");
        if std::fs::write(&temporary, bytes).and_then(|()| std::fs::rename(&temporary, path)).is_err() {
            self.status = "Could not save the demo to app storage.".into();
        }
    }

    fn file_path(&self) -> Option<PathBuf> {
        let storage = self.storage.as_ref()?;
        if storage.file_name()? != "editor-demo.bin" { return None; }
        Some(storage.parent()?.join("retroshark-work.bin"))
    }

    fn switch_file(&mut self) {
        if let Some(demo) = self.demo_backup.take() {
            self.hex = HexEditor::new();
            self.hex.bytes = demo;
            self.status = "Returned to the demo buffer.".into();
        } else {
            let loaded = self.file_path().and_then(|path| {
                use std::io::Read;
                let mut bytes = Vec::new();
                std::fs::File::open(path).ok()?.take(1_048_577).read_to_end(&mut bytes).ok()?;
                (1..=1_048_576).contains(&bytes.len()).then_some(bytes)
            });
            let Some(bytes) = loaded else {
                self.status = "Import a binary file from the launcher first.".into();
                return;
            };
            let demo = std::mem::replace(&mut self.hex, HexEditor::new());
            self.demo_backup = Some(demo.bytes);
            self.hex.bytes = bytes;
            self.status = format!("Opened a {}-byte working copy. Export it from the launcher.", self.hex.bytes.len());
        }
        self.hex_history.clear();
        self.hex_snapshot = None;
        self.browser_mask = None;
        self.edit_recording = None;
        self.hex.job = None; self.hex.hits = None; self.hex.query_history = (0,String::new());
        self.load_bookmarks();
        self.load_saved_entries();
        self.focus = None;
    }

    fn bookmark_path(&self) -> Option<PathBuf> {
        if self.hex.live.is_some(){return None;}
        if self.demo_backup.is_some() {
            self.file_path().map(|path| path.with_extension("marks"))
        } else { self.storage.as_ref().map(|path| path.with_extension("marks")) }
    }

    fn load_bookmarks(&mut self) {
        self.browser_bookmarks = self.bookmark_path().and_then(|path| std::fs::read_to_string(path).ok())
            .map(|text| text.lines().filter_map(|line| line.parse::<usize>().ok())
                .filter(|&offset| offset < self.hex.bytes.len()).take(1024).collect())
            .unwrap_or_default();
    }

    fn save_bookmarks(&self) -> bool {
        use std::fmt::Write;
        let Some(path) = self.bookmark_path() else { return false; };
        let mut text = String::new();
        for offset in &self.browser_bookmarks { let _ = writeln!(text, "{offset}"); }
        let temporary = path.with_extension("marks-new");
        std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, path)).is_ok()
    }

    fn load_saved_entries(&mut self) {
        self.entries = self.bookmark_path().and_then(|path| std::fs::read_to_string(path.with_extension("entries")).ok())
            .map(|text| saved_entries::decode(&text, self.hex.bytes.len())).unwrap_or_default();
    }

    fn save_entries(&self) -> bool {
        let Some(path) = self.bookmark_path().map(|path| path.with_extension("entries")) else { return false; };
        let temporary = path.with_extension("entries-new");
        std::fs::write(&temporary, saved_entries::encode(&self.entries))
            .and_then(|()| std::fs::rename(&temporary, path)).is_ok()
    }

    fn advance_entry_freezes(&mut self) -> bool {
        if self.hex.live.is_some(){return false;}
        if self.last_freeze.elapsed() < Duration::from_millis(100) || !self.entries.iter().any(|e| e.freeze.active()) {
            return false;
        }
        self.last_freeze = std::time::Instant::now();
        let mut changed = false;
        for entry in &mut self.entries { changed |= entry.enforce_if_due(&mut self.hex.bytes, self.last_freeze); }
        if changed {
            self.hex.preview = None;
            self.hex.find = None;
            if let Some(browser) = &mut self.hex.browser {
                if browser.replace_on_digit && browser.jump.is_none() {
                    *browser = ByteBrowser::at(browser.selected, self.hex.bytes[browser.selected]);
                }
            }
            self.persist();
        }
        changed
    }

    fn remember_hex_edit(&mut self, before: Vec<u8>) {
        if before == self.hex.bytes { return; }
        self.record_committed_edit(&before);
        if self.hex_history.len() == 16 { self.hex_history.remove(0); }
        self.hex_history.push(before);
    }

    fn record_committed_edit(&mut self, before: &[u8]) {
        if before==self.hex.bytes {return;}
        let Some(recording) = &mut self.edit_recording else { return; };
        match local_tools::lua_patch(before, &self.hex.bytes) {
            Ok((_, patch)) if recording.len() + patch.len() <= script::MAX_SCRIPT => recording.push_str(&patch),
            _ => {
                self.edit_recording = None;
                self.status = "Recording canceled because it exceeded the 64 KiB limit.".into();
            }
        }
    }

    fn undo_byte_edit(&mut self) {
        if let Some(before) = self.hex_history.pop() {
            let prior = std::mem::replace(&mut self.hex.bytes, before);
            if prior != self.hex.bytes { self.record_committed_edit(&prior); }
            self.hex.preview = None;
            self.hex.find = None;
            if let Some(browser) = &mut self.hex.browser {
                *browser = ByteBrowser::at(browser.selected, self.hex.bytes[browser.selected]);
            }
            self.status = "Undid the last byte edit.".into();
            self.persist();
        }
    }

    fn filter(&self) -> Result<Filter, &'static str> {
        Ok(match self.mode {
            0 if self.query_kind == 3 => Filter::from_xor(&self.input)?,
            0 if self.query_kind != 0 => Filter::from_group(&self.input, self.query_kind == 2)?,
            0 => Filter::from_query(&self.input)?,
            1 => Filter::Unknown,
            2 => Filter::Changed,
            3 => Filter::Unchanged,
            4 => Filter::Increased,
            _ => Filter::Decreased,
        })
    }

    fn matches(&self) -> &[usize] {
        self.scanner.as_ref().map_or(&[], Scanner::matches)
    }

    fn visible_results(&self) -> &[usize] {
        if self.show_saved { &self.saved } else { self.matches() }
    }

    fn set_region(&mut self) {
        let Some(input) = self.region_input.as_deref() else { return; };
        let parse_offset = |text: &str| text.parse::<usize>().ok()
            .filter(|offset| offset % 4 == 0 && offset / 4 < self.values.len())
            .map(|offset| offset / 4);
        let region = if input.is_empty() {
            Some(0..self.values.len())
        } else {
            input.split_once('~').and_then(|(start, end)| {
                let (start, end) = (parse_offset(start)?, parse_offset(end)?);
                (start <= end).then_some(start..end + 1)
            })
        };
        let Some(region) = region else {
            self.status = "Enter offsets 0 through 2044, in steps of 4, as start~end.".into();
            return;
        };
        if region != self.region {
            self.region = region;
            self.scanner = None;
            self.undo_scan = None;
            self.selected = None;
            self.page = 0;
            self.show_saved = false;
        }
        self.region_input = None;
        self.focus = None;
        self.status = format!("Scan region {}–{} (decimal byte offsets).", self.region.start * 4, (self.region.end - 1) * 4);
    }

    fn advance_demo(&mut self) -> bool {
        if let Some(result) = self.hex.job.as_ref().and_then(|job|job.result.try_recv().ok()) {
            let job = self.hex.job.take().unwrap();
            match result {
                Ok((hits,bytes)) => {
                    if self.hex.live.is_some(){self.hex.bytes=bytes.clone();self.live_original=Some(bytes);}
                    let first = hits.offsets.first().copied();
                    if let Some(q) = self.hex.typed.as_mut() { q.previous = first.map(|v|v as usize);q.result_index=0; }
                    self.status = first.map_or_else(|| "0 matches.".into(),
                        |at|format!("{} matches. First at 0x{:X}.",hits.offsets.len(),self.hex.live.as_ref().map_or(0,|t|t.base)+u64::from(at)));
                    self.hex.hits = Some(std::sync::Arc::new(hits));
                    self.record_command(&job.command);
                }
                Err(error) => self.status = error.into(),
            }
            return true;
        }
        let profile_changed = self.advance_profile() | self.advance_entry_freezes();
        let period = match self.speed {
            1 => Duration::from_secs(1),
            2 => Duration::from_millis(500),
            3 => Duration::from_millis(250),
            _ => return profile_changed,
        };
        let elapsed = self.last_step.elapsed();
        if elapsed < period { return profile_changed; }
        if elapsed >= period * 2 {
            self.last_step = std::time::Instant::now();
        } else {
            self.last_step += period;
        }
        self.step_local_demo(1) || profile_changed
    }

    fn step_local_demo(&mut self, steps: u32) -> bool {
        let mut changed = false;
        self.demo_ticks = self.demo_ticks.wrapping_add(steps);
        if !self.frozen.contains(&121) {
            let next = self.values[121].saturating_sub(steps as i32);
            changed |= next != self.values[121];
            self.values[121] = next;
        }
        if self.random_demo && !self.frozen.contains(&122) {
            let mut value = self.demo_ticks.wrapping_add(0x92d6_8ca2);
            value ^= value >> 16;
            value = value.wrapping_mul(0x7feb_352d);
            value ^= value >> 15;
            let next = (value % 10_000) as i32;
            changed |= next != self.values[122];
            self.values[122] = next;
        }
        changed
    }

    fn apply(&mut self, action: Action) {
        self.query_write=false;
        if self.hex.live.is_some() && self.live_original.is_none() &&
            matches!(action,Action::WriteQueryResult|Action::HexWrite|Action::Write|Action::RestoreEntries|Action::BatchEdit|Action::LuaApply|Action::ApplyCw|Action::ApplyProfile) {
            self.status="Refresh the live scan before writing again.".into();return;
        }
        if action == Action::SystemInput && self.hex.typed.is_none() {
            self.hex.input_request = Some(if self.hex.byte_search_open {
                self.hex.byte_search.input_mut().clone()
            } else { self.input.clone() });
            return;
        }
        if action != Action::BulkWrite {
            self.confirm_bulk = false;
        }
        if action != Action::Reset {
            self.confirm_reset = false;
        }
        if self.cw.is_some() {
            self.apply_cw(action);
            return;
        }
        if self.profile.is_some() {
            self.apply_profile(action);
            return;
        }
        if self.lua_view.is_some() {
            self.apply_lua(action);
            return;
        }
        if self.tools.is_some() {
            self.apply_tools(action);
            return;
        }
        if self.entries_view.is_some() {
            self.apply_entries(action);
            return;
        }
        if self.demo_timing && !matches!(action, Action::DemoTiming | Action::Cancel |
            Action::DemoSpeed | Action::AutoPauseDemo | Action::DemoJump(_) | Action::ToggleDemoRandom) {
            return;
        }
        if self.hex_open && action == Action::OpenCw {
            let imported = self.cheat_path().is_some_and(|path| path.is_file());
            self.load_cw(imported);
            return;
        }
        if self.hex_open {
            match action {
                Action::InspectByteMatch(address) if self.hex.browser.is_none() && self.hex.byte_search_open
                    && self.hex.byte_search.row_action == ByteRowAction::Save => {
                    let search = &mut self.hex.byte_search;
                    if !search.rows().contains(&address) { return; }
                    search.row_action = ByteRowAction::Browse;
                    self.status = match search.saved_kind() {
                        Some(kind) if self.entries.len() < saved_entries::MAX_ENTRIES => {
                            if let Some(entry) = SavedEntry::capture(&self.hex.bytes, address.byte(), kind) {
                                self.entries.push(entry);
                                if self.save_entries() { format!("Saved 0x{:X}. Open Saved entries to review or rename.", address.byte()) }
                                else { "Could not persist the saved entry.".into() }
                            } else { "The result extends past the buffer.".into() }
                        }
                        _ => "The value type cannot be saved or the list is full.".into(),
                    };
                    return;
                }
                Action::WriteQueryResult if self.hex.typed.is_some() => {
                    self.query_write=true;self.hex.input_request=Some(String::new());return;
                }
                Action::SaveByteMatch if self.hex.typed.is_some() => {
                    let q=self.hex.typed.as_ref().unwrap();
                    if let Some(at)=q.previous {
                        let Some(hits)=self.hex.hits.as_ref() else {return;};
                        let (result_kind,width)=hits.row_type(q.result_index);
                        let index = width.trailing_zeros().saturating_sub(3) as usize;
                        let kind=match result_kind { 0=>4+index,1=>if width==32 {8} else {9},6|7=>index,_=>0 };
                        if self.entries.len()<saved_entries::MAX_ENTRIES {
                            if let Some(entry)=SavedEntry::capture(&self.hex.bytes,at,kind) {
                                self.entries.push(entry);
                                if self.save_entries() {self.status=format!("Saved 0x{at:X} to Saved entries.");}
                                else {self.entries.pop();self.status="Could not save match.".into();}
                            }
                        } else {self.status="Saved list is full.".into();}
                    }
                    return;
                }
                Action::LuaEditRecording => {
                    self.status = if let Some(recording) = self.edit_recording.take() {
                        if recording.is_empty() { "No actions were recorded.".into() }
                        else if self.stage_lua(&recording).is_ok() {
                            "Recorded edits. Export the patch from Lua scripts in the launcher.".into()
                        } else {
                            self.edit_recording = Some(recording);
                            "Could not stage the recording. Try Finish recording again.".into()
                        }
                    } else {
                        self.edit_recording = Some(String::new());
                        self.hex.hits=None;
                        self.hex.job=None;
                        if let Some(q)=self.hex.typed.as_mut() { q.previous=None; }
                        "Recording. Start a new typed scan or edit bytes.".into()
                    };
                    return;
                }
                Action::OpenEntries => {
                    if let Some(anchor) = self.hex.browser.as_ref().map(|b|b.selected)
                        .or_else(||self.hex.typed.as_ref().map(|q|q.previous.unwrap_or(0)))
                        .or_else(||self.hex.byte_search_open.then(||self.hex.byte_search.rows().get(self.hex.byte_search.page*BYTE_RESULTS_PER_PAGE).map_or(0,|a|a.byte()))) {
                        let kind = if self.hex.byte_search_open { self.hex.byte_search.saved_kind().unwrap_or(0) } else { 0 };
                        self.entries_view = Some(SavedView { anchor, kind, page: 0,
                            active: None, selected: Default::default(), rename: None, confirm: None });
                        self.status = "Save a typed value or select saved entries.".into();
                        self.focus = None;
                    }
                    return;
                }
                Action::RecordLuaPatch => {
                    self.status = match self.record_lua_patch() {
                        Ok(count) => format!("Recorded {count} byte edits. Export the patch from Lua scripts in the launcher."),
                        Err(error) => error.into(),
                    };
                    return;
                }
                Action::BrowserTools => {
                    if let Some(browser) = &self.hex.browser {
                        self.tools = Some(ToolPanel::new(ToolKind::Nearby, browser.selected));
                        self.status = "Choose a tool or search near the current address.".into();
                        self.focus = None;
                    }
                    return;
                }
                Action::EditResultFilter => {
                    let mut panel = ToolPanel::new(ToolKind::Filter, 0);
                    panel.input = self.hex.byte_search.filter_text.clone();
                    panel.pointer = self.hex.byte_search.display_filter.as_ref()
                        .map_or(PointerFilter::Any, |filter| filter.pointer);
                    self.tools = Some(panel);
                    self.status = "Filter the displayed results. The scan candidates are preserved.".into();
                    self.focus = None;
                    return;
                }
                Action::ClearMask => {
                    self.browser_mask = None;
                    self.status = "Showing every byte.".into();
                    return;
                }
                Action::OpenLua => {
                    self.load_lua(false);
                    return;
                }
                Action::OpenProfile => {
                    match self.load_profile() {
                        Ok(profile) => {
                            self.profile = Some(ProfileView { profile, page: 0, interval: 0,
                                last_run: std::time::Instant::now() });
                            self.status = "Toggle rules to select a batch. Export the rules from the launcher.".into();
                        }
                        Err(error) => self.status = error.into(),
                    }
                    return;
                }
                Action::SaveByteRule => {
                    if let Some(browser) = &self.hex.browser {
                        let address = browser.selected;
                        let value = self.hex.bytes[address];
                        let result = self.load_profile().and_then(|mut profile| {
                            if profile.rules.len() >= MAX_RULES { return Err("The profile is full."); }
                            profile.rules.push(Rule::byte(address as u32, value));
                            self.save_profile(&profile)
                        });
                        self.status = match result {
                            Ok(()) => format!("Saved a set rule for 0x{address:X}. Open Profiles to run it."),
                            Err(error) => error.into(),
                        };
                    }
                    return;
                }
                Action::ToggleBookmark => {
                    if let Some(browser) = &self.hex.browser {
                        let offset = browser.selected;
                        let removed = self.browser_bookmarks.remove(&offset);
                        if !removed {
                            if self.browser_bookmarks.len() >= 1024 {
                                self.status = "This buffer already has 1024 bookmarks.".into();
                                return;
                            }
                            self.browser_bookmarks.insert(offset);
                        }
                        self.status = if self.save_bookmarks() {
                            format!("{} bookmark at 0x{offset:X}.", if removed { "Removed" } else { "Saved" })
                        } else { "Could not save your bookmarks.".into() };
                    }
                    return;
                }
                Action::NextBookmark => {
                    if let Some(browser) = &self.hex.browser {
                        let next = self.browser_bookmarks.range(browser.selected + 1..).next()
                            .or_else(|| self.browser_bookmarks.first()).copied();
                        if let Some(address) = next {
                            self.hex.open_byte(address);
                            self.status = format!("Opened bookmark at 0x{address:X}.");
                        }
                    }
                    return;
                }
                Action::ToggleFile if self.hex.live.is_none() => { self.switch_file(); return; }
                Action::UndoBytes => {
                    self.undo_byte_edit();
                    return;
                }
                Action::CaptureBytes => {
                    self.hex_snapshot = Some(self.hex.bytes.clone());
                    self.status = "Snapshot captured. Changed bytes will be marked in the browser.".into();
                    return;
                }
                Action::ClearByteComparison => {
                    self.hex_snapshot = None;
                    self.status = "Cleared the comparison snapshot.".into();
                    return;
                }
                _ => {}
            }
            if action == Action::Reset || (action == Action::Cancel && self.hex.browser.is_none()
                && self.hex.typed.is_none() && !self.hex.byte_search_open) {
                if self.demo_backup.is_some() { self.switch_file(); }
                if self.hex.live.is_some() {
                    let storage=self.storage.clone();*self=Lab::open(storage);
                }
                self.hex_open = false;
                self.focus = None;
                self.status = "Returned to the value scanner.".into();
            } else {
                if action == Action::StepDemoBytes && (self.demo_backup.is_some() || self.hex.live.is_some()) {
                    self.status = "Step demo is available in the demo buffer.".into();
                    return;
                }
                if action == Action::BrowseBytes {
                    if let Some(at) = self.hex.typed.as_ref().and_then(|q|q.previous) {
                        self.record_command(&format!("assert(dsSelected({at}))"));
                    }
                }
                let before = matches!(action, Action::StepDemoBytes | Action::HexWrite | Action::Write |
                    Action::InspectByteMatch(_)).then(|| self.hex.bytes.clone());
                if let Some(status) = self.hex.apply(action) {
                    self.status = status;
                    if let Some(before) = before {
                        if before != self.hex.bytes {
                            self.remember_hex_edit(before);
                            self.persist();
                        }
                    }
                }
            }
            return;
        }
        if let Some(input) = &mut self.region_input {
            match action {
                Action::Digit('~') if !input.is_empty() && !input.contains('~') => input.push('~'),
                Action::Digit(digit) if digit.is_ascii_digit() && input.len() < 9 => input.push(digit),
                Action::Clear => input.clear(),
                Action::Backspace => { input.pop(); }
                Action::SetRegion => self.set_region(),
                Action::EditRegion | Action::Cancel => {
                    self.region_input = None;
                    self.focus = None;
                    self.status = "Kept the current scan region.".into();
                }
                _ => {}
            }
            return;
        }
        match action {
            Action::DemoTiming => {
                self.demo_timing = !self.demo_timing;
                if self.demo_timing && self.auto_pause_demo { self.speed = 0; }
                self.focus = None;
                self.status = if self.demo_timing { "Timing controls apply to the built-in demo." }
                    else { "Returned to the value scanner." }.into();
            }
            Action::AutoPauseDemo => {
                self.auto_pause_demo = !self.auto_pause_demo;
                if self.auto_pause_demo { self.speed = 0; }
                self.status = if self.auto_pause_demo { "The clock pauses on entry to a tool screen." }
                    else { "The clock can continue while a tool screen is open." }.into();
            }
            Action::DemoJump(seconds) => {
                self.step_local_demo(seconds);
                self.last_step = std::time::Instant::now();
                self.status = format!("Advanced the demo by {seconds} ticks.");
                self.persist();
            }
            Action::ToggleDemoRandom => {
                self.random_demo = !self.random_demo;
                self.demo_ticks = 0;
                self.status = if self.random_demo { "Reset the deterministic demo sequence at offset 0x01E8." }
                    else { "Disabled demo random updates." }.into();
            }
            Action::EditRegion => {
                self.region_input = Some(String::new());
                self.focus = None;
                self.status = "Enter decimal byte offsets (e.g. 0~252), or leave empty for All.".into();
            }
            Action::SetRegion => {}
            Action::DemoSpeed => {
                self.speed = (self.speed + 1) % 4;
                self.last_step = std::time::Instant::now();
                self.status = if self.speed == 0 { "Demo clock paused." }
                    else { "Demo clock updates 0x01E4 while the editor is open, unless frozen." }.into();
            }
            Action::First | Action::Refine => {
                let filter = match self.filter() {
                    Ok(filter) => filter,
                    Err(message) => {
                        self.status = message.into();
                        return;
                    }
                };
                if matches!(action, Action::First) {
                    if self.mode > 1 {
                        self.status = "Choose a query filter or Unknown for the first scan.".into();
                        return;
                    }
                    self.scanner = Some(Scanner::first_in(&self.values, filter, self.region.clone()));
                    self.undo_scan = None;
                } else if let Some(mut refined) = self.scanner.clone() {
                    if !refined.next(&self.values, filter) {
                        self.scanner = None;
                        self.undo_scan = None;
                        self.selected = None;
                        self.page = 0;
                        self.status = "Target size changed. Start a new scan.".into();
                        return;
                    }
                    self.undo_scan = self.scanner.replace(refined);
                } else {
                    self.status = "Start with First scan.".into();
                    return;
                }
                self.show_saved = false;
                self.page = 0;
                if self.selected.is_some_and(|index| !self.matches().contains(&index)) {
                    self.selected = None;
                }
                self.status = format!("{} matching values", self.matches().len());
            }
            Action::UndoScan => {
                if let Some(previous) = self.undo_scan.take() {
                    self.scanner = Some(previous);
                    self.show_saved = false;
                    self.page = 0;
                    self.selected = None;
                    self.status = format!("Restored {} results from the previous scan.", self.matches().len());
                }
            }
            Action::Mode(mode) => self.mode = mode,
            Action::QueryKind => {
                self.query_kind = (self.query_kind + 1) % 4;
                if self.query_kind != 2 {
                    self.input.clear();
                }
                self.mode = 0;
                self.status = match self.query_kind {
                    0 => "Enter one integer or an inclusive range.",
                    1 => "Enter values or ranges separated by ;. Optional :N sets the span.",
                    2 => "Enter ordered values or ranges separated by ;. Use :N for the span.",
                    _ => "Enter a value and relative byte offset, such as 45X4.",
                }.into();
            }
            Action::Digit(digit) => {
                let start = self.input.rfind(['~', ';', 'X', ':']).map_or(0, |i| i + 1);
                let group = matches!(self.query_kind, 1 | 2);
                if matches!(digit, '~' | ';' | 'X' | ':') {
                    let item = &self.input[self.input.rfind(';').map_or(0, |i| i + 1)..];
                    if (self.input[start..].parse::<i32>().is_ok() || (item == "*" && matches!(digit, ';' | ':')))
                        && ((matches!(digit, '~' | 'X') && start == 0)
                            || (group && !self.input.contains(':') && match digit {
                                '~' => !item.contains('~'),
                                ';' => self.input.matches(';').count() < 7,
                                ':' => self.input.contains(';'),
                                _ => false,
                            })) {
                        self.input.push(digit);
                    }
                } else if digit == '*' {
                    if group && !self.input.contains(':') && start == self.input.len()
                        && (start == 0 || self.input.ends_with(';')) {
                        self.input.push(digit);
                    }
                } else {
                    if self.input[start..].contains('*') { return; }
                    if digit == '-' {
                        if self.input[start..].starts_with('-') {
                            self.input.remove(start);
                        } else if self.input.len() - start < 11 {
                            self.input.insert(start, '-');
                        }
                    } else if self.input.len() - start < 11 {
                        self.input.push(digit);
                    }
                }
            }
            Action::Clear => self.input.clear(),
            Action::Backspace => { self.input.pop(); }
            Action::Select(index) => {
                self.selected = Some(index);
                self.input = self.values[index].to_string();
                self.status = format!("Selected offset 0x{:04X}. Enter a new value and press Write.", index * 4);
            }
            Action::Write => {
                let Some(index) = self.selected else {
                    self.status = "Select a result before writing.".into();
                    return;
                };
                if self.input.contains('X') {
                    let Ok(Filter::Xor { value, offset }) = Filter::from_xor(&self.input) else {
                        self.status = "Enter a value and aligned byte offset like 45X4.".into();
                        return;
                    };
                    let Some(other) = index.checked_add_signed(offset)
                        .filter(|&other| self.region.contains(&index) && self.region.contains(&other)) else {
                        self.status = "The selected slot and XOR partner must be inside the scan region.".into();
                        return;
                    };
                    self.values[index] = value ^ self.values[other];
                    self.status = format!("Wrote XOR value {value} at 0x{:04X}.", index * 4);
                    self.persist();
                } else if let Ok(value) = self.input.parse::<i32>() {
                    self.values[index] = value;
                    self.status = format!("Offset 0x{:04X} now holds {}", index * 4, self.values[index]);
                    self.persist();
                } else {
                    self.status = "Select a result and enter a 32-bit integer.".into();
                }
            }
            Action::ToggleSaved => {
                if let Some(index) = self.selected {
                    match self.saved.binary_search(&index) {
                        Ok(position) => {
                            self.saved.remove(position);
                            if self.show_saved {
                                self.selected = None;
                                self.page = self.page.min(self.saved.len().saturating_sub(1) / PAGE);
                            }
                            self.status = format!("Removed 0x{:04X} from saved results.", index * 4);
                        }
                        Err(position) => {
                            self.saved.insert(position, index);
                            self.status = format!("Saved 0x{:04X}.", index * 4);
                        }
                    }
                    self.persist();
                } else {
                    self.status = "Select a result to save or remove it.".into();
                }
            }
            Action::ToggleFreeze => {
                if let Some(index) = self.selected {
                    let frozen = if self.frozen.remove(&index) { false } else { self.frozen.insert(index) };
                    self.status = format!("0x{:04X} {}.", index * 4, if frozen { "frozen" } else { "unfrozen" });
                    self.persist();
                } else {
                    self.status = "Select a result to freeze or unfreeze.".into();
                }
            }
            Action::ShowSaved => {
                self.show_saved = !self.show_saved;
                self.selected = None;
                self.page = 0;
                self.status = if self.show_saved { "Saved results." } else { "Scan results." }.into();
            }
            Action::BulkWrite => {
                let Ok(value) = self.input.parse::<i32>() else {
                    self.status = "Enter a single 32-bit integer before writing all.".into();
                    return;
                };
                let count = self.visible_results().iter().filter(|id| !self.frozen.contains(id)).count();
                if count == 0 {
                    self.status = "There are no unfrozen results to write.".into();
                } else if self.confirm_bulk {
                    for index in self.visible_results().to_vec() {
                        if !self.frozen.contains(&index) {
                            self.values[index] = value;
                        }
                    }
                    self.confirm_bulk = false;
                    self.status = format!("Wrote {value} to {count} local values.");
                    self.persist();
                } else {
                    self.confirm_bulk = true;
                    self.status = format!("Confirm writing {value} to {count} unfrozen results on all pages.");
                }
            }
            Action::Tick => {
                if self.frozen.contains(&121) {
                    self.status = "The demo value at 0x01E4 is frozen.".into();
                    return;
                }
                self.values[121] = self.values[121].saturating_sub(10);
                self.status = "Demo changed one value. Select Changed, then Next scan.".into();
                self.persist();
            }
            Action::Previous => self.page = self.page.saturating_sub(1),
            Action::Next => {
                if (self.page + 1) * PAGE < self.visible_results().len() { self.page += 1; }
            }
            Action::Reset => {
                if !self.confirm_reset {
                    self.confirm_reset = true;
                    self.status = "Confirm reset to erase this editor's demo edits, saves, and freezes.".into();
                    return;
                }
                let storage = self.storage.take();
                *self = Self::new();
                self.storage = storage;
                self.persist();
            }
            Action::OpenHex => {
                if self.auto_pause_demo { self.speed = 0; }
                self.hex_open = true;
                self.focus = None;
                self.status = "Enter a hex address from 0 through FF.".into();
            }
            Action::HexField(_) | Action::HexWidth(_) | Action::HexRead | Action::HexWrite |
                Action::HexFind | Action::HexFormat | Action::BrowseBytes | Action::ByteCell(_) |
                Action::TypedSearch | Action::SearchType | Action::SearchKeys | Action::RefineBytes |
                Action::ScanBits(_) | Action::ScanEndian | Action::ByteFilter(_) |
                Action::InspectByteMatch(_) | Action::RemoveByteMatch | Action::SetByteMatch |
                Action::StepDemoBytes | Action::OpenCw | Action::LoadCw(_) |
                Action::CwSection(_) | Action::CwEntry(_) | Action::ApplyCw | Action::UndoCw |
                Action::ToggleFile | Action::UndoBytes | Action::CaptureBytes |
                Action::ClearByteComparison | Action::HexJump | Action::OpenProfile |
                Action::ProfileRule(_) | Action::ApplyProfile | Action::ProfileInterval |
                Action::SaveByteRule | Action::ToggleBookmark | Action::NextBookmark |
                Action::OpenLua | Action::LuaSource(_) | Action::LuaPreview | Action::LuaApply |
                Action::CwFindGame | Action::ExportCw | Action::BrowserTools | Action::EditResultFilter |
                Action::ToolMode(_) | Action::RunTool | Action::OpenToolMatch | Action::ClearMask |
                Action::OpenEntries | Action::EntryType | Action::AddEntry | Action::SelectEntry(_) |
                Action::RenameEntry | Action::SaveEntryName | Action::ShowEntry | Action::FreezeEntry |
                Action::RestoreEntries | Action::RemoveEntries | Action::RecordLuaPatch |
                Action::ScanType | Action::FilterPointer | Action::ScanAlignment | Action::ToggleXorKey |
                Action::FreezeInterval | Action::GgExample | Action::LuaEditRecording | Action::SaveByteMatch | Action::SystemInput | Action::StartQuery | Action::RefineQuery | Action::ExportList | Action::ImportList | Action::BatchEdit | Action::CompareQuery(_) | Action::QueryResult(_) | Action::CycleQueryWidth | Action::WriteQueryResult => {}
            Action::Cancel => {
                if self.demo_timing { self.demo_timing = false; self.focus = None; }
                else { self.selected = None; }
            }
        }
    }

    fn cheat_path(&self) -> Option<PathBuf> {
        self.storage.as_ref()?.parent().map(|path| path.join("cwcheat-import.txt"))
    }

    fn record_lua_patch(&self) -> Result<usize, &'static str> {
        let before = self.hex_snapshot.as_ref().ok_or("Take a comparison snapshot first.")?;
        let (count, patch) = local_tools::lua_patch(before, &self.hex.bytes)?;
        self.stage_lua(&patch)?;
        Ok(count)
    }

    fn batch_entries(&mut self,text:&str) {
        let Some(view)=self.entries_view.as_ref() else { return; };
        let result=saved_entries::batch(&self.hex.bytes,view.selected.iter().map(|&i|&self.entries[i]),text);
        match result {
            Ok(after) if after == self.hex.bytes => self.status="Selected values already match.".into(),
            Ok(after)=>{
                let spans:Vec<_>=view.selected.iter().map(|&i|self.entries[i].span()).collect();
                for entry in &mut self.entries {
                    let span=entry.span();
                    if spans.iter().any(|s|s.start<span.end && span.start<s.end) {entry.freeze=Freeze::Off;}
                }
                let before=std::mem::replace(&mut self.hex.bytes,after);
                self.remember_hex_edit(before);
                self.hex.find=None; self.hex.preview=None;
                if let Some(b)=self.hex.browser.as_mut() {*b=ByteBrowser::at(b.selected,self.hex.bytes[b.selected]);}
                self.status="Edited the selected entries as one undoable change.".into();
                self.persist();
            }
            Err(e)=>self.status=e.into(),
        }
    }

    fn accept_text(&mut self,text:String) {
        if std::mem::take(&mut self.query_write) {
            let Some(q)=&self.hex.typed else {return;};
            let Some(hits)=&self.hex.hits else {return;};
            let Some(&at)=hits.offsets.get(q.result_index) else {return;};
            let (kind,width)=hits.row_type(q.result_index);
            let kind=if kind==1 {if width==32 {8}else{9}}else{4+width.trailing_zeros().saturating_sub(3) as usize};
            if let Some(entry)=SavedEntry::capture(&self.hex.bytes,at as usize,kind) {
                match saved_entries::batch(&self.hex.bytes,std::iter::once(&entry),&text) {
                    Ok(after)=>{let before=std::mem::replace(&mut self.hex.bytes,after);self.remember_hex_edit(before);self.status="Selected value written.".into();self.persist();}
                    Err(e)=>self.status=e.into(),
                }
            }
            return;
        }
        if self.entries_view.is_some() {
            self.batch_entries(&text);
        } else if let Some(q)=self.hex.typed.as_mut() {
            self.hex.job = None;
            q.text = text;
            q.previous = None;
        } else if self.hex.byte_search_open {
            *self.hex.byte_search.input_mut() = text;
        } else {
            match crate::query::number(&text,32) {
                Ok(n) if n.is_ascii() => self.input=n.into_owned(), Ok(_) => self.status="Enter a numeric expression.".into(), Err(e)=>self.status=e.into(),
            }
        }
    }
    fn record_command(&mut self, command: &str) {
        if let Some(log) = self.edit_recording.as_mut() {
            if log.len() + command.len() + 1 <= script::MAX_SCRIPT { log.push_str(command); log.push('\n'); }
            else { self.edit_recording = None; self.status = "Recording exceeded 64 KiB.".into(); }
        }
    }

    fn stage_lua(&self, patch: &str) -> Result<(), &'static str> {
        let folder = self.storage.as_ref().and_then(|path| path.parent()).ok_or("App storage is unavailable.")?;
        let temporary = folder.join(if self.file_path().is_some() { "lua-patch-editor.tmp" } else { "lua-patch-overlay.tmp" });
        std::fs::write(&temporary, patch).and_then(|()| std::fs::rename(temporary, folder.join("retroshark-patch.lua")))
            .map_err(|_| "Could not prepare the Lua patch.")?;
        Ok(())
    }

    fn apply_entries(&mut self, action: Action) {
        let Some(view) = &mut self.entries_view else { return; };
        if view.confirm != Some(action) { view.confirm = None; }
        if let Some(name) = &mut view.rename {
            match action {
                Action::Digit(key) if name.len() < 32 => name.push(key),
                Action::Backspace => { name.pop(); }
                Action::Clear => name.clear(),
                Action::Cancel => { view.rename = None; }
                Action::SaveEntryName => {
                    let name = name.trim();
                    if name.is_empty() {
                        self.status = "Enter a name for this saved entry.".into();
                        return;
                    }
                    if let Some(entry) = view.active.and_then(|i| self.entries.get_mut(i)) {
                        entry.name = name.into();
                    }
                    view.rename = None;
                    self.status = if self.save_entries() { "Updated the entry name." }
                        else { "Could not save the new name." }.into();
                }
                _ => {}
            }
            return;
        }
        match action {
            Action::Cancel => {
                self.entries_view = None;
                self.focus = None;
                self.status = "Closed saved entries.".into();
            }
            Action::BatchEdit if !view.selected.is_empty() => self.hex.input_request = Some(String::new()),
            Action::ExportList | Action::ImportList => {
                let Some(folder)=self.storage.as_ref().and_then(|p|p.parent()) else { return; };
                if action==Action::ExportList {
                    let entries:Vec<_> = view.selected.iter().map(|&i|self.entries[i].clone()).collect();
                    let tmp=folder.join("list-export.tmp");
                    self.status=if std::fs::write(&tmp,saved_entries::encode(&entries)).and_then(|_|std::fs::rename(tmp,folder.join("list-export.ds"))).is_ok() {
                        "Selected entries staged. Use Saved lists in the launcher."
                    } else { "Could not stage the list." }.into();
                } else {
                    let text=std::fs::read_to_string(folder.join("list-import.ds")).unwrap_or_default();
                    let added=saved_entries::decode(&text,self.hex.bytes.len());
                    if added.is_empty() || added.len()!=text.lines().skip(1).count() || added.len()+self.entries.len()>saved_entries::MAX_ENTRIES {
                        self.status="Import a valid list that fits the active buffer and 128-entry limit.".into(); return;
                    }
                    let old=self.entries.len();
                    self.entries.extend(added);
                    if self.save_entries() { self.status=format!("Loaded {} saved entries.",self.entries.len()-old); }
                    else { self.entries.truncate(old); self.status="Could not save imported list.".into(); }
                }
            }
            Action::EntryType => view.kind = (view.kind + 1) % saved_entries::KINDS.len(),
            Action::AddEntry => {
                if self.entries.len() == saved_entries::MAX_ENTRIES {
                    self.status = "This buffer already has 128 saved entries.".into();
                    return;
                }
                let Some(entry) = SavedEntry::capture(&self.hex.bytes, view.anchor, view.kind) else {
                    self.status = "That value does not fit before the end of the buffer.".into();
                    return;
                };
                view.active = Some(self.entries.len());
                view.page = self.entries.len() / SAVED_PAGE;
                self.entries.push(entry);
                self.status = if self.save_entries() { "Saved the original value. Use Rename to name this entry." }
                    else { "Could not persist the saved entry." }.into();
            }
            Action::SelectEntry(index) if index < self.entries.len() => {
                view.active = Some(index);
                if !view.selected.remove(&index) { view.selected.insert(index); }
            }
            Action::RenameEntry => {
                view.rename = view.active.and_then(|index| self.entries.get(index)).map(|_| String::new());
            }
            Action::ShowEntry => {
                if let Some(offset) = view.active.and_then(|index| self.entries.get(index)).map(|entry| entry.offset) {
                    self.entries_view = None;
                    self.open_tool_address(offset);
                }
            }
            Action::Previous => view.page = view.page.saturating_sub(1),
            Action::Next if (view.page + 1) * SAVED_PAGE < self.entries.len() => view.page += 1,
            Action::FreezeEntry if self.hex.live.is_some() => {self.status="Live freeze is pending timer integration.".into();return;}
            Action::FreezeEntry => {
                let Some(index) = view.active else { return; };
                let span = self.entries[index].span();
                if !self.entries[index].freeze.active() && self.entries.iter().any(|entry| {
                    let other = entry.span();
                    entry.freeze.active() && span.start < other.end && other.start < span.end
                }) {
                    self.status = "A frozen entry overlaps this value.".into();
                    return;
                }
                self.status = match self.entries[index].cycle_freeze(&self.hex.bytes) {
                    Ok("Range") => "Range uses the saved original and current values as bounds.".into(),
                    Ok(mode) => format!("Local freeze: {mode}. Freeze modes reset when the buffer closes."),
                    Err(error) => error.into(),
                };
            }
            Action::FreezeInterval => {
                let Some(index) = view.active else { return; };
                self.entries[index].cycle_interval();
                self.status = if self.save_entries() {
                    format!("Saved a {} ms interval.", self.entries[index].interval_ms)
                } else { "Could not save the freeze interval.".into() };
            }
            Action::RestoreEntries | Action::RemoveEntries if !view.selected.is_empty() => {
                if view.confirm != Some(action) {
                    view.confirm = Some(action);
                    self.status = format!("Confirm this action for {} selected entries.", view.selected.len());
                    return;
                }
                view.confirm = None;
                if action == Action::RemoveEntries {
                    for index in std::mem::take(&mut view.selected).into_iter().rev() {
                        self.entries.remove(index);
                    }
                    view.active = None;
                    view.page = view.page.min(self.entries.len().saturating_sub(1) / SAVED_PAGE);
                    self.status = if self.save_entries() { "Removed the selected saved entries." }
                        else { "Could not save the removal." }.into();
                } else {
                    let mut spans: Vec<_> = view.selected.iter().map(|&index| self.entries[index].span()).collect();
                    spans.sort_unstable_by_key(|span| span.start);
                    if spans.windows(2).any(|spans| spans[0].end > spans[1].start) {
                        self.status = "Selected entries overlap. Restore them separately.".into();
                        return;
                    }
                    let before = self.hex.bytes.clone();
                    for entry in &mut self.entries {
                        let span = entry.span();
                        if spans.iter().any(|other| span.start < other.end && other.start < span.end) {
                            entry.freeze = Freeze::Off;
                        }
                    }
                    for &index in &view.selected {
                        let entry = &self.entries[index];
                        self.hex.bytes[entry.span()].copy_from_slice(&entry.original);
                    }
                    self.remember_hex_edit(before);
                    self.hex.preview = None;
                    self.hex.find = None;
                    if let Some(browser) = &mut self.hex.browser {
                        *browser = ByteBrowser::at(browser.selected, self.hex.bytes[browser.selected]);
                    }
                    self.status = "Restored the selected originals as one undoable edit.".into();
                    self.persist();
                }
            }
            _ => {}
        }
    }

    fn apply_tools(&mut self, action: Action) {
        let Some(panel) = &mut self.tools else { return; };
        match action {
            Action::Cancel => {
                self.tools = None;
                self.focus = None;
                self.status = "Returned to the editor.".into();
            }
            Action::ToolMode(kind) if kind != panel.kind => {
                *panel = ToolPanel::new(kind, panel.anchor);
            }
            Action::FilterPointer => panel.pointer = panel.pointer.next(),
            Action::Digit(key) if panel.input.len() < 80 => {
                panel.input.push(key);
                panel.confirmed = false;
                panel.found = None;
            }
            Action::Clear | Action::Backspace => {
                if action == Action::Clear { panel.input.clear(); } else { panel.input.pop(); }
                panel.confirmed = false;
                panel.found = None;
            }
            Action::OpenToolMatch => {
                if let Some(address) = panel.found {
                    self.open_tool_address(address);
                }
            }
            Action::RunTool => {
                if let Err(message) = self.run_tool() {
                    self.status = message.into();
                }
            }
            _ => {}
        }
    }

    fn open_tool_address(&mut self, offset: usize) {
        self.hex.open_byte(offset);
        self.tools = None;
        self.focus = None;
        self.status = format!("Opened 0x{offset:X} in the byte browser.");
    }

    fn run_tool(&mut self) -> Result<(), &'static str> {
        let Some(panel) = &mut self.tools else { return Ok(()); };
        let len = self.hex.bytes.len();
        let query = panel.input.trim();
        match panel.kind {
            ToolKind::Filter => {
                let search = &mut self.hex.byte_search;
                let filter = ResultFilter::parse(query, len, search.kind, search.width, panel.pointer)?;
                search.display_filter = if filter.is_empty() {
                    None
                } else { Some(filter) };
                search.filter_text = query.into();
                search.page = 0;
                search.update_display_filter();
                self.status = format!("Showing {} results. Scan candidates are unchanged.", search.rows().len());
                self.tools = None;
                self.focus = None;
            }
            ToolKind::Nearby | ToolKind::Masked => {
                let pattern = MaskedBytes::parse(query)?;
                let range = if panel.kind == ToolKind::Nearby {
                    panel.anchor.saturating_sub(256)..=(panel.anchor + 256).min(len - 1)
                } else { 0..=len - 1 };
                panel.found = pattern.find(&self.hex.bytes, range, panel.found);
                self.status = panel.found.map_or_else(|| "No match in this search range.".into(),
                    |offset| format!("Match at 0x{offset:X}. Open match or find next."));
            }
            ToolKind::MaskView => {
                let mask = if query.is_empty() { None } else { Some(MaskedBytes::parse(query)?) };
                if mask.as_ref().is_some_and(|mask| mask.len() != 1) {
                    return Err("The grid filter accepts exactly one byte pattern.");
                }
                self.browser_mask = mask;
                self.tools = None;
                self.focus = None;
                self.status = "Updated the byte grid filter.".into();
            }
            ToolKind::Relative => {
                let negative = query.starts_with('-');
                let amount = local_tools::hex(query.trim_start_matches(['-', '+']))?;
                let next = if negative { panel.anchor.checked_sub(amount) }
                    else { panel.anchor.checked_add(amount) };
                let next = next.filter(|&offset| offset < len).ok_or("The new address is outside the buffer.")?;
                self.open_tool_address(next);
            }
            ToolKind::Export => {
                let range = local_tools::offsets(query, len)?;
                let directory = self.storage.as_ref().and_then(|path| path.parent())
                    .ok_or("App storage is unavailable.")?;
                let path = directory.join("retroshark-range.bin");
                let temporary = directory.join(if self.file_path().is_some() { "range-editor.tmp" } else { "range-overlay.tmp" });
                std::fs::write(&temporary, &self.hex.bytes[range.clone()])
                    .and_then(|()| std::fs::rename(temporary, path))
                    .map_err(|_| "Could not prepare the range export.")?;
                self.status = format!("Prepared {} bytes. Choose Export range in the launcher.", range.count());
            }
            ToolKind::Fill => {
                let fill = Fill::parse(query, len)?;
                if !panel.confirmed {
                    panel.confirmed = true;
                    self.status = format!("Confirm fill of {} byte positions. Undo is available.", fill.range.clone().step_by(fill.stride).count());
                    return Ok(());
                }
                let before = self.hex.bytes.clone();
                fill.apply(&mut self.hex.bytes);
                self.remember_hex_edit(before);
                self.hex.preview = None;
                self.hex.find = None;
                self.hex.open_byte(*fill.range.start());
                self.tools = None;
                self.focus = None;
                self.status = "Applied stepped fill. Use Undo edit to revert.".into();
                self.persist();
            }
        }
        Ok(())
    }

    fn load_lua(&mut self, imported: bool) {
        use std::io::Read;
        let source = if imported {
            self.storage.as_ref().and_then(|storage| {
                let path = storage.parent()?.join("retroshark-script.lua");
                let mut text = String::new();
                std::fs::File::open(path).ok()?.take((script::MAX_SCRIPT + 1) as u64)
                    .read_to_string(&mut text).ok()?;
                (text.len() <= script::MAX_SCRIPT).then_some(text)
            })
        } else { Some(script::EXAMPLE.into()) };
        self.status = if source.is_some() { "Run a preview before applying any script changes." }
            else { "Import a UTF-8 Lua script from the launcher." }.into();
        self.lua_view = Some(LuaView { source, preview: None, imported });
    }

    fn apply_lua(&mut self, action: Action) {
        let Some(view) = &mut self.lua_view else { return; };
        match action {
            Action::OpenLua | Action::Cancel => {
                self.lua_view = None;
                self.status = "Returned to the hex editor.".into();
            }
            Action::LuaSource(imported) => self.load_lua(imported),
            Action::GgExample => {
                view.source = Some(script::GG_EXAMPLE.into());
                view.preview = None;
                view.imported = false;
                self.status = "This example uses gg.getValues and gg.setValues on offset 0x10.".into();
            }
            Action::LuaPreview => {
                let Some(source) = &view.source else { return; };
                match script::preview(source, &self.hex.bytes) {
                    Ok(after) => {
                        view.preview = Some(after);
                        self.status = "Preview complete. Choose Apply changes to write them.".into();
                    }
                    Err(error) => {
                        view.preview = None;
                        self.status = clip_label(error.lines().next().unwrap_or("Lua script failed."), 86);
                    }
                }
            }
            Action::LuaApply => {
                if let Some(after) = view.preview.take() {
                    let before = std::mem::replace(&mut self.hex.bytes, after);
                    self.remember_hex_edit(before);
                    self.hex.preview = None;
                    self.hex.find = None;
                    self.status = "Applied Lua changes to the active buffer.".into();
                    self.persist();
                }
            }
            _ => {}
        }
    }

    fn profile_path(&self) -> Option<PathBuf> {
        let storage = self.storage.as_ref()?;
        if storage.file_name()? != "editor-demo.bin" { return None; }
        Some(storage.parent()?.join("retroshark-profile.cht"))
    }

    fn load_profile(&self) -> Result<Profile, &'static str> {
        use std::io::Read;
        let path = self.profile_path().ok_or("Open the standalone editor to manage profiles.")?;
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Profile { rules: Vec::new() }),
            Err(_) => return Err("Could not open the profile."),
        };
        let mut text = String::new();
        file.take(1_048_577).read_to_string(&mut text).map_err(|_| "The profile must be UTF-8.")?;
        if text.len() > 1_048_576 { return Err("Profiles must be 1 MiB or smaller."); }
        Profile::parse(&text)
    }

    fn save_profile(&self, profile: &Profile) -> Result<(), &'static str> {
        let path = self.profile_path().ok_or("Open the standalone editor to manage profiles.")?;
        let temporary = path.with_extension("tmp");
        std::fs::write(&temporary, profile.encode()).and_then(|()| std::fs::rename(&temporary, path))
            .map_err(|_| "Could not save the profile.")
    }

    fn apply_profile(&mut self, action: Action) {
        let Some(view) = &mut self.profile else { return; };
        match action {
            Action::OpenProfile | Action::Cancel => {
                self.profile = None;
                self.status = "Returned to the hex editor. Profile repeat stopped.".into();
            }
            Action::Previous => view.page = view.page.saturating_sub(1),
            Action::Next if (view.page + 1) * 12 < view.profile.rules.len() => view.page += 1,
            Action::ProfileRule(index) => {
                let Some(rule) = view.profile.rules.get_mut(index) else { return; };
                rule.enabled = !rule.enabled;
                let encoded = view.profile.encode();
                let Some(path) = self.profile_path() else { return; };
                let temporary = path.with_extension("tmp");
                self.status = if std::fs::write(&temporary, encoded).and_then(|()| std::fs::rename(&temporary, path)).is_ok() {
                    "Updated enabled rules."
                } else { "Could not save the updated rule selection." }.into();
            }
            Action::ProfileInterval => {
                let starting = view.interval == 0;
                view.interval = (view.interval + 1) % 4;
                view.last_run = std::time::Instant::now();
                self.status = if view.interval == 0 { "Profile repeat stopped." }
                    else { "Enabled rules repeat while this screen is open." }.into();
                if starting {
                    if self.hex_history.len() == 16 { self.hex_history.remove(0); }
                    self.hex_history.push(self.hex.bytes.clone());
                }
            }
            Action::ApplyProfile => self.run_profile(true),
            Action::UndoBytes if view.interval == 0 => self.undo_byte_edit(),
            _ => {}
        }
    }

    fn run_profile(&mut self, record_undo: bool) {
        let Some(view) = &mut self.profile else { return; };
        match view.profile.preview(&self.hex.bytes) {
            Ok(after) if after != self.hex.bytes => {
                let before = std::mem::replace(&mut self.hex.bytes, after);
                if record_undo { self.remember_hex_edit(before); }
                self.hex.preview = None;
                self.hex.find = None;
                self.status = "Applied enabled rules as a batch.".into();
                self.persist();
            }
            Ok(_) => self.status = "The enabled rules made no changes.".into(),
            Err(error) => {
                view.interval = 0;
                self.status = error.into();
            }
        }
    }

    fn advance_profile(&mut self) -> bool {
        let Some(view) = &mut self.profile else { return false; };
        if view.interval == 0 || view.last_run.elapsed() < Duration::from_secs([0, 2, 5, 10][view.interval]) {
            return false;
        }
        view.last_run = std::time::Instant::now();
        self.run_profile(false);
        true
    }

    fn load_cw(&mut self, imported: bool) {
        let undo = self.cw.take().and_then(|view| view.undo);
        let sections = if imported {
            let loaded = self.cheat_path().and_then(|path| {
                let file = std::fs::File::open(path).ok()?;
                let mut bytes = String::new();
                use std::io::Read;
                file.take((cwcheat::MAX_FILE_BYTES + 1) as u64).read_to_string(&mut bytes).ok()?;
                (bytes.len() <= cwcheat::MAX_FILE_BYTES).then(|| cwcheat::parse(&bytes))
            });
            loaded.unwrap_or_default()
        } else { cwcheat::parse(cwcheat::DEMO_CODES) };
        self.status = if sections.is_empty() {
            "No CWCheat entries found. Import a UTF-8 .ini or .db file from the launcher."
        } else { "Select an entry to preview changes to the active buffer." }.into();
        self.cw = Some(CwView { sections, section: 0, page: 0, selected: None, imported, undo, search: None });
        self.focus = None;
    }

    fn apply_cw(&mut self, action: Action) {
        let Some(view) = &mut self.cw else { return; };
        if let Some(query) = view.search.as_mut() {
            match action {
                Action::CwFindGame => {
                    let text = query.trim().to_lowercase();
                    if text.is_empty() { self.status = "Enter a title or game ID.".into(); return; }
                    let id: String = text.chars().filter(|ch| ch.is_ascii_alphanumeric()).collect();
                    let found = view.sections.iter().position(|section| {
                        section.title.to_lowercase().contains(&text)
                            || (!id.is_empty() && section.id.to_lowercase().replace('-', "").contains(&id))
                    });
                    if let Some(index) = found {
                        view.section = index;
                        view.page = 0;
                        view.selected = None;
                        view.search = None;
                        self.status = "Found a matching game section.".into();
                    } else { self.status = "No game matches that title or ID.".into(); }
                }
                Action::Digit(ch) if query.len() < 40 => query.push(ch),
                Action::Clear => query.clear(),
                Action::Backspace => { query.pop(); }
                Action::Cancel => { view.search = None; }
                _ => {}
            }
            return;
        }
        match action {
            Action::CwFindGame => {
                view.search = Some(String::new());
                self.status = "Find a section by title or game ID.".into();
                self.focus = None;
            }
            Action::ExportCw => {
                if view.preview(&self.hex.bytes).is_err() { return; }
                let Some(text) = view.selected.and_then(|index| view.section()?.export(index)) else { return; };
                let Some(path) = self.storage.as_ref().and_then(|path| path.parent())
                    .map(|folder| folder.join("retroshark-export.ini")) else { return; };
                let temporary = path.with_extension("tmp");
                self.status = if std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, path)).is_ok() {
                    "Entry ready. Export it with Export CWCheat on the launcher."
                } else { "Could not prepare the CWCheat export." }.into();
            }
            Action::OpenCw | Action::Cancel => {
                self.cw = None;
                self.focus = None;
                self.status = "Returned to the hex editor.".into();
            }
            Action::LoadCw(imported) => self.load_cw(imported),
            Action::CwSection(step) => {
                view.section = view.section.saturating_add_signed(step as isize).min(view.sections.len().saturating_sub(1));
                view.page = 0;
                view.selected = None;
            }
            Action::CwEntry(index) => {
                view.selected = Some(index);
                self.status = if view.preview(&self.hex.bytes).is_ok() {
                    "Preview only. Choose Apply entry to write changes."
                } else { "This entry cannot be applied to the active buffer." }.into();
            }
            Action::Previous => view.page = view.page.saturating_sub(1),
            Action::Next => {
                if view.section().is_some_and(|section| (view.page + 1) * CW_PAGE < section.entries.len()) {
                    view.page += 1;
                }
            }
            Action::ApplyCw => {
                match view.preview(&self.hex.bytes) {
                    Ok(after) if after != self.hex.bytes => {
                        let before = std::mem::replace(&mut self.hex.bytes, after);
                        view.undo = Some(before.clone());
                        self.remember_hex_edit(before);
                        self.hex.preview = None;
                        self.hex.find = None;
                        self.status = "Applied the entry once to the active buffer.".into();
                        self.persist();
                    }
                    Ok(_) => self.status = "The selected entry would leave the buffer unchanged.".into(),
                    Err(error) => self.status = error.into(),
                }
            }
            Action::UndoCw => {
                if let Some(before) = view.undo.take() {
                    let prior = std::mem::replace(&mut self.hex.bytes, before);
                    self.record_committed_edit(&prior);
                    self.hex_history.pop();
                    self.hex.preview = None;
                    self.hex.find = None;
                    self.status = "Restored the bytes from before the last applied entry.".into();
                    self.persist();
                }
            }
            _ => {}
        }
    }

    fn controls(&self) -> Vec<Control> {
        if let Some(panel) = &self.tools { return panel.controls(); }
        if let Some(view) = &self.entries_view {
            return view.controls(&self.entries);
        }
        if let Some(view) = &self.cw { return view.controls(&self.hex.bytes); }
        if let Some(view) = &self.profile { return view.controls(!self.hex_history.is_empty()); }
        if let Some(view) = &self.lua_view { return view.controls(&self.hex.bytes); }
        if self.hex_open {
            let mut controls = self.hex.controls();
            if let Some(mask) = &self.browser_mask {
                controls.retain(|control| {
                    !matches!(control.action, Action::ByteCell(offset) if !mask.matches(&self.hex.bytes[offset..]))
                });
            }
            if self.demo_backup.is_some() || self.hex.live.is_some() {
                controls.retain(|control| control.action != Action::StepDemoBytes);
            }
            let mut add = |area, label: &str, action| controls.push(Control {
                area, label: label.into(), action, accent: false, style: ControlStyle::Toolbar,
            });
            if self.hex.browser.is_none() && self.hex.typed.is_none() && !self.hex.byte_search_open {
                add(Rect(253.0, 99.0, 175.0, 42.0), "Lua scripts", Action::OpenLua);
            }
            if self.hex.live.is_none() && self.file_path().is_some() && self.hex.browser.is_none() && self.hex.typed.is_none()
                && !self.hex.byte_search_open {
                add(Rect(253.0, 35.0, 175.0, 43.0),
                    if self.demo_backup.is_some() { "Demo buffer" } else { "Open binary" }, Action::ToggleFile);
                add(Rect(440.0, 99.0, 165.0, 42.0), "Profiles", Action::OpenProfile);
            }
            if self.hex.typed.is_some() {
                add(Rect(42.0,565.0,206.0,42.0),"Saved entries",Action::OpenEntries);
                if self.hex.typed.as_ref().is_some_and(|q|q.previous.is_some()) {
                    add(Rect(260.0,565.0,206.0,42.0),"Edit selected",Action::WriteQueryResult);
                }
            }
            if self.hex.typed.is_some() {
                add(Rect(530.0, 565.0, 205.0, 42.0), if self.edit_recording.is_some() { "Finish recording" } else { "Record session" }, Action::LuaEditRecording);
                if self.hex.typed.as_ref().is_some_and(|q|q.previous.is_some()) {
                    add(Rect(748.0,565.0,209.0,42.0),"Save match",Action::SaveByteMatch);
                }
            }
            if self.hex.browser.is_some() {
                add(Rect(245.0, 35.0, 177.0, 43.0), "Saved entries", Action::OpenEntries);
                add(Rect(435.0, 35.0, 173.0, 43.0), "Browser tools", Action::BrowserTools);
                if self.browser_mask.is_some() {
                    add(Rect(435.0, 91.0, 173.0, 39.0), "Clear grid filter", Action::ClearMask);
                }
                if self.hex_snapshot.is_some() {
                    add(Rect(790.0, 91.0, 167.0, 39.0), "Snapshot to Lua", Action::RecordLuaPatch);
                }
                add(Rect(615.0, 91.0, 167.0, 39.0),
                    if self.edit_recording.is_some() { "Finish recording" } else { "Record edits" },
                    Action::LuaEditRecording);
                if !self.hex_history.is_empty() {
                    add(Rect(530.0, 564.0, 148.0, 42.0), "Undo edit", Action::UndoBytes);
                }
                let (label, action) = if self.hex_snapshot.is_some() {
                    ("Clear comparison", Action::ClearByteComparison)
                } else { ("Take snapshot", Action::CaptureBytes) };
                add(Rect(690.0, 564.0, 216.0, 42.0), label, action);
                add(Rect(42.0, 564.0, 104.0, 42.0), "Bookmark", Action::ToggleBookmark);
                if !self.browser_bookmarks.is_empty() {
                    add(Rect(157.0, 564.0, 107.0, 42.0), "Next mark", Action::NextBookmark);
                }
                if self.profile_path().is_some() {
                    add(Rect(620.0, 35.0, 166.0, 43.0), "Save as rule", Action::SaveByteRule);
                }
            }
            return controls;
        }
        let mut list = Vec::new();
        let mut add = |area, label: &str, action, accent, style| list.push(Control {
            area, label: label.into(), action, accent, style,
        });
        if self.demo_timing {
            add(Rect(770.0, 35.0, 184.0, 43.0), "Value scanner", Action::DemoTiming, false, ControlStyle::Toolbar);
            add(Rect(42.0, 163.0, 287.0, 57.0), ["Clock: paused", "Clock: 1x", "Clock: 2x", "Clock: 4x"][self.speed],
                Action::DemoSpeed, self.speed != 0, ControlStyle::Toolbar);
            add(Rect(341.0, 163.0, 287.0, 57.0), if self.auto_pause_demo { "Auto-pause: on" } else { "Auto-pause: off" },
                Action::AutoPauseDemo, self.auto_pause_demo, ControlStyle::Toolbar);
            add(Rect(640.0, 163.0, 287.0, 57.0),
                if self.random_demo { "Repeatable random: on" } else { "Repeatable random: off" },
                Action::ToggleDemoRandom, self.random_demo, ControlStyle::Toolbar);
            for (i, seconds) in [1, 10, 60].into_iter().enumerate() {
                add(Rect(42.0 + i as f32 * 299.0, 285.0, 287.0, 58.0),
                    &format!("Jump +{seconds} sec"), Action::DemoJump(seconds), false, ControlStyle::Toolbar);
            }
            return list;
        }
        if self.region_input.is_some() {
            add(Rect(42.0, 252.0, 195.0, 45.0), "Set region", Action::SetRegion, true, ControlStyle::Toolbar);
            add(Rect(249.0, 252.0, 192.0, 45.0), "Cancel", Action::EditRegion, false, ControlStyle::Toolbar);
            add(Rect(366.0, 315.0, 74.0, 38.0), "~", Action::Digit('~'), false, ControlStyle::Key);
            for (i, digit) in "1234567890".chars().enumerate() {
                add(Rect(42.0 + (i % 4) as f32 * 104.0, 372.0 + (i / 4) as f32 * 52.0, 92.0, 40.0),
                    &digit.to_string(), Action::Digit(digit), false, ControlStyle::Key);
            }
            add(Rect(42.0, 528.0, 92.0, 42.0), "Clear", Action::Clear, false, ControlStyle::Toolbar);
            add(Rect(146.0, 528.0, 92.0, 42.0), "Delete", Action::Backspace, false, ControlStyle::Toolbar);
            return list;
        }
        for (i, name) in ["Exact", "Unknown", "Changed", "Unchanged", "Increased", "Decreased"].iter().enumerate() {
            let name = if i == 0 { ["Exact", "Group", "Group", "XOR"][self.query_kind] } else { name };
            add(Rect(42.0 + (i%3) as f32 * (126.0 + GRID_GAP), 146.0 + (i/3) as f32 * (41.0 + GRID_GAP), 126.0, 41.0),
                name, Action::Mode(i), self.mode == i, ControlStyle::Key);
        }
        add(Rect(248.0, 109.0, 192.0, 31.0), ["Single / range", "Any order group", "Ordered group", "XOR pair"][self.query_kind],
            Action::QueryKind, false, ControlStyle::Toolbar);
        add(Rect(257.0,35.0,194.0,43.0),"Keyboard / formula",Action::SystemInput,false,ControlStyle::Toolbar);
        let has_scan = self.scanner.is_some();
        add(Rect(42.0, 252.0, 195.0, 45.0), "First scan", Action::First, !has_scan, ControlStyle::Toolbar);
        add(Rect(42.0 + 195.0 + GRID_GAP, 252.0, 192.0, 45.0), "Next scan", Action::Refine, has_scan, ControlStyle::Toolbar);
        let keys = ['1','2','3','4','5','6','7','8','9','-','0'];
        for (i, key) in keys.into_iter().enumerate() {
            add(Rect(42.0 + (i%4) as f32 * (92.0 + GRID_GAP), 372.0 + (i/4) as f32 * (40.0 + GRID_GAP), 92.0, 40.0),
                &key.to_string(), Action::Digit(key), false, ControlStyle::Key);
        }
        add(Rect(42.0 + 3.0 * (92.0 + GRID_GAP), 372.0 + 2.0 * (40.0 + GRID_GAP), 92.0, 40.0), "Delete", Action::Backspace, false, ControlStyle::Toolbar);
        add(Rect(42.0, 528.0, 92.0, 42.0), "Clear", Action::Clear, false, ControlStyle::Toolbar);
        add(Rect(42.0 + 92.0 + GRID_GAP, 528.0, 296.0, 42.0), "Write selected value", Action::Write, false, ControlStyle::Toolbar);
        if matches!(self.query_kind, 1 | 2) {
            for (index, digit) in [';', '~', ':', '*'].into_iter().enumerate() {
                add(Rect(269.0 + index as f32 * 44.0, 315.0, 39.0, 38.0), &digit.to_string(),
                    Action::Digit(digit), false, ControlStyle::Key);
            }
        } else {
            let (separator, digit) = if self.query_kind == 0 { ("~", '~') } else { ("X", 'X') };
            add(Rect(366.0, 315.0, 74.0, 38.0), separator, Action::Digit(digit), false, ControlStyle::Key);
        }
        if self.undo_scan.is_some() {
            add(Rect(805.0, 117.0, 148.0, 38.0), "Undo scan", Action::UndoScan, false, ControlStyle::Toolbar);
        }
        add(Rect(538.0, 537.0, 111.0, 41.0), "Previous", Action::Previous, false, ControlStyle::Toolbar);
        add(Rect(538.0 + 111.0 + GRID_GAP, 537.0, 82.0, 41.0), "Next", Action::Next, false, ControlStyle::Toolbar);
        add(Rect(538.0 + 111.0 + GRID_GAP + 82.0 + GRID_GAP, 537.0, 205.0, 41.0), "Change demo value", Action::Tick, true, ControlStyle::Toolbar);
        add(Rect(646.0, 35.0, 159.0, 43.0), "Hex editor", Action::OpenHex, false, ControlStyle::Toolbar);
        add(Rect(464.0, 35.0, 170.0, 43.0), "Scan region", Action::EditRegion, false, ControlStyle::Toolbar);
        add(Rect(538.0, 585.0, 185.0, 32.0), ["Clock: paused", "Clock: 1×", "Clock: 2×", "Clock: 4×"][self.speed],
            Action::DemoSpeed, self.speed != 0, ControlStyle::Toolbar);
        add(Rect(735.0, 585.0, 219.0, 32.0), "Demo timing", Action::DemoTiming, false, ControlStyle::Toolbar);
        add(Rect(646.0 + 159.0 + GRID_GAP, 35.0, 146.0, 43.0),
            if self.confirm_reset { "Confirm reset" } else { "Reset demo" },
            Action::Reset, self.confirm_reset, ControlStyle::Toolbar);
        let saved = self.selected.is_some_and(|id| self.saved.binary_search(&id).is_ok());
        let frozen = self.selected.is_some_and(|id| self.frozen.contains(&id));
        for (i, (label, action, accent)) in [
            (if saved { "Unsave" } else { "Save" }, Action::ToggleSaved, saved),
            (if frozen { "Unfreeze" } else { "Freeze" }, Action::ToggleFreeze, frozen),
            (if self.show_saved { "Results" } else { "Saved" }, Action::ShowSaved, self.show_saved),
            (if self.confirm_bulk { "Confirm" } else { "Write all" }, Action::BulkWrite, self.confirm_bulk),
        ].into_iter().enumerate() {
            add(Rect(538.0 + i as f32 * (95.0 + GRID_GAP), 477.0, 95.0, 42.0),
                label, action, accent, ControlStyle::Toolbar);
        }
        for (row, &id) in self.visible_results().iter().skip(self.page * PAGE).take(PAGE).enumerate() {
            let tag = if self.frozen.contains(&id) { "   Frozen" } else { "" };
            add(Rect(538.0, 161.0 + row as f32 * (39.0 + GRID_GAP), 415.0, 39.0),
                &format!("0x{:04X}          {}{tag}", id * 4, self.values[id]),
                Action::Select(id), self.selected == Some(id), ControlStyle::Result);
        }
        list
    }

    fn paint(&self, canvas: &mut Canvas, font: &FontArc) {
        canvas.fill(Rect(0.0, 0.0, WIDTH, HEIGHT), BG);
        if self.demo_timing {
            canvas.text(font, "DEMO TIMING", 40.0, 63.0, 33.0, FG);
            canvas.text(font, "The frozen demo values are skipped by clock updates and jumps.", 42.0, 125.0, 20.0, MUTED);
            canvas.text(font, "JUMP DEMO TIME AT 1X", 42.0, 261.0, 18.0, MUTED);
            canvas.text(font, &format!("0x01E4 clock value: {}", self.values[121]), 42.0, 420.0, 22.0, FG);
            canvas.text(font, &format!("0x01E8 sequence value: {}", self.values[122]), 42.0, 463.0, 22.0, FG);
            self.paint_controls(canvas, font);
            canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
            return;
        }
        if let Some(view) = &self.entries_view {
            canvas.text(font, "SAVED ENTRIES", 40.0, 63.0, 33.0, FG);
            if let Some(name) = &view.rename {
                canvas.rounded_fill(Rect(42.0, 140.0, 904.0, 54.0), TOOLBAR, canvas.corner_radius_px);
                canvas.text(font, if name.is_empty() { "Entry name" } else { name }, 57.0, 174.0, 21.0, FG);
            } else {
                canvas.text(font, &format!("{} saved / {} selected", self.entries.len(), view.selected.len()),
                    42.0, 129.0, 19.0, MUTED);
                canvas.text(font, &format!("Capture at 0x{:X}", view.anchor), 530.0, 129.0, 19.0, MUTED);
                if let Some(entry) = view.active.and_then(|i| self.entries.get(i)) {
                    let current = saved_entries::display(&self.hex.bytes[entry.span()], entry.kind);
                    let original = saved_entries::display(&entry.original, entry.kind);
                    canvas.text(font, &format!("{}  /  0x{:X}", clip_label(&entry.name, 26), entry.offset), 530.0, 236.0, 19.0, FG);
                    canvas.text(font, &format!("Original: {original}"), 530.0, 273.0, 19.0, MUTED);
                    canvas.text(font, &format!("Current: {current}"), 530.0, 306.0, 19.0, FG);
                }
            }
            self.paint_controls(canvas, font);
            canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
            return;
        }
        if let Some(panel) = &self.tools {
            canvas.text(font, panel.title(), 40.0, 63.0, 33.0, FG);
            let (title, hint) = panel.help();
            canvas.text(font, title, 42.0, 205.0, 21.0, FG);
            canvas.text(font, hint, 42.0, 235.0, 18.0, MUTED);
            canvas.rounded_fill(Rect(42.0, 250.0, 904.0, 54.0), TOOLBAR, canvas.corner_radius_px);
            let shown = match panel.input.len() {
                0 => "Enter a query",
                length if length > 66 => &panel.input[length - 66..],
                _ => &panel.input,
            };
            canvas.text(font, shown, 56.0, 284.0, 20.0, FG);
            self.paint_controls(canvas, font);
            canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
            return;
        }
        if let Some(view) = &self.cw {
            canvas.text(font, "CWCHEAT", 40.0, 63.0, 33.0, FG);
            if let Some(query) = &view.search {
                canvas.rounded_fill(Rect(42.0, 133.0, 910.0, 65.0), TOOLBAR, canvas.corner_radius_px);
                canvas.text(font, if query.is_empty() { "Game title or ID" } else { query },
                    56.0, 174.0, 21.0, FG);
                self.paint_controls(canvas, font);
                canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
                return;
            }
            canvas.text(font, "Import and preview entries in the active buffer", 42.0, 100.0, 19.0, MUTED);
            canvas.fill(Rect(498.0, 114.0, 1.0, 459.0), DIVIDER);
            if let Some(section) = view.section() {
                let name = if section.title.is_empty() { &section.id } else { &section.title };
                canvas.text(font, &format!("{}  ({}/{})", clip_label(name, 25), view.section + 1, view.sections.len()),
                    42.0, 135.0, 18.0, FG);
                canvas.text(font, &format!("{} entries", section.entries.len()), 42.0, 580.0, 17.0, MUTED);
            }
            canvas.text(font, "BUFFER PREVIEW", 530.0, 135.0, 17.0, MUTED);
            match view.preview(&self.hex.bytes) {
                Ok(after) => {
                    if let Some(entry) = view.section().and_then(|section| view.selected.and_then(|index| section.entries.get(index))) {
                        let state = if entry.enabled { "enabled in file" } else { "disabled in file" };
                        let count = entry.line_count();
                        let unit = if count == 1 { "line" } else { "lines" };
                        canvas.text(font, &format!("{count} {unit}  /  {state}"), 530.0, 168.0, 18.0, FG);
                    }
                    let changes = after.iter().copied().zip(self.hex.bytes.iter().copied()).enumerate()
                        .filter(|(_, (new, old))| new != old);
                    let count = changes.clone().count();
                    if count == 0 {
                        canvas.text(font, "No byte changes", 530.0, 218.0, 21.0, FG);
                    }
                    for (row, (address, (new, old))) in changes.take(8).enumerate() {
                        canvas.text(font, &format!("0x{address:02X}      {old:02X} to {new:02X}"), 530.0, 201.0 + row as f32 * 31.0, 20.0, FG);
                    }
                    if count > 8 {
                        canvas.text(font, &format!("{} more bytes change", count - 8), 530.0, 465.0, 18.0, MUTED);
                    }
                }
                Err(error) => {
                    let words: Vec<_> = error.split_whitespace().collect();
                    let mut text = String::new();
                    let mut y = 194.0;
                    for word in words {
                        if text.len() + word.len() > 40 {
                            canvas.text(font, &text, 530.0, y, 19.0, FG);
                            y += 29.0;
                            text.clear();
                        }
                        if !text.is_empty() { text.push(' '); }
                        text.push_str(word);
                    }
                    canvas.text(font, &text, 530.0, y, 19.0, FG);
                }
            }
            self.paint_controls(canvas, font);
            canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
            return;
        }
        if let Some(view) = &self.profile {
            canvas.text(font, "CHEAT PROFILES", 40.0, 63.0, 33.0, FG);
            let size = view.profile.rules.len();
            let unit = if size == 1 { "rule" } else { "rules" };
            canvas.text(font, &format!("{size} {unit}  /  {} enabled",
                view.profile.rules.iter().filter(|rule| rule.enabled).count()), 42.0, 120.0, 20.0, MUTED);
            if view.profile.rules.is_empty() {
                canvas.text(font, "Import a .cht file or save a byte as a rule from the browser.", 42.0, 190.0, 23.0, FG);
            }
            self.paint_controls(canvas, font);
            canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
            return;
        }
        if let Some(view) = &self.lua_view {
            canvas.text(font, "LUA SCRIPTS", 40.0, 63.0, 33.0, FG);
            canvas.text(font, "Available functions", 42.0, 287.0, 20.0, MUTED);
            for (i, text) in ["length()", "read8 / read16 / read32 (offset)", "write8 / write16 / write32 (offset, value)",
                "find8(value, start)", "gg.getValues / gg.setValues", "gg.searchNumber / gg.getResults"].into_iter().enumerate() {
                canvas.text(font, text, 42.0, 324.0 + i as f32 * 29.0, 19.0, FG);
            }
            canvas.text(font, "PREVIEW", 530.0, 135.0, 19.0, MUTED);
            if let Some(after) = &view.preview {
                let changes = after.iter().zip(&self.hex.bytes).enumerate()
                    .filter(|(_, (new, old))| new != old);
                let count = changes.clone().count();
                canvas.text(font, &format!("{count} changed bytes"), 530.0, 176.0, 20.0, FG);
                for (row, (address, (new, old))) in changes.take(8).enumerate() {
                    canvas.text(font, &format!("0x{address:X}     {old:02X} to {new:02X}"),
                        530.0, 213.0 + row as f32 * 31.0, 20.0, FG);
                }
            }
            self.paint_controls(canvas, font);
            canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
            return;
        }
        if self.hex_open {
            let title = if self.hex.browser.is_some() { "BYTE BROWSER" }
                else if self.hex.typed.is_some() { "TYPED SEARCH" }
                else if self.hex.byte_search_open { "BYTE SCAN" } else { "HEX EDITOR" };
            canvas.text(font, title, 40.0, 63.0, 28.0, FG);
            let scope = if let Some(live)=&self.hex.live {
                format!("PID {}  /  base 0x{:X}  /  {} bytes",live.pid,live.base,live.size)
            } else if self.demo_backup.is_some() {
                format!("Working copy  /  {} bytes", self.hex.bytes.len())
            } else { "Local demo bytes  /  0x00–0xFF".into() };
            canvas.text(font, &scope, 42.0, 93.0, 16.0, MUTED);
            canvas.fill(Rect(25.0, 109.0, 458.0, 484.0), PANEL);
            canvas.fill(Rect(520.0, 109.0, 454.0, 484.0), PANEL);
            canvas.fill(Rect(500.0, 109.0, 1.0, 484.0), DIVIDER);
            if let Some(browser) = &self.hex.browser {
                let page_start = browser.selected / BYTES_PER_PAGE * BYTES_PER_PAGE;
                let value = if browser.replacement.is_empty() { "—" } else { &browser.replacement };
                let line = if let Some(jump) = &browser.jump {
                    format!("Jump to address 0x{jump}")
                } else { format!("Address 0x{:02X}    New byte  {value}", browser.selected) };
                canvas.text(font, &line, 42.0, 135.0, 21.0, FG);
                if let Some(snapshot) = &self.hex_snapshot {
                    let changed = snapshot.iter().zip(&self.hex.bytes).filter(|(before, after)| before != after).count();
                    canvas.text(font, &format!("{changed} changed bytes"), 538.0, 148.0, 17.0, MUTED);
                }
                for column in 0..8 {
                    canvas.text(font, &column.to_string(), 111.0 + column as f32 * 47.0, 167.0, 16.0, MUTED);
                }
                for (row, offset) in (page_start..self.hex.bytes.len().min(page_start + BYTES_PER_PAGE))
                    .step_by(8).enumerate() {
                    canvas.text(font, &format!("{offset:02X}"), 42.0, 198.0 + row as f32 * 39.0, 13.0, MUTED);
                }
                
            } else if let Some(query) = &self.hex.typed {
                canvas.rounded_fill(Rect(42.0, 227.0, 425.0, 58.0), TOOLBAR, canvas.corner_radius_px);
                let shown = if query.text.is_empty() { "Search query".into() } else { clip_label(&query.text,32) };
                canvas.text(font, &shown, 55.0, 263.0, 19.0, FG);
                
            } else if self.hex.byte_search_open {
                let search = &self.hex.byte_search;
                
                let count = search.rows().len();
                let heading = format!("{count} MATCHES     BEFORE / AFTER");
                canvas.text(font, &heading, 42.0, 286.0, 17.0, MUTED);
                if count > 0 {
                    let pages = count.div_ceil(BYTE_RESULTS_PER_PAGE);
                    canvas.centered_text(font, &format!("{} / {pages}", search.page + 1),
                        Rect(170.0, 557.0, 166.0, 44.0), 19.0, MUTED);
                }
                if search.show_input() {
                    canvas.rounded_fill(Rect(538.0, 294.0, 416.0, 43.0), TOOLBAR, canvas.corner_radius_px);
                    let (input, placeholder) = if search.row_action == ByteRowAction::Write {
                        (&search.write_query, "Replacement value")
                    } else if search.xor_key && search.filter == 0 {
                        (&search.query, "Plaintext:key (decimal)")
                    } else { (&search.query, "Enter decimal value") };
                    let value = if input.is_empty() { placeholder.into() } else { clip_label(input,30) };
                    canvas.text(font, &value, 552.0, 322.0, 20.0, FG);
                }
            } else {
                canvas.text(font, "MEMORY", 42.0, 135.0, 17.0, MUTED);
                
            }
            self.paint_controls(canvas, font);
            canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
            return;
        }
        canvas.text(font, "RETROSHARK", 40.0, 63.0, 33.0, FG);
        canvas.text(font, "Built-in demo  /  signed 32-bit integers", 42.0, 99.0, 19.0, MUTED);
        canvas.fill(Rect(25.0, 109.0, 432.0, 484.0), PANEL);
        canvas.fill(Rect(520.0, 109.0, 454.0, 484.0), PANEL);
        canvas.fill(Rect(490.0, 109.0, 1.0, 484.0), DIVIDER);
        let filter_heading = if self.region_input.is_some() { "SCAN REGION" } else { "SCAN FILTER" };
        canvas.text(font, filter_heading, 42.0, 135.0, 17.0, MUTED);
        if self.region_input.is_some() || self.region != (0..self.values.len()) {
            canvas.text(font, &format!("Region {}–{}", self.region.start * 4, (self.region.end - 1) * 4),
                464.0, 103.0, 17.0, MUTED);
        }
        let heading = if self.show_saved { "SAVED" } else { "RESULTS" };
        canvas.text(font, &format!("{heading}  /  {}", self.visible_results().len()), 538.0, 140.0, 20.0, MUTED);
        let group = self.region_input.is_none() && matches!(self.query_kind, 1 | 2);
        let field_width = if group { 214.0 } else { 314.0 };
        canvas.rounded_fill(Rect(42.0, 310.0, field_width, 49.0), TOOLBAR, canvas.corner_radius_px);
        let input = self.region_input.as_ref().unwrap_or(&self.input);
        let tail = input.len().saturating_sub(if group { 15 } else { 20 });
        let placeholder = if self.region_input.is_some() { "All offsets" }
            else { ["Value or range", "Group values", "Group values", "Value X offset"][self.query_kind] };
        let entry = if input.is_empty() { placeholder } else { &input[tail..] };
        let entry = if tail == 0 { entry.to_owned() } else { format!("…{entry}") };
        canvas.text(font, &entry, 57.0, 342.0, 22.0, FG);
        if self.visible_results().is_empty() {
            canvas.text(font, "No results", 553.0, 214.0, 23.0, MUTED);
        }
        self.paint_controls(canvas, font);
        for row in 0..self.visible_results().iter().skip(self.page * PAGE).take(PAGE).count().saturating_sub(1) {
            let y = 161.0 + row as f32 * (39.0 + GRID_GAP) + 45.0;
            canvas.fill(Rect(538.0, y, 415.0, 1.0), DIVIDER);
        }
        canvas.text(font, &self.status, 42.0, 632.0, 20.0, MUTED);
    }

    fn paint_controls(&self, canvas: &mut Canvas, font: &FontArc) {
        #[cfg(test)] { canvas.painting_buttons=true; }
        for control in &self.controls() {
            let focused = self.focus == Some(control.action);
            let highlighted = control.accent || focused;
            if focused {
                let r = control.area;
                canvas.rounded_fill(Rect(r.0-2.0,r.1-2.0,r.2+4.0,r.3+4.0), DIVIDER,
                    canvas.corner_radius_px + 2.0);
            }
            let changed = if let Action::ByteCell(address) = control.action {
                self.hex_snapshot.as_ref().is_some_and(|bytes| bytes[address] != self.hex.bytes[address])
            } else { false };
            let bookmarked = matches!(control.action, Action::ByteCell(address) if self.browser_bookmarks.contains(&address));
            let background = if highlighted { ACCENT } else if changed { [48, 87, 111] } else { match control.style {
                ControlStyle::Key if bookmarked => [87, 76, 37],
                ControlStyle::Key => KEY,
                ControlStyle::Toolbar | ControlStyle::Field | ControlStyle::Result => TOOLBAR,
            }};
            canvas.rounded_fill(control.area, background, canvas.corner_radius_px);
            canvas.centered_text(font, &control.label, control.area, 20.0,
                if highlighted { SELECTED_TEXT } else { FG });
        }
        #[cfg(test)] { canvas.painting_buttons=false; }
    }
}

#[cfg(target_os="android")]
mod platform {
use super::*;
use android_activity::{
    AndroidApp, InputStatus, MainEvent, PollEvent,
    input::{Axis, InputEvent, KeyAction, Keycode, MotionAction},
};
use jni_sys::{JNIEnv, jbyteArray, jclass, jint, jlong, jobject, jstring};
use ndk_sys::{ANativeWindow, ANativeWindow_Buffer, ANativeWindow_fromSurface, ANativeWindow_lock,
    ANativeWindow_release, ANativeWindow_setBuffersGeometry, ANativeWindow_unlockAndPost};
use std::{mem::MaybeUninit, os::unix::ffi::OsStrExt, slice, sync::Mutex};


enum Command { Touch(f32, f32), Direction(f32, f32), Confirm, Shortcut(Action) }

fn key_command(key: Keycode, repeat: i32) -> Option<Command> {
    match key {
        Keycode::DpadUp => Some(Command::Direction(0.0, -1.0)),
        Keycode::DpadDown => Some(Command::Direction(0.0, 1.0)),
        Keycode::DpadLeft => Some(Command::Direction(-1.0, 0.0)),
        Keycode::DpadRight => Some(Command::Direction(1.0, 0.0)),
        Keycode::ButtonA | Keycode::DpadCenter | Keycode::Enter if repeat == 0 => Some(Command::Confirm),
        Keycode::ButtonB if repeat == 0 => Some(Command::Shortcut(Action::Cancel)),
        Keycode::ButtonX => Some(Command::Shortcut(Action::Backspace)),
        Keycode::ButtonY if repeat == 0 => Some(Command::Shortcut(Action::Write)),
        Keycode::ButtonL1 => Some(Command::Shortcut(Action::Previous)),
        Keycode::ButtonR1 => Some(Command::Shortcut(Action::Next)),
        _ => None,
    }
}

fn stick_command(previous: &mut (f32, f32), x: f32, y: f32) -> Option<Command> {
    let threshold = if *previous == (0.0, 0.0) { 0.60 } else { 0.40 };
    let direction = if x.abs().max(y.abs()) < threshold {
        (0.0, 0.0)
    } else if x.abs() >= y.abs() {
        (x.signum(), 0.0)
    } else {
        (0.0, y.signum())
    };
    let changed = direction != *previous;
    *previous = direction;
    (changed && direction != (0.0, 0.0)).then_some(Command::Direction(direction.0, direction.1))
}

fn act(lab: &mut Lab, cmd: Command, scale_x: f32, scale_y: f32) {
    let controls = lab.controls();
    match cmd {
        Command::Touch(x, y) => {
            if let Some(button) = controls.iter().find(|b| b.area.contains(x / scale_x, y / scale_y)) {
                lab.focus = None;
                lab.apply(button.action);
            }
        }
        Command::Confirm => {
            if let Some(button) = controls.iter().find(|button| Some(button.action) == lab.focus) {
                lab.apply(button.action);
            } else {
                lab.focus = controls.first().map(|button| button.action);
            }
        }
        Command::Shortcut(action) => lab.apply(action),
        Command::Direction(dx, dy) => {
            let Some(current) = controls.iter().find(|button| Some(button.action) == lab.focus) else {
                lab.focus = controls.first().map(|button| button.action);
                return;
            };
            let center = |r: Rect| (r.0+r.2/2.0, r.1+r.3/2.0);
            let (x, y) = center(current.area);
            let score = |control: &Control| {
                let (a, b) = center(control.area);
                let forward = (a-x)*dx + (b-y)*dy;
                let across = ((a-x)*dy - (b-y)*dx).abs();
                if forward > 3.0 { forward + 3.0*across } else { f32::INFINITY }
            };
            if let Some(next) = controls.iter().filter(|c| score(c).is_finite())
                .min_by(|a,b| score(a).total_cmp(&score(b))) {
                lab.focus = Some(next.action);
            }
        }
    }
}

#[unsafe(no_mangle)]
fn android_main(app: AndroidApp) {
    let Some(font) = load_font() else { return; };
    let mut lab = Lab::open(app.internal_data_path().map(|path| path.join("editor-demo.bin")));
    let mut window = None;
    let mut running = true;
    let mut dirty = true;
    let mut transform = (1.0, 1.0);
    let mut stick_direction = (0.0, 0.0);
    while running {
        let poll = if lab.speed == 0 { 200 } else { 50 };
        app.poll_events(Some(Duration::from_millis(poll)), |event| match event {
            PollEvent::Main(MainEvent::InitWindow { .. }) => {
                window = app.native_window();
                if let Some(w) = &window {
                    unsafe { ANativeWindow_setBuffersGeometry(w.ptr().as_ptr(), 0, 0, 1); }
                }
                dirty = true;
            }
            PollEvent::Main(MainEvent::TerminateWindow { .. }) => window = None,
            PollEvent::Main(MainEvent::Destroy) => running = false,
            PollEvent::Main(MainEvent::LostFocus) => stick_direction = (0.0, 0.0),
            PollEvent::Main(MainEvent::WindowResized { .. } | MainEvent::RedrawNeeded { .. }) => dirty = true,
            _ => {}
        });
        if let Ok(mut inputs) = app.input_events_iter() {
            while inputs.next(|event| {
                let command = match event {
                    InputEvent::MotionEvent(event) if event.source().is_joystick_class() => {
                        let Some(pointer) = event.pointers().next() else { return InputStatus::Handled; };
                        let mut x = pointer.axis_value(Axis::HatX);
                        let mut y = pointer.axis_value(Axis::HatY);
                        if x.abs().max(y.abs()) < 0.5 {
                            x = pointer.axis_value(Axis::X);
                            y = pointer.axis_value(Axis::Y);
                        }
                        stick_command(&mut stick_direction, x, y)
                    }
                    InputEvent::MotionEvent(event) if event.action() == MotionAction::Up =>
                        event.pointers().next().map(|p| Command::Touch(p.x(),p.y())),
                    InputEvent::KeyEvent(event) if event.action() == KeyAction::Down =>
                        key_command(event.key_code(), event.repeat_count()),
                    _ => None,
                };
                if let Some(command) = command {
                    act(&mut lab, command, transform.0, transform.1);
                    dirty = true;
                    InputStatus::Handled
                } else if matches!(event, InputEvent::MotionEvent(_)) {
                    InputStatus::Handled
                } else {
                    InputStatus::Unhandled
                }
            }) {}
        }
        if let Some(field) = lab.hex.input_request.take() { show_input(&app,&field); }
        if let Some(text) = EDIT_INPUT.lock().ok().and_then(|mut input|input.take()) {
            lab.accept_text(text);
            dirty = true;
        }
        if window.is_some() {
            dirty |= lab.advance_demo();
        }
        if !dirty { continue; }
        let Some(w) = &window else { continue; };
        let density = app.config().density().map(|dpi| dpi as f32 / 160.0).unwrap_or(1.0);
        if let Some(next) = unsafe { draw_window(w.ptr().as_ptr(), &lab, &font, density) } {
            transform = next;
            dirty = false;
        }
    }
}

static EDIT_INPUT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn show_input(app:&AndroidApp, text:&str) {
    // android_main runs on the NativeActivity thread attached by android-activity.
    unsafe {
        let vm = app.vm_as_ptr().cast::<jni_sys::JavaVM>();
        let mut raw = std::ptr::null_mut();
        if ((**vm).GetEnv.unwrap())(vm,&mut raw,jni_sys::JNI_VERSION_1_6) != 0 { return; }
        let env = raw.cast::<JNIEnv>();
        let jni = &**env;
        let activity = app.activity_as_ptr().cast();
        let class = (jni.GetObjectClass.unwrap())(env,activity);
        let method = (jni.GetMethodID.unwrap())(env,class,c"editField".as_ptr(),c"(Ljava/lang/String;)V".as_ptr());
        if !method.is_null() {
            let chars: Vec<u16> = text.encode_utf16().collect();
            let string = (jni.NewString.unwrap())(env,chars.as_ptr(),chars.len() as i32);
            (jni.CallVoidMethodA.unwrap())(env,activity,method,&jni_sys::jvalue { l:string });
            (jni.DeleteLocalRef.unwrap())(env,string);
        }
        (jni.DeleteLocalRef.unwrap())(env,class);
        if (jni.ExceptionCheck.unwrap())(env)!=0 { (jni.ExceptionClear.unwrap())(env); }
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_EditorActivity_submitInput(env:*mut JNIEnv,_:jclass,input:jbyteArray) {
    unsafe {
        let jni = &**env;
        let len = (jni.GetArrayLength.unwrap())(env,input);
        if !(0..=2048).contains(&len) { return; }
        let mut bytes=vec![0;len as usize];
        (jni.GetByteArrayRegion.unwrap())(env,input,0,len,bytes.as_mut_ptr().cast());
        if let Ok(text)=String::from_utf8(bytes) { if let Ok(mut guard)=EDIT_INPUT.lock() { *guard=Some(text); } }
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_LiveWorkspace_disassembleLivePage(
    env:*mut JNIEnv,_class:jclass,input:jbyteArray,architecture:jint,address:jlong,
)->jstring {
    unsafe {
        let jni=&**env;
        let length=(jni.GetArrayLength.unwrap())(env,input);
        if length<=0||length>16*1024{return std::ptr::null_mut();}
        let mut bytes=vec![0u8;length as usize];
        (jni.GetByteArrayRegion.unwrap())(env,input,0,length,bytes.as_mut_ptr().cast());
        if (jni.ExceptionCheck.unwrap())(env)!=0 { (jni.ExceptionClear.unwrap())(env);return std::ptr::null_mut(); }
        let rendered=crate::disasm::disassemble(&bytes,address as u64,architecture as usize)
            .unwrap_or_else(|error|format!("Disassembly unavailable: {error}"));
        let Ok(rendered)=std::ffi::CString::new(rendered) else {return std::ptr::null_mut()};
        (jni.NewStringUTF.unwrap())(env,rendered.as_ptr())
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_LiveWorkspace_dissectSymbolsLive(
    env:*mut JNIEnv,_class:jclass,input:jbyteArray,address:jlong,
)->jstring {
    unsafe {
        let jni=&**env;
        let length=(jni.GetArrayLength.unwrap())(env,input);
        if length<=0||length>64*1024{return std::ptr::null_mut();}
        let mut bytes=vec![0u8;length as usize];
        (jni.GetByteArrayRegion.unwrap())(env,input,0,length,bytes.as_mut_ptr().cast());
        if (jni.ExceptionCheck.unwrap())(env)!=0 { (jni.ExceptionClear.unwrap())(env);return std::ptr::null_mut(); }
        let rendered=crate::symbol_dissector::dissect_symbols(&bytes,address as u64);
        let Ok(rendered)=std::ffi::CString::new(rendered) else {return std::ptr::null_mut()};
        (jni.NewStringUTF.unwrap())(env,rendered.as_ptr())
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_LiveWorkspace_inspectGraphicsLive(
    env:*mut JNIEnv,_class:jclass,maps:jstring,input:jbyteArray,address:jlong,
)->jstring {
    unsafe {
        let jni=&**env;
        let maps_str=if maps.is_null(){String::new()}else{
            let p=(jni.GetStringUTFChars.unwrap())(env,maps,std::ptr::null_mut());
            let s=if p.is_null(){String::new()}else{let r=std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();(jni.ReleaseStringUTFChars.unwrap())(env,maps,p);r};
            s
        };
        let length=(jni.GetArrayLength.unwrap())(env,input);
        if length<=0||length>64*1024{return std::ptr::null_mut();}
        let mut bytes=vec![0u8;length as usize];
        (jni.GetByteArrayRegion.unwrap())(env,input,0,length,bytes.as_mut_ptr().cast());
        if (jni.ExceptionCheck.unwrap())(env)!=0 { (jni.ExceptionClear.unwrap())(env);return std::ptr::null_mut(); }
        let rendered=crate::gfx_inspect::inspect_graphics(&maps_str,&bytes,address as u64);
        let Ok(rendered)=std::ffi::CString::new(rendered) else {return std::ptr::null_mut()};
        (jni.NewStringUTF.unwrap())(env,rendered.as_ptr())
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_LiveWorkspace_assembleLiveInstruction(
    env:*mut JNIEnv,_class:jclass,architecture:jint,address:jlong,text:jstring,
)->jbyteArray {
    unsafe {
        let jni=&**env;
        if text.is_null() { return std::ptr::null_mut(); }
        let ptr=(jni.GetStringUTFChars.unwrap())(env,text,std::ptr::null_mut());
        if ptr.is_null() { return std::ptr::null_mut(); }
        let line=std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
        (jni.ReleaseStringUTFChars.unwrap())(env,text,ptr);
        let Ok(bytes)=crate::assembler::assemble(architecture as usize,address as u64,&line) else {
            return std::ptr::null_mut();
        };
        let arr=(jni.NewByteArray.unwrap())(env,bytes.len() as jint);
        if arr.is_null() { return std::ptr::null_mut(); }
        (jni.SetByteArrayRegion.unwrap())(env,arr,0,bytes.len() as jint,bytes.as_ptr().cast());
        arr
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_LiveWorkspace_dissectLiveCode(
    env:*mut JNIEnv,_class:jclass,input:jbyteArray,architecture:jint,address:jlong,
)->jstring {
    unsafe {
        let jni=&**env;
        let length=(jni.GetArrayLength.unwrap())(env,input);
        if length<=0||length>64*1024{return std::ptr::null_mut();}
        let mut bytes=vec![0u8;length as usize];
        (jni.GetByteArrayRegion.unwrap())(env,input,0,length,bytes.as_mut_ptr().cast());
        if (jni.ExceptionCheck.unwrap())(env)!=0 { (jni.ExceptionClear.unwrap())(env);return std::ptr::null_mut(); }
        let summary=crate::code_analysis::dissect_code(&bytes,address as u64,architecture as usize);
        let rendered=crate::code_analysis::format_summary(address as u64,&summary);
        let Ok(rendered)=std::ffi::CString::new(rendered) else {return std::ptr::null_mut()};
        (jni.NewStringUTF.unwrap())(env,rendered.as_ptr())
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_LiveWorkspace_scanBitfieldLive(
    env:*mut JNIEnv,_class:jclass,input:jbyteArray,address:jlong,pattern:jstring,
)->jstring {
    unsafe {
        let jni=&**env;
        if pattern.is_null() { return std::ptr::null_mut(); }
        let length=(jni.GetArrayLength.unwrap())(env,input);
        if length<=0||length>64*1024{return std::ptr::null_mut();}
        let mut bytes=vec![0u8;length as usize];
        (jni.GetByteArrayRegion.unwrap())(env,input,0,length,bytes.as_mut_ptr().cast());
        if (jni.ExceptionCheck.unwrap())(env)!=0 { (jni.ExceptionClear.unwrap())(env);return std::ptr::null_mut(); }
        let ptr=(jni.GetStringUTFChars.unwrap())(env,pattern,std::ptr::null_mut());
        if ptr.is_null() { return std::ptr::null_mut(); }
        let spec=std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
        (jni.ReleaseStringUTFChars.unwrap())(env,pattern,ptr);
        let rendered=match crate::bitfield::BitfieldPattern::parse(&spec) {
            Ok(pat)=>{
                let hits=crate::bitfield::scan_bitfield(&bytes,address as u64,&pat,None);
                let mut out=format!("Bitfield Scan ({}) · {} match(es)\n\n",spec,hits.len());
                for h in hits.iter().take(128) {
                    out.push_str(&format!("0x{:X}  bit +{}  ({}-bit) = {}\n",h.address,h.bit_offset,h.width,h.value));
                }
                if hits.len()>128 { out.push_str(&format!("\n... ({} more)",hits.len()-128)); }
                out
            }
            Err(e)=>format!("Bitfield pattern error: {e}"),
        };
        let Ok(rendered)=std::ffi::CString::new(rendered) else {return std::ptr::null_mut()};
        (jni.NewStringUTF.unwrap())(env,rendered.as_ptr())
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_LiveWorkspace_compileAutoAssemblerLive(
    env:*mut JNIEnv,_class:jclass,architecture:jint,_default_addr:jlong,script:jstring,
)->jstring {
    unsafe {
        let jni=&**env;
        if script.is_null() { return std::ptr::null_mut(); }
        let ptr=(jni.GetStringUTFChars.unwrap())(env,script,std::ptr::null_mut());
        if ptr.is_null() { return std::ptr::null_mut(); }
        let text=std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
        (jni.ReleaseStringUTFChars.unwrap())(env,script,ptr);
        let out = match crate::auto_assembler::compile_auto_assembler(
            &text,
            architecture as usize,
            // This JNI-only preview has no live target maps or remote allocator. Never
            // substitute the selected base for AoB results or allocations: that can turn
            // an invalid script into a write at an unrelated address.
            &mut |_,_| None,
            &mut |_, _, _| None,
        ) {
            Ok(plan) => {
                let mut s = String::new();
                for p in plan.enable {
                    let hex: String = p.bytes.iter().map(|b| format!("{b:02X}")).collect();
                    s.push_str(&format!("E\t{:x}\t{hex}\n", p.address));
                }
                for p in plan.disable {
                    let hex: String = p.bytes.iter().map(|b| format!("{b:02X}")).collect();
                    s.push_str(&format!("D\t{:x}\t{hex}\n", p.address));
                }
                s
            }
            Err(e) => format!("ERR\t{e}"),
        };
        let Ok(rendered)=std::ffi::CString::new(out) else {return std::ptr::null_mut()};
        (jni.NewStringUTF.unwrap())(env,rendered.as_ptr())
    }
}

fn load_font() -> Option<FontArc> {
    FontArc::try_from_vec(std::fs::read("/system/fonts/Roboto-Regular.ttf").ok()?).ok()
}

// The caller keeps the window alive until drawing is complete.
unsafe fn draw_window(window: *mut ANativeWindow, lab: &Lab, font: &FontArc, density: f32) -> Option<(f32, f32)> {
    let mut buffer = MaybeUninit::<ANativeWindow_Buffer>::uninit();
    // The native window owns the RGBA buffer until unlockAndPost.
    unsafe {
        if ANativeWindow_lock(window, buffer.as_mut_ptr(), std::ptr::null_mut()) != 0 {
            return None;
        }
        let buffer = buffer.assume_init();
        let mut transform = None;
        if buffer.format == 1 && !buffer.bits.is_null() && buffer.width > 0 && buffer.height > 0
            && buffer.stride >= buffer.width {
            let (width, height, stride) = (buffer.width as usize, buffer.height as usize, buffer.stride as usize);
            let pixels = slice::from_raw_parts_mut(buffer.bits.cast::<u8>(), stride * height * 4);
            pixels.fill(0);
            let scale_x = width as f32 / WIDTH;
            let scale_y = height as f32 / HEIGHT;
            let mut canvas = Canvas {
                #[cfg(test)] captions:Vec::new(),
                #[cfg(test)] painting_buttons:false,
                pixels, width, height, stride, scale_x, scale_y,
                corner_radius_px: CORNER_RADIUS_DP * density,
            };
            lab.paint(&mut canvas, font);
            transform = Some((scale_x, scale_y));
        }
        ANativeWindow_unlockAndPost(window);
        transform
    }
}

struct OverlayEditor {
    lab: Lab,
    font: FontArc,
    transform: Option<(f32, f32)>,
    stick: (f32, f32),
}

static OVERLAY: Mutex<Option<OverlayEditor>> = Mutex::new(None);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_OverlayService_render(
    env: *mut JNIEnv, _class: jclass, surface: jobject, input: i32, x: f32, y: f32, density: f32,
    directory: jbyteArray,
) {
    let Ok(mut state) = OVERLAY.lock() else { return; };
    if state.is_none() {
        let Some(font) = load_font() else { return; };
        let storage = overlay_data_path(env, directory);
        *state = Some(OverlayEditor { lab: Lab::open(storage), font, transform: None, stick: (0.0, 0.0) });
    }
    let Some(editor) = state.as_mut() else { return; };
    if let Some(text)=EDIT_INPUT.lock().ok().and_then(|mut v|v.take()) {
        editor.lab.accept_text(text);
    }
    if input == 4 && !editor.lab.advance_demo() {
        return;
    }
    // JNI provides the current thread's environment and a live local Surface reference.
    let window = unsafe { ANativeWindow_fromSurface(env, surface) };
    if window.is_null() { return; }
    if input == 0 {
        unsafe { ANativeWindow_setBuffersGeometry(window, 0, 0, 1) };
        editor.stick = (0.0, 0.0);
    }
    let command = match input {
        1 => Some(Command::Touch(x, y)),
        2 => key_command(Keycode::from(x as u32), y as i32),
        3 => stick_command(&mut editor.stick, x, y),
        _ => None,
    };
    let received_command = command.is_some();
    if let (Some(command), Some((scale_x, scale_y))) = (command, editor.transform) {
        act(&mut editor.lab, command, scale_x, scale_y);
    }
    if input == 0 || input == 4 || received_command {
        editor.transform = unsafe { draw_window(window, &editor.lab, &editor.font, density) };
    }
    unsafe { ANativeWindow_release(window) };
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_OverlayService_takeInputRequest(env:*mut JNIEnv,_:jclass)->jni_sys::jstring {
    let text = OVERLAY.lock().ok().and_then(|mut state| state.as_mut()?.lab.hex.input_request.take());
    if let Some(text)=text {
        let utf:Vec<u16>=text.encode_utf16().collect();
        unsafe { ((**env).NewString.unwrap())(env,utf.as_ptr(),utf.len() as i32) }
    } else { std::ptr::null_mut() }
}

fn overlay_data_path(env: *mut JNIEnv, directory: jbyteArray) -> Option<PathBuf> {
    if directory.is_null() { return None; }
    // Java passes a local byte-array reference valid for this JNI call.
    unsafe {
        let jni = &**env;
        let length = jni.GetArrayLength?(env, directory);
        if !(1..=4096).contains(&length) { return None; }
        let mut bytes = vec![0u8; length as usize];
        jni.GetByteArrayRegion?(env, directory, 0, length, bytes.as_mut_ptr().cast());
        if jni.ExceptionCheck?(env) != 0 { return None; }
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(&bytes)).join("overlay-demo.bin"))
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_OverlayService_reset(_env: *mut JNIEnv, _class: jclass) {
    if let Ok(mut editor) = OVERLAY.lock() {
        *editor = None;
    }
}


}

#[cfg(test)]
mod ui_tests {
    use super::*;
    fn overlap(a:Rect,b:Rect)->bool {
        a.0 < b.0+b.2 && b.0 < a.0+a.2 && a.1 < b.1+b.3 && b.1 < a.1+a.3
    }
    #[test]
    fn file_query_recording_and_saved_list_roundtrip() {
        let folder=std::env::temp_dir().join(format!("retroshark-workflow-{}-{}",std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&folder).unwrap();
        let mut data=vec![0u8;17011];
        data[17000..17002].copy_from_slice(&[77,88]);
        std::fs::write(folder.join("retroshark-work.bin"),&data).unwrap();
        let mut lab=Lab::open(Some(folder.join("editor-demo.bin")));
        lab.apply(Action::OpenHex);lab.apply(Action::ToggleFile);lab.apply(Action::TypedSearch);
        lab.apply(Action::LuaEditRecording);
        for _ in 0..5 {lab.apply(Action::SearchType);}
        lab.accept_text("4D ??".into());lab.apply(Action::StartQuery);
        let wait=|lab:&mut Lab| {
            for _ in 0..200 {
                lab.advance_demo(); if lab.hex.job.is_none() {return;}
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("Query timeout");
        };
        wait(&mut lab);
        assert_eq!(lab.hex.hits.as_ref().unwrap().offsets,[17000]);
        lab.accept_text("4D 58".into());lab.apply(Action::RefineQuery);wait(&mut lab);
        lab.apply(Action::BrowseBytes);
        assert_eq!(lab.hex.browser.as_ref().unwrap().selected,17000);
        lab.apply(Action::OpenEntries);lab.apply(Action::AddEntry);lab.apply(Action::SelectEntry(0));
        lab.apply(Action::ExportList);
        std::fs::copy(folder.join("list-export.ds"),folder.join("list-import.ds")).unwrap();
        lab.accept_text("=4*5".into());
        assert_eq!(lab.hex.bytes[17000],20);
        lab.apply(Action::ImportList);
        assert_eq!(lab.entries.len(),2);
        lab.apply(Action::Cancel);lab.apply(Action::LuaEditRecording);
        let script=std::fs::read_to_string(folder.join("retroshark-patch.lua")).unwrap();
        assert!(script.contains("dsSelected(17000)"));
        assert_eq!(crate::script::preview(&script,&data).unwrap(),lab.hex.bytes);
        for entry in std::fs::read_dir(&folder).unwrap() {std::fs::remove_file(entry.unwrap().path()).unwrap();}
        std::fs::remove_dir(folder).unwrap();
    }
    #[test]
    fn panels_fit() {
        let font = ["work/qa-roboto.ttf","C:/Windows/Fonts/arial.ttf","/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]
            .iter().find_map(|p|std::fs::read(p).ok().and_then(|b|FontArc::try_from_vec(b).ok()));
        let mut errors=Vec::new();
        let mut check=|name:&str,lab:&Lab| {
            let items=lab.controls();
            for (i,c) in items.iter().enumerate() {
                let r=c.area;
                if r.0<0. || r.1<0. || r.0+r.2>WIDTH || r.1+r.3>HEIGHT { errors.push(format!("{name}: {} outside viewport",c.label)); }
                for d in &items[i+1..] {
                    if overlap(r,d.area) { errors.push(format!("{name}: {} overlaps {}",c.label,d.label)); }
                }
            }
            if let Some(font)=&font {
                for (w,h) in [(1000,660),(800,720)] {
                    let mut pixels=vec![0;w*h*4];
                    let mut canvas=Canvas{ pixels:&mut pixels,width:w,height:h,stride:w,scale_x:w as f32/WIDTH,
                        scale_y:h as f32/HEIGHT,corner_radius_px:5.,captions:Vec::new(),painting_buttons:false };
                    lab.paint(&mut canvas,font);
                    for (text,rect) in canvas.captions {
                        for c in &items {
                            if overlap(rect,c.area) {errors.push(format!("{name}: {text} covered by {}",c.label));}
                        }
                    }
                }
            }
        };
        let mut lab=Lab::new();
        lab.storage=Some(PathBuf::from("editor-demo.bin"));
        check("Scanner",&lab);
        lab.mode=1; lab.apply(Action::First); lab.apply(Action::Refine); lab.apply(Action::QueryKind);
        check("Scanner results",&lab);
        lab.apply(Action::EditRegion); check("Scan region",&lab); lab.apply(Action::Cancel);
        lab.apply(Action::DemoTiming);check("Timing",&lab);lab.apply(Action::DemoTiming);
        lab.apply(Action::OpenHex);check("Hex",&lab);lab.apply(Action::TypedSearch);
        for _ in 0..crate::query::LABELS.len() {check("Typed search",&lab);lab.apply(Action::SearchType);}
        let hits=crate::query::run(10,32,"0",&lab.hex.bytes,None,||false).unwrap();
        lab.hex.hits=Some(std::sync::Arc::new(hits));
        if let Some(q)=lab.hex.typed.as_mut(){q.kind=10;q.previous=Some(0);}
        check("Auto results",&lab);
        lab.apply(Action::Cancel);lab.apply(Action::RefineBytes);lab.apply(Action::First);
        for _ in 0..3 { lab.apply(Action::ScanType);lab.apply(Action::First);lab.apply(Action::ByteFilter(0));check("Snapshot",&lab); }
        lab.apply(Action::EditResultFilter);check("Filters",&lab);lab.apply(Action::Cancel);
        lab.apply(Action::RefineBytes);lab.apply(Action::BrowseBytes);lab.apply(Action::CaptureBytes);
        lab.browser_mask=Some(MaskedBytes::parse("??").unwrap());lab.browser_bookmarks.insert(0);
        check("Browser",&lab);lab.apply(Action::BrowserTools);check("Tools",&lab);lab.apply(Action::Cancel);
        lab.apply(Action::OpenEntries);lab.entries.push(SavedEntry::capture(&lab.hex.bytes,0,1).unwrap());
        lab.apply(Action::SelectEntry(0));check("Saved entries",&lab);lab.apply(Action::RenameEntry);check("Rename",&lab);
        lab.apply(Action::Cancel);lab.apply(Action::Cancel);lab.apply(Action::BrowseBytes);
        lab.apply(Action::OpenCw);lab.apply(Action::LoadCw(false));lab.apply(Action::CwEntry(0));check("CWCheat",&lab);
        lab.apply(Action::OpenCw);lab.apply(Action::OpenProfile);check("Profiles",&lab);lab.apply(Action::OpenProfile);
        lab.apply(Action::OpenLua);lab.apply(Action::GgExample);lab.apply(Action::LuaPreview);check("Lua",&lab);
        errors.sort();errors.dedup();assert!(errors.is_empty(), "{}",errors.join("\n"));
    }
}
