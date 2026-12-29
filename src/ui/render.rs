//! 100% Deterministic Headless Visual Screenshot Renderer (PNG & SVG) for Synvra UI.
//!
//! Renders panels, menus, screens, and dialogs directly from the computed layout tree
//! BEFORE compilation, with zero external browser/GPU dependencies.
//! Supports highlighting overlapping, clipped, or misaligned widgets in red so AI agents
//! can inspect visual fidelity and fix broken buttons automatically.

use std::collections::HashSet;

use crate::ui::{escape_json, PreviewNode, PreviewTree};

fn parse_hex_rgb(s: &str, fallback: (u8, u8, u8)) -> (u8, u8, u8) {
    match s.to_ascii_lowercase().as_str() {
        "primary" => return (103, 80, 164),
        "secondary" => return (98, 91, 113),
        "surface" => return (28, 27, 31),
        "surface_container" => return (38, 37, 43),
        "danger" | "error" => return (220, 54, 46),
        "white" => return (255, 255, 255),
        "black" => return (0, 0, 0),
        "outline" => return (147, 143, 153),
        _ => {}
    }
    let Some(hex) = s.strip_prefix('#') else {
        return fallback;
    };
    let bytes = hex.as_bytes();
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let pair = |a: u8, b: u8| -> Option<u8> { Some((hex_val(a)? << 4) | hex_val(b)?) };
    let parsed: Option<(u8, u8, u8)> = (|| match bytes.len() {
        3 => Some((
            hex_val(bytes[0])? * 17,
            hex_val(bytes[1])? * 17,
            hex_val(bytes[2])? * 17,
        )),
        6 => Some((
            pair(bytes[0], bytes[1])?,
            pair(bytes[2], bytes[3])?,
            pair(bytes[4], bytes[5])?,
        )),
        8 => Some((
            pair(bytes[2], bytes[3])?,
            pair(bytes[4], bytes[5])?,
            pair(bytes[6], bytes[7])?,
        )),
        _ => None,
    })();
    parsed.unwrap_or(fallback)
}

fn prop<'a>(node: &'a PreviewNode, key: &str) -> Option<&'a str> {
    node.props
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

// ============================================================================
// Pure-Rust RGBA Framebuffer + Crisp 5x7 Bitmap Font + PNG Encoder
// ============================================================================

struct Canvas {
    w: usize,
    h: usize,
    rgba: Vec<u8>,
}

impl Canvas {
    fn new(w: usize, h: usize, bg: (u8, u8, u8)) -> Self {
        let mut rgba = vec![0u8; w * h * 4];
        for px in rgba.chunks_exact_mut(4) {
            px[0] = bg.0;
            px[1] = bg.1;
            px[2] = bg.2;
            px[3] = 255;
        }
        Self { w, h, rgba }
    }

    fn set_px(&mut self, x: i32, y: i32, c: (u8, u8, u8)) {
        if x < 0 || y < 0 || x as usize >= self.w || y as usize >= self.h {
            return;
        }
        let idx = ((y as usize) * self.w + (x as usize)) * 4;
        self.rgba[idx] = c.0;
        self.rgba[idx + 1] = c.1;
        self.rgba[idx + 2] = c.2;
        self.rgba[idx + 3] = 255;
    }

    fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: (u8, u8, u8)) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.w as i32);
        let y1 = (y + h).min(self.h as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                self.set_px(px, py, c);
            }
        }
    }

    fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, c: (u8, u8, u8)) {
        let r = r.min(w / 2).min(h / 2).max(0);
        if r <= 1 {
            self.fill_rect(x, y, w, h, c);
            return;
        }
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.w as i32);
        let y1 = (y + h).min(self.h as i32);
        let rr = r * r;
        for py in y0..y1 {
            for px in x0..x1 {
                let lx = px - x;
                let ly = py - y;
                let inside = if lx < r && ly < r {
                    let dx = r - lx;
                    let dy = r - ly;
                    dx * dx + dy * dy <= rr
                } else if lx >= w - r && ly < r {
                    let dx = lx - (w - r - 1);
                    let dy = r - ly;
                    dx * dx + dy * dy <= rr
                } else if lx < r && ly >= h - r {
                    let dx = r - lx;
                    let dy = ly - (h - r - 1);
                    dx * dx + dy * dy <= rr
                } else if lx >= w - r && ly >= h - r {
                    let dx = lx - (w - r - 1);
                    let dy = ly - (h - r - 1);
                    dx * dx + dy * dy <= rr
                } else {
                    true
                };
                if inside {
                    self.set_px(px, py, c);
                }
            }
        }
    }

    fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32, thickness: i32, c: (u8, u8, u8)) {
        self.fill_rect(x, y, w, thickness, c);
        self.fill_rect(x, y + h - thickness, w, thickness, c);
        self.fill_rect(x, y, thickness, h, c);
        self.fill_rect(x + w - thickness, y, thickness, h, c);
    }

    fn draw_text(&mut self, x: i32, y: i32, text: &str, scale: i32, max_w: i32, c: (u8, u8, u8)) {
        let mut cx = x;
        let step = 6 * scale;
        for ch in text.chars() {
            if cx + 5 * scale > x + max_w {
                break;
            }
            let glyph = glyph_5x7(ch);
            for (row_idx, &row_bits) in glyph.iter().enumerate() {
                for col_idx in 0..5 {
                    if (row_bits >> (4 - col_idx)) & 1 == 1 {
                        self.fill_rect(
                            cx + col_idx * scale,
                            y + (row_idx as i32) * scale,
                            scale,
                            scale,
                            c,
                        );
                    }
                }
            }
            cx += step;
        }
    }

    fn encode_png(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(self.h * (1 + self.w * 4));
        for y in 0..self.h {
            raw.push(0u8); // filter type 0 (None)
            let row_start = y * self.w * 4;
            raw.extend_from_slice(&self.rgba[row_start..row_start + self.w * 4]);
        }

        // Pure-Rust valid zlib stream using uncompressed DEFLATE blocks + Adler32 checksum
        let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
        zlib.push(0x78);
        zlib.push(0x01);
        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(65535);
            let is_last = offset + chunk_len >= raw.len();
            zlib.push(if is_last { 0x01 } else { 0x00 });
            let len_u16 = chunk_len as u16;
            let nlen_u16 = !len_u16;
            zlib.extend_from_slice(&len_u16.to_le_bytes());
            zlib.extend_from_slice(&nlen_u16.to_le_bytes());
            zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        let adler_sum = adler::adler32_slice(&raw);
        zlib.extend_from_slice(&adler_sum.to_be_bytes());

        let mut png = Vec::with_capacity(zlib.len() + 64);
        png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&(self.w as u32).to_be_bytes());
        ihdr.extend_from_slice(&(self.h as u32).to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(6); // RGBA
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace
        write_png_chunk(&mut png, b"IHDR", &ihdr);
        write_png_chunk(&mut png, b"IDAT", &zlib);
        write_png_chunk(&mut png, b"IEND", &[]);
        png
    }
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc: u32 = 0xffff_ffff;
    for &b in kind.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

/// Renders a 100% deterministic PNG screenshot of `tree` BEFORE compilation.
/// Any widget ID in `error_ids` is highlighted with a red outline for visual debugging.
pub fn render_png_screenshot(tree: &PreviewTree, error_ids: &HashSet<String>) -> Vec<u8> {
    let w = (tree.rect.w.clamp(120, 1440)) as usize;
    let h = (tree.rect.h.clamp(120, 2400)) as usize;
    let bg = parse_hex_rgb(&tree.bg, (18, 19, 22));
    let mut canvas = Canvas::new(w, h, bg);

    // Top bar
    let top_bar_color = (
        bg.0.saturating_add(14),
        bg.1.saturating_add(14),
        bg.2.saturating_add(18),
    );
    canvas.fill_rect(0, 0, w as i32, 36, top_bar_color);
    canvas.draw_text(14, 12, &tree.title, 2, (w as i32) - 28, (240, 240, 245));

    for child in &tree.children {
        draw_node_png(&mut canvas, child, 24, error_ids);
    }

    canvas.encode_png()
}

fn draw_node_png(canvas: &mut Canvas, node: &PreviewNode, y_offset: i32, error_ids: &HashSet<String>) {
    let x = node.rect.x;
    let y = node.rect.y + y_offset;
    let w = node.rect.w;
    let h = node.rect.h;
    let label = node.text.as_deref().unwrap_or("");

    match node.widget.as_str() {
        "section" | "card" => {
            let fill = prop(node, "bg")
                .map(|c| parse_hex_rgb(c, (31, 33, 40)))
                .unwrap_or((31, 33, 40));
            canvas.fill_rounded_rect(x, y, w, h, 14, fill);
            if !label.is_empty() {
                canvas.draw_text(x + 12, y + 8, label, 2, w - 24, (190, 196, 214));
            }
        }
        "header" => {
            let fg = prop(node, "color")
                .map(|c| parse_hex_rgb(c, (255, 255, 255)))
                .unwrap_or((255, 255, 255));
            canvas.draw_text(x + 4, y + (h - 14) / 2, label, 2, w - 8, fg);
        }
        "text" | "label" | "subtitle" => {
            let fg = prop(node, "color")
                .map(|c| parse_hex_rgb(c, (215, 218, 226)))
                .unwrap_or((215, 218, 226));
            canvas.draw_text(x + 4, y + (h - 14) / 2, label, 2, w - 8, fg);
        }
        "button" | "icon_button" | "fab" => {
            let style = prop(node, "style").unwrap_or("primary");
            let fill = prop(node, "bg")
                .map(|c| parse_hex_rgb(c, (103, 80, 164)))
                .unwrap_or_else(|| match style {
                    "danger" | "error" => (210, 56, 50),
                    "secondary" | "tonal" => (72, 70, 88),
                    _ => (103, 80, 164),
                });
            let fg = prop(node, "color")
                .map(|c| parse_hex_rgb(c, (255, 255, 255)))
                .unwrap_or((255, 255, 255));
            canvas.fill_rounded_rect(x, y, w, h, h / 2, fill);
            let text_px = (label.chars().count() as i32) * 12;
            let tx = x + ((w - text_px) / 2).max(10);
            canvas.draw_text(tx, y + (h - 14) / 2, label, 2, (w - 16).max(8), fg);
        }
        "toggle" | "switch" | "checkbox" => {
            canvas.fill_rounded_rect(x, y, w, h, 10, (38, 40, 48));
            canvas.draw_text(x + 12, y + (h - 14) / 2, label, 2, (w - 76).max(20), (235, 238, 245));
            let is_on = matches!(prop(node, "default").or_else(|| prop(node, "value")), Some("true"));
            let track = if is_on { (114, 92, 198) } else { (78, 80, 92) };
            let px = x + w - 58;
            let py = y + (h - 26) / 2;
            canvas.fill_rounded_rect(px, py, 46, 26, 13, track);
            let knob_x = if is_on { px + 24 } else { px + 4 };
            canvas.fill_rounded_rect(knob_x, py + 4, 18, 18, 9, (255, 255, 255));
        }
        "slider" => {
            canvas.fill_rounded_rect(x, y, w, h, 10, (38, 40, 48));
            let lo: f64 = prop(node, "min").and_then(|s| s.parse().ok()).unwrap_or(0.0);
            let hi: f64 = prop(node, "max").and_then(|s| s.parse().ok()).unwrap_or(100.0);
            let cur: f64 = prop(node, "value")
                .or_else(|| prop(node, "default"))
                .and_then(|s| s.parse().ok())
                .unwrap_or(lo);
            let ratio = if hi > lo { ((cur - lo) / (hi - lo)).clamp(0.0, 1.0) } else { 0.0 };
            let hdr = format!("{}: {}", label, cur as i64);
            canvas.draw_text(x + 12, y + 8, &hdr, 2, w - 24, (230, 233, 240));
            let track_x = x + 12;
            let track_y = y + h - 18;
            let track_w = (w - 24).max(20);
            canvas.fill_rounded_rect(track_x, track_y, track_w, 6, 3, (74, 78, 90));
            let fill_w = ((track_w as f64) * ratio) as i32;
            canvas.fill_rounded_rect(track_x, track_y, fill_w.max(6), 6, 3, (124, 102, 210));
            canvas.fill_rounded_rect(track_x + fill_w - 7, track_y - 5, 16, 16, 8, (255, 255, 255));
        }
        "input" | "textarea" => {
            canvas.fill_rounded_rect(x, y, w, h, 10, (24, 26, 32));
            canvas.stroke_rect(x, y, w, h, 1, (92, 96, 112));
            let ph = prop(node, "placeholder")
                .or_else(|| prop(node, "hint"))
                .unwrap_or(label);
            canvas.draw_text(x + 12, y + (h - 14) / 2, ph, 2, w - 24, (150, 156, 170));
        }
        "divider" => {
            canvas.fill_rect(x, y, w, h.max(2), (66, 70, 82));
        }
        _ => {}
    }

    if let Some(ref id) = node.id {
        if error_ids.contains(id) {
            canvas.stroke_rect(x, y, w, h, 2, (255, 59, 48));
        }
    }

    for c in &node.children {
        draw_node_png(canvas, c, y_offset, error_ids);
    }
}

/// Renders a crisp scalable SVG preview of `tree` BEFORE compilation.
pub fn render_svg_preview(tree: &PreviewTree, error_ids: &HashSet<String>) -> String {
    let mut svg = String::new();
    let w = tree.rect.w.max(120);
    let h = tree.rect.h.max(120) + 28;
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\">\n",
        w, h, w, h
    ));
    svg.push_str(&format!(
        "  <rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" rx=\"18\" fill=\"{}\"/>\n",
        w,
        h,
        escape_json(&tree.bg)
    ));
    svg.push_str(&format!(
        "  <rect x=\"0\" y=\"0\" width=\"{}\" height=\"36\" fill=\"#20222A\"/>\n",
        w
    ));
    svg.push_str(&format!(
        "  <text x=\"16\" y=\"23\" fill=\"#FFFFFF\" font-family=\"sans-serif\" font-size=\"14\" font-weight=\"600\">{}</text>\n",
        escape_xml(&tree.title)
    ));
    for c in &tree.children {
        write_node_svg(&mut svg, c, 24, error_ids);
    }
    svg.push_str("</svg>\n");
    svg
}

fn write_node_svg(svg: &mut String, node: &PreviewNode, y_off: i32, error_ids: &HashSet<String>) {
    let x = node.rect.x;
    let y = node.rect.y + y_off;
    let w = node.rect.w;
    let h = node.rect.h;
    let label = escape_xml(node.text.as_deref().unwrap_or(""));
    let has_err = node.id.as_ref().map_or(false, |id| error_ids.contains(id));
    let err_stroke = if has_err {
        " stroke=\"#FF3B30\" stroke-width=\"2\""
    } else {
        ""
    };

    match node.widget.as_str() {
        "section" | "card" => {
            svg.push_str(&format!(
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"14\" fill=\"#1F2128\"{}/>\n",
                x, y, w, h, err_stroke
            ));
            if !label.is_empty() {
                svg.push_str(&format!(
                    "  <text x=\"{}\" y=\"{}\" fill=\"#BFC4D6\" font-family=\"sans-serif\" font-size=\"12\" font-weight=\"600\">{}</text>\n",
                    x + 12,
                    y + 20,
                    label
                ));
            }
        }
        "button" | "icon_button" | "fab" => {
            let style = prop(node, "style").unwrap_or("primary");
            let fill = match style {
                "danger" | "error" => "#D23832",
                "secondary" | "tonal" => "#484658",
                _ => "#6750A4",
            };
            svg.push_str(&format!(
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\" fill=\"{}\"{}/>\n",
                x,
                y,
                w,
                h,
                h / 2,
                fill,
                err_stroke
            ));
            svg.push_str(&format!(
                "  <text x=\"{}\" y=\"{}\" text-anchor=\"middle\" fill=\"#FFFFFF\" font-family=\"sans-serif\" font-size=\"13\" font-weight=\"600\">{}</text>\n",
                x + w / 2,
                y + h / 2 + 5,
                label
            ));
        }
        "toggle" | "switch" | "checkbox" => {
            let is_on = matches!(prop(node, "default").or_else(|| prop(node, "value")), Some("true"));
            svg.push_str(&format!(
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"#262830\"{}/>\n",
                x, y, w, h, err_stroke
            ));
            svg.push_str(&format!(
                "  <text x=\"{}\" y=\"{}\" fill=\"#EBEFF5\" font-family=\"sans-serif\" font-size=\"13\">{}</text>\n",
                x + 12,
                y + h / 2 + 5,
                label
            ));
            let track = if is_on { "#725CC6" } else { "#4E505C" };
            let cx = if is_on { x + w - 22 } else { x + w - 42 };
            svg.push_str(&format!(
                "  <rect x=\"{}\" y=\"{}\" width=\"44\" height=\"24\" rx=\"12\" fill=\"{}\"/>\n",
                x + w - 56,
                y + (h - 24) / 2,
                track
            ));
            svg.push_str(&format!(
                "  <circle cx=\"{}\" cy=\"{}\" r=\"8\" fill=\"#FFFFFF\"/>\n",
                cx,
                y + h / 2
            ));
        }
        "slider" => {
            svg.push_str(&format!(
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"#262830\"{}/>\n",
                x, y, w, h, err_stroke
            ));
            let cur = prop(node, "value").or_else(|| prop(node, "default")).unwrap_or("0");
            svg.push_str(&format!(
                "  <text x=\"{}\" y=\"{}\" fill=\"#EBEFF5\" font-family=\"sans-serif\" font-size=\"12\">{}: {}</text>\n",
                x + 12,
                y + 20,
                label,
                escape_xml(cur)
            ));
            svg.push_str(&format!(
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"6\" rx=\"3\" fill=\"#4A4E5A\"/>\n",
                x + 12,
                y + h - 16,
                (w - 24).max(20)
            ));
        }
        "header" | "text" | "label" | "subtitle" => {
            svg.push_str(&format!(
                "  <text x=\"{}\" y=\"{}\" fill=\"#FFFFFF\" font-family=\"sans-serif\" font-size=\"{}\" font-weight=\"{}\">{}</text>\n",
                x + 4,
                y + h / 2 + 5,
                if node.widget == "header" { 16 } else { 13 },
                if node.widget == "header" { 700 } else { 400 },
                label
            ));
        }
        "divider" => {
            svg.push_str(&format!(
                "  <line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"#424652\" stroke-width=\"1\"/>\n",
                x, y, x + w, y
            ));
        }
        _ => {}
    }

    for c in &node.children {
        write_node_svg(svg, c, y_off, error_ids);
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Crisp 5x7 ASCII bitmap font (uppercase/lowercase/digits/punctuation) for pure-Rust PNG screenshots.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'B' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110],
        'C' => [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110],
        'D' => [0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100],
        'E' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'F' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000],
        'G' => [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110],
        'H' => [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'I' => [0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        'J' => [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100],
        'K' => [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'M' => [0b10001, 0b11011, 0b10101, 0b10001, 0b10001, 0b10001, 0b10001],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'O' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'P' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000],
        'Q' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'V' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100],
        'W' => [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001],
        'X' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        'Y' => [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100],
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        '0' => [0b01110, 0b10011, 0b10101, 0b10101, 0b11001, 0b10001, 0b01110],
        '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        '6' => [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110],
        '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110],
        ':' => [0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000],
        '.' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100],
        '-' => [0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000],
        '_' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111],
        '&' => [0b01100, 0b10010, 0b10100, 0b01000, 0b10101, 0b10010, 0b01101],
        '/' => [0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000],
        '(' => [0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010],
        ')' => [0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000],
        '#' => [0b01010, 0b11111, 0b01010, 0b01010, 0b11111, 0b01010, 0b00000],
        '!' => [0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100],
        '?' => [0b01110, 0b10001, 0b00010, 0b00100, 0b00100, 0b00000, 0b00100],
        '+' => [0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000],
        '%' => [0b11001, 0b11010, 0b00010, 0b00100, 0b01000, 0b01011, 0b10011],
        _ => [0; 7],
    }
}
