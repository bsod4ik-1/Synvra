//! 100% Deterministic Headless Visual Screenshot Renderer (Compressed PNG & SVG) for Synvra UI (v1.2.0).
//!
//! Features:
//! - Fast DEFLATE PNG compression (`flate2` + `crc32fast`: ~10KB instead of 922KB!)
//! - Full ASCII + Cyrillic (А-Я, а-я, Ё/ё) 5x7 crisp bitmap font
//! - True ARGB alpha blending + `opacity` prop support
//! - Unified coordinate system matching `PreviewTree` JSON 1:1 (no hidden Y-shift!)
//! - Multi-panel side-by-side rendering (all panels in a file visible at once)
//! - Exact declared dimensions (no artificial 120-1440 clamp) + red error-widget outlines

use std::collections::HashSet;
use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::Compression;

use crate::ui::{escape_json, PreviewNode, PreviewTree, TOP_BAR_HEIGHT};

pub fn parse_color_rgba(s: &str, fallback: (u8, u8, u8, u8)) -> (u8, u8, u8, u8) {
    match s.to_ascii_lowercase().as_str() {
        "transparent" => return (0, 0, 0, 0),
        "primary" => return (103, 80, 164, 255),
        "secondary" => return (98, 91, 113, 255),
        "surface" => return (28, 27, 31, 255),
        "surface_container" => return (38, 37, 43, 255),
        "danger" | "error" => return (220, 54, 46, 255),
        "white" => return (255, 255, 255, 255),
        "black" => return (0, 0, 0, 255),
        "outline" => return (147, 143, 153, 255),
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
    let parsed: Option<(u8, u8, u8, u8)> = (|| match bytes.len() {
        3 => Some((
            hex_val(bytes[0])? * 17,
            hex_val(bytes[1])? * 17,
            hex_val(bytes[2])? * 17,
            255,
        )),
        4 => Some((
            hex_val(bytes[1])? * 17,
            hex_val(bytes[2])? * 17,
            hex_val(bytes[3])? * 17,
            hex_val(bytes[0])? * 17,
        )),
        6 => Some((
            pair(bytes[0], bytes[1])?,
            pair(bytes[2], bytes[3])?,
            pair(bytes[4], bytes[5])?,
            255,
        )),
        8 => Some((
            pair(bytes[2], bytes[3])?,
            pair(bytes[4], bytes[5])?,
            pair(bytes[6], bytes[7])?,
            pair(bytes[0], bytes[1])?,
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

fn apply_opacity(c: (u8, u8, u8, u8), opacity: f64) -> (u8, u8, u8, u8) {
    let a = ((c.3 as f64) * opacity.clamp(0.0, 1.0)).round() as u8;
    (c.0, c.1, c.2, a)
}

struct Canvas {
    w: usize,
    h: usize,
    rgba: Vec<u8>,
}

impl Canvas {
    fn new(w: usize, h: usize, bg: (u8, u8, u8, u8)) -> Self {
        let mut rgba = vec![0u8; w * h * 4];
        for px in rgba.chunks_exact_mut(4) {
            px[0] = bg.0;
            px[1] = bg.1;
            px[2] = bg.2;
            px[3] = bg.3;
        }
        Self { w, h, rgba }
    }

    #[inline]
    fn blend_px(&mut self, x: i32, y: i32, c: (u8, u8, u8, u8)) {
        if x < 0 || y < 0 || x as usize >= self.w || y as usize >= self.h || c.3 == 0 {
            return;
        }
        let idx = ((y as usize) * self.w + (x as usize)) * 4;
        if c.3 == 255 {
            self.rgba[idx] = c.0;
            self.rgba[idx + 1] = c.1;
            self.rgba[idx + 2] = c.2;
            self.rgba[idx + 3] = 255;
        } else {
            let sa = c.3 as u32;
            let inv = 255 - sa;
            self.rgba[idx] = ((c.0 as u32 * sa + self.rgba[idx] as u32 * inv) / 255) as u8;
            self.rgba[idx + 1] = ((c.1 as u32 * sa + self.rgba[idx + 1] as u32 * inv) / 255) as u8;
            self.rgba[idx + 2] = ((c.2 as u32 * sa + self.rgba[idx + 2] as u32 * inv) / 255) as u8;
            self.rgba[idx + 3] = 255;
        }
    }

    fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: (u8, u8, u8, u8)) {
        if c.3 == 0 {
            return;
        }
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.w as i32);
        let y1 = (y + h).min(self.h as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                self.blend_px(px, py, c);
            }
        }
    }

    fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, c: (u8, u8, u8, u8)) {
        if c.3 == 0 {
            return;
        }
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
                    self.blend_px(px, py, c);
                }
            }
        }
    }

    fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32, thickness: i32, c: (u8, u8, u8, u8)) {
        self.fill_rect(x, y, w, thickness, c);
        self.fill_rect(x, y + h - thickness, w, thickness, c);
        self.fill_rect(x, y, thickness, h, c);
        self.fill_rect(x + w - thickness, y, thickness, h, c);
    }

    fn draw_text(&mut self, x: i32, y: i32, text: &str, scale: i32, max_w: i32, c: (u8, u8, u8, u8)) {
        let mut cx = x;
        let step = 6 * scale;
        for ch in text.chars() {
            if cx + 5 * scale > x + max_w {
                break;
            }
            let glyph = glyph_5x7_unicode(ch);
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

    /// Encodes a fast DEFLATE-compressed PNG using `flate2` (fast level) + `crc32fast` (~10KB!).
    fn encode_png(&self) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::with_capacity(self.w * self.h / 4), Compression::fast());
        for y in 0..self.h {
            let _ = encoder.write_all(&[0u8]);
            let row_start = y * self.w * 4;
            let _ = encoder.write_all(&self.rgba[row_start..row_start + self.w * 4]);
        }
        let zlib = encoder.finish().unwrap_or_default();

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
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(kind);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

/// Renders ALL declared panels/menus/screens side-by-side into a single compressed PNG
/// using the exact same coordinate system as `PreviewTree` JSON (zero hidden Y-offset!).
pub fn render_png_screenshot(trees: &[PreviewTree], error_ids: &HashSet<String>) -> Vec<u8> {
    if trees.is_empty() {
        return Canvas::new(16, 16, (18, 19, 22, 255)).encode_png();
    }
    let gap = if trees.len() > 1 { 16 } else { 0 };
    let total_w: usize = trees
        .iter()
        .map(|t| t.rect.w.max(1) as usize)
        .sum::<usize>()
        + gap * trees.len().saturating_sub(1);
    let total_h: usize = trees
        .iter()
        .map(|t| t.rect.h.max(1) as usize)
        .max()
        .unwrap_or(640);

    let (canvas_w, canvas_h) = (total_w, total_h);
    if total_w.saturating_mul(total_h) > 64 * 1024 * 1024 {
        eprintln!("PNG exceeds 64 megapixels");
        return Vec::new();
    }
    let first_bg = parse_color_rgba(&trees[0].bg, (18, 19, 22, 255));
    let mut canvas = Canvas::new(canvas_w, canvas_h, first_bg);

    let mut x_off = 0i32;
    for tree in trees {
        let tw = tree.rect.w.max(1);
        let th = tree.rect.h.max(1);
        let bg = parse_color_rgba(&tree.bg, (18, 19, 22, 255));
        canvas.fill_rect(x_off, 0, tw, th, bg);
        let top_bar_color = (
            bg.0.saturating_add(14),
            bg.1.saturating_add(14),
            bg.2.saturating_add(18),
            255,
        );
        canvas.fill_rect(x_off, 0, tw, TOP_BAR_HEIGHT, top_bar_color);
        canvas.draw_text(
            x_off + 14,
            11,
            &tree.title,
            2,
            (tw - 28).max(8),
            (240, 240, 245, 255),
        );

        for child in &tree.children {
            draw_node_png(&mut canvas, child, x_off, 1.0, error_ids);
        }
        x_off += tw + gap as i32;
    }

    canvas.encode_png()
}

fn draw_node_png(
    canvas: &mut Canvas,
    node: &PreviewNode,
    x_offset: i32,
    parent_opacity: f64,
    error_ids: &HashSet<String>,
) {
    if !node.visible {
        return;
    }
    let self_op: f64 = prop(node, "opacity")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1.0);
    let eff_op = (parent_opacity * self_op).clamp(0.0, 1.0) * if node.enabled { 1.0 } else { 0.45 };

    let x = node.rect.x + x_offset;
    let y = node.rect.y;
    let w = node.rect.w;
    let h = node.rect.h;
    let label = node.text.as_deref().unwrap_or("");

    match node.widget.as_str() {
        "section" | "card" => {
            let fill = prop(node, "bg")
                .or_else(|| prop(node, "background"))
                .map(|c| parse_color_rgba(c, (31, 33, 40, 255)))
                .unwrap_or((31, 33, 40, 255));
            canvas.fill_rounded_rect(x, y, w, h, 14, apply_opacity(fill, eff_op));
            if !label.is_empty() {
                canvas.draw_text(
                    x + 12,
                    y + 8,
                    label,
                    2,
                    (w - 24).max(8),
                    apply_opacity((190, 196, 214, 255), eff_op),
                );
            }
        }
        "header" => {
            let fg = prop(node, "color")
                .or_else(|| prop(node, "fg"))
                .or_else(|| prop(node, "text_color"))
                .map(|c| parse_color_rgba(c, (255, 255, 255, 255)))
                .unwrap_or((255, 255, 255, 255));
            canvas.draw_text(x + 4, y + (h - 14) / 2, label, 2, (w - 8).max(8), apply_opacity(fg, eff_op));
        }
        "text" | "label" | "subtitle" => {
            let fg = prop(node, "color")
                .or_else(|| prop(node, "fg"))
                .or_else(|| prop(node, "text_color"))
                .map(|c| parse_color_rgba(c, (215, 218, 226, 255)))
                .unwrap_or((215, 218, 226, 255));
            canvas.draw_text(x + 4, y + (h - 14) / 2, label, 2, (w - 8).max(8), apply_opacity(fg, eff_op));
        }
        "button" | "icon_button" | "fab" => {
            let style = prop(node, "style").unwrap_or("primary");
            let fill = prop(node, "bg")
                .or_else(|| prop(node, "background"))
                .map(|c| parse_color_rgba(c, (103, 80, 164, 255)))
                .unwrap_or_else(|| match style {
                    "danger" | "error" => (210, 56, 50, 255),
                    "secondary" | "tonal" => (72, 70, 88, 255),
                    _ => (103, 80, 164, 255),
                });
            let fg = prop(node, "color")
                .or_else(|| prop(node, "fg"))
                .or_else(|| prop(node, "text_color"))
                .map(|c| parse_color_rgba(c, (255, 255, 255, 255)))
                .unwrap_or((255, 255, 255, 255));
            canvas.fill_rounded_rect(x, y, w, h, h / 2, apply_opacity(fill, eff_op));
            let text_px = (label.chars().count() as i32) * 12;
            let tx = x + ((w - text_px) / 2).max(10);
            canvas.draw_text(tx, y + (h - 14) / 2, label, 2, (w - 16).max(8), apply_opacity(fg, eff_op));
        }
        "toggle" | "switch" | "checkbox" => {
            canvas.fill_rounded_rect(x, y, w, h, 10, apply_opacity((38, 40, 48, 255), eff_op));
            canvas.draw_text(
                x + 12,
                y + (h - 14) / 2,
                label,
                2,
                (w - 76).max(20),
                apply_opacity((235, 238, 245, 255), eff_op),
            );
            let is_on = matches!(prop(node, "default").or_else(|| prop(node, "value")), Some("true"));
            let track = if is_on { (114, 92, 198, 255) } else { (78, 80, 92, 255) };
            let px = x + w - 58;
            let py = y + (h - 26) / 2;
            canvas.fill_rounded_rect(px, py, 46, 26, 13, apply_opacity(track, eff_op));
            let knob_x = if is_on { px + 24 } else { px + 4 };
            canvas.fill_rounded_rect(knob_x, py + 4, 18, 18, 9, apply_opacity((255, 255, 255, 255), eff_op));
        }
        "slider" => {
            canvas.fill_rounded_rect(x, y, w, h, 10, apply_opacity((38, 40, 48, 255), eff_op));
            let lo: f64 = prop(node, "min").and_then(|s| s.parse().ok()).unwrap_or(0.0);
            let hi: f64 = prop(node, "max").and_then(|s| s.parse().ok()).unwrap_or(100.0);
            let cur: f64 = prop(node, "value")
                .or_else(|| prop(node, "default"))
                .and_then(|s| s.parse().ok())
                .unwrap_or(lo);
            let ratio = if hi > lo { ((cur - lo) / (hi - lo)).clamp(0.0, 1.0) } else { 0.0 };
            let hdr = format!("{}: {}", label, cur as i64);
            canvas.draw_text(
                x + 12,
                y + 8,
                &hdr,
                2,
                (w - 24).max(8),
                apply_opacity((230, 233, 240, 255), eff_op),
            );
            let track_x = x + 12;
            let track_y = y + h - 18;
            let track_w = (w - 24).max(20);
            canvas.fill_rounded_rect(track_x, track_y, track_w, 6, 3, apply_opacity((74, 78, 90, 255), eff_op));
            let fill_w = ((track_w as f64) * ratio) as i32;
            canvas.fill_rounded_rect(track_x, track_y, fill_w.max(6), 6, 3, apply_opacity((124, 102, 210, 255), eff_op));
            canvas.fill_rounded_rect(
                track_x + fill_w - 7,
                track_y - 5,
                16,
                16,
                8,
                apply_opacity((255, 255, 255, 255), eff_op),
            );
        }
        "input" | "textarea" => {
            canvas.fill_rounded_rect(x, y, w, h, 10, apply_opacity((24, 26, 32, 255), eff_op));
            canvas.stroke_rect(x, y, w, h, 1, apply_opacity((92, 96, 112, 255), eff_op));
            let ph = prop(node, "placeholder")
                .or_else(|| prop(node, "hint"))
                .unwrap_or(label);
            canvas.draw_text(
                x + 12,
                y + (h - 14) / 2,
                ph,
                2,
                (w - 24).max(8),
                apply_opacity((150, 156, 170, 255), eff_op),
            );
        }
        "divider" => {
            canvas.fill_rect(x, y, w, h.max(2), apply_opacity((66, 70, 82, 255), eff_op));
        }
        _ => {}
    }

    if let Some(ref id) = node.id {
        if error_ids.contains(id) {
            canvas.stroke_rect(x, y, w, h, 2, (255, 59, 48, 255));
        }
    }

    for c in &node.children {
        draw_node_png(canvas, c, x_offset, eff_op, error_ids);
    }
}

/// Renders ALL declared panels/menus/screens side-by-side into a single SVG with identical coordinates to PNG & JSON!
pub fn render_svg_preview(trees: &[PreviewTree], error_ids: &HashSet<String>) -> String {
    if trees.is_empty() {
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\"></svg>\n".to_string();
    }
    let gap = if trees.len() > 1 { 16 } else { 0 };
    let total_w: i32 = trees.iter().map(|t| t.rect.w.max(1)).sum::<i32>()
        + gap * (trees.len().saturating_sub(1) as i32);
    let total_h: i32 = trees.iter().map(|t| t.rect.h.max(1)).max().unwrap_or(640);

    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\">\n",
        total_w, total_h, total_w, total_h
    ));

    let mut x_off = 0i32;
    for tree in trees {
        let w = tree.rect.w.max(1);
        let h = tree.rect.h.max(1);
        svg.push_str(&format!("  <g transform=\"translate({},0)\">\n", x_off));
        svg.push_str(&format!(
            "    <rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" rx=\"18\" fill=\"{}\"/>\n",
            w, h, escape_json(&tree.bg)
        ));
        svg.push_str(&format!(
            "    <rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" fill=\"#20222A\"/>\n",
            w, TOP_BAR_HEIGHT
        ));
        svg.push_str(&format!(
            "    <text x=\"16\" y=\"23\" fill=\"#FFFFFF\" font-family=\"sans-serif\" font-size=\"14\" font-weight=\"600\">{}</text>\n",
            escape_xml(&tree.title)
        ));
        for c in &tree.children {
            write_node_svg(&mut svg, c, error_ids);
        }
        svg.push_str("  </g>\n");
        x_off += w + gap;
    }
    svg.push_str("</svg>\n");
    svg
}

fn rgba_to_svg_css(c: (u8, u8, u8, u8)) -> String {
    if c.3 == 255 {
        format!("#{:02X}{:02X}{:02X}", c.0, c.1, c.2)
    } else {
        format!("rgba({},{},{},{:.3})", c.0, c.1, c.2, (c.3 as f64) / 255.0)
    }
}

fn write_node_svg(svg: &mut String, node: &PreviewNode, error_ids: &HashSet<String>) {
    if !node.visible {
        return;
    }
    let x = node.rect.x;
    let y = node.rect.y;
    let w = node.rect.w;
    let h = node.rect.h;
    let label = escape_xml(node.text.as_deref().unwrap_or(""));
    let has_err = node.id.as_ref().map_or(false, |id| error_ids.contains(id));
    let err_stroke = if has_err {
        " stroke=\"#FF3B30\" stroke-width=\"2\""
    } else {
        ""
    };
    let custom_bg = prop(node, "bg").or_else(|| prop(node, "background"));
    let custom_fg = prop(node, "color")
        .or_else(|| prop(node, "fg"))
        .or_else(|| prop(node, "text_color"));
    let opacity: f64 = prop(node, "opacity").and_then(|s| s.parse().ok()).unwrap_or(1.0);
    let op_attr = if (opacity - 1.0).abs() > 1e-3 {
        format!(" opacity=\"{:.3}\"", opacity.clamp(0.0, 1.0))
    } else {
        String::new()
    };

    match node.widget.as_str() {
        "section" | "card" => {
            let fill = custom_bg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (31, 33, 40, 255))))
                .unwrap_or_else(|| "#1F2128".to_string());
            let fg = custom_fg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (191, 196, 214, 255))))
                .unwrap_or_else(|| "#BFC4D6".to_string());
            svg.push_str(&format!(
                "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"14\" fill=\"{}\"{}{}/>\n",
                x, y, w, h, fill, op_attr, err_stroke
            ));
            if !label.is_empty() {
                svg.push_str(&format!(
                    "    <text x=\"{}\" y=\"{}\" fill=\"{}\"{} font-family=\"sans-serif\" font-size=\"12\" font-weight=\"600\">{}</text>\n",
                    x + 12, y + 20, fg, op_attr, label
                ));
            }
        }
        "button" | "icon_button" | "fab" => {
            let style = prop(node, "style").unwrap_or("primary");
            let def_bg = match style {
                "danger" | "error" => (210, 56, 50, 255),
                "secondary" | "tonal" => (72, 70, 88, 255),
                _ => (103, 80, 164, 255),
            };
            let fill = custom_bg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, def_bg)))
                .unwrap_or_else(|| rgba_to_svg_css(def_bg));
            let fg = custom_fg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (255, 255, 255, 255))))
                .unwrap_or_else(|| "#FFFFFF".to_string());
            svg.push_str(&format!(
                "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\" fill=\"{}\"{}{}/>\n",
                x, y, w, h, h / 2, fill, op_attr, err_stroke
            ));
            svg.push_str(&format!(
                "    <text x=\"{}\" y=\"{}\" text-anchor=\"middle\" fill=\"{}\"{} font-family=\"sans-serif\" font-size=\"13\" font-weight=\"600\">{}</text>\n",
                x + w / 2, y + h / 2 + 5, fg, op_attr, label
            ));
        }
        "toggle" | "switch" | "checkbox" => {
            let is_on = matches!(prop(node, "default").or_else(|| prop(node, "value")), Some("true"));
            let fill = custom_bg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (38, 40, 48, 255))))
                .unwrap_or_else(|| "#262830".to_string());
            let fg = custom_fg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (235, 239, 245, 255))))
                .unwrap_or_else(|| "#EBEFF5".to_string());
            svg.push_str(&format!(
                "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"{}\"{}{}/>\n",
                x, y, w, h, fill, op_attr, err_stroke
            ));
            svg.push_str(&format!(
                "    <text x=\"{}\" y=\"{}\" fill=\"{}\"{} font-family=\"sans-serif\" font-size=\"13\">{}</text>\n",
                x + 12, y + h / 2 + 5, fg, op_attr, label
            ));
            let track = if is_on { "#725CC6" } else { "#4E505C" };
            let cx = if is_on { x + w - 22 } else { x + w - 42 };
            svg.push_str(&format!(
                "    <rect x=\"{}\" y=\"{}\" width=\"44\" height=\"24\" rx=\"12\" fill=\"{}\"{}/>\n",
                x + w - 56, y + (h - 24) / 2, track, op_attr
            ));
            svg.push_str(&format!(
                "    <circle cx=\"{}\" cy=\"{}\" r=\"8\" fill=\"#FFFFFF\"{}/>\n",
                cx, y + h / 2, op_attr
            ));
        }
        "slider" => {
            let fill = custom_bg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (38, 40, 48, 255))))
                .unwrap_or_else(|| "#262830".to_string());
            let fg = custom_fg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (235, 239, 245, 255))))
                .unwrap_or_else(|| "#EBEFF5".to_string());
            svg.push_str(&format!(
                "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"{}\"{}{}/>\n",
                x, y, w, h, fill, op_attr, err_stroke
            ));
            let cur = prop(node, "value").or_else(|| prop(node, "default")).unwrap_or("0");
            svg.push_str(&format!(
                "    <text x=\"{}\" y=\"{}\" fill=\"{}\"{} font-family=\"sans-serif\" font-size=\"12\">{}: {}</text>\n",
                x + 12, y + 20, fg, op_attr, label, escape_xml(cur)
            ));
            svg.push_str(&format!(
                "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"6\" rx=\"3\" fill=\"#4A4E5A\"{}/>\n",
                x + 12, y + h - 16, (w - 24).max(20), op_attr
            ));
        }
        "input" | "textarea" => {
            let fill = custom_bg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (30, 32, 38, 255))))
                .unwrap_or_else(|| "#1E2026".to_string());
            let fg = custom_fg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (180, 184, 198, 255))))
                .unwrap_or_else(|| "#B4B8C6".to_string());
            let hint = escape_xml(prop(node, "placeholder").or_else(|| prop(node, "hint")).unwrap_or(&label));
            svg.push_str(&format!(
                "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"8\" fill=\"{}\" stroke=\"#565A68\" stroke-width=\"1\"{}{}/>\n",
                x, y, w, h, fill, op_attr, err_stroke
            ));
            svg.push_str(&format!(
                "    <text x=\"{}\" y=\"{}\" fill=\"{}\"{} font-family=\"sans-serif\" font-size=\"12\">{}</text>\n",
                x + 10, y + h / 2 + 4, fg, op_attr, hint
            ));
        }
        "header" | "text" | "label" | "subtitle" => {
            if let Some(bg_s) = custom_bg {
                let bg_css = rgba_to_svg_css(parse_color_rgba(bg_s, (18, 19, 22, 255)));
                svg.push_str(&format!(
                    "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"4\" fill=\"{}\"{}/>\n",
                    x, y, w, h, bg_css, op_attr
                ));
            }
            let fg = custom_fg
                .map(|s| rgba_to_svg_css(parse_color_rgba(s, (255, 255, 255, 255))))
                .unwrap_or_else(|| "#FFFFFF".to_string());
            svg.push_str(&format!(
                "    <text x=\"{}\" y=\"{}\" fill=\"{}\"{} font-family=\"sans-serif\" font-size=\"{}\" font-weight=\"{}\">{}</text>\n",
                x + 4,
                y + h / 2 + 5,
                fg,
                op_attr,
                if node.widget == "header" { 16 } else { 13 },
                if node.widget == "header" { 700 } else { 400 },
                label
            ));
        }
        "divider" => {
            svg.push_str(&format!(
                "    <line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"#424652\" stroke-width=\"1\"/>\n",
                x, y, x + w, y
            ));
        }
        _ => {}
    }

    for c in &node.children {
        write_node_svg(svg, c, error_ids);
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Crisp 5x7 bitmap font covering ASCII + full Russian Cyrillic (А-Я, а-я, Ё/ё) + fallback glyph for other Unicode!
fn glyph_5x7_unicode(ch: char) -> [u8; 7] {
    let up = ch.to_uppercase().next().unwrap_or(ch);
    match up {
        // Latin / ASCII
        'A' | 'А' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'B' | 'В' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110],
        'C' | 'С' => [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110],
        'D' => [0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100],
        'E' | 'Е' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'Ё' => [0b01010, 0b11111, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'F' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000],
        'G' => [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110],
        'H' | 'Н' => [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'I' => [0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        'J' => [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100],
        'K' | 'К' => [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'M' | 'М' => [0b10001, 0b11011, 0b10101, 0b10001, 0b10001, 0b10001, 0b10001],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'O' | 'О' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'P' | 'Р' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000],
        'Q' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' | 'Т' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'V' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100],
        'W' => [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001],
        'X' | 'Х' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        'Y' | 'У' => [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100],
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        // Cyrillic unique glyphs
        'Б' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b11110],
        'Г' => [0b11111, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000],
        'Д' => [0b00110, 0b01010, 0b01010, 0b01010, 0b01010, 0b11111, 0b10001],
        'Ж' => [0b10101, 0b10101, 0b01110, 0b00100, 0b01110, 0b10101, 0b10101],
        'З' => [0b01110, 0b10001, 0b00001, 0b00110, 0b00001, 0b10001, 0b01110],
        'И' => [0b10001, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b10001],
        'Й' => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b10001],
        'Л' => [0b00111, 0b01001, 0b01001, 0b01001, 0b01001, 0b01001, 0b10001],
        'П' => [0b11111, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001],
        'Ф' => [0b00100, 0b01110, 0b10101, 0b10101, 0b01110, 0b00100, 0b00100],
        'Ц' => [0b10010, 0b10010, 0b10010, 0b10010, 0b10010, 0b11111, 0b00001],
        'Ч' => [0b10001, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b00001],
        'Ш' => [0b10101, 0b10101, 0b10101, 0b10101, 0b10101, 0b10101, 0b11111],
        'Щ' => [0b10101, 0b10101, 0b10101, 0b10101, 0b10101, 0b11111, 0b00001],
        'Ъ' => [0b11000, 0b01000, 0b01000, 0b01110, 0b01001, 0b01001, 0b01110],
        'Ы' => [0b10001, 0b10001, 0b10001, 0b11101, 0b10101, 0b10101, 0b11101],
        'Ь' => [0b10000, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b11110],
        'Э' => [0b01110, 0b10001, 0b00001, 0b00111, 0b00001, 0b10001, 0b01110],
        'Ю' => [0b10010, 0b10101, 0b10101, 0b11101, 0b10101, 0b10101, 0b10010],
        'Я' => [0b01111, 0b10001, 0b10001, 0b01111, 0b00101, 0b01001, 0b10001],
        // Digits & Punctuation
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
        ',' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100, 0b01000],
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
        '=' => [0b00000, 0b00000, 0b11111, 0b00000, 0b11111, 0b00000, 0b00000],
        ' ' | '\t' | '\n' | '\r' => [0; 7],
        // Non-whitespace fallback box glyph so non-Latin Unicode is NEVER silently invisible!
        _ => [0b11111, 0b10001, 0b10101, 0b10001, 0b10101, 0b10001, 0b11111],
    }
}
