//! Declarative UI / Panel / Menu Layout Engine, Deep Static Verifier,
//! 100% Deterministic Pre-Compilation Preview Renderer (ASCII/JSON/SVG/PNG),
//! Interactive Simulator, and Auto-Fixer for Synvra.

pub mod render;
pub mod sim;

use std::collections::{HashMap, HashSet};

use crate::ast::{Expr, Literal, Module, UiDecl, UiNode, UiProp};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiSeverity {
    Error,
    Warning,
}

#[derive(Clone, Debug)]
pub struct UiDiagnostic {
    pub severity: UiSeverity,
    pub code: String,
    pub ui_name: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ComputedRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

#[derive(Clone, Debug)]
pub struct PreviewNode {
    pub widget: String,
    pub id: Option<String>,
    pub text: Option<String>,
    pub props: Vec<(String, String)>,
    pub rect: ComputedRect,
    pub children: Vec<PreviewNode>,
}

#[derive(Clone, Debug)]
pub struct PreviewTree {
    pub kind: String,
    pub name: String,
    pub title: String,
    pub bg: String,
    pub rect: ComputedRect,
    pub children: Vec<PreviewNode>,
}

const KNOWN_WIDGETS: &[&str] = &[
    "panel", "menu", "screen", "dialog", "component",
    "toolbar", "nav", "tabs", "tab",
    "row", "column", "grid", "card", "section", "scroll",
    "header", "text", "label", "subtitle",
    "button", "icon_button", "fab",
    "toggle", "switch", "checkbox", "radio", "slider", "input", "textarea", "dropdown",
    "list", "item", "menu_item",
    "divider", "spacer", "image", "icon", "badge", "progress", "webview", "canvas", "custom",
];

const CONTAINER_WIDGETS: &[&str] = &[
    "panel", "menu", "screen", "dialog", "component",
    "toolbar", "nav", "tabs", "tab",
    "row", "column", "grid", "card", "section", "scroll", "list",
];

const INTERACTIVE_ACTION_WIDGETS: &[&str] = &[
    "button", "icon_button", "fab", "menu_item",
];

const STATEFUL_WIDGETS: &[&str] = &[
    "toggle", "switch", "checkbox", "slider", "input", "textarea", "dropdown",
];

const HANDLER_PROPS: &[&str] = &[
    "on_click", "on_change", "on_submit", "on_select", "on_close", "on_open", "action",
];

const COLOR_PROPS: &[&str] = &[
    "bg", "background", "color", "fg", "text_color", "accent", "border_color", "tint",
];

const DIMENSION_PROPS: &[&str] = &[
    "width", "height", "min_width", "min_height", "max_width", "max_height",
    "padding", "margin", "gap", "radius", "elevation", "size", "columns",
];

pub(crate) const KNOWN_UI_PROPS: &[&str] = &[
    "id", "title", "text", "label", "subtitle", "placeholder", "hint", "icon", "src", "url",
    "style", "variant", "align", "justify", "orientation", "direction", "wrap", "weight", "flex",
    "width", "height", "min_width", "min_height", "max_width", "max_height",
    "padding", "margin", "gap", "radius", "elevation", "size", "columns", "rows", "span",
    "bg", "background", "color", "fg", "text_color", "accent", "border_color", "tint", "opacity",
    "key", "bind", "value", "default", "checked", "selected", "min", "max", "step", "items", "options",
    "disabled", "enabled", "visible", "hidden", "readonly", "multiline", "password", "scrollable",
    "on_click", "on_change", "on_submit", "on_select", "on_close", "on_open", "action", "route",
    "tag", "tooltip", "description", "badge",
];

pub(crate) fn closest_prop(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    KNOWN_UI_PROPS
        .iter()
        .copied()
        .min_by_key(|cand| edit_distance(&lower, cand))
        .filter(|cand| edit_distance(&lower, cand) <= 3)
}

fn expr_to_display(expr: &Expr) -> String {
    match expr {
        Expr::Literal(Literal::String(s)) => s.clone(),
        Expr::Literal(Literal::Int(v)) => v.to_string(),
        Expr::Literal(Literal::Float(v)) => format!("{}", v),
        Expr::Literal(Literal::Bool(b)) => b.to_string(),
        Expr::Literal(Literal::Null) => "null".to_string(),
        Expr::Ident(s) => s.clone(),
        Expr::MemberAccess { object, member } => format!("{}.{}", expr_to_display(object), member),
        Expr::Unary { op, expr } => format!("{:?}{}", op, expr_to_display(expr)),
        _ => "<expr>".to_string(),
    }
}

fn expr_as_i32(expr: &Expr) -> Option<i32> {
    match expr {
        Expr::Literal(Literal::Int(v)) => Some(*v as i32),
        Expr::Literal(Literal::Float(v)) => Some(*v as i32),
        Expr::Unary {
            op: crate::ast::UnaryOp::Neg,
            expr,
        } => expr_as_i32(expr).map(|v| -v),
        _ => None,
    }
}

fn expr_as_f64(expr: &Expr) -> Option<f64> {
    match expr {
        Expr::Literal(Literal::Int(v)) => Some(*v as f64),
        Expr::Literal(Literal::Float(v)) => Some(*v),
        Expr::Unary {
            op: crate::ast::UnaryOp::Neg,
            expr,
        } => expr_as_f64(expr).map(|v| -v),
        _ => None,
    }
}

fn expr_as_str(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Literal(Literal::String(s)) => Some(s.clone()),
        _ => None,
    }
}

fn get_prop<'a>(props: &'a [UiProp], key: &str) -> Option<&'a UiProp> {
    props.iter().find(|p| p.key == key)
}

fn is_valid_hex_color(s: &str) -> bool {
    if let Some(hex) = s.strip_prefix('#') {
        matches!(hex.len(), 3 | 4 | 6 | 8) && hex.chars().all(|c| c.is_ascii_hexdigit())
    } else {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "transparent" | "primary" | "secondary" | "surface" | "surface_container"
                | "error" | "danger" | "outline" | "white" | "black" | "inherit"
        )
    }
}

pub(crate) fn closest_widget(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    KNOWN_WIDGETS
        .iter()
        .copied()
        .min_by_key(|cand| edit_distance(&lower, cand))
        .filter(|cand| edit_distance(&lower, cand) <= 3)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut dp = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        dp[i][0] = i;
    }
    for j in 0..=b.len() {
        dp[0][j] = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
        }
    }
    dp[a.len()][b.len()]
}

/// Collects all callable function names across all modules in the compilation unit.
pub fn collect_known_functions(modules: &[Module]) -> HashSet<String> {
    let mut fns = HashSet::new();
    for m in modules {
        for f in &m.functions {
            fns.insert(f.name.clone());
            fns.insert(format!("{}.{}", m.name, f.name));
        }
        for t in &m.types {
            for method in &t.methods {
                fns.insert(format!("{}.{}", t.name, method.name));
            }
        }
        for n in &m.native_libs {
            for nf in &n.functions {
                fns.insert(format!("{}.{}", n.alias, nf.name));
            }
        }
        for u in &m.ui_decls {
            fns.insert(u.name.clone());
        }
    }
    fns
}

/// Collects all declared UI screen/panel/menu/dialog/component names across modules.
pub fn collect_known_ui_targets(modules: &[Module]) -> HashSet<String> {
    let mut names = HashSet::new();
    for m in modules {
        for u in &m.ui_decls {
            names.insert(u.name.clone());
        }
    }
    names
}

/// Deep static verification of all `panel`, `menu`, `screen`, `dialog`, `component` declarations.
#[allow(dead_code)]
pub fn verify_module_ui(module: &Module, known_functions: &HashSet<String>) -> Vec<UiDiagnostic> {
    let local_ui: HashSet<String> = module.ui_decls.iter().map(|u| u.name.clone()).collect();
    verify_module_ui_with_targets(module, known_functions, &local_ui)
}

pub fn verify_module_ui_with_targets(
    module: &Module,
    known_functions: &HashSet<String>,
    known_ui_targets: &HashSet<String>,
) -> Vec<UiDiagnostic> {
    let mut diags = Vec::new();
    let mut seen_decl_names = HashSet::new();

    for decl in &module.ui_decls {
        if !seen_decl_names.insert(decl.name.clone()) {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Error,
                code: "UI001".to_string(),
                ui_name: decl.name.clone(),
                line: decl.line,
                col: decl.col,
                message: format!("Duplicate UI declaration '{}'", decl.name),
                hint: Some("Rename one of the UI declarations so every panel/menu/screen has a unique name.".to_string()),
            });
        }

        if decl.children.is_empty() {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Warning,
                code: "UI002".to_string(),
                ui_name: decl.name.clone(),
                line: decl.line,
                col: decl.col,
                message: format!("{} '{}' has no child widgets", decl.kind.as_str(), decl.name),
                hint: Some("Add at least one widget (e.g. header, text, button, section) inside the block.".to_string()),
            });
        }

        validate_props(&decl.name, &decl.props, known_functions, known_ui_targets, &mut diags);

        let mut seen_ids: HashMap<String, usize> = HashMap::new();
        for child in &decl.children {
            verify_node(&decl.name, child, 1, known_functions, known_ui_targets, &mut seen_ids, &mut diags);
        }

        // Compute deterministic layout and check for overflow + geometry collisions/misalignment/clipping
        let tree = compute_layout(decl);
        check_layout_overflow(&decl.name, &tree.rect, &tree.children, decl.line, &mut diags);
        sim::check_geometry_issues(&decl.name, &tree.children, decl.line, &mut diags);
    }

    diags
}

fn validate_props(
    ui_name: &str,
    props: &[UiProp],
    known_functions: &HashSet<String>,
    known_ui_targets: &HashSet<String>,
    diags: &mut Vec<UiDiagnostic>,
) {
    let mut seen_keys = HashSet::new();
    let mut bg_color: Option<(String, usize, usize)> = None;
    let mut fg_color: Option<(String, usize, usize)> = None;

    for p in props {
        if !seen_keys.insert(p.key.as_str()) {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Error,
                code: "UI003".to_string(),
                ui_name: ui_name.to_string(),
                line: p.line,
                col: p.col,
                message: format!("Duplicate property '{}' on widget", p.key),
                hint: Some(format!("Remove the duplicate '{}' property.", p.key)),
            });
        }

        // UI022: Unknown property name (catches typos like `onClick`, `lable`, `witdh`)
        if !KNOWN_UI_PROPS.contains(&p.key.as_str()) {
            let hint = closest_prop(&p.key)
                .map(|s| format!("Did you mean '{}'?", s))
                .unwrap_or_else(|| "Use a standard Synvra UI property (id, text, label, width, height, bg, color, on_click, on_change, key, route).".to_string());
            diags.push(UiDiagnostic {
                severity: UiSeverity::Error,
                code: "UI022".to_string(),
                ui_name: ui_name.to_string(),
                line: p.line,
                col: p.col,
                message: format!("Unknown UI property '{}'", p.key),
                hint: Some(hint),
            });
        }

        // UI023: Verify `route: "TargetScreen"` references an existing panel/menu/screen/dialog
        if p.key == "route" {
            if let Some(target) = expr_as_str(&p.value) {
                if !target.trim().is_empty() && !known_ui_targets.is_empty() && !known_ui_targets.contains(&target) {
                    diags.push(UiDiagnostic {
                        severity: UiSeverity::Error,
                        code: "UI023".to_string(),
                        ui_name: ui_name.to_string(),
                        line: p.line,
                        col: p.col,
                        message: format!("Navigation route '{}' does not match any declared panel/menu/screen/dialog", target),
                        hint: Some(format!("Declare `screen {}(...):` or fix the route name.", target)),
                    });
                }
            }
        }

        if COLOR_PROPS.contains(&p.key.as_str()) {
            if let Some(c) = expr_as_str(&p.value) {
                if !is_valid_hex_color(&c) {
                    diags.push(UiDiagnostic {
                        severity: UiSeverity::Error,
                        code: "UI004".to_string(),
                        ui_name: ui_name.to_string(),
                        line: p.line,
                        col: p.col,
                        message: format!("Invalid color value '{}' for property '{}'", c, p.key),
                        hint: Some("Use #RGB, #RRGGBB, #AARRGGBB, or a semantic token (primary, surface, danger, transparent).".to_string()),
                    });
                } else {
                    let norm = c.to_ascii_lowercase();
                    if matches!(p.key.as_str(), "bg" | "background") {
                        bg_color = Some((norm, p.line, p.col));
                    } else if matches!(p.key.as_str(), "color" | "fg" | "text_color") {
                        fg_color = Some((norm, p.line, p.col));
                    }
                }
            }
        }

        if DIMENSION_PROPS.contains(&p.key.as_str()) {
            if let Some(v) = expr_as_i32(&p.value) {
                if v < 0 {
                    diags.push(UiDiagnostic {
                        severity: UiSeverity::Error,
                        code: "UI005".to_string(),
                        ui_name: ui_name.to_string(),
                        line: p.line,
                        col: p.col,
                        message: format!("Negative dimension {} for property '{}'", v, p.key),
                        hint: Some(format!("Set '{}' to a non-negative integer >= 0.", p.key)),
                    });
                }
            }
        }

        if HANDLER_PROPS.contains(&p.key.as_str()) {
            match &p.value {
                Expr::Ident(fn_name) => {
                    if !known_functions.contains(fn_name) {
                        diags.push(UiDiagnostic {
                            severity: UiSeverity::Error,
                            code: "UI006".to_string(),
                            ui_name: ui_name.to_string(),
                            line: p.line,
                            col: p.col,
                            message: format!(
                                "Handler '{}' referenced by '{}' is not defined",
                                fn_name, p.key
                            ),
                            hint: Some(format!(
                                "Define `sync fn {}(): ...` in this module or import it.",
                                fn_name
                            )),
                        });
                    }
                }
                Expr::MemberAccess { object, member } => {
                    let full = format!("{}.{}", expr_to_display(object), member);
                    if !known_functions.contains(&full) && !known_functions.contains(member) {
                        diags.push(UiDiagnostic {
                            severity: UiSeverity::Warning,
                            code: "UI006".to_string(),
                            ui_name: ui_name.to_string(),
                            line: p.line,
                            col: p.col,
                            message: format!(
                                "Handler '{}' referenced by '{}' was not found in local modules",
                                full, p.key
                            ),
                            hint: Some("Verify that the target object/method is imported and spelled correctly.".to_string()),
                        });
                    }
                }
                Expr::Literal(Literal::String(route)) if p.key == "action" => {
                    if route.trim().is_empty() {
                        diags.push(UiDiagnostic {
                            severity: UiSeverity::Error,
                            code: "UI007".to_string(),
                            ui_name: ui_name.to_string(),
                            line: p.line,
                            col: p.col,
                            message: "Empty action string on widget".to_string(),
                            hint: Some("Provide a non-empty action identifier or handler function.".to_string()),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    // UI026: Invisible text check when bg and foreground/text_color are identical
    if let (Some((bg, _, _)), Some((fg, fl, fc))) = (bg_color, fg_color) {
        if bg == fg && bg != "transparent" {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Warning,
                code: "UI026".to_string(),
                ui_name: ui_name.to_string(),
                line: fl,
                col: fc,
                message: format!("Background and text color are identical ('{}') — text will be invisible", fg),
                hint: Some("Choose contrasting background and text colors (WCAG contrast >= 4.5:1).".to_string()),
            });
        }
    }
}

fn verify_node(
    ui_name: &str,
    node: &UiNode,
    depth: usize,
    known_functions: &HashSet<String>,
    known_ui_targets: &HashSet<String>,
    seen_ids: &mut HashMap<String, usize>,
    diags: &mut Vec<UiDiagnostic>,
) {
    // UI028: Excessive UI nesting depth (> 10 levels) hurts Android view inflation performance
    if depth > 10 {
        diags.push(UiDiagnostic {
            severity: UiSeverity::Warning,
            code: "UI028".to_string(),
            ui_name: ui_name.to_string(),
            line: node.line,
            col: node.col,
            message: format!("UI widget '{}' is nested {} levels deep (> 10)", node.widget, depth),
            hint: Some("Flatten layout hierarchy or extract a reusable `component` to keep 60/120fps inflation fast.".to_string()),
        });
    }
    if !KNOWN_WIDGETS.contains(&node.widget.as_str()) {
        let hint = closest_widget(&node.widget)
            .map(|s| format!("Did you mean '{}'?", s))
            .unwrap_or_else(|| "Use a standard Synvra widget (header, text, button, toggle, slider, input, row, column, section, card, list, item, divider).".to_string());
        diags.push(UiDiagnostic {
            severity: UiSeverity::Error,
            code: "UI010".to_string(),
            ui_name: ui_name.to_string(),
            line: node.line,
            col: node.col,
            message: format!("Unknown UI widget '{}'", node.widget),
            hint: Some(hint),
        });
    }

    if let Some(id_prop) = get_prop(&node.props, "id") {
        let id_str = expr_to_display(&id_prop.value);
        if id_str.trim().is_empty() {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Error,
                code: "UI011".to_string(),
                ui_name: ui_name.to_string(),
                line: id_prop.line,
                col: id_prop.col,
                message: format!("Widget '{}' has an empty id", node.widget),
                hint: Some("Provide a unique non-empty id string.".to_string()),
            });
        } else if let Some(prev_line) = seen_ids.insert(id_str.clone(), id_prop.line) {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Error,
                code: "UI012".to_string(),
                ui_name: ui_name.to_string(),
                line: id_prop.line,
                col: id_prop.col,
                message: format!(
                    "Duplicate widget id '{}' in '{}' (first declared at line {})",
                    id_str, ui_name, prev_line
                ),
                hint: Some("Give every widget inside the same panel/menu a unique id.".to_string()),
            });
        }
    }

    validate_props(ui_name, &node.props, known_functions, known_ui_targets, diags);

    // UI024: Interactive/stateful controls should have an id for reliable binding & testing
    if (INTERACTIVE_ACTION_WIDGETS.contains(&node.widget.as_str())
        || STATEFUL_WIDGETS.contains(&node.widget.as_str()))
        && get_prop(&node.props, "id").is_none()
    {
        diags.push(UiDiagnostic {
            severity: UiSeverity::Warning,
            code: "UI024".to_string(),
            ui_name: ui_name.to_string(),
            line: node.line,
            col: node.col,
            message: format!("Interactive widget '{}' has no 'id' property", node.widget),
            hint: Some("Add a unique `id: \"...\"` for deterministic state binding and automated UI testing.".to_string()),
        });
    }

    // UI025: Touch target accessibility check (Android/MD3 minimum ~36-48dp)
    if INTERACTIVE_ACTION_WIDGETS.contains(&node.widget.as_str())
        || matches!(node.widget.as_str(), "toggle" | "switch" | "checkbox" | "radio")
    {
        for dim in ["width", "height"] {
            if let Some(p) = get_prop(&node.props, dim) {
                if let Some(v) = expr_as_i32(&p.value) {
                    if v > 0 && v < 36 {
                        diags.push(UiDiagnostic {
                            severity: UiSeverity::Warning,
                            code: "UI025".to_string(),
                            ui_name: ui_name.to_string(),
                            line: p.line,
                            col: p.col,
                            message: format!(
                                "Interactive widget '{}' has small touch target {}={}px (< 36px)",
                                node.widget, dim, v
                            ),
                            hint: Some("Use at least 40-48px for comfortable touch targets.".to_string()),
                        });
                    }
                }
            }
        }
    }

    // UI027: Input widgets should have placeholder/hint/label
    if matches!(node.widget.as_str(), "input" | "textarea") {
        let has_prompt = node
            .props
            .iter()
            .any(|p| matches!(p.key.as_str(), "placeholder" | "hint" | "label" | "title"));
        if !has_prompt {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Warning,
                code: "UI027".to_string(),
                ui_name: ui_name.to_string(),
                line: node.line,
                col: node.col,
                message: format!("Input widget '{}' has no label, placeholder, or hint", node.widget),
                hint: Some("Add `label: \"...\"` or `placeholder: \"...\"` so users know what to enter.".to_string()),
            });
        }
    }

    // Interactive buttons must have an action/handler/route
    if INTERACTIVE_ACTION_WIDGETS.contains(&node.widget.as_str()) {
        let has_handler = node
            .props
            .iter()
            .any(|p| matches!(p.key.as_str(), "on_click" | "action" | "route" | "on_select"));
        if !has_handler {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Error,
                code: "UI013".to_string(),
                ui_name: ui_name.to_string(),
                line: node.line,
                col: node.col,
                message: format!("Interactive widget '{}' has no on_click/action/route handler", node.widget),
                hint: Some("Add `on_click: myHandler` or `route: \"TargetScreen\"`.".to_string()),
            });
        }
        let has_label = node
            .props
            .iter()
            .any(|p| matches!(p.key.as_str(), "text" | "label" | "title" | "icon"));
        if !has_label {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Warning,
                code: "UI014".to_string(),
                ui_name: ui_name.to_string(),
                line: node.line,
                col: node.col,
                message: format!("Widget '{}' has no text, label, or icon", node.widget),
                hint: Some("Add `text: \"Label\"` or `icon: \"settings\"` for visible/accessible UI.".to_string()),
            });
        }
    }

    // Stateful controls should have key or on_change
    if STATEFUL_WIDGETS.contains(&node.widget.as_str()) {
        let has_binding = node
            .props
            .iter()
            .any(|p| matches!(p.key.as_str(), "key" | "bind" | "on_change" | "on_submit"));
        if !has_binding {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Warning,
                code: "UI015".to_string(),
                ui_name: ui_name.to_string(),
                line: node.line,
                col: node.col,
                message: format!("Stateful widget '{}' has no 'key', 'bind', or 'on_change'", node.widget),
                hint: Some("Bind state with `key: \"setting_key\"` or handle changes via `on_change: handler`.".to_string()),
            });
        }
    }

    // Slider range checks
    if node.widget == "slider" {
        let min_v = get_prop(&node.props, "min").and_then(|p| expr_as_f64(&p.value));
        let max_v = get_prop(&node.props, "max").and_then(|p| expr_as_f64(&p.value));
        let cur_v = get_prop(&node.props, "value")
            .or_else(|| get_prop(&node.props, "default"))
            .and_then(|p| expr_as_f64(&p.value));
        if let (Some(lo), Some(hi)) = (min_v, max_v) {
            if lo >= hi {
                diags.push(UiDiagnostic {
                    severity: UiSeverity::Error,
                    code: "UI016".to_string(),
                    ui_name: ui_name.to_string(),
                    line: node.line,
                    col: node.col,
                    message: format!("Slider min ({}) must be strictly less than max ({})", lo, hi),
                    hint: Some("Ensure `min < max` on slider widgets.".to_string()),
                });
            } else if let Some(val) = cur_v {
                if val < lo || val > hi {
                    diags.push(UiDiagnostic {
                        severity: UiSeverity::Error,
                        code: "UI017".to_string(),
                        ui_name: ui_name.to_string(),
                        line: node.line,
                        col: node.col,
                        message: format!("Slider value ({}) is outside [min={}, max={}]", val, lo, hi),
                        hint: Some(format!("Clamp value between {} and {}.", lo, hi)),
                    });
                }
            }
        }
    }

    // Non-container widgets should not have children
    if !node.children.is_empty() && !CONTAINER_WIDGETS.contains(&node.widget.as_str()) {
        diags.push(UiDiagnostic {
            severity: UiSeverity::Error,
            code: "UI018".to_string(),
            ui_name: ui_name.to_string(),
            line: node.line,
            col: node.col,
            message: format!("Leaf widget '{}' cannot contain child widgets", node.widget),
            hint: Some("Move child widgets into a container such as row, column, card, or section.".to_string()),
        });
    }

    // Empty container warning
    if node.children.is_empty() && matches!(node.widget.as_str(), "row" | "column" | "section" | "card" | "tabs") {
        diags.push(UiDiagnostic {
            severity: UiSeverity::Warning,
            code: "UI019".to_string(),
            ui_name: ui_name.to_string(),
            line: node.line,
            col: node.col,
            message: format!("Container widget '{}' is empty", node.widget),
            hint: Some("Add child widgets or remove the empty container.".to_string()),
        });
    }

    for child in &node.children {
        verify_node(ui_name, child, depth + 1, known_functions, known_ui_targets, seen_ids, diags);
    }
}

fn default_widget_height(widget: &str) -> i32 {
    match widget {
        "header" | "toolbar" | "nav" => 52,
        "button" | "fab" | "input" | "dropdown" => 44,
        "toggle" | "switch" | "checkbox" | "radio" | "item" | "menu_item" => 48,
        "slider" => 56,
        "text" | "label" | "subtitle" | "badge" => 28,
        "divider" => 2,
        "spacer" => 16,
        "progress" => 8,
        "image" | "canvas" | "webview" => 160,
        _ => 40,
    }
}

pub fn compute_layout(decl: &UiDecl) -> PreviewTree {
    let w = get_prop(&decl.props, "width")
        .and_then(|p| expr_as_i32(&p.value))
        .unwrap_or(360);
    let h = get_prop(&decl.props, "height")
        .and_then(|p| expr_as_i32(&p.value))
        .unwrap_or(640);
    let pad = get_prop(&decl.props, "padding")
        .and_then(|p| expr_as_i32(&p.value))
        .unwrap_or(16);
    let gap = get_prop(&decl.props, "gap")
        .and_then(|p| expr_as_i32(&p.value))
        .unwrap_or(10);
    let title = get_prop(&decl.props, "title")
        .and_then(|p| expr_as_str(&p.value))
        .unwrap_or_else(|| decl.name.clone());
    let bg = get_prop(&decl.props, "bg")
        .or_else(|| get_prop(&decl.props, "background"))
        .and_then(|p| expr_as_str(&p.value))
        .unwrap_or_else(|| "#121316".to_string());

    let inner_w = (w - pad * 2).max(1);
    let mut cursor_y = pad;
    let mut children = Vec::new();
    for child in &decl.children {
        let laid = layout_node(child, pad, cursor_y, inner_w);
        cursor_y += laid.rect.h + gap;
        children.push(laid);
    }

    PreviewTree {
        kind: decl.kind.as_str().to_string(),
        name: decl.name.clone(),
        title,
        bg,
        rect: ComputedRect { x: 0, y: 0, w, h },
        children,
    }
}

fn layout_node(node: &UiNode, x: i32, y: i32, avail_w: i32) -> PreviewNode {
    let explicit_w = get_prop(&node.props, "width").and_then(|p| expr_as_i32(&p.value));
    let explicit_h = get_prop(&node.props, "height").and_then(|p| expr_as_i32(&p.value));
    let pad = get_prop(&node.props, "padding")
        .and_then(|p| expr_as_i32(&p.value))
        .unwrap_or(if matches!(node.widget.as_str(), "card" | "section") { 12 } else { 0 });
    let gap = get_prop(&node.props, "gap")
        .and_then(|p| expr_as_i32(&p.value))
        .unwrap_or(8);

    let w = explicit_w.unwrap_or(avail_w);
    let mut children = Vec::new();
    let computed_h = if node.widget == "row" || node.widget == "toolbar" || node.widget == "nav" || node.widget == "tabs" {
        let count = node.children.len().max(1) as i32;
        let total_gap = gap * (count - 1).max(0);
        let child_w = ((w - pad * 2 - total_gap) / count).max(24);
        let mut cx = x + pad;
        let mut max_h = default_widget_height(&node.widget);
        for c in &node.children {
            let laid = layout_node(c, cx, y + pad, child_w);
            cx += laid.rect.w + gap;
            if laid.rect.h > max_h {
                max_h = laid.rect.h;
            }
            children.push(laid);
        }
        explicit_h.unwrap_or(max_h + pad * 2)
    } else if !node.children.is_empty() {
        let inner_w = (w - pad * 2).max(24);
        let title_offset = if get_prop(&node.props, "title").is_some() { 26 } else { 0 };
        let mut cy = y + pad + title_offset;
        for c in &node.children {
            let laid = layout_node(c, x + pad, cy, inner_w);
            cy += laid.rect.h + gap;
            children.push(laid);
        }
        let content_h = (cy - y - gap + pad).max(default_widget_height(&node.widget));
        explicit_h.unwrap_or(content_h)
    } else {
        explicit_h.unwrap_or_else(|| default_widget_height(&node.widget))
    };

    let id = get_prop(&node.props, "id").map(|p| expr_to_display(&p.value));
    let text = get_prop(&node.props, "text")
        .or_else(|| get_prop(&node.props, "label"))
        .or_else(|| get_prop(&node.props, "title"))
        .map(|p| expr_to_display(&p.value));
    let props = node
        .props
        .iter()
        .map(|p| (p.key.clone(), expr_to_display(&p.value)))
        .collect();

    PreviewNode {
        widget: node.widget.clone(),
        id,
        text,
        props,
        rect: ComputedRect {
            x,
            y,
            w,
            h: computed_h,
        },
        children,
    }
}

fn check_layout_overflow(
    ui_name: &str,
    parent_rect: &ComputedRect,
    children: &[PreviewNode],
    line: usize,
    diags: &mut Vec<UiDiagnostic>,
) {
    for c in children {
        if c.rect.x + c.rect.w > parent_rect.x + parent_rect.w {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Warning,
                code: "UI020".to_string(),
                ui_name: ui_name.to_string(),
                line,
                col: 1,
                message: format!(
                    "Widget '{}' (id={}) overflows horizontal bounds ({}px > {}px)",
                    c.widget,
                    c.id.as_deref().unwrap_or("<anon>"),
                    c.rect.x + c.rect.w,
                    parent_rect.x + parent_rect.w
                ),
                hint: Some("Reduce widget width/gap or place inside a scrollable container.".to_string()),
            });
        }
        if c.rect.y + c.rect.h > parent_rect.y + parent_rect.h {
            diags.push(UiDiagnostic {
                severity: UiSeverity::Warning,
                code: "UI021".to_string(),
                ui_name: ui_name.to_string(),
                line,
                col: 1,
                message: format!(
                    "Widget '{}' (id={}) exceeds vertical panel height ({}px > {}px)",
                    c.widget,
                    c.id.as_deref().unwrap_or("<anon>"),
                    c.rect.y + c.rect.h,
                    parent_rect.y + parent_rect.h
                ),
                hint: Some("Increase container height or wrap children in a `scroll` container.".to_string()),
            });
        }
    }
}

/// Renders a 100% deterministic Unicode wireframe preview of a UI declaration BEFORE compilation.
pub fn render_ascii_preview(tree: &PreviewTree) -> String {
    let width = 68usize;
    let inner = width - 4;
    let mut out = String::new();

    let hdr = format!(
        " {} {} ({}x{}, bg={}) ",
        tree.kind.to_uppercase(),
        tree.name,
        tree.rect.w,
        tree.rect.h,
        tree.bg
    );
    let bar_len = width.saturating_sub(hdr.chars().count() + 2);
    out.push_str(&format!("┌─{}{}┐\n", hdr, "─".repeat(bar_len.saturating_sub(1))));
    out.push_str(&format!("│ {:<inner$} │\n", format!("Title: {}", tree.title), inner = inner));
    out.push_str(&format!("├{}┤\n", "─".repeat(width - 2)));

    for child in &tree.children {
        render_node_ascii(child, 0, inner, &mut out);
    }

    out.push_str(&format!("└{}┘\n", "─".repeat(width - 2)));
    out
}

fn render_node_ascii(node: &PreviewNode, depth: usize, inner: usize, out: &mut String) {
    let indent = "  ".repeat(depth);
    let id_tag = node
        .id
        .as_deref()
        .map(|s| format!("#{}", s))
        .unwrap_or_default();
    let label = node.text.as_deref().unwrap_or("");
    let prop_val = |k: &str| -> Option<&str> {
        node.props.iter().find(|(pk, _)| pk == k).map(|(_, v)| v.as_str())
    };

    let line = match node.widget.as_str() {
        "header" => format!("{}[H] {} {}", indent, label, id_tag),
        "text" | "label" | "subtitle" => format!("{}{} {}", indent, label, id_tag),
        "button" | "icon_button" | "fab" => {
            let act = prop_val("on_click")
                .or_else(|| prop_val("route"))
                .or_else(|| prop_val("action"))
                .unwrap_or("?");
            format!("{}[ {} ] ({}) {}", indent, label, act, id_tag)
        }
        "toggle" | "switch" | "checkbox" => {
            let state = match prop_val("default").or_else(|| prop_val("value")) {
                Some("true") => "ON",
                _ => "OFF",
            };
            format!("{}({}) {} {} {}", indent, state, label, id_tag, prop_val("key").map(|k| format!("key={}", k)).unwrap_or_default())
        }
        "slider" => {
            let lo = prop_val("min").unwrap_or("0");
            let hi = prop_val("max").unwrap_or("100");
            let cur = prop_val("value").or_else(|| prop_val("default")).unwrap_or(lo);
            format!("{}{}: [====|---- {}] ({}..{}) {}", indent, label, cur, lo, hi, id_tag)
        }
        "input" | "textarea" => {
            let ph = prop_val("placeholder").or_else(|| prop_val("hint")).unwrap_or("...");
            format!("{}{}: [ {} ] {}", indent, label, ph, id_tag)
        }
        "divider" => format!("{}{}", indent, "─".repeat(inner.saturating_sub(depth * 2).min(40))),
        "spacer" => format!("{}<spacer {}px>", indent, node.rect.h),
        "row" | "toolbar" | "nav" | "tabs" => {
            let items: Vec<String> = node
                .children
                .iter()
                .map(|c| {
                    let t = c.text.as_deref().unwrap_or(&c.widget);
                    format!("[{}]", t)
                })
                .collect();
            format!(
                "{}<{}> {}  ({}x{} @{},{})",
                indent,
                node.widget,
                items.join(" "),
                node.rect.w,
                node.rect.h,
                node.rect.x,
                node.rect.y
            )
        }
        "section" | "card" | "column" | "list" | "scroll" => {
            format!(
                "{}▸ {} {} {} ({}x{} @{},{})",
                indent,
                node.widget.to_uppercase(),
                label,
                id_tag,
                node.rect.w,
                node.rect.h,
                node.rect.x,
                node.rect.y
            )
        }
        _ => format!(
            "{}<{}> {} {} ({}x{} @{},{})",
            indent, node.widget, label, id_tag, node.rect.w, node.rect.h, node.rect.x, node.rect.y
        ),
    };

    let truncated: String = line.chars().take(inner).collect();
    out.push_str(&format!("│ {:<inner$} │\n", truncated, inner = inner));

    if !matches!(node.widget.as_str(), "row" | "toolbar" | "nav" | "tabs") {
        for c in &node.children {
            render_node_ascii(c, depth + 1, inner, out);
        }
    }
}

/// Renders a 100% deterministic JSON layout tree for AI agents to parse programmatically.
pub fn render_json_preview(trees: &[PreviewTree]) -> String {
    let mut out = String::from("[\n");
    for (i, t) in trees.iter().enumerate() {
        out.push_str("  {\n");
        out.push_str(&format!("    \"kind\": \"{}\",\n", escape_json(&t.kind)));
        out.push_str(&format!("    \"name\": \"{}\",\n", escape_json(&t.name)));
        out.push_str(&format!("    \"title\": \"{}\",\n", escape_json(&t.title)));
        out.push_str(&format!("    \"bg\": \"{}\",\n", escape_json(&t.bg)));
        out.push_str(&format!(
            "    \"rect\": {{\"x\": {}, \"y\": {}, \"w\": {}, \"h\": {}}},\n",
            t.rect.x, t.rect.y, t.rect.w, t.rect.h
        ));
        out.push_str("    \"children\": [\n");
        for (j, c) in t.children.iter().enumerate() {
            write_node_json(c, 6, &mut out);
            if j + 1 < t.children.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("    ]\n  }");
        if i + 1 < trees.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

fn write_node_json(n: &PreviewNode, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    out.push_str(&format!("{}{{\n", pad));
    out.push_str(&format!("{}  \"widget\": \"{}\",\n", pad, escape_json(&n.widget)));
    if let Some(ref id) = n.id {
        out.push_str(&format!("{}  \"id\": \"{}\",\n", pad, escape_json(id)));
    }
    if let Some(ref text) = n.text {
        out.push_str(&format!("{}  \"text\": \"{}\",\n", pad, escape_json(text)));
    }
    out.push_str(&format!(
        "{}  \"rect\": {{\"x\": {}, \"y\": {}, \"w\": {}, \"h\": {}}},\n",
        pad, n.rect.x, n.rect.y, n.rect.w, n.rect.h
    ));
    out.push_str(&format!("{}  \"props\": {{", pad));
    for (idx, (k, v)) in n.props.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!("\"{}\": \"{}\"", escape_json(k), escape_json(v)));
    }
    out.push_str("},\n");
    out.push_str(&format!("{}  \"children\": [", pad));
    if !n.children.is_empty() {
        out.push('\n');
        for (idx, c) in n.children.iter().enumerate() {
            write_node_json(c, indent + 4, out);
            if idx + 1 < n.children.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str(&format!("{}  ", pad));
    }
    out.push_str("]\n");
    out.push_str(&format!("{}}}", pad));
}

pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Converts a `UiDecl` into a synthetic Synvra `TypeDecl` so it compiles cleanly into DEX
/// with `describe() -> String` and `title() -> String` and `widgetCount() -> i32` methods!
pub fn lower_ui_decl_to_type(decl: &UiDecl) -> crate::ast::TypeDecl {
    use crate::ast::*;
    let tree = compute_layout(decl);
    let preview = render_ascii_preview(&tree);
    let json = render_json_preview(&[tree.clone()]);
    let widget_count = count_nodes(&decl.children) as i64;

    let methods = vec![
        FunctionDef {
            name: "title".to_string(),
            receiver: None,
            params: vec![],
            return_type: Type::Str,
            preconditions: vec![],
            postconditions: vec![],
            body: vec![Stmt::Return(Some(Expr::Literal(Literal::String(tree.title.clone()))))],
            is_async: false,
            is_static: true,
            is_inline: false,
            takes_self: false,
            consumes_self: false,
            thread_affinity: None,
            deleted_reason: None,
            deprecated_reason: None,
        },
        FunctionDef {
            name: "preview".to_string(),
            receiver: None,
            params: vec![],
            return_type: Type::Str,
            preconditions: vec![],
            postconditions: vec![],
            body: vec![Stmt::Return(Some(Expr::Literal(Literal::String(preview))))],
            is_async: false,
            is_static: true,
            is_inline: false,
            takes_self: false,
            consumes_self: false,
            thread_affinity: None,
            deleted_reason: None,
            deprecated_reason: None,
        },
        FunctionDef {
            name: "layoutJson".to_string(),
            receiver: None,
            params: vec![],
            return_type: Type::Str,
            preconditions: vec![],
            postconditions: vec![],
            body: vec![Stmt::Return(Some(Expr::Literal(Literal::String(json))))],
            is_async: false,
            is_static: true,
            is_inline: false,
            takes_self: false,
            consumes_self: false,
            thread_affinity: None,
            deleted_reason: None,
            deprecated_reason: None,
        },
        FunctionDef {
            name: "widgetCount".to_string(),
            receiver: None,
            params: vec![],
            return_type: Type::I32,
            preconditions: vec![],
            postconditions: vec![],
            body: vec![Stmt::Return(Some(Expr::Literal(Literal::Int(widget_count))))],
            is_async: false,
            is_static: true,
            is_inline: false,
            takes_self: false,
            consumes_self: false,
            thread_affinity: None,
            deleted_reason: None,
            deprecated_reason: None,
        },
    ];

    TypeDecl {
        kind: TypeDeclKind::Object,
        name: decl.name.clone(),
        type_params: vec![],
        is_no_gc: false,
        is_value: false,
        is_linear: false,
        is_sendable: true,
        variants: vec![],
        invariants: vec![],
        fields: vec![],
        properties: vec![],
        static_init_stmts: vec![],
        constructors: vec![],
        methods,
        hooks: vec![],
    }
}

fn count_nodes(nodes: &[UiNode]) -> usize {
    nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
}
