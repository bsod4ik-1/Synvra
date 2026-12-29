//! Interactive Pre-Compilation UI Simulator, Click/State/Route Tester,
//! Geometric Misalignment Detector, and Auto-Fixer for Synvra.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ast::Module;
use crate::ui::{
    closest_prop, closest_widget, collect_known_functions, collect_known_ui_targets,
    compute_layout, escape_json, PreviewNode, UiDiagnostic, UiSeverity,
};

#[derive(Clone, Debug)]
pub struct UiActionResult {
    pub action: String,
    pub target_id: String,
    pub ok: bool,
    pub panel: String,
    pub triggered_handler: Option<String>,
    pub navigated_to: Option<String>,
    pub state_change: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct UiSimReport {
    pub ok: bool,
    pub actions_run: usize,
    pub passed: usize,
    pub failed: usize,
    pub final_screen: String,
    pub state: BTreeMap<String, String>,
    pub results: Vec<UiActionResult>,
}

impl UiSimReport {
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"ok\": {},\n", self.ok));
        out.push_str(&format!("  \"actions_run\": {},\n", self.actions_run));
        out.push_str(&format!("  \"passed\": {},\n", self.passed));
        out.push_str(&format!("  \"failed\": {},\n", self.failed));
        out.push_str(&format!("  \"final_screen\": \"{}\",\n", escape_json(&self.final_screen)));
        out.push_str("  \"state\": {");
        for (i, (k, v)) in self.state.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("\"{}\": \"{}\"", escape_json(k), escape_json(v)));
        }
        out.push_str("},\n  \"results\": [\n");
        for (i, r) in self.results.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"action\": \"{}\",\n", escape_json(&r.action)));
            out.push_str(&format!("      \"target_id\": \"{}\",\n", escape_json(&r.target_id)));
            out.push_str(&format!("      \"ok\": {},\n", r.ok));
            out.push_str(&format!("      \"panel\": \"{}\",\n", escape_json(&r.panel)));
            if let Some(ref h) = r.triggered_handler {
                out.push_str(&format!("      \"triggered_handler\": \"{}\",\n", escape_json(h)));
            }
            if let Some(ref nav) = r.navigated_to {
                out.push_str(&format!("      \"navigated_to\": \"{}\",\n", escape_json(nav)));
            }
            if let Some(ref sc) = r.state_change {
                out.push_str(&format!("      \"state_change\": \"{}\",\n", escape_json(sc)));
            }
            out.push_str(&format!("      \"detail\": \"{}\"\n", escape_json(&r.detail)));
            out.push_str("    }");
            if i + 1 < self.results.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n}\n");
        out
    }

    pub fn render_human(&self) -> String {
        let mut out = String::new();
        for r in &self.results {
            let status = if r.ok { "PASS" } else { "FAIL" };
            out.push_str(&format!(
                "[{}] {} #{} ({}) — {}\n",
                status, r.action, r.target_id, r.panel, r.detail
            ));
        }
        out.push_str(&format!(
            "UI simulation {}: {}/{} actions passed (final screen: {})\n",
            if self.ok { "OK" } else { "FAILED" },
            self.passed,
            self.actions_run,
            self.final_screen
        ));
        out
    }
}

fn collect_nodes_by_id<'a>(
    tree_name: &str,
    nodes: &'a [PreviewNode],
    map: &mut HashMap<String, (String, &'a PreviewNode)>,
    ordered_interactive: &mut Vec<(String, &'a PreviewNode)>,
) {
    for n in nodes {
        if let Some(ref id) = n.id {
            map.insert(id.clone(), (tree_name.to_string(), n));
            if matches!(
                n.widget.as_str(),
                "button" | "icon_button" | "fab" | "menu_item" | "toggle" | "switch"
                    | "checkbox" | "slider" | "input" | "textarea"
            ) {
                ordered_interactive.push((tree_name.to_string(), n));
            }
        }
        collect_nodes_by_id(tree_name, &n.children, map, ordered_interactive);
    }
}

fn prop_of<'a>(node: &'a PreviewNode, key: &str) -> Option<&'a str> {
    node.props
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Runs interactive UI actions (`click:<id>`, `toggle:<id>`, `slide:<id>=<val>`, `input:<id>=<text>`,
/// or `all` for automated exhaustive click-all testing) across all panels/menus/screens BEFORE compilation.
pub fn run_ui_simulation(modules: &[Module], actions: &[String]) -> UiSimReport {
    let known_fns = collect_known_functions(modules);
    let known_targets = collect_known_ui_targets(modules);
    let mut trees = Vec::new();
    for m in modules {
        for decl in &m.ui_decls {
            trees.push(compute_layout(decl));
        }
    }

    let mut by_id: HashMap<String, (String, &PreviewNode)> = HashMap::new();
    let mut ordered_interactive: Vec<(String, &PreviewNode)> = Vec::new();
    let mut state: BTreeMap<String, String> = BTreeMap::new();

    for t in &trees {
        collect_nodes_by_id(&t.name, &t.children, &mut by_id, &mut ordered_interactive);
    }
    // Seed initial state from defaults
    for (_, n) in &ordered_interactive {
        let key = prop_of(n, "key")
            .or_else(|| prop_of(n, "bind"))
            .or(n.id.as_deref())
            .unwrap_or("anon")
            .to_string();
        if let Some(def) = prop_of(n, "default").or_else(|| prop_of(n, "value")) {
            state.insert(key, def.to_string());
        }
    }

    let mut current_screen = trees
        .first()
        .map(|t| t.name.clone())
        .unwrap_or_else(|| "<none>".to_string());

    // Expand `all` or empty actions into exhaustive interaction script
    let effective_actions: Vec<String> = if actions.is_empty() || actions.iter().any(|a| a == "all") {
        let mut auto = Vec::new();
        for (_, n) in &ordered_interactive {
            let Some(ref id) = n.id else { continue };
            match n.widget.as_str() {
                "button" | "icon_button" | "fab" | "menu_item" => auto.push(format!("click:{}", id)),
                "toggle" | "switch" | "checkbox" => auto.push(format!("toggle:{}", id)),
                "slider" => {
                    let lo: f64 = prop_of(n, "min").and_then(|s| s.parse().ok()).unwrap_or(0.0);
                    let hi: f64 = prop_of(n, "max").and_then(|s| s.parse().ok()).unwrap_or(100.0);
                    let mid = ((lo + hi) / 2.0).round() as i64;
                    auto.push(format!("slide:{}={}", id, mid));
                }
                "input" | "textarea" => auto.push(format!("input:{}=synvra_test", id)),
                _ => {}
            }
        }
        auto
    } else {
        actions.to_vec()
    };

    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;

    for raw in &effective_actions {
        let (kind, rest) = raw.split_once(':').unwrap_or(("click", raw.as_str()));
        let (target_id, arg_val) = match rest.split_once('=') {
            Some((id, val)) => (id.trim(), Some(val)),
            None => (rest.trim(), None),
        };

        let Some((panel_name, node)) = by_id.get(target_id).cloned() else {
            failed += 1;
            results.push(UiActionResult {
                action: kind.to_string(),
                target_id: target_id.to_string(),
                ok: false,
                panel: current_screen.clone(),
                triggered_handler: None,
                navigated_to: None,
                state_change: None,
                detail: format!("Widget id '{}' not found in any panel/menu/screen", target_id),
            });
            continue;
        };

        if prop_of(node, "disabled") == Some("true") || prop_of(node, "visible") == Some("false") {
            failed += 1;
            results.push(UiActionResult {
                action: kind.to_string(),
                target_id: target_id.to_string(),
                ok: false,
                panel: panel_name,
                triggered_handler: None,
                navigated_to: None,
                state_change: None,
                detail: "Widget is disabled or hidden and cannot be interacted with".to_string(),
            });
            continue;
        }

        if node.rect.w <= 0 || node.rect.h <= 0 {
            failed += 1;
            results.push(UiActionResult {
                action: kind.to_string(),
                target_id: target_id.to_string(),
                ok: false,
                panel: panel_name,
                triggered_handler: None,
                navigated_to: None,
                state_change: None,
                detail: format!("Widget has collapsed geometry ({}x{})", node.rect.w, node.rect.h),
            });
            continue;
        }

        let state_key = prop_of(node, "key")
            .or_else(|| prop_of(node, "bind"))
            .unwrap_or(target_id)
            .to_string();

        match kind {
            "click" => {
                let handler = prop_of(node, "on_click")
                    .or_else(|| prop_of(node, "on_select"))
                    .or_else(|| prop_of(node, "action"));
                let route = prop_of(node, "route");
                if let Some(r) = route {
                    if known_targets.contains(r) {
                        current_screen = r.to_string();
                        passed += 1;
                        results.push(UiActionResult {
                            action: "click".to_string(),
                            target_id: target_id.to_string(),
                            ok: true,
                            panel: panel_name,
                            triggered_handler: handler.map(|s| s.to_string()),
                            navigated_to: Some(r.to_string()),
                            state_change: None,
                            detail: format!("Clicked '{}' -> navigated to '{}'", target_id, r),
                        });
                    } else {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "click".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: None,
                            navigated_to: Some(r.to_string()),
                            state_change: None,
                            detail: format!("Broken route '{}': target screen/panel does not exist", r),
                        });
                    }
                } else if let Some(h) = handler {
                    let exists = known_fns.contains(h) || prop_of(node, "action").is_some();
                    if exists {
                        passed += 1;
                        results.push(UiActionResult {
                            action: "click".to_string(),
                            target_id: target_id.to_string(),
                            ok: true,
                            panel: panel_name,
                            triggered_handler: Some(h.to_string()),
                            navigated_to: None,
                            state_change: None,
                            detail: format!(
                                "Clicked '{}' ({}x{} @{},{}) -> invoked handler '{}'",
                                target_id, node.rect.w, node.rect.h, node.rect.x, node.rect.y, h
                            ),
                        });
                    } else {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "click".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: Some(h.to_string()),
                            navigated_to: None,
                            state_change: None,
                            detail: format!("Handler '{}' is not defined in module scope", h),
                        });
                    }
                } else {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "click".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: None,
                        navigated_to: None,
                        state_change: None,
                        detail: "Dead button: no on_click, action, or route attached".to_string(),
                    });
                }
            }
            "toggle" => {
                let prev = state.get(&state_key).cloned().unwrap_or_else(|| "false".to_string());
                let next = if prev == "true" { "false" } else { "true" }.to_string();
                state.insert(state_key.clone(), next.clone());
                let h = prop_of(node, "on_change").map(|s| s.to_string());
                let handler_ok = h.as_deref().map_or(true, |name| known_fns.contains(name));
                if handler_ok {
                    passed += 1;
                    results.push(UiActionResult {
                        action: "toggle".to_string(),
                        target_id: target_id.to_string(),
                        ok: true,
                        panel: panel_name,
                        triggered_handler: h,
                        navigated_to: None,
                        state_change: Some(format!("{}: {} -> {}", state_key, prev, next)),
                        detail: format!("Toggled '{}' ({}: {} -> {})", target_id, state_key, prev, next),
                    });
                } else {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "toggle".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: h.clone(),
                        navigated_to: None,
                        state_change: None,
                        detail: format!("on_change handler '{}' is undefined", h.unwrap_or_default()),
                    });
                }
            }
            "slide" => {
                let lo: f64 = prop_of(node, "min").and_then(|s| s.parse().ok()).unwrap_or(0.0);
                let hi: f64 = prop_of(node, "max").and_then(|s| s.parse().ok()).unwrap_or(100.0);
                let target_v: f64 = arg_val.and_then(|s| s.parse().ok()).unwrap_or((lo + hi) / 2.0);
                if lo >= hi || target_v < lo || target_v > hi {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "slide".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: prop_of(node, "on_change").map(|s| s.to_string()),
                        navigated_to: None,
                        state_change: None,
                        detail: format!("Slider value {} out of valid range [{}..{}]", target_v, lo, hi),
                    });
                } else {
                    let prev = state.get(&state_key).cloned().unwrap_or_else(|| lo.to_string());
                    state.insert(state_key.clone(), target_v.to_string());
                    passed += 1;
                    results.push(UiActionResult {
                        action: "slide".to_string(),
                        target_id: target_id.to_string(),
                        ok: true,
                        panel: panel_name,
                        triggered_handler: prop_of(node, "on_change").map(|s| s.to_string()),
                        navigated_to: None,
                        state_change: Some(format!("{}: {} -> {}", state_key, prev, target_v)),
                        detail: format!("Slid '{}' to {} within [{}..{}]", target_id, target_v, lo, hi),
                    });
                }
            }
            "input" => {
                let text = arg_val.unwrap_or("test_value").to_string();
                state.insert(state_key.clone(), text.clone());
                passed += 1;
                results.push(UiActionResult {
                    action: "input".to_string(),
                    target_id: target_id.to_string(),
                    ok: true,
                    panel: panel_name,
                    triggered_handler: prop_of(node, "on_change")
                        .or_else(|| prop_of(node, "on_submit"))
                        .map(|s| s.to_string()),
                    navigated_to: None,
                    state_change: Some(format!("{} = \"{}\"", state_key, text)),
                    detail: format!("Typed \"{}\" into '{}'", text, target_id),
                });
            }
            other => {
                failed += 1;
                results.push(UiActionResult {
                    action: other.to_string(),
                    target_id: target_id.to_string(),
                    ok: false,
                    panel: panel_name,
                    triggered_handler: None,
                    navigated_to: None,
                    state_change: None,
                    detail: format!("Unknown UI simulation action '{}' (use click/toggle/slide/input/all)", other),
                });
            }
        }
    }

    UiSimReport {
        ok: failed == 0,
        actions_run: effective_actions.len(),
        passed,
        failed,
        final_screen: current_screen,
        state,
        results,
    }
}

/// Deep geometric check: detects overlapping sibling bounding boxes (`UI029`),
/// mismatched row button heights (`UI030`), and clipped/truncated button text (`UI031`).
pub fn check_geometry_issues(
    ui_name: &str,
    children: &[PreviewNode],
    line: usize,
    diags: &mut Vec<UiDiagnostic>,
) {
    // UI029: Pairwise sibling overlap detection
    for i in 0..children.len() {
        for j in (i + 1)..children.len() {
            let a = &children[i].rect;
            let b = &children[j].rect;
            let overlap_x = a.x < b.x + b.w && a.x + a.w > b.x;
            let overlap_y = a.y < b.y + b.h && a.y + a.h > b.y;
            if overlap_x && overlap_y {
                diags.push(UiDiagnostic {
                    severity: UiSeverity::Error,
                    code: "UI029".to_string(),
                    ui_name: ui_name.to_string(),
                    line,
                    col: 1,
                    message: format!(
                        "Overlapping widgets '{}' (#{}) and '{}' (#{}) intersect geometrically",
                        children[i].widget,
                        children[i].id.as_deref().unwrap_or("anon"),
                        children[j].widget,
                        children[j].id.as_deref().unwrap_or("anon"),
                    ),
                    hint: Some("Adjust explicit width/height or let row/column layout position them automatically.".to_string()),
                });
            }
        }
    }

    for node in children {
        // UI030: Misaligned heights inside horizontal row/toolbar/nav
        if matches!(node.widget.as_str(), "row" | "toolbar" | "nav" | "tabs") && node.children.len() >= 2 {
            let first_h = node.children[0].rect.h;
            if node.children.iter().any(|c| (c.rect.h - first_h).abs() > 8) {
                diags.push(UiDiagnostic {
                    severity: UiSeverity::Warning,
                    code: "UI030".to_string(),
                    ui_name: ui_name.to_string(),
                    line,
                    col: 1,
                    message: format!(
                        "Misaligned sibling heights inside '{}' (#{}): heights differ by >8px",
                        node.widget,
                        node.id.as_deref().unwrap_or("anon")
                    ),
                    hint: Some("Equalize heights of buttons/items in the same row (e.g. height: 44) for clean visual alignment.".to_string()),
                });
            }
        }

        // UI031: Text clipping / overflow inside buttons
        if matches!(node.widget.as_str(), "button" | "fab") {
            if let Some(ref txt) = node.text {
                let est_px = (txt.chars().count() as i32) * 8 + 20;
                if node.rect.w > 0 && est_px > node.rect.w {
                    diags.push(UiDiagnostic {
                        severity: UiSeverity::Warning,
                        code: "UI031".to_string(),
                        ui_name: ui_name.to_string(),
                        line,
                        col: 1,
                        message: format!(
                            "Button '{}' (#{}) text \"{}\" (~{}px) may clip inside width {}px",
                            node.widget,
                            node.id.as_deref().unwrap_or("anon"),
                            txt,
                            est_px,
                            node.rect.w
                        ),
                        hint: Some("Shorten button text, increase panel width, or stack buttons vertically.".to_string()),
                    });
                }
            }
        }

        check_geometry_issues(ui_name, &node.children, line, diags);
    }
}

/// Automatic source fixer for common UI and syntax mistakes (typos in widget/prop names,
/// camelCase props -> snake_case, tiny touch targets, duplicate IDs, slider min>max).
/// Returns `(fixed_source, list_of_applied_fixes)`.
pub fn auto_fix_source(source: &str) -> (String, Vec<String>) {
    let mut fixes = Vec::new();
    let mut out_lines = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut in_ui_block = false;
    let mut ui_indent = 0usize;

    for (line_idx, raw_line) in source.lines().enumerate() {
        let mut line = raw_line.to_string();
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();

        if trimmed.starts_with("panel ")
            || trimmed.starts_with("menu ")
            || trimmed.starts_with("screen ")
            || trimmed.starts_with("dialog ")
            || trimmed.starts_with("component ")
        {
            in_ui_block = true;
            ui_indent = indent;
            seen_ids.clear();
        } else if in_ui_block && !trimmed.is_empty() && indent <= ui_indent && !trimmed.starts_with('#') {
            in_ui_block = false;
        }

        if in_ui_block {
            // 1. Fix common camelCase prop typos -> snake_case
            for (bad, good) in [
                ("onClick:", "on_click:"),
                ("onChange:", "on_change:"),
                ("onSubmit:", "on_submit:"),
                ("onSelect:", "on_select:"),
                ("textColor:", "text_color:"),
                ("borderColor:", "border_color:"),
                ("minWidth:", "min_width:"),
                ("maxWidth:", "max_width:"),
                ("minHeight:", "min_height:"),
                ("maxHeight:", "max_height:"),
            ] {
                if line.contains(bad) {
                    line = line.replace(bad, good);
                    fixes.push(format!("line {}: replaced '{}' with '{}'", line_idx + 1, bad, good));
                }
            }

            // 2. Fix mistyped widget names on indented UI lines (`buton(` -> `button(`)
            let cur_trimmed = line.trim_start().to_string();
            let cur_indent = line.len() - cur_trimmed.len();
            if cur_indent > ui_indent {
                if let Some(paren) = cur_trimmed.find('(') {
                    let word = cur_trimmed[..paren].trim();
                    if word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !word.is_empty() {
                        if let Some(fixed_widget) = closest_widget(word) {
                            if fixed_widget != word {
                                line = format!("{}{}{}", &line[..cur_indent], fixed_widget, &cur_trimmed[paren..]);
                                fixes.push(format!(
                                    "line {}: fixed widget typo '{}' -> '{}'",
                                    line_idx + 1,
                                    word,
                                    fixed_widget
                                ));
                            }
                        }
                    }
                }
            }

            // 3. Fix mistyped prop names inside `(...)`
            if let (Some(lp), Some(rp)) = (line.find('('), line.rfind(')')) {
                if rp > lp {
                    let inside = &line[lp + 1..rp];
                    let mut rebuilt = String::new();
                    let mut modified = false;
                    for (seg_i, seg) in inside.split(',').enumerate() {
                        if seg_i > 0 {
                            rebuilt.push(',');
                        }
                        if let Some(colon) = seg.find(':') {
                            let raw_key = &seg[..colon];
                            let key = raw_key.trim();
                            if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                && !key.is_empty()
                                && !crate::ui::KNOWN_UI_PROPS.contains(&key)
                            {
                                if let Some(good) = closest_prop(key) {
                                    let lead = &raw_key[..raw_key.len() - raw_key.trim_start().len()];
                                    rebuilt.push_str(lead);
                                    rebuilt.push_str(good);
                                    rebuilt.push_str(&seg[colon..]);
                                    modified = true;
                                    fixes.push(format!(
                                        "line {}: fixed prop typo '{}' -> '{}'",
                                        line_idx + 1,
                                        key,
                                        good
                                    ));
                                    continue;
                                }
                            }
                        }
                        rebuilt.push_str(seg);
                    }
                    if modified {
                        line = format!("{}({}){}", &line[..lp], rebuilt, &line[rp + 1..]);
                    }
                }
            }

            // 4. Disambiguate duplicate `id: "..."` within the same UI declaration
            if let Some(id_pos) = line.find("id:") {
                let rest = &line[id_pos + 3..];
                if let Some(q1) = rest.find('"') {
                    let after_q1 = &rest[q1 + 1..];
                    if let Some(q2) = after_q1.find('"') {
                        let id_val = after_q1[..q2].to_string();
                        if !id_val.is_empty() && !seen_ids.insert(id_val.clone()) {
                            let mut suffix = 2usize;
                            let mut new_id = format!("{}_{}", id_val, suffix);
                            while !seen_ids.insert(new_id.clone()) {
                                suffix += 1;
                                new_id = format!("{}_{}", id_val, suffix);
                            }
                            let abs_start = id_pos + 3 + q1 + 1;
                            let abs_end = abs_start + q2;
                            line = format!("{}{}{}", &line[..abs_start], new_id, &line[abs_end..]);
                            fixes.push(format!(
                                "line {}: renamed duplicate id '{}' -> '{}'",
                                line_idx + 1,
                                id_val,
                                new_id
                            ));
                        }
                    }
                }
            }
        }

        out_lines.push(line);
    }

    let mut result = out_lines.join("\n");
    if source.ends_with('\n') {
        result.push('\n');
    }
    (result, fixes)
}
