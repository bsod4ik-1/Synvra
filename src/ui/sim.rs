//! Interactive Pre-Compilation UI Simulator (with real Synvra AST handler execution!),
//! Multi-Device Layout Testing, Geometric Bug Detector, and Token-Safe Auto-Fixer (v1.2.0).

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ast::{BinaryOp, Expr, FunctionDef, Literal, LogicalOp, Module, Stmt, UnaryOp};
use crate::ui::{
    closest_prop, closest_widget, collect_known_ui_targets, compute_layout_for_viewport,
    escape_json, PreviewNode, UiDiagnostic, UiSeverity, KNOWN_UI_PROPS, KNOWN_WIDGETS,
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
    pub device: String,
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
        out.push_str(&format!("  \"device\": \"{}\",\n", escape_json(&self.device)));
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
                "[{}] ({}) {} #{} ({}) — {}\n",
                status, self.device, r.action, r.target_id, r.panel, r.detail
            ));
        }
        out.push_str(&format!(
            "UI simulation [{}] {}: {}/{} actions passed (final screen: {})\n",
            self.device,
            if self.ok { "OK" } else { "FAILED" },
            self.passed,
            self.actions_run,
            self.final_screen
        ));
        out
    }
}

// ============================================================================
// Lightweight Synvra AST Handler Executor (executes `assert`, `pre`, `if`, `throw`, math!)
// ============================================================================

#[derive(Clone, Debug)]
#[allow(dead_code)]
enum EvalVal {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Null,
}

impl EvalVal {
    fn as_bool(&self) -> bool {
        match self {
            EvalVal::Bool(b) => *b,
            EvalVal::Int(n) => *n != 0,
            EvalVal::Null => false,
            _ => true,
        }
    }
    fn as_f64(&self) -> Option<f64> {
        match self {
            EvalVal::Int(n) => Some(*n as f64),
            EvalVal::Float(f) => Some(*f),
            _ => None,
        }
    }
}

struct HandlerEnv<'a> {
    fns: HashMap<String, &'a FunctionDef>,
    vars: HashMap<String, EvalVal>,
    steps: usize,
}

impl<'a> HandlerEnv<'a> {
    fn new(modules: &'a [Module]) -> Self {
        let mut fns = HashMap::new();
        let mut vars = HashMap::new();
        for m in modules {
            for f in &m.functions {
                fns.insert(f.name.clone(), f);
                fns.insert(format!("{}.{}", m.name, f.name), f);
            }
            for t in &m.types {
                for meth in &t.methods {
                    fns.insert(format!("{}.{}", t.name, meth.name), meth);
                }
            }
            for g in &m.globals {
                if let Expr::Literal(lit) = &g.value {
                    vars.insert(g.name.clone(), eval_lit(lit));
                }
            }
        }
        Self { fns, vars, steps: 0 }
    }

    fn run_handler(&mut self, name: &str) -> Result<(), String> {
        let Some(&func) = self.fns.get(name) else {
            return Err(format!("Handler '{}' is not defined", name));
        };
        for pre in &func.preconditions {
            let v = self.eval_expr(&pre.cond)?;
            if !v.as_bool() {
                return Err(format!(
                    "Precondition failed in '{}': {}",
                    name,
                    pre.message.as_deref().unwrap_or("false")
                ));
            }
        }
        self.exec_stmts(&func.body)?;
        Ok(())
    }

    fn exec_stmts(&mut self, stmts: &[Stmt]) -> Result<Option<EvalVal>, String> {
        for s in stmts {
            self.steps += 1;
            if self.steps > 5000 {
                return Err("Handler exceeded simulation step budget (possible infinite loop)".to_string());
            }
            match s {
                Stmt::Assign { target, value, .. } => {
                    let v = self.eval_expr(value)?;
                    self.vars.insert(target.clone(), v);
                }
                Stmt::Expr(e) => {
                    let _ = self.eval_expr(e)?;
                }
                Stmt::ContractAssert { cond, message } => {
                    let v = self.eval_expr(cond)?;
                    if !v.as_bool() {
                        return Err(format!(
                            "Assertion failed: {}",
                            message.as_deref().unwrap_or("assert condition was false")
                        ));
                    }
                }
                Stmt::Throw(e) => {
                    let v = self.eval_expr(e)?;
                    return Err(format!("Handler threw exception: {:?}", v));
                }
                Stmt::Return(opt) => {
                    let v = match opt {
                        Some(e) => self.eval_expr(e)?,
                        None => EvalVal::Null,
                    };
                    return Ok(Some(v));
                }
                Stmt::If { cond, then_branch, else_branch } => {
                    if self.eval_expr(cond)?.as_bool() {
                        if let Some(r) = self.exec_stmts(then_branch)? {
                            return Ok(Some(r));
                        }
                    } else if let Some(eb) = else_branch {
                        if let Some(r) = self.exec_stmts(eb)? {
                            return Ok(Some(r));
                        }
                    }
                }
                Stmt::Guard { cond, else_branch } => {
                    if !self.eval_expr(cond)?.as_bool() {
                        if let Some(r) = self.exec_stmts(else_branch)? {
                            return Ok(Some(r));
                        }
                    }
                }
                Stmt::TryCatch { try_body, catch_body, .. } => {
                    if self.exec_stmts(try_body).is_err() {
                        if let Some(r) = self.exec_stmts(catch_body)? {
                            return Ok(Some(r));
                        }
                    }
                }
                Stmt::Block(b) | Stmt::Arena { body: b, .. } | Stmt::Lock { body: b, .. } => {
                    if let Some(r) = self.exec_stmts(b)? {
                        return Ok(Some(r));
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<EvalVal, String> {
        match expr {
            Expr::Literal(l) => Ok(eval_lit(l)),
            Expr::Ident(n) => Ok(self.vars.get(n).cloned().unwrap_or(EvalVal::Int(0))),
            Expr::Unary { op, expr } => {
                let v = self.eval_expr(expr)?;
                match op {
                    UnaryOp::Not => Ok(EvalVal::Bool(!v.as_bool())),
                    UnaryOp::Neg => match v {
                        EvalVal::Int(n) => Ok(EvalVal::Int(n.wrapping_neg())),
                        EvalVal::Float(f) => Ok(EvalVal::Float(-f)),
                        _ => Ok(EvalVal::Int(0)),
                    },
                }
            }
            Expr::Logical { op, left, right } => {
                let l = self.eval_expr(left)?.as_bool();
                match op {
                    LogicalOp::And => Ok(EvalVal::Bool(l && self.eval_expr(right)?.as_bool())),
                    LogicalOp::Or => Ok(EvalVal::Bool(l || self.eval_expr(right)?.as_bool())),
                }
            }
            Expr::Ternary { cond, then_expr, else_expr } => {
                if self.eval_expr(cond)?.as_bool() {
                    self.eval_expr(then_expr)
                } else {
                    self.eval_expr(else_expr)
                }
            }
            Expr::Binary { op, left, right } => {
                let l = self.eval_expr(left)?;
                let r = self.eval_expr(right)?;
                match (l, r) {
                    (EvalVal::Int(a), EvalVal::Int(b)) => match op {
                        BinaryOp::Add => Ok(EvalVal::Int(a.wrapping_add(b))),
                        BinaryOp::Sub => Ok(EvalVal::Int(a.wrapping_sub(b))),
                        BinaryOp::Mul => Ok(EvalVal::Int(a.wrapping_mul(b))),
                        BinaryOp::Div => {
                            if b == 0 {
                                Err("Division by zero in UI handler".to_string())
                            } else {
                                Ok(EvalVal::Int(a.wrapping_div(b)))
                            }
                        }
                        BinaryOp::Eq => Ok(EvalVal::Bool(a == b)),
                        BinaryOp::Ne => Ok(EvalVal::Bool(a != b)),
                        BinaryOp::Lt => Ok(EvalVal::Bool(a < b)),
                        BinaryOp::Le => Ok(EvalVal::Bool(a <= b)),
                        BinaryOp::Gt => Ok(EvalVal::Bool(a > b)),
                        BinaryOp::Ge => Ok(EvalVal::Bool(a >= b)),
                        _ => Ok(EvalVal::Int(0)),
                    },
                    (a, b) => {
                        if let (Some(fa), Some(fb)) = (a.as_f64(), b.as_f64()) {
                            match op {
                                BinaryOp::Add => Ok(EvalVal::Float(fa + fb)),
                                BinaryOp::Sub => Ok(EvalVal::Float(fa - fb)),
                                BinaryOp::Mul => Ok(EvalVal::Float(fa * fb)),
                                BinaryOp::Eq => Ok(EvalVal::Bool(fa == fb)),
                                BinaryOp::Ne => Ok(EvalVal::Bool(fa != fb)),
                                BinaryOp::Lt => Ok(EvalVal::Bool(fa < fb)),
                                BinaryOp::Le => Ok(EvalVal::Bool(fa <= fb)),
                                BinaryOp::Gt => Ok(EvalVal::Bool(fa > fb)),
                                BinaryOp::Ge => Ok(EvalVal::Bool(fa >= fb)),
                                _ => Ok(EvalVal::Float(0.0)),
                            }
                        } else {
                            Ok(EvalVal::Bool(false))
                        }
                    }
                }
            }
            Expr::Call { callee, args } => {
                for a in args {
                    let _ = self.eval_expr(a)?;
                }
                if let Expr::Ident(n) = callee.as_ref() {
                    if let Some(&func) = self.fns.get(n) {
                        if let Some(r) = self.exec_stmts(&func.body)? {
                            return Ok(r);
                        }
                    }
                }
                Ok(EvalVal::Null)
            }
            _ => Ok(EvalVal::Null),
        }
    }
}

fn eval_lit(lit: &Literal) -> EvalVal {
    match lit {
        Literal::Int(v) => EvalVal::Int(*v),
        Literal::Float(v) => EvalVal::Float(*v),
        Literal::Bool(b) => EvalVal::Bool(*b),
        Literal::String(s) => EvalVal::Str(s.clone()),
        Literal::Null => EvalVal::Null,
    }
}

fn prop_of<'a>(node: &'a PreviewNode, key: &str) -> Option<&'a str> {
    node.props
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn collect_widgets<'a>(
    panel_name: &str,
    nodes: &'a [PreviewNode],
    by_scoped: &mut HashMap<(String, String), &'a PreviewNode>,
    by_bare: &mut HashMap<String, Vec<(String, &'a PreviewNode)>>,
    ordered_interactive: &mut Vec<(String, String, &'a PreviewNode)>,
    anon_idx: &mut usize,
) {
    for n in nodes {
        let is_interactive = matches!(
            n.widget.as_str(),
            "button" | "icon_button" | "fab" | "menu_item" | "toggle" | "switch"
                | "checkbox" | "slider" | "input" | "textarea"
        );
        if let Some(ref id) = n.id {
            by_scoped.insert((panel_name.to_string(), id.clone()), n);
            by_bare
                .entry(id.clone())
                .or_default()
                .push((panel_name.to_string(), n));
            if is_interactive {
                ordered_interactive.push((panel_name.to_string(), id.clone(), n));
            }
        } else if is_interactive {
            *anon_idx += 1;
            let synth = format!("<anon_{}_{}>", n.widget, *anon_idx);
            by_scoped.insert((panel_name.to_string(), synth.clone()), n);
            ordered_interactive.push((panel_name.to_string(), synth, n));
        }
        collect_widgets(panel_name, &n.children, by_scoped, by_bare, ordered_interactive, anon_idx);
    }
}

/// Runs interactive UI actions with REAL handler execution, strict widget-action validation,
/// visibility/enabled inheritance, step validation, and atomic state updates.
pub fn run_ui_simulation(
    modules: &[Module],
    actions: &[String],
    device_label: &str,
    viewport: Option<(i32, i32)>,
) -> UiSimReport {
    let known_targets = collect_known_ui_targets(modules);
    let mut trees = Vec::new();
    for m in modules {
        for decl in &m.ui_decls {
            let (ow, oh) = match viewport {
                Some((w, h)) => (Some(w), Some(h)),
                None => (None, None),
            };
            trees.push(compute_layout_for_viewport(decl, ow, oh));
        }
    }

    let mut by_scoped: HashMap<(String, String), &PreviewNode> = HashMap::new();
    let mut by_bare: HashMap<String, Vec<(String, &PreviewNode)>> = HashMap::new();
    let mut ordered_interactive: Vec<(String, String, &PreviewNode)> = Vec::new();
    let mut anon_idx = 0usize;
    let mut state: BTreeMap<String, String> = BTreeMap::new();

    for t in &trees {
        collect_widgets(
            &t.name,
            &t.children,
            &mut by_scoped,
            &mut by_bare,
            &mut ordered_interactive,
            &mut anon_idx,
        );
    }
    for (_, id, n) in &ordered_interactive {
        let key = prop_of(n, "key")
            .or_else(|| prop_of(n, "bind"))
            .unwrap_or(id.as_str())
            .to_string();
        if let Some(def) = prop_of(n, "default").or_else(|| prop_of(n, "value")) {
            state.insert(key, def.to_string());
        }
    }

    let mut current_screen = trees
        .first()
        .map(|t| t.name.clone())
        .unwrap_or_else(|| "<none>".to_string());
    let mut exec_env = HandlerEnv::new(modules);

    let effective_actions: Vec<(Option<String>, String)> =
        if actions.is_empty() || actions.iter().any(|a| a == "all") {
            let mut auto = Vec::new();
            for (panel, id, n) in &ordered_interactive {
                if !n.visible || !n.enabled {
                    continue;
                }
                match n.widget.as_str() {
                    "button" | "icon_button" | "fab" | "menu_item" => {
                        auto.push((Some(panel.clone()), format!("click:{}", id)))
                    }
                    "toggle" | "switch" | "checkbox" => {
                        auto.push((Some(panel.clone()), format!("toggle:{}", id)))
                    }
                    "slider" => {
                        let lo: f64 = prop_of(n, "min").and_then(|s| s.parse().ok()).unwrap_or(0.0);
                        let hi: f64 = prop_of(n, "max").and_then(|s| s.parse().ok()).unwrap_or(100.0);
                        let step: f64 = prop_of(n, "step")
                            .and_then(|s| s.parse::<f64>().ok())
                            .unwrap_or(1.0)
                            .max(1e-6);
                        let steps_n = ((hi - lo) / (2.0 * step)).floor().max(0.0);
                        let aligned = (lo + steps_n * step).clamp(lo, hi);
                        auto.push((Some(panel.clone()), format!("slide:{}={}", id, aligned)));
                    }
                    "input" | "textarea" => {
                        if prop_of(n, "readonly") != Some("true") {
                            auto.push((Some(panel.clone()), format!("input:{}=synvra_test", id)));
                        }
                    }
                    _ => {}
                }
            }
            auto
        } else {
            actions.iter().map(|a| (None, a.clone())).collect()
        };

    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;

    for (scoped_panel, raw) in &effective_actions {
        let (kind, rest) = raw.split_once(':').unwrap_or(("click", raw.as_str()));
        let (target_spec, arg_val) = match rest.split_once('=') {
            Some((id, val)) => (id.trim(), Some(val)),
            None => (rest.trim(), None),
        };
        // Support `PanelName#widget_id` or bare `widget_id`
        let (explicit_panel, target_id) = match target_spec.split_once('#') {
            Some((p, id)) => (Some(p.to_string()), id),
            None => (scoped_panel.clone(), target_spec),
        };

        let resolved = if let Some(ref p) = explicit_panel {
            by_scoped.get(&(p.clone(), target_id.to_string())).map(|&n| (p.clone(), n))
        } else if let Some(cands) = by_bare.get(target_id) {
            cands
                .iter()
                .find(|(p, _)| p == &current_screen)
                .or_else(|| cands.first())
                .cloned()
        } else {
            None
        };

        let Some((panel_name, node)) = resolved else {
            failed += 1;
            results.push(UiActionResult {
                action: kind.to_string(),
                target_id: target_id.to_string(),
                ok: false,
                panel: current_screen.clone(),
                triggered_handler: None,
                navigated_to: None,
                state_change: None,
                detail: format!("Widget '{}' not found in any panel/menu/screen", target_id),
            });
            continue;
        };

        // Strict visibility & enabled check (including inherited hidden/disabled parents!)
        if !node.visible || !node.enabled {
            failed += 1;
            results.push(UiActionResult {
                action: kind.to_string(),
                target_id: target_id.to_string(),
                ok: false,
                panel: panel_name,
                triggered_handler: None,
                navigated_to: None,
                state_change: None,
                detail: format!(
                    "Widget '{}' cannot receive events (visible={}, enabled={})",
                    target_id, node.visible, node.enabled
                ),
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
                if !matches!(node.widget.as_str(), "button" | "icon_button" | "fab" | "menu_item" | "item" | "tab") {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "click".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: None,
                        navigated_to: None,
                        state_change: None,
                        detail: format!("Widget '{}' is a '{}', not a clickable button/item", target_id, node.widget),
                    });
                    continue;
                }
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
                    let exec_res = if prop_of(node, "action").is_some() && !exec_env.fns.contains_key(h) {
                        Ok(())
                    } else {
                        exec_env.run_handler(h)
                    };
                    match exec_res {
                        Ok(()) => {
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
                                    "Clicked '{}' ({}x{} @{},{}) -> executed handler '{}' cleanly",
                                    target_id, node.rect.w, node.rect.h, node.rect.x, node.rect.y, h
                                ),
                            });
                        }
                        Err(err) => {
                            failed += 1;
                            results.push(UiActionResult {
                                action: "click".to_string(),
                                target_id: target_id.to_string(),
                                ok: false,
                                panel: panel_name,
                                triggered_handler: Some(h.to_string()),
                                navigated_to: None,
                                state_change: None,
                                detail: format!("Handler '{}' failed on click: {}", h, err),
                            });
                        }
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
                if !matches!(node.widget.as_str(), "toggle" | "switch" | "checkbox" | "radio") {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "toggle".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: None,
                        navigated_to: None,
                        state_change: None,
                        detail: format!("Widget '{}' is a '{}', not a toggle/switch/checkbox", target_id, node.widget),
                    });
                    continue;
                }
                let h = prop_of(node, "on_change").map(|s| s.to_string());
                // Execute handler FIRST before mutating state (atomic rollback on failure!)
                if let Some(ref hname) = h {
                    if let Err(err) = exec_env.run_handler(hname) {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "toggle".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: Some(hname.clone()),
                            navigated_to: None,
                            state_change: None,
                            detail: format!("on_change handler '{}' failed (state unchanged): {}", hname, err),
                        });
                        continue;
                    }
                }
                let prev = state.get(&state_key).cloned().unwrap_or_else(|| "false".to_string());
                let next = if prev == "true" { "false" } else { "true" }.to_string();
                state.insert(state_key.clone(), next.clone());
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
            }
            "slide" => {
                if node.widget != "slider" {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "slide".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: None,
                        navigated_to: None,
                        state_change: None,
                        detail: format!("Widget '{}' is a '{}', not a slider", target_id, node.widget),
                    });
                    continue;
                }
                let Some(raw_v) = arg_val else {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "slide".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: None,
                        navigated_to: None,
                        state_change: None,
                        detail: "Missing numeric value (use `slide:<id>=<number>`)".to_string(),
                    });
                    continue;
                };
                let parsed_v = raw_v.trim().parse::<f64>();
                let target_v = match parsed_v {
                    Ok(v) if v.is_finite() => v,
                    _ => {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "slide".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: None,
                            navigated_to: None,
                            state_change: None,
                            detail: format!("Invalid non-numeric/NaN slider value '{}'", raw_v),
                        });
                        continue;
                    }
                };
                let lo: f64 = prop_of(node, "min").and_then(|s| s.parse().ok()).unwrap_or(0.0);
                let hi: f64 = prop_of(node, "max").and_then(|s| s.parse().ok()).unwrap_or(100.0);
                let step: Option<f64> = prop_of(node, "step").and_then(|s| s.parse().ok());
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
                    continue;
                }
                if let Some(st) = step {
                    if st <= 0.0 {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "slide".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: None,
                            navigated_to: None,
                            state_change: None,
                            detail: format!("Invalid slider step {}", st),
                        });
                        continue;
                    }
                    let rem = ((target_v - lo) / st).fract().abs();
                    if rem > 1e-6 && (1.0 - rem) > 1e-6 {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "slide".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: None,
                            navigated_to: None,
                            state_change: None,
                            detail: format!("Slider value {} does not match step {} from min {}", target_v, st, lo),
                        });
                        continue;
                    }
                }
                let h = prop_of(node, "on_change").map(|s| s.to_string());
                if let Some(ref hname) = h {
                    if let Err(err) = exec_env.run_handler(hname) {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "slide".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: Some(hname.clone()),
                            navigated_to: None,
                            state_change: None,
                            detail: format!("on_change handler '{}' failed (state unchanged): {}", hname, err),
                        });
                        continue;
                    }
                }
                let prev = state.get(&state_key).cloned().unwrap_or_else(|| lo.to_string());
                state.insert(state_key.clone(), target_v.to_string());
                passed += 1;
                results.push(UiActionResult {
                    action: "slide".to_string(),
                    target_id: target_id.to_string(),
                    ok: true,
                    panel: panel_name,
                    triggered_handler: h,
                    navigated_to: None,
                    state_change: Some(format!("{}: {} -> {}", state_key, prev, target_v)),
                    detail: format!("Slid '{}' to {} within [{}..{}]", target_id, target_v, lo, hi),
                });
            }
            "input" => {
                if !matches!(node.widget.as_str(), "input" | "textarea") {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "input".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: None,
                        navigated_to: None,
                        state_change: None,
                        detail: format!("Widget '{}' is a '{}', not a text input/textarea", target_id, node.widget),
                    });
                    continue;
                }
                if prop_of(node, "readonly") == Some("true") {
                    failed += 1;
                    results.push(UiActionResult {
                        action: "input".to_string(),
                        target_id: target_id.to_string(),
                        ok: false,
                        panel: panel_name,
                        triggered_handler: None,
                        navigated_to: None,
                        state_change: None,
                        detail: format!("Input widget '{}' is readonly and rejects text input", target_id),
                    });
                    continue;
                }
                let h = prop_of(node, "on_change")
                    .or_else(|| prop_of(node, "on_submit"))
                    .map(|s| s.to_string());
                if let Some(ref hname) = h {
                    if let Err(err) = exec_env.run_handler(hname) {
                        failed += 1;
                        results.push(UiActionResult {
                            action: "input".to_string(),
                            target_id: target_id.to_string(),
                            ok: false,
                            panel: panel_name,
                            triggered_handler: Some(hname.clone()),
                            navigated_to: None,
                            state_change: None,
                            detail: format!("Input handler '{}' failed (state unchanged): {}", hname, err),
                        });
                        continue;
                    }
                }
                let text = arg_val.unwrap_or("test_value").to_string();
                state.insert(state_key.clone(), text.clone());
                passed += 1;
                results.push(UiActionResult {
                    action: "input".to_string(),
                    target_id: target_id.to_string(),
                    ok: true,
                    panel: panel_name,
                    triggered_handler: h,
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
        device: device_label.to_string(),
        actions_run: effective_actions.len(),
        passed,
        failed,
        final_screen: current_screen,
        state,
        results,
    }
}

/// Deep geometric check: detects overlapping sibling bounding boxes (`UI029`),
/// mismatched row button heights (`UI030`), and clipped button labels matching the exact 12px scale-2 font (`UI031`/`UI034`).
pub fn check_geometry_issues(
    ui_name: &str,
    children: &[PreviewNode],
    line: usize,
    diags: &mut Vec<UiDiagnostic>,
) {
    let visible: Vec<&PreviewNode> = children.iter().filter(|c| c.visible).collect();
    for i in 0..visible.len() {
        for j in (i + 1)..visible.len() {
            let a = &visible[i].rect;
            let b = &visible[j].rect;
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
                        visible[i].widget,
                        visible[i].id.as_deref().unwrap_or("anon"),
                        visible[j].widget,
                        visible[j].id.as_deref().unwrap_or("anon"),
                    ),
                    hint: Some("Adjust explicit width/height or let row/column/grid layout position them automatically.".to_string()),
                    widget_id: visible[i].id.clone(),
                });
            }
        }
    }

    for node in &visible {
        if matches!(node.widget.as_str(), "row" | "toolbar" | "nav" | "tabs") {
            let vis_ch: Vec<&PreviewNode> = node.children.iter().filter(|c| c.visible).collect();
            if vis_ch.len() >= 2 {
                let first_h = vis_ch[0].rect.h;
                if vis_ch.iter().any(|c| (c.rect.h - first_h).abs() > 8) {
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
                        hint: Some("Equalize heights of buttons/items in the same row (e.g. height: 44).".to_string()),
                        widget_id: node.id.clone(),
                    });
                }
            }
        }

        // Exact 12px/char text clipping check matching the scale-2 PNG renderer!
        if matches!(node.widget.as_str(), "button" | "fab") {
            if let Some(ref txt) = node.text {
                let char_count = txt.chars().count() as i32;
                let has_unicode = txt.chars().any(|c| !c.is_ascii());
                let est_px = char_count * 12 + 20;
                if node.rect.w > 0 && est_px > node.rect.w {
                    diags.push(UiDiagnostic {
                        severity: UiSeverity::Warning,
                        code: if has_unicode { "UI034" } else { "UI031" }.to_string(),
                        ui_name: ui_name.to_string(),
                        line,
                        col: 1,
                        message: format!(
                            "Button '{}' (#{}) label \"{}\" (~{}px) clips inside width {}px",
                            node.widget,
                            node.id.as_deref().unwrap_or("anon"),
                            txt,
                            est_px,
                            node.rect.w
                        ),
                        hint: Some("Shorten button text, increase width, or stack buttons vertically.".to_string()),
                        widget_id: node.id.clone(),
                    });
                }
            }
        }

        check_geometry_issues(ui_name, &node.children, line, diags);
    }
}

// ============================================================================
// 100% Token-Safe Auto-Fixer (NEVER corrupts string literals or comments!)
// ============================================================================

#[derive(Clone, Debug)]
pub struct FixEdit {
    pub line: usize,
    pub col: usize,
    pub old_text: String,
    pub new_text: String,
    pub reason: String,
}

fn camel_to_snake_prop(key: &str) -> Option<&'static str> {
    match key {
        "onClick" => Some("on_click"),
        "onChange" => Some("on_change"),
        "onSubmit" => Some("on_submit"),
        "onSelect" => Some("on_select"),
        "textColor" => Some("text_color"),
        "borderColor" => Some("border_color"),
        "minWidth" => Some("min_width"),
        "maxWidth" => Some("max_width"),
        "minHeight" => Some("min_height"),
        "maxHeight" => Some("max_height"),
        _ => None,
    }
}

/// Splits a UI argument list by top-level commas while respecting `"..."` strings, escapes, and nested `(...)`/`[...]`.
fn split_top_level_props(s: &str) -> Vec<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0i32;

    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b',' if depth == 0 => {
                ranges.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
    }
    if start <= bytes.len() {
        ranges.push((start, bytes.len()));
    }
    ranges
}

/// Finds the matching `)` for an opening `(` at `open_idx`, ignoring strings and nested parens.
fn find_matching_paren(line: &str, open_idx: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Token-safe source fixer: ONLY modifies actual UI widget names, UI property keys (outside quotes/comments!),
/// and duplicate `id: "..."` string values. Never touches comments or string content like `text: "onClick: literal"`.
pub fn auto_fix_source(source: &str) -> (String, Vec<FixEdit>) {
    let mut edits = Vec::new();
    let mut out_lines = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut in_ui_block = false;
    let mut ui_indent = 0usize;

    for (line_idx, raw_line) in source.lines().enumerate() {
        let line_no = line_idx + 1;
        let mut line = raw_line.to_string();
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();

        // Never modify comments
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            out_lines.push(line);
            continue;
        }

        if trimmed.starts_with("panel ")
            || trimmed.starts_with("menu ")
            || trimmed.starts_with("screen ")
            || trimmed.starts_with("dialog ")
            || trimmed.starts_with("component ")
        {
            in_ui_block = true;
            ui_indent = indent;
            seen_ids.clear();
        } else if in_ui_block && !trimmed.is_empty() && indent <= ui_indent {
            in_ui_block = false;
        }

        if in_ui_block {
            // 1. Fix mistyped built-in widget name at line start (outside comments/strings)
            let cur_trimmed = line.trim_start().to_string();
            let cur_indent = line.len() - cur_trimmed.len();
            if cur_indent > ui_indent {
                if let Some(rel_lp) = cur_trimmed.find('(') {
                    let word = cur_trimmed[..rel_lp].trim();
                    if word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !word.is_empty()
                        && !KNOWN_WIDGETS.contains(&word)
                        && !word.chars().next().map_or(false, |c| c.is_ascii_uppercase())
                    {
                        if let Some(fixed_widget) = closest_widget(word) {
                            line = format!("{}{}{}", &line[..cur_indent], fixed_widget, &cur_trimmed[rel_lp..]);
                            edits.push(FixEdit {
                                line: line_no,
                                col: cur_indent + 1,
                                old_text: word.to_string(),
                                new_text: fixed_widget.to_string(),
                                reason: format!("fixed widget typo '{}' -> '{}'", word, fixed_widget),
                            });
                        }
                    }
                }
            }

            // 2. Token-safe property-list rewrite inside `(...)` ONLY (ignores comments & string values!)
            if let Some(lp) = line.find('(') {
                if let Some(rp) = find_matching_paren(&line, lp) {
                    let inside = line[lp + 1..rp].to_string();
                    let segs = split_top_level_props(&inside);
                    let mut rebuilt = String::with_capacity(inside.len() + 16);
                    let mut modified = false;

                    for (seg_idx, (s_start, s_end)) in segs.iter().enumerate() {
                        if seg_idx > 0 {
                            rebuilt.push(',');
                        }
                        let seg = &inside[*s_start..*s_end];
                        // Find first `:` OUTSIDE strings in this prop segment
                        let mut colon_pos = None;
                        let mut in_s = false;
                        for (ci, b) in seg.bytes().enumerate() {
                            if b == b'"' {
                                in_s = !in_s;
                            } else if b == b':' && !in_s {
                                colon_pos = Some(ci);
                                break;
                            }
                        }

                        if let Some(cpos) = colon_pos {
                            let raw_key = &seg[..cpos];
                            let key = raw_key.trim();
                            let val_part = &seg[cpos + 1..];
                            let lead_ws = &raw_key[..raw_key.len() - raw_key.trim_start().len()];
                            let trail_ws = &raw_key[raw_key.trim_end().len()..];

                            // Fix key typo or camelCase -> snake_case ONLY on the property key!
                            let mut final_key = key.to_string();
                            if let Some(snake) = camel_to_snake_prop(key) {
                                edits.push(FixEdit {
                                    line: line_no,
                                    col: lp + 2 + *s_start + lead_ws.len(),
                                    old_text: key.to_string(),
                                    new_text: snake.to_string(),
                                    reason: format!("renamed prop '{}' -> '{}'", key, snake),
                                });
                                final_key = snake.to_string();
                                modified = true;
                            } else if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                && !key.is_empty()
                                && !KNOWN_UI_PROPS.contains(&key)
                            {
                                if let Some(good) = closest_prop(key) {
                                    edits.push(FixEdit {
                                        line: line_no,
                                        col: lp + 2 + *s_start + lead_ws.len(),
                                        old_text: key.to_string(),
                                        new_text: good.to_string(),
                                        reason: format!("fixed prop typo '{}' -> '{}'", key, good),
                                    });
                                    final_key = good.to_string();
                                    modified = true;
                                }
                            }

                            // Disambiguate duplicate `id: "..."` values safely
                            let mut final_val = val_part.to_string();
                            if final_key == "id" {
                                let vt = val_part.trim();
                                if vt.starts_with('"') && vt.ends_with('"') && vt.len() >= 2 {
                                    let id_str = &vt[1..vt.len() - 1];
                                    if !id_str.is_empty() && !seen_ids.insert(id_str.to_string()) {
                                        let mut suffix = 2usize;
                                        let mut new_id = format!("{}_{}", id_str, suffix);
                                        while !seen_ids.insert(new_id.clone()) {
                                            suffix += 1;
                                            new_id = format!("{}_{}", id_str, suffix);
                                        }
                                        let v_lead = &val_part[..val_part.len() - val_part.trim_start().len()];
                                        final_val = format!("{}\"{}\"", v_lead, new_id);
                                        edits.push(FixEdit {
                                            line: line_no,
                                            col: lp + 2 + *s_start + cpos + 2,
                                            old_text: id_str.to_string(),
                                            new_text: new_id.clone(),
                                            reason: format!("renamed duplicate id '{}' -> '{}'", id_str, new_id),
                                        });
                                        modified = true;
                                    }
                                }
                            }

                            rebuilt.push_str(lead_ws);
                            rebuilt.push_str(&final_key);
                            rebuilt.push_str(trail_ws);
                            rebuilt.push(':');
                            rebuilt.push_str(&final_val);
                        } else {
                            rebuilt.push_str(seg);
                        }
                    }

                    if modified {
                        line = format!("{}({}){}", &line[..lp], rebuilt, &line[rp + 1..]);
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
    (result, edits)
}
