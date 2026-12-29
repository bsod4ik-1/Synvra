//! Recursive Descent Parser for Synvra.

use crate::ast::*;
use crate::lexer::{Lexer, Token, TokenKind};

#[derive(Default)]
struct ParsedDecorators {
    thread_affinity: Option<ThreadAffinity>,
    is_noncopyable: bool,
    is_sendable: bool,
    deleted_reason: Option<String>,
    deprecated_reason: Option<String>,
}

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    when_counter: usize,
}

impl Parser {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            when_counter: 0,
        }
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_next(&self) -> Option<&Token> {
        self.tokens.get(self.pos + 1)
    }

    fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if tok.kind != TokenKind::Eof {
            self.pos += 1;
        }
        tok
    }

    fn check(&self, kind: &TokenKind) -> bool {
        &self.peek().kind == kind
    }

    fn match_tok(&mut self, kind: &TokenKind) -> bool {
        if self.check(kind) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, msg: &str) -> Result<Token, String> {
        if self.check(kind) {
            Ok(self.advance())
        } else {
            let tok = self.peek();
            Err(format!("{} (found {:?} at line {}, col {})", msg, tok.kind, tok.line, tok.col))
        }
    }

    fn skip_newlines(&mut self) {
        while self.check(&TokenKind::Newline) {
            self.advance();
        }
    }

    pub fn parse_module(&mut self, module_name: &str) -> Result<Module, String> {
        let mut module = Module {
            name: module_name.to_string(),
            package: None,
            module_class: None,
            imports: Vec::new(),
            stub_hints: Vec::new(),
            globals: Vec::new(),
            init_stmts: Vec::new(),
            types: Vec::new(),
            functions: Vec::new(),
            hooks: Vec::new(),
            ui_decls: Vec::new(),
            native_libs: Vec::new(),
            tests: Vec::new(),
            is_library: false,
            source_dir: None,
        };

        self.skip_newlines();
        while !self.check(&TokenKind::Eof) {
            match &self.peek().kind {
                TokenKind::Package => {
                    self.advance();
                    module.package = Some(self.parse_dotted_path("package")?);
                    self.match_tok(&TokenKind::Semicolon);
                }
                TokenKind::Module => {
                    self.parse_module_header(&mut module)?;
                }
                TokenKind::Stub => {
                    self.advance();
                    let path = match self.advance().kind {
                        TokenKind::StringLit(s) => s,
                        t => return Err(format!("Expected stub path string, got {:?}", t)),
                    };
                    module.stub_hints.push(path);
                }
                TokenKind::Init => {
                    self.advance();
                    self.expect(&TokenKind::Colon, "Expected ':' after 'init'")?;
                    let block = self.parse_block()?;
                    module.init_stmts.extend(block);
                }
                TokenKind::Volatile | TokenKind::Const => {
                    module.globals.push(self.parse_global()?);
                }
                TokenKind::Import => {
                    self.parse_import_stmt(&mut module.imports)?;
                }
                TokenKind::From => {
                    self.parse_from_import(&mut module.imports)?;
                }
                TokenKind::Struct
                | TokenKind::Class
                | TokenKind::Object
                | TokenKind::Enum
                | TokenKind::Value
                | TokenKind::Linear => {
                    let td = self.parse_type_decl(false, false)?;
                    module.types.push(td);
                }
                TokenKind::Error
                    if self.peek_next().map_or(false, |t| Self::is_ident_token(&t.kind)) =>
                {
                    let td = self.parse_type_decl(false, false)?;
                    module.types.push(td);
                }
                TokenKind::Test => {
                    self.advance(); // 'test'
                    let test_name = match self.advance().kind {
                        TokenKind::StringLit(s) => s,
                        TokenKind::Ident(s) => s,
                        t => return Err(format!("Expected test name string or identifier, got {:?}", t)),
                    };
                    self.expect(&TokenKind::Colon, "Expected ':' after test name")?;
                    let body = self.parse_block()?;
                    module.tests.push(TestDef { name: test_name, body });
                }
                TokenKind::Extend => {
                    self.advance();
                    let target_ty = self.parse_type()?;
                    self.expect(&TokenKind::Colon, "Expected ':' after 'extend <Type>'")?;
                    self.expect(&TokenKind::Newline, "Expected newline after 'extend <Type>:'")?;
                    self.expect(&TokenKind::Indent, "Expected indented block for 'extend'")?;
                    self.skip_newlines();
                    while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
                        self.skip_newlines();
                        if self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                            break;
                        }
                        if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "val" || s == "let") {
                            self.advance();
                            let prop_name = self.expect_ident("Expected extension property name")?;
                            self.expect(&TokenKind::Colon, "Expected ':' after extension property name")?;
                            let prop_ty = self.parse_type()?;
                            let body = if self.match_tok(&TokenKind::Eq) {
                                let expr = self.parse_expr()?;
                                vec![Stmt::Return(Some(expr))]
                            } else if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "get") {
                                self.advance();
                                self.expect(&TokenKind::Colon, "Expected ':' after 'get'")?;
                                self.parse_block()?
                            } else {
                                return Err(format!("Expected '=' or 'get:' for extension property {}", prop_name));
                            };
                            let func = FunctionDef {
                                name: prop_name,
                                receiver: Some(target_ty.clone()),
                                params: vec![Param {
                                    name: "self".to_string(),
                                    param_type: target_ty.clone(),
                                    default_value: None,
                                    is_consume: false,
                                }],
                                return_type: prop_ty,
                                preconditions: Vec::new(),
                                postconditions: Vec::new(),
                                body,
                                is_async: false,
                                is_static: true,
                                is_inline: false,
                                takes_self: true,
                                consumes_self: false,
                                thread_affinity: None,
                                deleted_reason: None,
                                deprecated_reason: None,
                            };
                            module.functions.push(func);
                            self.skip_newlines();
                            continue;
                        }
                        let mut func = self.parse_function(false)?;
                        func.receiver = Some(target_ty.clone());
                        if !func.params.iter().any(|p| p.name == "self") {
                            func.params.insert(0, Param {
                                name: "self".to_string(),
                                param_type: target_ty.clone(),
                                default_value: None,
                                is_consume: false,
                            });
                            func.takes_self = true;
                        }
                        module.functions.push(func);
                        self.skip_newlines();
                    }
                    self.match_tok(&TokenKind::Dedent);
                }
                TokenKind::At => {
                    let decs = self.parse_leading_decorators()?;
                    if self.check(&TokenKind::At) {
                        let mut hook = self.parse_hook()?;
                        Self::apply_fn_decorators(&mut hook.function, &decs);
                        module.hooks.push(hook);
                    } else if matches!(
                        self.peek().kind,
                        TokenKind::Struct
                            | TokenKind::Class
                            | TokenKind::Object
                            | TokenKind::Enum
                            | TokenKind::Value
                            | TokenKind::Linear
                            | TokenKind::Error
                    ) {
                        let td = self.parse_type_decl(decs.is_noncopyable, decs.is_sendable)?;
                        module.types.push(td);
                    } else {
                        let mut func = self.parse_function(false)?;
                        Self::apply_fn_decorators(&mut func, &decs);
                        module.functions.push(func);
                    }
                }
                TokenKind::Fn
                | TokenKind::Def
                | TokenKind::Async
                | TokenKind::Sync
                | TokenKind::Inline => {
                    let func = self.parse_function(false)?;
                    module.functions.push(func);
                }
                TokenKind::Mut => {
                    module.globals.push(self.parse_global()?);
                }
                TokenKind::Ident(s)
                    if matches!(s.as_str(), "panel" | "menu" | "screen" | "dialog" | "component")
                        && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Ident(_))) =>
                {
                    let ui_decl = self.parse_ui_decl()?;
                    module.ui_decls.push(ui_decl);
                }
                TokenKind::Ident(s)
                    if (s == "native" || s == "extern")
                        && matches!(
                            self.peek_next().map(|t| &t.kind),
                            Some(TokenKind::StringLit(_)) | Some(TokenKind::From)
                        ) =>
                {
                    let native_decl = self.parse_native_lib_decl()?;
                    module.native_libs.push(native_decl);
                }
                TokenKind::Ident(s)
                    if (s == "val" || s == "let" || s == "var")
                        && matches!(
                            self.peek_next().map(|t| &t.kind),
                            Some(TokenKind::Ident(_)) | Some(TokenKind::Mut)
                        ) =>
                {
                    self.advance();
                    module.globals.push(self.parse_global()?);
                }
                TokenKind::Ident(_)
                    if matches!(
                        self.peek_next().map(|t| &t.kind),
                        Some(TokenKind::Colon) | Some(TokenKind::Eq)
                    ) =>
                {
                    module.globals.push(self.parse_global()?);
                }
                TokenKind::Newline => {
                    self.advance();
                }
                other => {
                    let tok = self.peek();
                    return Err(format!(
                        "Unexpected top-level token {:?} at line {}, col {}",
                        other, tok.line, tok.col
                    ));
                }
            }
            self.skip_newlines();
        }

        Ok(module)
    }

    fn parse_module_header(&mut self, module: &mut Module) -> Result<(), String> {
        self.advance(); // 'module'
        let raw_mod = self.parse_dotted_path("module")?;
        if let Some((pkg, cls)) = raw_mod.rsplit_once('.') {
            module.package = Some(pkg.to_string());
            module.module_class = Some(cls.to_string());
            module.name = cls.to_string();
        } else {
            module.module_class = Some(raw_mod.clone());
            module.name = raw_mod;
        }

        if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "alias") {
            self.advance(); // contextual 'alias'
            let alias_path = self.parse_dotted_path("module alias")?;
            if let Some((pkg, last)) = alias_path.rsplit_once('.') {
                if last.chars().next().map_or(false, |c| c.is_ascii_uppercase()) {
                    module.package = Some(pkg.to_string());
                    module.module_class = Some(last.to_string());
                } else {
                    module.package = Some(alias_path);
                }
            } else if alias_path.chars().next().map_or(false, |c| c.is_ascii_uppercase()) {
                module.module_class = Some(alias_path);
            } else {
                module.package = Some(alias_path);
            }
        }
        Ok(())
    }

    fn token_to_ident(kind: &TokenKind) -> Option<String> {
        match kind {
            TokenKind::Ident(s) => Some(s.clone()),
            TokenKind::Value => Some("value".to_string()),
            TokenKind::Old => Some("old".to_string()),
            TokenKind::Invariant => Some("invariant".to_string()),
            TokenKind::Arena => Some("arena".to_string()),
            TokenKind::Drop => Some("drop".to_string()),
            TokenKind::Asm => Some("asm".to_string()),
            TokenKind::Test => Some("test".to_string()),
            TokenKind::Error => Some("error".to_string()),
            TokenKind::Enum => Some("enum".to_string()),
            TokenKind::Init => Some("init".to_string()),
            TokenKind::Lock => Some("lock".to_string()),
            TokenKind::Stub => Some("stub".to_string()),
            TokenKind::Volatile => Some("volatile".to_string()),
            TokenKind::Comptime => Some("comptime".to_string()),
            TokenKind::Inline => Some("inline".to_string()),
            TokenKind::Assert => Some("assert".to_string()),
            TokenKind::Linear => Some("linear".to_string()),
            TokenKind::Consume => Some("consume".to_string()),
            _ => None,
        }
    }

    fn is_ident_token(kind: &TokenKind) -> bool {
        matches!(
            kind,
            TokenKind::Ident(_)
                | TokenKind::Value
                | TokenKind::Old
                | TokenKind::Invariant
                | TokenKind::Arena
                | TokenKind::Drop
                | TokenKind::Asm
                | TokenKind::Test
                | TokenKind::Error
                | TokenKind::Enum
                | TokenKind::Init
                | TokenKind::Lock
                | TokenKind::Stub
                | TokenKind::Volatile
                | TokenKind::Comptime
                | TokenKind::Inline
                | TokenKind::Assert
                | TokenKind::Linear
                | TokenKind::Consume
        )
    }

    fn expect_ident(&mut self, msg: &str) -> Result<String, String> {
        let tok = self.advance();
        if let Some(n) = Self::token_to_ident(&tok.kind) {
            Ok(n)
        } else {
            let peek_tok = self.peek();
            Err(format!("{} (got {:?} near line {}, col {})", msg, tok.kind, peek_tok.line, peek_tok.col))
        }
    }

    fn expect_member_name(&mut self, msg: &str) -> Result<String, String> {
        let tok = self.advance();
        if let Some(n) = Self::token_to_ident(&tok.kind) {
            return Ok(n);
        }
        match tok.kind {
            TokenKind::Class => Ok("class".to_string()),
            TokenKind::Object => Ok("object".to_string()),
            TokenKind::Init => Ok("init".to_string()),
            TokenKind::Const => Ok("const".to_string()),
            TokenKind::Static => Ok("static".to_string()),
            TokenKind::When => Ok("when".to_string()),
            TokenKind::Lock => Ok("lock".to_string()),
            TokenKind::In => Ok("in".to_string()),
            t => {
                let tok = self.peek();
                Err(format!("{} (got {:?} near line {}, col {})", msg, t, tok.line, tok.col))
            }
        }
    }

    fn parse_dotted_path(&mut self, context: &str) -> Result<String, String> {
        let mut path = String::new();
        while self.match_tok(&TokenKind::Dot) {
            path.push('.');
        }
        loop {
            if let Some(name) = Self::token_to_ident(&self.peek().kind) {
                path.push_str(&name);
                self.advance();
            } else {
                return Err(format!(
                    "Expected identifier in {} at line {}",
                    context,
                    self.peek().line
                ));
            }
            if self.match_tok(&TokenKind::Dot) {
                path.push('.');
            } else {
                break;
            }
        }
        Ok(path)
    }

    fn parse_global(&mut self) -> Result<GlobalDef, String> {
        let mut is_volatile = false;
        let mut is_const = false;
        loop {
            if self.match_tok(&TokenKind::Volatile) {
                is_volatile = true;
            } else if self.match_tok(&TokenKind::Const) {
                is_const = true;
            } else if self.match_tok(&TokenKind::Mut) {
                // optional `mut` on global variable
            } else {
                break;
            }
        }
        let name = self.expect_ident("Expected global variable name")?;
        let var_type = if self.match_tok(&TokenKind::Colon) {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "Expected '=' in global declaration")?;
        let value = self.parse_expr()?;
        Ok(GlobalDef {
            name,
            var_type,
            value,
            is_volatile,
            is_const,
        })
    }

    fn has_indented_child(&self) -> bool {
        self.check(&TokenKind::Newline)
            && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Indent))
    }

    fn parse_import_stmt(&mut self, out: &mut Vec<ImportSpec>) -> Result<(), String> {
        self.advance(); // consume 'import'
        if self.match_tok(&TokenKind::Colon) {
            self.expect(&TokenKind::Newline, "Expected newline after 'import:'")?;
            self.expect(&TokenKind::Indent, "Expected indented import block")?;
            self.parse_import_block("", out)?;
        } else {
            self.parse_import_node("", out)?;
        }
        self.match_tok(&TokenKind::Semicolon);
        Ok(())
    }

    fn parse_import_block(&mut self, prefix: &str, out: &mut Vec<ImportSpec>) -> Result<(), String> {
        while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
            self.skip_newlines();
            if self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                break;
            }
            self.parse_import_node(prefix, out)?;
            self.skip_newlines();
        }
        self.match_tok(&TokenKind::Dedent);
        Ok(())
    }

    fn parse_import_node(&mut self, prefix: &str, out: &mut Vec<ImportSpec>) -> Result<(), String> {
        loop {
            if self.check(&TokenKind::Newline)
                || self.check(&TokenKind::Dedent)
                || self.check(&TokenKind::Eof)
            {
                break;
            }
            let tok_line = self.peek().line;
            let tok_col = self.peek().col;
            let seg = self.parse_dotted_path("import")?;
            let full = if prefix.is_empty() {
                seg
            } else {
                format!("{}.{}", prefix, seg)
            };

            if self.match_tok(&TokenKind::Colon) {
                if self.has_indented_child() {
                    self.advance(); // Newline
                    self.advance(); // Indent
                    self.parse_import_block(&full, out)?;
                    break;
                } else {
                    self.parse_import_inline_list(&full, out)?;
                    break;
                }
            } else if self.match_tok(&TokenKind::As) {
                let alias = self.expect_ident("Expected alias after 'as' in import")?;
                out.push(ImportSpec {
                    path: full,
                    alias: Some(alias),
                    line: tok_line,
                    col: tok_col,
                });
                if !self.match_tok(&TokenKind::Comma) {
                    break;
                }
            } else if self.has_indented_child() {
                // Indented tree without colon (`import android.graphics\n    Bitmap`)
                self.advance(); // Newline
                self.advance(); // Indent
                self.parse_import_block(&full, out)?;
                break;
            } else {
                out.push(ImportSpec {
                    path: full,
                    alias: None,
                    line: tok_line,
                    col: tok_col,
                });
                if !self.match_tok(&TokenKind::Comma) {
                    break;
                }
            }
        }
        Ok(())
    }

    fn parse_import_inline_list(&mut self, prefix: &str, out: &mut Vec<ImportSpec>) -> Result<(), String> {
        loop {
            if self.check(&TokenKind::Newline)
                || self.check(&TokenKind::Dedent)
                || self.check(&TokenKind::Eof)
            {
                break;
            }
            let tok_line = self.peek().line;
            let tok_col = self.peek().col;
            let seg = self.parse_dotted_path("import")?;
            let full = format!("{}.{}", prefix, seg);
            let alias = if self.match_tok(&TokenKind::As) {
                Some(self.expect_ident("Expected alias after 'as' in import")?)
            } else {
                None
            };
            out.push(ImportSpec {
                path: full,
                alias,
                line: tok_line,
                col: tok_col,
            });
            if !self.match_tok(&TokenKind::Comma) {
                break;
            }
        }
        Ok(())
    }

    fn parse_from_import(&mut self, out: &mut Vec<ImportSpec>) -> Result<(), String> {
        self.advance(); // consume 'from'
        let pkg = self.parse_dotted_path("from import")?;
        self.expect(&TokenKind::Import, "Expected 'import' after 'from <pkg>'")?;
        self.parse_import_inline_list(&pkg, out)?;
        Ok(())
    }

    fn parse_field_decl(&mut self, default_static: bool) -> Result<FieldDecl, String> {
        let mut is_static = default_static;
        let mut is_volatile = false;
        let mut is_const = false;
        loop {
            if self.match_tok(&TokenKind::Static) {
                is_static = true;
            } else if self.match_tok(&TokenKind::Volatile) {
                is_volatile = true;
            } else if self.match_tok(&TokenKind::Const) {
                is_const = true;
            } else if self.match_tok(&TokenKind::Mut) {
                // optional `mut` on field
            } else if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "let" || s == "val")
                && self.peek_next().map_or(false, |t| Self::is_ident_token(&t.kind))
            {
                self.advance();
            } else {
                break;
            }
        }
        let field_name = self.expect_ident("Expected field name")?;
        let field_type = if self.match_tok(&TokenKind::Colon) {
            self.parse_type()?
        } else {
            Type::Inferred
        };
        let default_value = if self.match_tok(&TokenKind::Eq) {
            Some(self.parse_expr()?)
        } else {
            None
        };
        if field_type == Type::Inferred && default_value.is_none() {
            return Err(format!(
                "Field '{}' must specify ': Type' or '= default_value'",
                field_name
            ));
        }
        Ok(FieldDecl {
            name: field_name,
            field_type,
            default_value,
            is_static,
            is_volatile,
            is_const,
        })
    }

    fn parse_leading_decorators(&mut self) -> Result<ParsedDecorators, String> {
        let mut decs = ParsedDecorators::default();
        while self.check(&TokenKind::At) {
            let next_ident = match self.peek_next().map(|t| &t.kind) {
                Some(TokenKind::Ident(n)) => Some(n.clone()),
                _ => None,
            };
            let Some(dec) = next_ident else { break };
            match dec.as_str() {
                "main_thread" | "ui_thread" => {
                    self.advance();
                    self.advance();
                    decs.thread_affinity = Some(ThreadAffinity::MainThread);
                    self.skip_newlines();
                }
                "worker" | "background" => {
                    self.advance();
                    self.advance();
                    decs.thread_affinity = Some(ThreadAffinity::Worker);
                    self.skip_newlines();
                }
                "noncopyable" => {
                    self.advance();
                    self.advance();
                    decs.is_noncopyable = true;
                    self.skip_newlines();
                }
                "sendable" => {
                    self.advance();
                    self.advance();
                    decs.is_sendable = true;
                    self.skip_newlines();
                }
                "delete" | "deprecated" => {
                    let is_del = dec == "delete";
                    self.advance();
                    self.advance();
                    let reason = if self.match_tok(&TokenKind::LParen) {
                        let msg = match self.advance().kind {
                            TokenKind::StringLit(s) => s,
                            t => return Err(format!("Expected reason string in @{}, got {:?}", dec, t)),
                        };
                        self.expect(&TokenKind::RParen, "Expected ')' after decorator reason")?;
                        msg
                    } else {
                        if is_del {
                            "Function has been deleted".to_string()
                        } else {
                            "Function is deprecated".to_string()
                        }
                    };
                    if is_del {
                        decs.deleted_reason = Some(reason);
                    } else {
                        decs.deprecated_reason = Some(reason);
                    }
                    self.skip_newlines();
                }
                _ => break, // e.g. @hook, @before, @after
            }
        }
        Ok(decs)
    }

    fn apply_fn_decorators(func: &mut FunctionDef, decs: &ParsedDecorators) {
        if decs.thread_affinity.is_some() {
            func.thread_affinity = decs.thread_affinity;
        }
        if decs.deleted_reason.is_some() {
            func.deleted_reason = decs.deleted_reason.clone();
        }
        if decs.deprecated_reason.is_some() {
            func.deprecated_reason = decs.deprecated_reason.clone();
        }
    }

    fn rewrite_field_ident_expr(expr: &mut Expr, backing_field: &str) {
        match expr {
            Expr::Ident(n) if n == "field" => *n = backing_field.to_string(),
            Expr::Unary { expr: e, .. }
            | Expr::Borrow { expr: e, .. }
            | Expr::Deref(e)
            | Expr::Await(e)
            | Expr::Old(e)
            | Expr::Comptime(e)
            | Expr::TryPropagate(e)
            | Expr::Cast { expr: e, .. }
            | Expr::SafeCast { expr: e, .. }
            | Expr::IsType { expr: e, .. }
            | Expr::MemberAccess { object: e, .. }
            | Expr::SafeMemberAccess { object: e, .. }
            | Expr::ComptimeFieldAccess { object: e, .. }
            | Expr::NewArray { size: e, .. } => Self::rewrite_field_ident_expr(e, backing_field),
            Expr::Logical { left, right, .. }
            | Expr::Binary { left, right, .. }
            | Expr::NullCoalesce { left, right }
            | Expr::ArrayAccess { array: left, index: right } => {
                Self::rewrite_field_ident_expr(left, backing_field);
                Self::rewrite_field_ident_expr(right, backing_field);
            }
            Expr::Ternary { cond, then_expr, else_expr } => {
                Self::rewrite_field_ident_expr(cond, backing_field);
                Self::rewrite_field_ident_expr(then_expr, backing_field);
                Self::rewrite_field_ident_expr(else_expr, backing_field);
            }
            Expr::CatchError { expr, fallback, .. } => {
                Self::rewrite_field_ident_expr(expr, backing_field);
                Self::rewrite_field_ident_expr(fallback, backing_field);
            }
            Expr::Call { callee, args } => {
                Self::rewrite_field_ident_expr(callee, backing_field);
                for a in args {
                    Self::rewrite_field_ident_expr(a, backing_field);
                }
            }
            Expr::SafeCall { object, args, .. } => {
                Self::rewrite_field_ident_expr(object, backing_field);
                for a in args {
                    Self::rewrite_field_ident_expr(a, backing_field);
                }
            }
            Expr::ArrayLit(elems) => {
                for e in elems {
                    Self::rewrite_field_ident_expr(e, backing_field);
                }
            }
            Expr::StringInterp(parts) => {
                for p in parts {
                    if let StringPart::Expr(e) = p {
                        Self::rewrite_field_ident_expr(e, backing_field);
                    }
                }
            }
            _ => {}
        }
    }

    fn rewrite_field_ident_stmt(stmt: &mut Stmt, backing_field: &str) {
        match stmt {
            Stmt::Assign { target, value, .. } => {
                if target == "field" {
                    *target = backing_field.to_string();
                }
                Self::rewrite_field_ident_expr(value, backing_field);
            }
            Stmt::MemberAssign { object, value, .. } => {
                Self::rewrite_field_ident_expr(object, backing_field);
                Self::rewrite_field_ident_expr(value, backing_field);
            }
            Stmt::ArrayAssign { array, index, value } => {
                Self::rewrite_field_ident_expr(array, backing_field);
                Self::rewrite_field_ident_expr(index, backing_field);
                Self::rewrite_field_ident_expr(value, backing_field);
            }
            Stmt::Expr(e) | Stmt::Throw(e) | Stmt::ContractAssert { cond: e, .. } => {
                Self::rewrite_field_ident_expr(e, backing_field);
            }
            Stmt::Return(Some(e)) => Self::rewrite_field_ident_expr(e, backing_field),
            Stmt::Defer(s) | Stmt::ErrDefer(s) => Self::rewrite_field_ident_stmt(s, backing_field),
            Stmt::Guard { cond, else_branch } => {
                Self::rewrite_field_ident_expr(cond, backing_field);
                for s in else_branch {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::GuardLet { value, else_branch, .. } => {
                Self::rewrite_field_ident_expr(value, backing_field);
                for s in else_branch {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::If { cond, then_branch, else_branch } => {
                Self::rewrite_field_ident_expr(cond, backing_field);
                for s in then_branch {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
                if let Some(eb) = else_branch {
                    for s in eb {
                        Self::rewrite_field_ident_stmt(s, backing_field);
                    }
                }
            }
            Stmt::IfChain { parts, then_branch, else_branch } => {
                for p in parts {
                    match p {
                        IfCondPart::Expr(e) => Self::rewrite_field_ident_expr(e, backing_field),
                        IfCondPart::Let { value, .. } => Self::rewrite_field_ident_expr(value, backing_field),
                    }
                }
                for s in then_branch {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
                if let Some(eb) = else_branch {
                    for s in eb {
                        Self::rewrite_field_ident_stmt(s, backing_field);
                    }
                }
            }
            Stmt::While { cond, body } => {
                Self::rewrite_field_ident_expr(cond, backing_field);
                for s in body {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::For { start, end, body, .. } => {
                Self::rewrite_field_ident_expr(start, backing_field);
                Self::rewrite_field_ident_expr(end, backing_field);
                for s in body {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::ForEach { iterable, body, .. } => {
                Self::rewrite_field_ident_expr(iterable, backing_field);
                for s in body {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::With { target, body } | Stmt::Lock { obj: target, body } => {
                Self::rewrite_field_ident_expr(target, backing_field);
                for s in body {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::TryCatch { try_body, catch_body, .. } => {
                for s in try_body {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
                for s in catch_body {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::Block(stmts) | Stmt::Arena { body: stmts, .. } | Stmt::ComptimeFor { body: stmts, .. } => {
                for s in stmts {
                    Self::rewrite_field_ident_stmt(s, backing_field);
                }
            }
            Stmt::ExhaustiveWhen { subject, desugared, .. } => {
                Self::rewrite_field_ident_expr(subject, backing_field);
                Self::rewrite_field_ident_stmt(desugared, backing_field);
            }
            Stmt::Destructure { value, .. } => Self::rewrite_field_ident_expr(value, backing_field),
            Stmt::Return(None) | Stmt::Break | Stmt::Continue | Stmt::Asm(_) => {}
        }
    }

    fn parse_property_decl(
        &mut self,
        is_static: bool,
        mut is_volatile: bool,
        fields: &mut Vec<FieldDecl>,
        methods: &mut Vec<FunctionDef>,
        properties: &mut Vec<PropertyDecl>,
    ) -> Result<(), String> {
        self.advance(); // 'prop'
        let prop_name = self.expect_ident("Expected property name after 'prop'")?;
        self.expect(&TokenKind::Colon, "Expected ':' after property name")?;
        let prop_type = self.parse_type()?;
        let mut backing_type = prop_type.clone();
        let mut default_value = if self.match_tok(&TokenKind::Eq) {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let backing_name = format!("{}$backing", prop_name);
        let getter_name = format!("get${}", prop_name);
        let mut getter_body: Option<Vec<Stmt>> = None;
        let mut setter_info: Option<(String, Vec<Stmt>)> = None;

        self.expect(&TokenKind::Colon, "Expected ':' before property accessor block")?;
        self.expect(&TokenKind::Newline, "Expected newline after property ':'")?;
        self.expect(&TokenKind::Indent, "Expected indented property body")?;
        self.skip_newlines();
        while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
            self.skip_newlines();
            if self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                break;
            }
            match &self.peek().kind {
                TokenKind::Ident(s) if s == "field" => {
                    self.advance();
                    self.expect(&TokenKind::Colon, "Expected ':' after 'field'")?;
                    if self.match_tok(&TokenKind::Volatile) {
                        is_volatile = true;
                    }
                    backing_type = self.parse_type()?;
                    if self.match_tok(&TokenKind::Eq) {
                        default_value = Some(self.parse_expr()?);
                    }
                }
                TokenKind::Ident(s) if s == "get" => {
                    self.advance();
                    if self.match_tok(&TokenKind::LParen) {
                        self.expect(&TokenKind::RParen, "Expected ')' after 'get('")?;
                    }
                    let mut body = if self.match_tok(&TokenKind::Eq) {
                        vec![Stmt::Return(Some(self.parse_expr()?))]
                    } else {
                        self.expect(&TokenKind::Colon, "Expected ':' or '=' after 'get'")?;
                        self.parse_block()?
                    };
                    for st in &mut body {
                        Self::rewrite_field_ident_stmt(st, &backing_name);
                    }
                    getter_body = Some(body);
                }
                TokenKind::Ident(s) if s == "set" => {
                    self.advance();
                    let param_name = if self.match_tok(&TokenKind::LParen) {
                        let pn = self.expect_ident("Expected setter parameter name")?;
                        if self.match_tok(&TokenKind::Colon) {
                            let _ = self.parse_type()?;
                        }
                        self.expect(&TokenKind::RParen, "Expected ')' after setter parameter")?;
                        pn
                    } else {
                        "value".to_string()
                    };
                    let mut body = if self.match_tok(&TokenKind::Eq) {
                        vec![Stmt::Assign {
                            target: backing_name.clone(),
                            explicit_type: None,
                            value: self.parse_expr()?,
                        }]
                    } else {
                        self.expect(&TokenKind::Colon, "Expected ':' or '=' after 'set'")?;
                        self.parse_block()?
                    };
                    for st in &mut body {
                        Self::rewrite_field_ident_stmt(st, &backing_name);
                    }
                    setter_info = Some((param_name, body));
                }
                other => {
                    return Err(format!(
                        "Unexpected token {:?} inside prop '{}' (expected field/get/set)",
                        other, prop_name
                    ));
                }
            }
            self.skip_newlines();
        }
        self.match_tok(&TokenKind::Dedent);

        fields.push(FieldDecl {
            name: backing_name.clone(),
            field_type: backing_type,
            default_value,
            is_static,
            is_volatile,
            is_const: false,
        });

        let g_body = getter_body.unwrap_or_else(|| vec![Stmt::Return(Some(Expr::Ident(backing_name.clone())))]);
        methods.push(FunctionDef {
            name: getter_name.clone(),
            receiver: None,
            params: Vec::new(),
            return_type: prop_type.clone(),
            preconditions: Vec::new(),
            postconditions: Vec::new(),
            body: g_body,
            is_async: false,
            is_static,
            is_inline: false,
            takes_self: !is_static,
            consumes_self: false,
            thread_affinity: None,
            deleted_reason: None,
            deprecated_reason: None,
        });

        let setter_name = if let Some((param_name, s_body)) = setter_info {
            let sname = format!("set${}", prop_name);
            methods.push(FunctionDef {
                name: sname.clone(),
                receiver: None,
                params: vec![Param {
                    name: param_name,
                    param_type: prop_type.clone(),
                    default_value: None,
                    is_consume: false,
                }],
                return_type: Type::Void,
                preconditions: Vec::new(),
                postconditions: Vec::new(),
                body: s_body,
                is_async: false,
                is_static,
                is_inline: false,
                takes_self: !is_static,
                consumes_self: false,
                thread_affinity: None,
                deleted_reason: None,
                deprecated_reason: None,
            });
            Some(sname)
        } else {
            None
        };

        properties.push(PropertyDecl {
            name: prop_name,
            backing_field: backing_name,
            prop_type,
            getter_name,
            setter_name,
            is_static,
        });
        Ok(())
    }

    fn parse_type_decl(&mut self, mut is_linear: bool, is_sendable: bool) -> Result<TypeDecl, String> {
        let (kind, is_value) = match self.peek().kind {
            TokenKind::Linear => {
                self.advance();
                is_linear = true;
                if self.match_tok(&TokenKind::Struct) {
                    (TypeDeclKind::Struct, false)
                } else if self.match_tok(&TokenKind::Class) {
                    (TypeDeclKind::Class, false)
                } else {
                    return Err("Expected 'struct' or 'class' after 'linear'".to_string());
                }
            }
            TokenKind::Value => {
                self.advance();
                self.expect(&TokenKind::Struct, "Expected 'struct' after 'value'")?;
                (TypeDeclKind::Struct, true)
            }
            TokenKind::Struct => {
                self.advance();
                (TypeDeclKind::Struct, false)
            }
            TokenKind::Class => {
                self.advance();
                (TypeDeclKind::Class, false)
            }
            TokenKind::Object => {
                self.advance();
                (TypeDeclKind::Object, false)
            }
            TokenKind::Enum => {
                self.advance();
                (TypeDeclKind::Enum, false)
            }
            TokenKind::Error => {
                self.advance();
                (TypeDeclKind::ErrorSet, false)
            }
            ref other => return Err(format!("Expected struct/class/object/enum/error/value/linear struct, got {:?}", other)),
        };
        let name = self.expect_ident("Expected type declaration name")?;
        let mut type_params = Vec::new();
        if self.match_tok(&TokenKind::Lt) {
            while !self.check(&TokenKind::Gt) && !self.check(&TokenKind::Eof) {
                type_params.push(self.expect_ident("Expected type parameter name")?);
                if !self.match_tok(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::Gt, "Expected '>' after type parameters")?;
        }
        let use_braces = self.match_tok(&TokenKind::LBrace);
        let mut brace_indent_depth = 0usize;
        if !use_braces {
            self.expect(&TokenKind::Colon, "Expected ':' or '{' after type name")?;
            self.expect(&TokenKind::Newline, "Expected newline after ':'")?;
            self.expect(&TokenKind::Indent, "Expected indented type body")?;
        }

        let mut fields = Vec::new();
        let mut properties = Vec::new();
        let mut static_init_stmts = Vec::new();
        let mut constructors = Vec::new();
        let mut methods = Vec::new();
        let mut hooks = Vec::new();
        let mut variants = Vec::new();
        let mut invariants = Vec::new();
        let mut next_variant_tag = 0;

        loop {
            self.skip_newlines();
            if use_braces {
                while self.match_tok(&TokenKind::Indent) {
                    brace_indent_depth += 1;
                }
                while brace_indent_depth > 0 && self.match_tok(&TokenKind::Dedent) {
                    brace_indent_depth -= 1;
                }
                self.skip_newlines();
                if self.match_tok(&TokenKind::RBrace) {
                    while brace_indent_depth > 0 && self.match_tok(&TokenKind::Dedent) {
                        brace_indent_depth -= 1;
                    }
                    break;
                }
                if self.check(&TokenKind::Eof) {
                    return Err(format!("Unterminated '{{' in type '{}'", name));
                }
            } else if self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                break;
            }
            match &self.peek().kind {
                TokenKind::Invariant => {
                    self.advance(); // 'invariant'
                    self.expect(&TokenKind::Colon, "Expected ':' after 'invariant'")?;
                    let body = self.parse_block()?;
                    for stmt in body {
                        match stmt {
                            Stmt::ContractAssert { cond, .. } => invariants.push(cond),
                            Stmt::Expr(e) => invariants.push(e),
                            _ => {}
                        }
                    }
                }
                TokenKind::At => {
                    let decs = self.parse_leading_decorators()?;
                    if self.check(&TokenKind::At) {
                        let mut hook = self.parse_hook()?;
                        Self::apply_fn_decorators(&mut hook.function, &decs);
                        hooks.push(hook);
                    } else {
                        let default_takes_self = kind != TypeDeclKind::Object;
                        let mut func = self.parse_function(default_takes_self)?;
                        Self::apply_fn_decorators(&mut func, &decs);
                        methods.push(func);
                    }
                }
                TokenKind::Static => {
                    if matches!(
                        self.peek_next().map(|t| &t.kind),
                        Some(
                            TokenKind::Fn
                                | TokenKind::Def
                                | TokenKind::Async
                                | TokenKind::Sync
                                | TokenKind::Inline
                        )
                    ) {
                        self.advance(); // 'static'
                        methods.push(self.parse_function(false)?);
                    } else if matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Init)) {
                        self.advance(); // 'static'
                        self.advance(); // 'init'
                        self.expect(&TokenKind::Colon, "Expected ':' after 'static init'")?;
                        static_init_stmts.extend(self.parse_block()?);
                    } else if matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Ident(s)) if s == "prop") {
                        self.advance(); // 'static'
                        self.parse_property_decl(true, false, &mut fields, &mut methods, &mut properties)?;
                    } else if matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Volatile))
                        && matches!(self.peek_at(2).map(|t| &t.kind), Some(TokenKind::Ident(s)) if s == "prop")
                    {
                        self.advance(); // 'static'
                        self.advance(); // 'volatile'
                        self.parse_property_decl(true, true, &mut fields, &mut methods, &mut properties)?;
                    } else {
                        fields.push(self.parse_field_decl(kind == TypeDeclKind::Object)?);
                    }
                }
                TokenKind::Volatile
                    if matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Ident(s)) if s == "prop") =>
                {
                    self.advance(); // 'volatile'
                    self.parse_property_decl(kind == TypeDeclKind::Object, true, &mut fields, &mut methods, &mut properties)?;
                }
                TokenKind::Ident(s)
                    if s == "prop"
                        && self.peek_next().map_or(false, |t| Self::is_ident_token(&t.kind)) =>
                {
                    self.parse_property_decl(kind == TypeDeclKind::Object, false, &mut fields, &mut methods, &mut properties)?;
                }
                TokenKind::Init => {
                    self.advance(); // 'init'
                    if kind == TypeDeclKind::Object {
                        self.expect(&TokenKind::Colon, "Expected ':' after 'init' in object")?;
                        static_init_stmts.extend(self.parse_block()?);
                    } else {
                        let params = if self.match_tok(&TokenKind::LParen) {
                            let (ps, _, _) = self.parse_param_list()?;
                            ps
                        } else {
                            Vec::new()
                        };
                        self.expect(&TokenKind::Colon, "Expected ':' after constructor signature")?;
                        let body = self.parse_block()?;
                        constructors.push(ConstructorDecl { params, body });
                    }
                }
                TokenKind::Fn
                | TokenKind::Def
                | TokenKind::Async
                | TokenKind::Sync
                | TokenKind::Inline => {
                    let default_takes_self = kind != TypeDeclKind::Object;
                    methods.push(self.parse_function(default_takes_self)?);
                }
                TokenKind::Const | TokenKind::Volatile | TokenKind::Mut => {
                    fields.push(self.parse_field_decl(kind == TypeDeclKind::Object)?);
                }
                ref k if Self::is_ident_token(k) => {
                    if kind == TypeDeclKind::Enum || kind == TypeDeclKind::ErrorSet {
                        let vname = Self::token_to_ident(k).unwrap();
                        self.advance();
                        let payload = if kind == TypeDeclKind::Enum && self.match_tok(&TokenKind::LParen) {
                            let (ps, _, _) = self.parse_param_list()?;
                            ps
                        } else {
                            Vec::new()
                        };
                        variants.push(EnumVariant {
                            name: vname,
                            tag: next_variant_tag,
                            payload,
                        });
                        next_variant_tag += 1;
                        self.match_tok(&TokenKind::Comma);
                    } else {
                        fields.push(self.parse_field_decl(kind == TypeDeclKind::Object)?);
                    }
                }
                other => {
                    let tok = self.peek();
                    return Err(format!(
                        "Unexpected token {:?} inside '{}' body at line {}, col {}",
                        other, name, tok.line, tok.col
                    ));
                }
            }
            self.skip_newlines();
        }
        if !use_braces {
            self.match_tok(&TokenKind::Dedent);
        }

        Ok(TypeDecl {
            kind,
            name,
            type_params,
            is_no_gc: kind == TypeDeclKind::Struct || is_linear,
            is_value,
            is_linear,
            is_sendable,
            variants,
            invariants,
            fields,
            properties,
            static_init_stmts,
            constructors,
            methods,
            hooks,
        })
    }

    fn parse_hook(&mut self) -> Result<HookDef, String> {
        self.advance(); // '@'
        let decorator = match self.advance().kind {
            TokenKind::Ident(n) => n,
            t => return Err(format!("Expected decorator name, got {:?}", t)),
        };
        let phase = match decorator.as_str() {
            "hook" => HookPhase::Chain,
            "before" => HookPhase::Before,
            "after" => HookPhase::After,
            other => return Err(format!("Unknown decorator '@{}'", other)),
        };
        self.expect(&TokenKind::LParen, &format!("Expected '(' after @{}", decorator))?;

        let (target_class, target_method) = if let TokenKind::StringLit(s) = &self.peek().kind.clone() {
            self.advance();
            self.expect(&TokenKind::Comma, &format!("Expected ',' after target class in @{}", decorator))?;
            let m = match self.advance().kind {
                TokenKind::StringLit(ms) => ms,
                TokenKind::Star => "*".to_string(),
                ref k if Self::is_ident_token(k) => Self::token_to_ident(k).unwrap(),
                t => return Err(format!("Expected target method in @{}, got {:?}", decorator, t)),
            };
            (s.clone(), m)
        } else {
            let mut parts = vec![self.expect_ident(&format!("Expected target class or method in @{}", decorator))?];
            while self.match_tok(&TokenKind::Dot) {
                if self.match_tok(&TokenKind::Star) {
                    parts.push("*".to_string());
                    break;
                } else {
                    parts.push(self.expect_member_name("Expected member name after '.' in hook target")?);
                }
            }
            if parts.len() == 1 {
                self.expect(&TokenKind::Comma, &format!("Expected ',' or '.method' after target class in @{}", decorator))?;
                let m = match self.advance().kind {
                    TokenKind::StringLit(ms) => ms,
                    TokenKind::Star => "*".to_string(),
                    ref k if Self::is_ident_token(k) => Self::token_to_ident(k).unwrap(),
                    t => return Err(format!("Expected target method in @{}, got {:?}", decorator, t)),
                };
                (parts.remove(0), m)
            } else {
                // Check if next is `, "methodName"` (not starting with `(`)
                let next_is_method_str = self.check(&TokenKind::Comma)
                    && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::StringLit(s)) if !s.starts_with('('));
                if next_is_method_str {
                    self.advance(); // ','
                    let m = match self.advance().kind {
                        TokenKind::StringLit(ms) => ms,
                        _ => unreachable!(),
                    };
                    (parts.join("."), m)
                } else {
                    let m = parts.pop().unwrap();
                    (parts.join("."), m)
                }
            }
        };

        let mut target_signature = None;
        let mut priority: i32 = 50;

        if self.match_tok(&TokenKind::Comma) {
            if let TokenKind::StringLit(s) = &self.peek().kind.clone() {
                self.advance();
                target_signature = Some(s.clone());
                if self.match_tok(&TokenKind::Comma) {
                    priority = self.parse_hook_priority()?;
                }
            } else {
                priority = self.parse_hook_priority()?;
            }
        }

        self.expect(&TokenKind::RParen, &format!("Expected ')' after @{} arguments", decorator))?;
        self.skip_newlines();

        let mut thread_affinity = None;
        if self.check(&TokenKind::At) {
            let next_ident = match self.peek_next().map(|t| &t.kind) {
                Some(TokenKind::Ident(n)) => Some(n.clone()),
                _ => None,
            };
            if let Some(dec) = next_ident {
                if dec == "main_thread" || dec == "ui_thread" {
                    self.advance();
                    self.advance();
                    self.skip_newlines();
                    thread_affinity = Some(ThreadAffinity::MainThread);
                } else if dec == "worker" || dec == "background" {
                    self.advance();
                    self.advance();
                    self.skip_newlines();
                    thread_affinity = Some(ThreadAffinity::Worker);
                }
            }
        }

        let mut function = self.parse_function(false)?;
        if thread_affinity.is_some() {
            function.thread_affinity = thread_affinity;
        }
        Ok(HookDef {
            target_class,
            target_method,
            target_signature,
            priority,
            phase,
            function,
        })
    }

    fn parse_hook_priority(&mut self) -> Result<i32, String> {
        if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "priority")
            && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Eq))
        {
            self.advance(); // 'priority'
            self.advance(); // '='
        }
        let neg = self.match_tok(&TokenKind::Minus);
        match self.advance().kind {
            TokenKind::IntLit(v) => Ok(if neg { -(v as i32) } else { v as i32 }),
            t => Err(format!("Expected integer priority in @hook, got {:?}", t)),
        }
    }

    fn parse_contract_clause(&mut self, is_post: bool) -> Result<ContractClause, String> {
        let ret_binding = if is_post {
            let has_binding = matches!(
                (self.peek_at(0), self.peek_at(1), self.peek_at(2)),
                (
                    Some(Token { kind: k, .. }),
                    Some(Token { kind: TokenKind::Colon, .. }),
                    Some(Token { kind: next_k, .. })
                ) if Self::is_ident_token(k) && *next_k != TokenKind::Newline
            );
            if has_binding {
                let name = self.expect_ident("Expected return binding name")?;
                self.advance(); // ':'
                Some(name)
            } else {
                None
            }
        } else {
            None
        };

        let cond = self.parse_expr()?;
        let message = if self.match_tok(&TokenKind::Comma) {
            match self.advance().kind {
                TokenKind::StringLit(s) => Some(s),
                t => return Err(format!("Expected contract message string after ',', got {:?}", t)),
            }
        } else {
            None
        };

        Ok(ContractClause {
            cond,
            message,
            ret_binding,
        })
    }

    fn parse_param_list(&mut self) -> Result<(Vec<Param>, bool, bool), String> {
        let mut params = Vec::new();
        let mut explicit_self = false;
        let mut consumes_self = false;
        while !self.check(&TokenKind::RParen) && !self.check(&TokenKind::Eof) {
            let is_consume = self.match_tok(&TokenKind::Consume);
            let param_name = self.expect_ident("Expected parameter name")?;
            let param_type = if self.match_tok(&TokenKind::Colon) {
                self.parse_type()?
            } else {
                Type::Inferred
            };
            let default_value = if self.match_tok(&TokenKind::Eq) {
                Some(self.parse_expr()?)
            } else {
                None
            };
            if params.is_empty() && !explicit_self && param_name == "self" {
                explicit_self = true;
                consumes_self = is_consume;
            } else {
                params.push(Param {
                    name: param_name,
                    param_type,
                    default_value,
                    is_consume,
                });
            }
            if !self.match_tok(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "Expected ')' after parameters")?;
        Ok((params, explicit_self, consumes_self))
    }

    fn parse_function(&mut self, default_takes_self: bool) -> Result<FunctionDef, String> {
        let mut is_inline = self.match_tok(&TokenKind::Inline);
        let mut is_async = true; // Async by default (synchronous DEX emitted automatically when no await)!
        if self.match_tok(&TokenKind::Sync) {
            is_async = false;
        } else {
            self.match_tok(&TokenKind::Async);
        }
        if self.match_tok(&TokenKind::Inline) {
            is_inline = true;
        }
        if self.match_tok(&TokenKind::Sync) {
            is_async = false;
        } else {
            self.match_tok(&TokenKind::Async);
        }

        if !self.match_tok(&TokenKind::Fn) && !self.match_tok(&TokenKind::Def) {
            return Err(format!("Expected 'fn' or 'def' at line {}", self.peek().line));
        }

        let raw_name = self.expect_ident("Expected function name")?;
        let (name, receiver) = if self.match_tok(&TokenKind::Dot) {
            let method_name = self.expect_ident("Expected method name after '.' in extension function")?;
            (method_name, Some(Type::Custom(raw_name)))
        } else {
            (raw_name, None)
        };

        self.expect(&TokenKind::LParen, "Expected '(' after function name")?;
        let (mut params, explicit_self, consumes_self) = self.parse_param_list()?;
        let takes_self = default_takes_self || explicit_self || receiver.is_some();
        if let Some(rec) = &receiver {
            if !params.iter().any(|p| p.name == "self") {
                params.insert(0, Param {
                    name: "self".to_string(),
                    param_type: rec.clone(),
                    default_value: None,
                    is_consume: consumes_self,
                });
            }
        }

        let return_type = if self.match_tok(&TokenKind::Arrow) {
            self.parse_type()?
        } else {
            Type::Void
        };

        // Parse optional header contract clauses (`pre ...`, `post [r:] ...`)
        let mut preconditions = Vec::new();
        let mut postconditions = Vec::new();
        while self.check(&TokenKind::Pre) || self.check(&TokenKind::Post) {
            let is_post = self.advance().kind == TokenKind::Post;
            let clause = self.parse_contract_clause(is_post)?;
            if is_post {
                postconditions.push(clause);
            } else {
                preconditions.push(clause);
            }
        }

        // Single-expression Kotlin-style function: `fn name(...) -> T = expr`
        let body = if self.match_tok(&TokenKind::Eq) {
            let expr = self.parse_expr()?;
            vec![if return_type == Type::Void {
                Stmt::Expr(expr)
            } else {
                Stmt::Return(Some(expr))
            }]
        } else if self.check(&TokenKind::LBrace) {
            self.parse_brace_block()?
        } else {
            self.expect(&TokenKind::Colon, "Expected ':', '{', or '=' before function body")?;
            if self.match_tok(&TokenKind::Newline) {
                self.expect(&TokenKind::Indent, "Expected indented block")?;
                // Also allow Python-indented `pre`/`post` clauses at the top of the function block
                while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
                    self.skip_newlines();
                    if self.check(&TokenKind::Pre) {
                        self.advance();
                        preconditions.push(self.parse_contract_clause(false)?);
                        self.skip_newlines();
                    } else if self.check(&TokenKind::Post) {
                        self.advance();
                        postconditions.push(self.parse_contract_clause(true)?);
                        self.skip_newlines();
                    } else {
                        break;
                    }
                }
                let mut stmts = Vec::new();
                while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
                    self.skip_newlines();
                    if self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                        break;
                    }
                    stmts.push(self.parse_stmt()?);
                    self.skip_newlines();
                }
                self.match_tok(&TokenKind::Dedent);
                stmts
            } else {
                vec![self.parse_stmt()?]
            }
        };

        Ok(FunctionDef {
            name,
            receiver: receiver.clone(),
            params,
            return_type,
            preconditions,
            postconditions,
            body,
            is_async,
            is_static: (!takes_self) || receiver.is_some(),
            is_inline,
            takes_self,
            consumes_self,
            thread_affinity: None,
            deleted_reason: None,
            deprecated_reason: None,
        })
    }

    fn resolve_generic_type(ident: &str, type_args: Vec<Type>) -> Type {
        let leaf = ident.rsplit('.').next().unwrap_or(ident);
        match (leaf, type_args.as_slice()) {
            ("List", [Type::I32]) => Type::Custom("IntList".to_string()),
            ("List", [Type::F32]) => Type::Custom("FloatList".to_string()),
            ("List", [_]) => Type::Custom("ArrayList".to_string()),
            ("Map", [Type::I32, Type::I32]) => Type::Custom("IntIntMap".to_string()),
            ("Map", [Type::I32, _]) => Type::Custom("IntObjMap".to_string()),
            ("Map", [_, _]) => Type::Custom("HashMap".to_string()),
            ("LruCache", _) => Type::Custom("LruCache".to_string()),
            ("RingBuffer", _) => Type::Custom("RingBuffer".to_string()),
            _ => Type::Generic(ident.to_string(), type_args),
        }
    }

    fn ident_to_type(ident: &str) -> Type {
        match ident {
            "void" | "None" => Type::Void,
            "bool" => Type::Bool,
            "i8" => Type::I8,
            "u8" => Type::U8,
            "i16" => Type::I16,
            "u16" => Type::U16,
            "i32" | "int" => Type::I32,
            "i64" | "long" => Type::I64,
            "f32" | "float" => Type::F32,
            "f64" | "double" => Type::F64,
            "str" | "String" => Type::Str,
            other => Type::Custom(other.to_string()),
        }
    }

    fn parse_type(&mut self) -> Result<Type, String> {
        if self.match_tok(&TokenKind::Bang) {
            let inner = self.parse_type()?;
            return Ok(Type::ErrorUnion(Box::new(inner)));
        }

        if self.match_tok(&TokenKind::Amp) {
            let is_mut = self.match_tok(&TokenKind::Mut);
            let inner = self.parse_type()?;
            return Ok(Type::Ref(Box::new(inner), is_mut));
        }

        if self.match_tok(&TokenKind::LBracket) {
            let inner = self.parse_type()?;
            self.expect(&TokenKind::RBracket, "Expected ']' for array type")?;
            return Ok(Type::Array(Box::new(inner)));
        }

        let mut ident = match Self::token_to_ident(&self.advance().kind) {
            Some(n) => n,
            None => return Err(format!("Expected type name, got {:?}", self.peek().kind)),
        };
        while self.match_tok(&TokenKind::Dot) {
            let next = match Self::token_to_ident(&self.advance().kind) {
                Some(n) => n,
                None => return Err(format!("Expected nested type name after '.', got {:?}", self.peek().kind)),
            };
            ident.push('.');
            ident.push_str(&next);
        }

        let base_ty = if self.match_tok(&TokenKind::Lt) {
            let mut type_args = Vec::new();
            while !self.check(&TokenKind::Gt) && !self.check(&TokenKind::Eof) {
                type_args.push(self.parse_type()?);
                if !self.match_tok(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::Gt, "Expected '>' after generic type arguments")?;
            Self::resolve_generic_type(&ident, type_args)
        } else {
            Self::ident_to_type(&ident)
        };

        // Swift 6 / Zig typed error union: `T ! ErrorSet`
        if self.check(&TokenKind::Bang)
            && self.peek_next().map_or(false, |t| Self::is_ident_token(&t.kind))
        {
            self.advance(); // '!'
            let err_set = self.expect_ident("Expected error set type after '!'")?;
            return Ok(Type::TypedErrorUnion(Box::new(base_ty), err_set));
        }

        Ok(base_ty)
    }

    fn parse_block_after_newline(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(&TokenKind::Newline, "Expected newline after ':'")?;
        self.expect(&TokenKind::Indent, "Expected indented block")?;

        let mut stmts = Vec::new();
        while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
            self.skip_newlines();
            if self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                break;
            }
            stmts.push(self.parse_stmt()?);
            self.skip_newlines();
        }
        self.match_tok(&TokenKind::Dedent);
        Ok(stmts)
    }

    fn parse_brace_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(&TokenKind::LBrace, "Expected '{'")?;
        let mut stmts = Vec::new();
        let mut indent_depth = 0usize;
        loop {
            self.skip_newlines();
            while self.match_tok(&TokenKind::Indent) {
                indent_depth += 1;
            }
            while indent_depth > 0 && self.match_tok(&TokenKind::Dedent) {
                indent_depth -= 1;
            }
            self.skip_newlines();
            if self.match_tok(&TokenKind::RBrace) {
                while indent_depth > 0 && self.match_tok(&TokenKind::Dedent) {
                    indent_depth -= 1;
                }
                break;
            }
            if self.check(&TokenKind::Eof) {
                return Err("Unterminated '{' block".to_string());
            }
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        if self.check(&TokenKind::LBrace) {
            self.parse_brace_block()
        } else if self.check(&TokenKind::Newline) {
            self.parse_block_after_newline()
        } else {
            Ok(vec![self.parse_stmt()?])
        }
    }

    fn compound_op(&mut self) -> Option<BinaryOp> {
        let op = match &self.peek().kind {
            TokenKind::PlusEq => BinaryOp::Add,
            TokenKind::MinusEq => BinaryOp::Sub,
            TokenKind::StarEq => BinaryOp::Mul,
            TokenKind::SlashEq => BinaryOp::Div,
            _ => return None,
        };
        self.advance();
        Some(op)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        match &self.peek().kind {
            TokenKind::Defer => {
                self.advance();
                let inner = self.parse_stmt()?;
                Ok(Stmt::Defer(Box::new(inner)))
            }
            TokenKind::ErrDefer => {
                self.advance();
                let inner = self.parse_stmt()?;
                Ok(Stmt::ErrDefer(Box::new(inner)))
            }
            TokenKind::Guard => {
                self.advance();
                let is_val_or_let = matches!(&self.peek().kind, TokenKind::Ident(s) if s == "val" || s == "let");
                if is_val_or_let {
                    self.advance();
                    let target = self.expect_ident("Expected variable name in guard")?;
                    let explicit_type = if self.match_tok(&TokenKind::Colon) {
                        Some(self.parse_type()?)
                    } else {
                        None
                    };
                    self.expect(&TokenKind::Eq, "Expected '=' in guard binding")?;
                    let value = self.parse_expr()?;
                    self.expect(&TokenKind::Else, "Expected 'else' after guard binding")?;
                    self.expect(&TokenKind::Colon, "Expected ':' after guard else")?;
                    let else_branch = self.parse_block()?;
                    Ok(Stmt::GuardLet {
                        target,
                        explicit_type,
                        value,
                        else_branch,
                    })
                } else if Self::is_ident_token(&self.peek().kind)
                    && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Eq))
                {
                    let target = self.expect_ident("Expected variable name in guard")?;
                    self.expect(&TokenKind::Eq, "Expected '=' in guard binding")?;
                    let value = self.parse_expr()?;
                    self.expect(&TokenKind::Else, "Expected 'else' after guard binding")?;
                    self.expect(&TokenKind::Colon, "Expected ':' after guard else")?;
                    let else_branch = self.parse_block()?;
                    Ok(Stmt::GuardLet {
                        target,
                        explicit_type: None,
                        value,
                        else_branch,
                    })
                } else {
                    let cond = self.parse_expr()?;
                    self.expect(&TokenKind::Else, "Expected 'else' after guard condition")?;
                    self.expect(&TokenKind::Colon, "Expected ':' after guard else")?;
                    let else_branch = self.parse_block()?;
                    Ok(Stmt::Guard { cond, else_branch })
                }
            }
            TokenKind::Throw => {
                self.advance();
                let expr = self.parse_expr()?;
                Ok(Stmt::Throw(expr))
            }
            TokenKind::Ident(s) if s == "throw" => {
                self.advance();
                let expr = self.parse_expr()?;
                Ok(Stmt::Throw(expr))
            }
            TokenKind::With => {
                self.advance();
                let target = self.parse_expr()?;
                self.expect(&TokenKind::Colon, "Expected ':' after 'with <expr>'")?;
                let body = self.parse_block()?;
                Ok(Stmt::With { target, body })
            }
            TokenKind::If => self.parse_if(),
            TokenKind::When => self.parse_when(),
            TokenKind::Ident(s)
                if s == "match"
                    && !matches!(
                        self.peek_next().map(|t| &t.kind),
                        Some(TokenKind::Eq | TokenKind::LParen | TokenKind::Dot | TokenKind::PlusEq)
                    ) =>
            {
                self.parse_when()
            }
            TokenKind::While => self.parse_while(),
            TokenKind::For => self.parse_for(),
            TokenKind::Comptime
                if matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::For)) =>
            {
                self.parse_comptime_for()
            }
            TokenKind::Break => {
                self.advance();
                Ok(Stmt::Break)
            }
            TokenKind::Continue => {
                self.advance();
                Ok(Stmt::Continue)
            }
            TokenKind::Try
                if matches!(
                    self.peek_next().map(|t| &t.kind),
                    Some(TokenKind::Colon) | Some(TokenKind::LBrace)
                ) =>
            {
                self.parse_try_catch()
            }
            TokenKind::Lock => {
                self.advance();
                let obj = self.parse_expr()?;
                self.expect(&TokenKind::Colon, "Expected ':' after lock expression")?;
                let body = self.parse_block()?;
                Ok(Stmt::Lock { obj, body })
            }
            TokenKind::Assert => {
                self.advance();
                let cond = self.parse_expr()?;
                let message = if self.match_tok(&TokenKind::Comma) {
                    match self.advance().kind {
                        TokenKind::StringLit(s) => Some(s),
                        t => return Err(format!("Expected assertion message string, got {:?}", t)),
                    }
                } else {
                    None
                };
                Ok(Stmt::ContractAssert { cond, message })
            }
            TokenKind::Arena if matches!(self.peek_next().map(|t| &t.kind), Some(k) if Self::is_ident_token(k)) => {
                self.advance(); // 'arena'
                let name = self.expect_ident("Expected arena allocator name")?;
                self.expect(&TokenKind::Colon, "Expected ':' after arena name")?;
                let body = self.parse_block()?;
                Ok(Stmt::Arena { name, body })
            }
            TokenKind::Asm if matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Colon)) => {
                self.advance(); // 'asm'
                self.expect(&TokenKind::Colon, "Expected ':' after 'asm'")?;
                self.expect(&TokenKind::Newline, "Expected newline after 'asm:'")?;
                self.expect(&TokenKind::Indent, "Expected indented Dalvik assembly block")?;
                let mut lines = Vec::new();
                while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
                    if self.match_tok(&TokenKind::Newline) {
                        continue;
                    }
                    let mut line_tokens = Vec::new();
                    while !self.check(&TokenKind::Newline) && !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
                        let t = self.advance();
                        match t.kind {
                            TokenKind::Ident(s) => line_tokens.push(s),
                            TokenKind::Return => line_tokens.push("return".to_string()),
                            TokenKind::Throw => line_tokens.push("throw".to_string()),
                            TokenKind::Const => line_tokens.push("const".to_string()),
                            TokenKind::If => line_tokens.push("if".to_string()),
                            TokenKind::Else => line_tokens.push("else".to_string()),
                            TokenKind::In => line_tokens.push("in".to_string()),
                            TokenKind::Is => line_tokens.push("is".to_string()),
                            TokenKind::Static => line_tokens.push("static".to_string()),
                            TokenKind::Class => line_tokens.push("class".to_string()),
                            TokenKind::Object => line_tokens.push("object".to_string()),
                            TokenKind::Null => line_tokens.push("null".to_string()),
                            TokenKind::True => line_tokens.push("true".to_string()),
                            TokenKind::False => line_tokens.push("false".to_string()),
                            TokenKind::IntLit(n) => line_tokens.push(n.to_string()),
                            TokenKind::StringLit(s) => line_tokens.push(format!("\"{}\"", s)),
                            TokenKind::Comma => line_tokens.push(",".to_string()),
                            TokenKind::Colon => line_tokens.push(":".to_string()),
                            TokenKind::Semicolon => line_tokens.push(";".to_string()),
                            TokenKind::Slash => line_tokens.push("/".to_string()),
                            TokenKind::Minus => line_tokens.push("-".to_string()),
                            TokenKind::Plus => line_tokens.push("+".to_string()),
                            TokenKind::Arrow => line_tokens.push("->".to_string()),
                            TokenKind::LBrace => line_tokens.push("{".to_string()),
                            TokenKind::RBrace => line_tokens.push("}".to_string()),
                            _ => {}
                        }
                    }
                    if !line_tokens.is_empty() {
                        lines.push(line_tokens.join(" "));
                    }
                    self.match_tok(&TokenKind::Newline);
                }
                self.match_tok(&TokenKind::Dedent);
                Ok(Stmt::Asm(lines))
            }
            TokenKind::Return => {
                self.advance();
                if self.check(&TokenKind::Newline) || self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                    Ok(Stmt::Return(None))
                } else {
                    let expr = self.parse_expr()?;
                    Ok(Stmt::Return(Some(expr)))
                }
            }
            TokenKind::Ident(s)
                if (s == "val" || s == "let")
                    && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::LParen)) =>
            {
                self.advance();
                self.advance();
                let mut names = Vec::new();
                while !self.check(&TokenKind::RParen) && !self.check(&TokenKind::Eof) {
                    names.push(self.expect_ident("Expected variable name in destructuring")?);
                    if !self.match_tok(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RParen, "Expected ')' in destructuring")?;
                self.expect(&TokenKind::Eq, "Expected '=' in destructuring declaration")?;
                let value = self.parse_expr()?;
                return Ok(Stmt::Destructure { names, value });
            }
            TokenKind::Ident(s)
                if (s == "val" || s == "let" || s == "var")
                    && (self.peek_next().map(|t| Self::is_ident_token(&t.kind)).unwrap_or(false)
                        || matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Mut))) =>
            {
                self.advance();
                self.match_tok(&TokenKind::Mut);
                let name = self.expect_ident("Expected variable name")?;
                let explicit_type = if self.match_tok(&TokenKind::Colon) {
                    Some(self.parse_type()?)
                } else {
                    None
                };
                self.expect(&TokenKind::Eq, "Expected '=' in variable declaration")?;
                let value = self.parse_expr()?;
                self.match_tok(&TokenKind::Semicolon);
                return Ok(Stmt::Assign {
                    target: name,
                    explicit_type,
                    value,
                });
            }
            TokenKind::Mut
                if self.peek_next().map(|t| Self::is_ident_token(&t.kind)).unwrap_or(false) =>
            {
                self.advance();
                let name = self.expect_ident("Expected variable name")?;
                let explicit_type = if self.match_tok(&TokenKind::Colon) {
                    Some(self.parse_type()?)
                } else {
                    None
                };
                self.expect(&TokenKind::Eq, "Expected '=' in mutable variable declaration")?;
                let value = self.parse_expr()?;
                self.match_tok(&TokenKind::Semicolon);
                return Ok(Stmt::Assign {
                    target: name,
                    explicit_type,
                    value,
                });
            }
            ref k if Self::is_ident_token(k) => {
                // Could be `x = expr`, `x: T = expr`, `x += expr`, `a.b = expr`, `arr[i] = expr`, or an expr stmt
                if let Some(next) = self.peek_next() {
                    let is_typed_assign = next.kind == TokenKind::Colon
                        && !matches!(self.peek_at(2).map(|t| &t.kind), Some(TokenKind::Newline));
                    if next.kind == TokenKind::Eq || is_typed_assign {
                        let name = self.expect_ident("Expected variable name")?;
                        let explicit_type = if self.match_tok(&TokenKind::Colon) {
                            Some(self.parse_type()?)
                        } else {
                            None
                        };
                        self.expect(&TokenKind::Eq, "Expected '=' in variable assignment")?;
                        let value = self.parse_expr()?;
                        return Ok(Stmt::Assign {
                            target: name,
                            explicit_type,
                            value,
                        });
                    }
                    if matches!(
                        next.kind,
                        TokenKind::PlusEq | TokenKind::MinusEq | TokenKind::StarEq | TokenKind::SlashEq
                    ) {
                        let name = self.expect_ident("Expected variable name")?;
                        let op = self.compound_op().unwrap();
                        let rhs = self.parse_expr()?;
                        return Ok(Stmt::Assign {
                            target: name.clone(),
                            explicit_type: None,
                            value: Expr::Binary {
                                op,
                                left: Box::new(Expr::Ident(name)),
                                right: Box::new(rhs),
                            },
                        });
                    }
                }
                let expr = self.parse_expr()?;
                if self.match_tok(&TokenKind::Colon) {
                    return self.parse_scoped_dsl_block(expr);
                }
                if self.match_tok(&TokenKind::Eq) {
                    match expr {
                        Expr::MemberAccess { object, member } => {
                            let value = self.parse_expr()?;
                            return Ok(Stmt::MemberAssign {
                                object: *object,
                                member,
                                value,
                            });
                        }
                        Expr::ArrayAccess { array, index } => {
                            let value = self.parse_expr()?;
                            return Ok(Stmt::ArrayAssign {
                                array: *array,
                                index: *index,
                                value,
                            });
                        }
                        _ => return Err("Invalid assignment target".to_string()),
                    }
                }
                if let Some(op) = self.compound_op() {
                    let rhs = self.parse_expr()?;
                    match expr {
                        Expr::MemberAccess { object, member } => {
                            let left = Expr::MemberAccess {
                                object: object.clone(),
                                member: member.clone(),
                            };
                            return Ok(Stmt::MemberAssign {
                                object: *object,
                                member,
                                value: Expr::Binary {
                                    op,
                                    left: Box::new(left),
                                    right: Box::new(rhs),
                                },
                            });
                        }
                        Expr::ArrayAccess { array, index } => {
                            let left = Expr::ArrayAccess {
                                array: array.clone(),
                                index: index.clone(),
                            };
                            return Ok(Stmt::ArrayAssign {
                                array: *array,
                                index: *index,
                                value: Expr::Binary {
                                    op,
                                    left: Box::new(left),
                                    right: Box::new(rhs),
                                },
                            });
                        }
                        _ => return Err("Invalid compound assignment target".to_string()),
                    }
                }
                Ok(Stmt::Expr(expr))
            }
            _ => {
                let expr = self.parse_expr()?;
                if self.match_tok(&TokenKind::Colon) {
                    return self.parse_scoped_dsl_block(expr);
                }
                Ok(Stmt::Expr(expr))
            }
        }
    }

    fn parse_scoped_dsl_block(&mut self, header: Expr) -> Result<Stmt, String> {
        let body = self.parse_block()?;
        self.when_counter += 1;
        let id = self.when_counter;

        let map_canvas_op = |m: &str| -> Option<&'static str> {
            match m {
                "withSave" => Some(""),
                "withTranslation" => Some("translate"),
                "withScale" => Some("scale"),
                "withRotation" => Some("rotate"),
                "withClipPath" => Some("clipPath"),
                "withClipRect" => Some("clipRect"),
                _ => None,
            }
        };

        match header {
            Expr::MemberAccess { object, member } if map_canvas_op(&member).is_some() => {
                let save_var = format!("__gfx_save_{}", id);
                let mut stmts = Vec::with_capacity(body.len() + 2);
                stmts.push(Stmt::Assign {
                    target: save_var.clone(),
                    explicit_type: Some(Type::I32),
                    value: Expr::Call {
                        callee: Box::new(Expr::MemberAccess {
                            object: object.clone(),
                            member: "save".to_string(),
                        }),
                        args: Vec::new(),
                    },
                });
                stmts.extend(body);
                stmts.push(Stmt::Expr(Expr::Call {
                    callee: Box::new(Expr::MemberAccess {
                        object,
                        member: "restoreToCount".to_string(),
                    }),
                    args: vec![Expr::Ident(save_var)],
                }));
                Ok(Stmt::Block(stmts))
            }
            Expr::Call { callee, args } => match *callee {
                Expr::MemberAccess { object, member } if member == "measure" => {
                    let t0_var = format!("__bench_t0_{}", id);
                    let mut stmts = Vec::with_capacity(body.len() + 2);
                    stmts.push(Stmt::Assign {
                        target: t0_var.clone(),
                        explicit_type: Some(Type::I64),
                        value: Expr::Call {
                            callee: Box::new(Expr::MemberAccess {
                                object: object.clone(),
                                member: "nowNs".to_string(),
                            }),
                            args: Vec::new(),
                        },
                    });
                    let mut end_args = vec![Expr::Ident(t0_var)];
                    if let Some(label_arg) = args.into_iter().next() {
                        end_args.push(label_arg);
                    }
                    stmts.push(Stmt::Defer(Box::new(Stmt::Expr(Expr::Call {
                        callee: Box::new(Expr::MemberAccess {
                            object,
                            member: "endMeasureUs".to_string(),
                        }),
                        args: end_args,
                    }))));
                    stmts.extend(body);
                    Ok(Stmt::Block(stmts))
                }
                Expr::MemberAccess { object, member } if map_canvas_op(&member).is_some() => {
                    let op_name = map_canvas_op(&member).unwrap();
                    let save_var = format!("__gfx_save_{}", id);
                    let mut stmts = Vec::with_capacity(body.len() + 3);
                    stmts.push(Stmt::Assign {
                        target: save_var.clone(),
                        explicit_type: Some(Type::I32),
                        value: Expr::Call {
                            callee: Box::new(Expr::MemberAccess {
                                object: object.clone(),
                                member: "save".to_string(),
                            }),
                            args: Vec::new(),
                        },
                    });
                    if !op_name.is_empty() {
                        stmts.push(Stmt::Expr(Expr::Call {
                            callee: Box::new(Expr::MemberAccess {
                                object: object.clone(),
                                member: op_name.to_string(),
                            }),
                            args,
                        }));
                    }
                    stmts.extend(body);
                    stmts.push(Stmt::Expr(Expr::Call {
                        callee: Box::new(Expr::MemberAccess {
                            object,
                            member: "restoreToCount".to_string(),
                        }),
                        args: vec![Expr::Ident(save_var)],
                    }));
                    Ok(Stmt::Block(stmts))
                }
                Expr::Ident(member) if map_canvas_op(&member).is_some() => {
                    let op_name = map_canvas_op(&member).unwrap();
                    let save_var = format!("__gfx_save_{}", id);
                    let mut stmts = Vec::with_capacity(body.len() + 3);
                    stmts.push(Stmt::Assign {
                        target: save_var.clone(),
                        explicit_type: Some(Type::I32),
                        value: Expr::Call {
                            callee: Box::new(Expr::Ident("save".to_string())),
                            args: Vec::new(),
                        },
                    });
                    if !op_name.is_empty() {
                        stmts.push(Stmt::Expr(Expr::Call {
                            callee: Box::new(Expr::Ident(op_name.to_string())),
                            args,
                        }));
                    }
                    stmts.extend(body);
                    stmts.push(Stmt::Expr(Expr::Call {
                        callee: Box::new(Expr::Ident("restoreToCount".to_string())),
                        args: vec![Expr::Ident(save_var)],
                    }));
                    Ok(Stmt::Block(stmts))
                }
                other => Err(format!("Unsupported scoped block target {:?}", other)),
            },
            Expr::Ident(member) if map_canvas_op(&member).is_some() => {
                let save_var = format!("__gfx_save_{}", id);
                let mut stmts = Vec::with_capacity(body.len() + 2);
                stmts.push(Stmt::Assign {
                    target: save_var.clone(),
                    explicit_type: Some(Type::I32),
                    value: Expr::Call {
                        callee: Box::new(Expr::Ident("save".to_string())),
                        args: Vec::new(),
                    },
                });
                stmts.extend(body);
                stmts.push(Stmt::Expr(Expr::Call {
                    callee: Box::new(Expr::Ident("restoreToCount".to_string())),
                    args: vec![Expr::Ident(save_var)],
                }));
                Ok(Stmt::Block(stmts))
            }
            other => Err(format!("Unsupported scoped block target {:?}", other)),
        }
    }

    fn parse_comptime_for(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'comptime'
        self.advance(); // 'for'
        let var = self.expect_ident("Expected loop variable name after 'comptime for'")?;
        self.expect(&TokenKind::In, "Expected 'in' after comptime for variable")?;
        let func_name = self.expect_ident("Expected 'fieldsOf' after 'in'")?;
        if func_name != "fieldsOf" {
            return Err(format!("Expected 'fieldsOf(Type)' in comptime for, got '{}'", func_name));
        }
        self.expect(&TokenKind::LParen, "Expected '(' after 'fieldsOf'")?;
        let target_type = self.expect_ident("Expected type name inside fieldsOf(...)")?;
        self.expect(&TokenKind::RParen, "Expected ')' after type name in fieldsOf(...)")?;
        if !self.check(&TokenKind::LBrace) {
            self.expect(&TokenKind::Colon, "Expected ':' or '{' after comptime for header")?;
        }
        let body = self.parse_block()?;
        Ok(Stmt::ComptimeFor {
            var,
            target_type,
            body,
        })
    }

    fn parse_when(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'when' or 'match'
        let subject = if !self.check(&TokenKind::Colon) {
            Some(self.parse_expr()?)
        } else {
            None
        };
        self.expect(&TokenKind::Colon, "Expected ':' after 'when'/'match'")?;
        self.expect(&TokenKind::Newline, "Expected newline after ':' in 'when'/'match'")?;
        self.expect(&TokenKind::Indent, "Expected indented 'when'/'match' branches")?;

        let (subj_var, assign_subj) = match &subject {
            Some(Expr::Ident(name)) => (Some(name.clone()), false),
            Some(_) => {
                self.when_counter += 1;
                (Some(format!("__when_subj_{}", self.when_counter)), true)
            }
            None => (None, false),
        };

        struct WhenBranch {
            binding: Option<(String, Type)>,
            cond: Expr,
            body: Vec<Stmt>,
        }

        let mut branches: Vec<WhenBranch> = Vec::new();
        let mut else_branch: Option<Vec<Stmt>> = None;
        let mut covered_variants: Vec<String> = Vec::new();

        while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
            self.skip_newlines();
            if self.check(&TokenKind::Dedent) || self.check(&TokenKind::Eof) {
                break;
            }
            if self.match_tok(&TokenKind::Else)
                || matches!(&self.peek().kind, TokenKind::Ident(s) if s == "default")
            {
                if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "default") {
                    self.advance();
                }
                if !self.match_tok(&TokenKind::Arrow) {
                    self.expect(&TokenKind::Colon, "Expected '->' or ':' after 'else'/'default'")?;
                }
                let body = self.parse_block()?;
                else_branch = Some(body);
                self.skip_newlines();
                continue;
            }

            // Optional `case` keyword for match-style branches
            let had_case = if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "case") {
                self.advance();
                true
            } else {
                false
            };

            let mut patterns = Vec::new();
            let mut branch_binding: Option<(String, Type)> = None;
            let mut branch_variants: Vec<String> = Vec::new();

            loop {
                let pat_cond = if let Some(ref sv) = subj_var {
                    if self.match_tok(&TokenKind::Is) {
                        let negated = self.match_tok(&TokenKind::Not);
                        let target = self.parse_type()?;
                        if !negated
                            && Self::is_ident_token(&self.peek().kind)
                            && !self.check(&TokenKind::If)
                        {
                            let bname = self.expect_ident("Expected binding name")?;
                            branch_binding = Some((bname.clone(), target.clone()));
                            Expr::Binary {
                                op: BinaryOp::Ne,
                                left: Box::new(Expr::Ident(bname)),
                                right: Box::new(Expr::Literal(Literal::Null)),
                            }
                        } else {
                            Expr::IsType {
                                expr: Box::new(Expr::Ident(sv.clone())),
                                target,
                                negated,
                            }
                        }
                    } else if self.check(&TokenKind::Not)
                        && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Is))
                    {
                        self.advance();
                        self.advance();
                        let target = self.parse_type()?;
                        Expr::IsType {
                            expr: Box::new(Expr::Ident(sv.clone())),
                            target,
                            negated: true,
                        }
                    } else if had_case
                        && Self::is_ident_token(&self.peek().kind)
                        && self.peek_next().map_or(false, |t| Self::is_ident_token(&t.kind))
                    {
                        // `case TypeName binding [if guard]:`
                        let target = self.parse_type()?;
                        let bname = self.expect_ident("Expected binding name after type pattern")?;
                        branch_binding = Some((bname.clone(), target));
                        Expr::Binary {
                            op: BinaryOp::Ne,
                            left: Box::new(Expr::Ident(bname)),
                            right: Box::new(Expr::Literal(Literal::Null)),
                        }
                    } else {
                        let pat = self.parse_expr()?;
                        fn split_or_patterns(e: Expr, out: &mut Vec<Expr>) {
                            if let Expr::Binary {
                                op: BinaryOp::Or,
                                left,
                                right,
                            } = e
                            {
                                split_or_patterns(*left, out);
                                split_or_patterns(*right, out);
                            } else {
                                out.push(e);
                            }
                        }
                        let mut sub_pats = Vec::new();
                        split_or_patterns(pat, &mut sub_pats);
                        let mut sub_conds = Vec::with_capacity(sub_pats.len());
                        for sp in sub_pats {
                            if let Expr::MemberAccess { member, .. } = &sp {
                                branch_variants.push(member.clone());
                            } else if let Expr::Error(err_name) = &sp {
                                branch_variants.push(err_name.clone());
                            }
                            sub_conds.push(Expr::Binary {
                                op: BinaryOp::Eq,
                                left: Box::new(Expr::Ident(sv.clone())),
                                right: Box::new(sp),
                            });
                        }
                        sub_conds
                            .into_iter()
                            .reduce(|acc, e| Expr::Logical {
                                op: LogicalOp::Or,
                                left: Box::new(acc),
                                right: Box::new(e),
                            })
                            .unwrap()
                    }
                } else {
                    self.parse_expr()?
                };
                patterns.push(pat_cond);
                if !self.match_tok(&TokenKind::Comma) && !self.match_tok(&TokenKind::Pipe) {
                    break;
                }
            }

            let mut cond = patterns
                .into_iter()
                .reduce(|acc, e| Expr::Logical {
                    op: LogicalOp::Or,
                    left: Box::new(acc),
                    right: Box::new(e),
                })
                .unwrap();

            // Kotlin 2.2 guard condition: `if <guard_expr>`
            let has_guard = if self.match_tok(&TokenKind::If) {
                let guard_expr = self.parse_expr()?;
                cond = Expr::Logical {
                    op: LogicalOp::And,
                    left: Box::new(cond),
                    right: Box::new(guard_expr),
                };
                true
            } else {
                false
            };

            if !has_guard {
                covered_variants.extend(branch_variants);
            }

            if !self.match_tok(&TokenKind::Arrow) {
                self.expect(&TokenKind::Colon, "Expected '->' or ':' after 'when'/'match' pattern")?;
            }
            let body = self.parse_block()?;
            branches.push(WhenBranch {
                binding: branch_binding,
                cond,
                body,
            });
            self.skip_newlines();
        }
        self.match_tok(&TokenKind::Dedent);

        let has_else = else_branch.is_some();
        let mut tail = else_branch;
        for br in branches.into_iter().rev() {
            if let (Some((bname, bty)), Some(sv)) = (br.binding, &subj_var) {
                let bind_stmt = Stmt::Assign {
                    target: bname,
                    explicit_type: Some(bty.clone()),
                    value: Expr::SafeCast {
                        expr: Box::new(Expr::Ident(sv.clone())),
                        target: bty,
                    },
                };
                let if_stmt = Stmt::If {
                    cond: br.cond,
                    then_branch: br.body,
                    else_branch: tail,
                };
                tail = Some(vec![Stmt::Block(vec![bind_stmt, if_stmt])]);
            } else {
                let if_stmt = Stmt::If {
                    cond: br.cond,
                    then_branch: br.body,
                    else_branch: tail,
                };
                tail = Some(vec![if_stmt]);
            }
        }
        let if_chain = match tail {
            Some(mut v) if v.len() == 1 => v.remove(0),
            Some(v) => Stmt::Block(v),
            None => Stmt::Block(Vec::new()),
        };

        let final_stmt = if assign_subj {
            if let (Some(subj_expr), Some(sv)) = (&subject, &subj_var) {
                Stmt::Block(vec![
                    Stmt::Assign {
                        target: sv.clone(),
                        explicit_type: None,
                        value: subj_expr.clone(),
                    },
                    if_chain,
                ])
            } else {
                if_chain
            }
        } else {
            if_chain
        };

        if let Some(subj_expr) = subject {
            return Ok(Stmt::ExhaustiveWhen {
                subject: subj_expr,
                covered_variants,
                has_else,
                desugared: Box::new(final_stmt),
            });
        }
        Ok(final_stmt)
    }

    fn is_if_let_start(&self) -> bool {
        matches!(&self.peek().kind, TokenKind::Ident(s) if s == "let" || s == "val")
            && self.peek_next().map_or(false, |t| Self::is_ident_token(&t.kind))
    }

    fn parse_if_let_part(&mut self) -> Result<IfCondPart, String> {
        self.advance(); // 'let' / 'val'
        let name = self.expect_ident("Expected variable name in 'if let'")?;
        let explicit_type = if self.match_tok(&TokenKind::Colon) {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "Expected '=' in 'if let' binding")?;
        // Parse expression up to top-level `and`/`&&` so chains like `if let a = f() and a > 0 and let b = g(a):` split cleanly
        let value = self.parse_equality()?;
        Ok(IfCondPart::Let {
            name,
            explicit_type,
            value,
        })
    }

    fn parse_if(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'if' or 'elif'

        // Check for Rust 2024 `if let` chains (e.g. `if let bmp = f() and not bmp.isRecycled() and let sh = g(bmp):`)
        if self.is_if_let_start() {
            let mut parts = Vec::new();
            parts.push(self.parse_if_let_part()?);
            while self.match_tok(&TokenKind::AndAnd) {
                if self.is_if_let_start() {
                    parts.push(self.parse_if_let_part()?);
                } else {
                    parts.push(IfCondPart::Expr(self.parse_equality()?));
                }
            }
            if !self.check(&TokenKind::LBrace) {
                self.expect(&TokenKind::Colon, "Expected ':' or '{' after if let chain")?;
            }
            let then_branch = self.parse_block()?;
            self.skip_newlines();
            let else_branch = if self.check(&TokenKind::Elif) {
                Some(vec![self.parse_if()?])
            } else if self.match_tok(&TokenKind::Else) {
                if self.check(&TokenKind::If) {
                    Some(vec![self.parse_if()?])
                } else {
                    if !self.check(&TokenKind::LBrace) {
                        self.expect(&TokenKind::Colon, "Expected ':' or '{' after else")?;
                    }
                    Some(self.parse_block()?)
                }
            } else {
                None
            };
            return Ok(Stmt::IfChain {
                parts,
                then_branch,
                else_branch,
            });
        }

        let first_cond = self.parse_expr()?;
        // Also support `if cond and let x = expr:` where `and let` follows a boolean condition
        if self.match_tok(&TokenKind::AndAnd) && self.is_if_let_start() {
            let mut parts = vec![IfCondPart::Expr(first_cond)];
            parts.push(self.parse_if_let_part()?);
            while self.match_tok(&TokenKind::AndAnd) {
                if self.is_if_let_start() {
                    parts.push(self.parse_if_let_part()?);
                } else {
                    parts.push(IfCondPart::Expr(self.parse_equality()?));
                }
            }
            if !self.check(&TokenKind::LBrace) {
                self.expect(&TokenKind::Colon, "Expected ':' or '{' after if let chain")?;
            }
            let then_branch = self.parse_block()?;
            self.skip_newlines();
            let else_branch = if self.check(&TokenKind::Elif) {
                Some(vec![self.parse_if()?])
            } else if self.match_tok(&TokenKind::Else) {
                if self.check(&TokenKind::If) {
                    Some(vec![self.parse_if()?])
                } else {
                    if !self.check(&TokenKind::LBrace) {
                        self.expect(&TokenKind::Colon, "Expected ':' or '{' after else")?;
                    }
                    Some(self.parse_block()?)
                }
            } else {
                None
            };
            return Ok(Stmt::IfChain {
                parts,
                then_branch,
                else_branch,
            });
        }

        let cond = first_cond;
        if !self.check(&TokenKind::LBrace) {
            self.expect(&TokenKind::Colon, "Expected ':' or '{' after if condition")?;
        }
        let then_branch = self.parse_block()?;

        self.skip_newlines();
        let else_branch = if self.check(&TokenKind::Elif) {
            Some(vec![self.parse_if()?])
        } else if self.match_tok(&TokenKind::Else) {
            if self.check(&TokenKind::If) {
                Some(vec![self.parse_if()?])
            } else {
                if !self.check(&TokenKind::LBrace) {
                    self.expect(&TokenKind::Colon, "Expected ':' or '{' after else")?;
                }
                Some(self.parse_block()?)
            }
        } else {
            None
        };

        Ok(Stmt::If {
            cond,
            then_branch,
            else_branch,
        })
    }

    fn parse_while(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'while'
        let cond = self.parse_expr()?;
        if !self.check(&TokenKind::LBrace) {
            self.expect(&TokenKind::Colon, "Expected ':' or '{' after while condition")?;
        }
        let body = self.parse_block()?;
        Ok(Stmt::While { cond, body })
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'for'
        let var = match self.advance().kind {
            TokenKind::Ident(n) => n,
            t => return Err(format!("Expected loop variable name after 'for', got {:?}", t)),
        };
        self.expect(&TokenKind::In, "Expected 'in' after loop variable")?;
        let start = self.parse_expr()?;
        if self.match_tok(&TokenKind::DotDot) {
            let end = self.parse_expr()?;
            if !self.check(&TokenKind::LBrace) {
                self.expect(&TokenKind::Colon, "Expected ':' or '{' after for range")?;
            }
            let body = self.parse_block()?;
            Ok(Stmt::For {
                var,
                start,
                end,
                body,
            })
        } else {
            if !self.check(&TokenKind::LBrace) {
                self.expect(&TokenKind::Colon, "Expected ':' or '{' after for iterable")?;
            }
            let body = self.parse_block()?;
            Ok(Stmt::ForEach {
                var,
                iterable: start,
                body,
            })
        }
    }

    fn parse_try_catch(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'try'
        let try_body = if self.check(&TokenKind::LBrace) {
            self.parse_block()?
        } else {
            self.expect(&TokenKind::Colon, "Expected ':' or '{' after 'try'")?;
            self.parse_block()?
        };
        self.skip_newlines();
        self.expect(&TokenKind::Catch, "Expected 'catch' after 'try' block")?;

        let catch_var = if let TokenKind::Ident(name) = &self.peek().kind.clone() {
            self.advance();
            Some(name.clone())
        } else {
            None
        };
        let catch_type = if self.match_tok(&TokenKind::As) {
            match self.advance().kind {
                TokenKind::Ident(t) => Some(t),
                other => return Err(format!("Expected exception type after 'as', got {:?}", other)),
            }
        } else {
            None
        };
        let catch_body = if self.check(&TokenKind::LBrace) {
            self.parse_block()?
        } else {
            self.expect(&TokenKind::Colon, "Expected ':' or '{' after 'catch'")?;
            self.parse_block()?
        };

        Ok(Stmt::TryCatch {
            try_body,
            catch_var,
            catch_type,
            catch_body,
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_ternary()
    }

    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let cond = self.parse_null_coalesce()?;
        if self.match_tok(&TokenKind::Question) {
            let then_expr = self.parse_expr()?;
            self.expect(&TokenKind::Colon, "Expected ':' in ternary '?:' expression")?;
            let else_expr = self.parse_ternary()?;
            return Ok(Expr::Ternary {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        Ok(cond)
    }

    fn parse_null_coalesce(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_or()?;
        loop {
            if self.match_tok(&TokenKind::QuestionQuestion) {
                let right = self.parse_or()?;
                expr = Expr::NullCoalesce {
                    left: Box::new(expr),
                    right: Box::new(right),
                };
            } else if self.match_tok(&TokenKind::Catch) {
                let err_var = if self.match_tok(&TokenKind::Pipe) {
                    let v = self.expect_ident("Expected error variable name inside '|err|'")?;
                    self.expect(&TokenKind::Pipe, "Expected closing '|' after error variable")?;
                    Some(v)
                } else {
                    None
                };
                let fallback = self.parse_or()?;
                expr = Expr::CatchError {
                    expr: Box::new(expr),
                    err_var,
                    fallback: Box::new(fallback),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_and()?;
        while self.match_tok(&TokenKind::OrOr) {
            let right = self.parse_and()?;
            expr = Expr::Logical {
                op: LogicalOp::Or,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_equality()?;
        while self.match_tok(&TokenKind::AndAnd) {
            let right = self.parse_equality()?;
            expr = Expr::Logical {
                op: LogicalOp::And,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_equality(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_comparison()?;
        while matches!(self.peek().kind, TokenKind::EqEq | TokenKind::Ne) {
            let op = match self.advance().kind {
                TokenKind::EqEq => BinaryOp::Eq,
                TokenKind::Ne => BinaryOp::Ne,
                _ => unreachable!(),
            };
            let right = self.parse_comparison()?;
            expr = Expr::Binary {
                op,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_comparison(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_term()?;
        loop {
            if self.match_tok(&TokenKind::Is) {
                let negated = self.match_tok(&TokenKind::Not);
                let target = self.parse_type()?;
                expr = Expr::IsType {
                    expr: Box::new(expr),
                    target,
                    negated,
                };
            } else if matches!(
                self.peek().kind,
                TokenKind::Lt | TokenKind::Le | TokenKind::Gt | TokenKind::Ge
            ) {
                let op = match self.advance().kind {
                    TokenKind::Lt => BinaryOp::Lt,
                    TokenKind::Le => BinaryOp::Le,
                    TokenKind::Gt => BinaryOp::Gt,
                    TokenKind::Ge => BinaryOp::Ge,
                    _ => unreachable!(),
                };
                let right = self.parse_term()?;
                expr = Expr::Binary {
                    op,
                    left: Box::new(expr),
                    right: Box::new(right),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_term(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_factor()?;
        while matches!(self.peek().kind, TokenKind::Plus | TokenKind::Minus | TokenKind::Pipe | TokenKind::Caret) {
            let op = match self.advance().kind {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                TokenKind::Pipe => BinaryOp::Or,
                TokenKind::Caret => BinaryOp::Xor,
                _ => unreachable!(),
            };
            let right = self.parse_factor()?;
            expr = Expr::Binary {
                op,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_factor(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_unary()?;
        while matches!(
            self.peek().kind,
            TokenKind::Star
                | TokenKind::Slash
                | TokenKind::Percent
                | TokenKind::Amp
                | TokenKind::Shl
                | TokenKind::Shr
                | TokenKind::Ushr
        ) {
            let op = match self.advance().kind {
                TokenKind::Star => BinaryOp::Mul,
                TokenKind::Slash => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Mod,
                TokenKind::Amp => BinaryOp::And,
                TokenKind::Shl => BinaryOp::Shl,
                TokenKind::Shr => BinaryOp::Shr,
                TokenKind::Ushr => BinaryOp::Ushr,
                _ => unreachable!(),
            };
            let right = self.parse_unary()?;
            expr = Expr::Binary {
                op,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        if self.match_tok(&TokenKind::Try) {
            let expr = self.parse_unary()?;
            return Ok(Expr::TryPropagate(Box::new(expr)));
        }
        if self.match_tok(&TokenKind::Await) {
            let expr = self.parse_unary()?;
            return Ok(Expr::Await(Box::new(expr)));
        }
        if self.match_tok(&TokenKind::Minus) {
            let expr = self.parse_unary()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(expr),
            });
        }
        if self.match_tok(&TokenKind::Bang) || self.match_tok(&TokenKind::Not) {
            let expr = self.parse_unary()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(expr),
            });
        }
        if self.match_tok(&TokenKind::Amp) {
            let is_mut = self.match_tok(&TokenKind::Mut);
            let expr = self.parse_unary()?;
            return Ok(Expr::Borrow {
                is_mut,
                expr: Box::new(expr),
            });
        }
        if self.match_tok(&TokenKind::Star) {
            let expr = self.parse_unary()?;
            return Ok(Expr::Deref(Box::new(expr)));
        }
        self.parse_postfix()
    }

    fn expr_to_dotted_name(expr: &Expr) -> Option<String> {
        match expr {
            Expr::Ident(n) => Some(n.clone()),
            Expr::MemberAccess { object, member } => {
                Some(format!("{}.{}", Self::expr_to_dotted_name(object)?, member))
            }
            _ => None,
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.match_tok(&TokenKind::LParen) {
                let mut args = Vec::new();
                while !self.check(&TokenKind::RParen) && !self.check(&TokenKind::Eof) {
                    args.push(self.parse_expr()?);
                    if !self.match_tok(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RParen, "Expected ')' after call arguments")?;
                expr = Expr::Call {
                    callee: Box::new(expr),
                    args,
                };
            } else if self.match_tok(&TokenKind::SafeDot) {
                let member = self.expect_member_name("Expected member name after '?.'")?;
                if self.match_tok(&TokenKind::LParen) {
                    let mut args = Vec::new();
                    while !self.check(&TokenKind::RParen) && !self.check(&TokenKind::Eof) {
                        args.push(self.parse_expr()?);
                        if !self.match_tok(&TokenKind::Comma) {
                            break;
                        }
                    }
                    self.expect(&TokenKind::RParen, "Expected ')' after safe call arguments")?;
                    expr = Expr::SafeCall {
                        object: Box::new(expr),
                        member,
                        args,
                    };
                } else {
                    expr = Expr::SafeMemberAccess {
                        object: Box::new(expr),
                        member,
                    };
                }
            } else if self.match_tok(&TokenKind::Dot) {
                if self.match_tok(&TokenKind::LBracket) {
                    let field_var = self.expect_ident("Expected comptime field variable inside '.['")?;
                    self.expect(&TokenKind::RBracket, "Expected ']' after comptime field access")?;
                    expr = Expr::ComptimeFieldAccess {
                        object: Box::new(expr),
                        field_var,
                    };
                    continue;
                }
                let member = self.expect_member_name("Expected member name after '.'")?;
                if member == "class" {
                    if let Some(dotted) = Self::expr_to_dotted_name(&expr) {
                        expr = Expr::ClassLiteral(Self::ident_to_type(&dotted));
                        continue;
                    }
                }
                expr = Expr::MemberAccess {
                    object: Box::new(expr),
                    member,
                };
            } else if self.match_tok(&TokenKind::LBracket) {
                let index = self.parse_expr()?;
                self.expect(&TokenKind::RBracket, "Expected ']' after array index")?;
                expr = Expr::ArrayAccess {
                    array: Box::new(expr),
                    index: Box::new(index),
                };
            } else if self.match_tok(&TokenKind::As) {
                if self.match_tok(&TokenKind::Question) {
                    let target = self.parse_type()?;
                    expr = Expr::SafeCast {
                        expr: Box::new(expr),
                        target,
                    };
                } else {
                    let target = self.parse_type()?;
                    expr = Expr::Cast {
                        expr: Box::new(expr),
                        target,
                    };
                }
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::IntLit(v) => Ok(Expr::Literal(Literal::Int(v))),
            TokenKind::FloatLit(v) => Ok(Expr::Literal(Literal::Float(v))),
            TokenKind::StringLit(s) => Ok(Expr::Literal(Literal::String(s))),
            TokenKind::FString(raw_parts) => {
                let mut parts = Vec::with_capacity(raw_parts.len());
                for (is_expr, chunk) in raw_parts {
                    if is_expr {
                        let sub_tokens = Lexer::new(&chunk).tokenize()?;
                        let mut sub_parser = Parser::new(sub_tokens);
                        let expr = sub_parser.parse_expr()?;
                        sub_parser.skip_newlines();
                        if !sub_parser.check(&TokenKind::Eof) {
                            return Err(format!("Unexpected tokens in f-string expression '{{{}}}'", chunk));
                        }
                        parts.push(StringPart::Expr(expr));
                    } else if !chunk.is_empty() {
                        parts.push(StringPart::Literal(chunk));
                    }
                }
                if parts.is_empty() {
                    Ok(Expr::Literal(Literal::String(String::new())))
                } else if parts.len() == 1 {
                    if let StringPart::Literal(s) = &parts[0] {
                        Ok(Expr::Literal(Literal::String(s.clone())))
                    } else {
                        Ok(Expr::StringInterp(parts))
                    }
                } else {
                    Ok(Expr::StringInterp(parts))
                }
            }
            TokenKind::True => Ok(Expr::Literal(Literal::Bool(true))),
            TokenKind::False => Ok(Expr::Literal(Literal::Bool(false))),
            TokenKind::Null => Ok(Expr::Literal(Literal::Null)),
            TokenKind::If => {
                let cond = self.parse_expr()?;
                let then_expr = if self.match_tok(&TokenKind::Colon) {
                    self.parse_expr()?
                } else if self.match_tok(&TokenKind::LBrace) {
                    self.skip_newlines();
                    let e = self.parse_expr()?;
                    self.skip_newlines();
                    self.expect(&TokenKind::RBrace, "Expected '}' after if-expression branch")?;
                    e
                } else {
                    return Err(format!(
                        "Expected ':' or '{{' after if-expression condition at line {}, col {}",
                        tok.line, tok.col
                    ));
                };
                self.skip_newlines();
                self.expect(&TokenKind::Else, "if-expression requires an 'else' branch")?;
                let else_expr = if self.match_tok(&TokenKind::Colon) {
                    self.parse_expr()?
                } else if self.match_tok(&TokenKind::LBrace) {
                    self.skip_newlines();
                    let e = self.parse_expr()?;
                    self.skip_newlines();
                    self.expect(&TokenKind::RBrace, "Expected '}' after else-expression branch")?;
                    e
                } else if self.check(&TokenKind::If) {
                    self.parse_primary()?
                } else {
                    return Err(format!(
                        "Expected ':' or '{{' after 'else' in if-expression at line {}, col {}",
                        tok.line, tok.col
                    ));
                };
                Ok(Expr::Ternary {
                    cond: Box::new(cond),
                    then_expr: Box::new(then_expr),
                    else_expr: Box::new(else_expr),
                })
            }
            TokenKind::Comptime => {
                let inner = self.parse_expr()?;
                Ok(Expr::Comptime(Box::new(inner)))
            }
            TokenKind::Ident(name) => {
                if self.check(&TokenKind::Lt) {
                    let saved = self.pos;
                    self.advance(); // '<'
                    let mut type_args = Vec::new();
                    let mut ok = true;
                    while !self.check(&TokenKind::Gt) && !self.check(&TokenKind::Eof) {
                        match self.parse_type() {
                            Ok(t) => type_args.push(t),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                        if !self.match_tok(&TokenKind::Comma) {
                            break;
                        }
                    }
                    if ok && !type_args.is_empty() && self.match_tok(&TokenKind::Gt) && self.check(&TokenKind::LParen) {
                        let resolved = match Self::resolve_generic_type(&name, type_args) {
                            Type::Custom(mapped) => mapped,
                            Type::Generic(base, args) => mangle_generic_name(&base, &args),
                            _ => name,
                        };
                        return Ok(Expr::Ident(resolved));
                    }
                    self.pos = saved;
                }
                Ok(Expr::Ident(name))
            }
            TokenKind::LBracket => {
                let saved = self.pos;
                if let Ok(elem_type) = self.parse_type() {
                    if self.match_tok(&TokenKind::Semicolon) {
                        let size = self.parse_expr()?;
                        self.expect(&TokenKind::RBracket, "Expected ']' after array size")?;
                        return Ok(Expr::NewArray {
                            elem_type,
                            size: Box::new(size),
                        });
                    }
                }
                self.pos = saved;
                let mut elements = Vec::new();
                while !self.check(&TokenKind::RBracket) && !self.check(&TokenKind::Eof) {
                    elements.push(self.parse_expr()?);
                    if !self.match_tok(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RBracket, "Expected ']' after array literal")?;
                Ok(Expr::ArrayLit(elements))
            }
            TokenKind::LParen => {
                let expr = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "Expected ')'")?;
                Ok(expr)
            }
            TokenKind::Old => {
                if self.match_tok(&TokenKind::LParen) {
                    let inner = self.parse_expr()?;
                    self.expect(&TokenKind::RParen, "Expected ')' after old expression")?;
                    Ok(Expr::Old(Box::new(inner)))
                } else {
                    Ok(Expr::Ident("old".to_string()))
                }
            }
            TokenKind::Error => {
                if self.match_tok(&TokenKind::Dot) {
                    let err_name = self.expect_ident("Expected error name identifier")?;
                    Ok(Expr::Error(err_name))
                } else {
                    Ok(Expr::Ident("error".to_string()))
                }
            }
            ref k if Self::is_ident_token(k) => {
                let name = Self::token_to_ident(k).unwrap();
                Ok(Expr::Ident(name))
            }
            other => Err(format!(
                "Unexpected token {:?} in expression at line {}, col {}",
                other, tok.line, tok.col
            )),
        }
    }

    fn parse_ui_props(&mut self) -> Result<Vec<UiProp>, String> {
        let mut props = Vec::new();
        if !self.match_tok(&TokenKind::LParen) {
            return Ok(props);
        }
        self.skip_newlines();
        while !self.check(&TokenKind::RParen) && !self.check(&TokenKind::Eof) {
            let key_tok = self.peek().clone();
            // AI-friendly positional string shorthand: e.g. `text("Hello")` or `button("Save", on_click: save)`
            if matches!(key_tok.kind, TokenKind::StringLit(_) | TokenKind::FString(_)) {
                let value = self.parse_expr()?;
                props.push(UiProp {
                    key: "text".to_string(),
                    value,
                    line: key_tok.line,
                    col: key_tok.col,
                });
            } else {
                let key = self.expect_ident("Expected UI property name")?;
                if self.match_tok(&TokenKind::Colon) || self.match_tok(&TokenKind::Eq) {
                    let value = self.parse_expr()?;
                    props.push(UiProp {
                        key,
                        value,
                        line: key_tok.line,
                        col: key_tok.col,
                    });
                } else {
                    props.push(UiProp {
                        key,
                        value: Expr::Literal(Literal::Bool(true)),
                        line: key_tok.line,
                        col: key_tok.col,
                    });
                }
            }
            self.skip_newlines();
            if !self.match_tok(&TokenKind::Comma) {
                break;
            }
            self.skip_newlines();
        }
        self.expect(&TokenKind::RParen, "Expected ')' after UI properties")?;
        Ok(props)
    }

    fn parse_ui_children_block(&mut self) -> Result<Vec<UiNode>, String> {
        let mut children = Vec::new();
        if self.match_tok(&TokenKind::LBrace) {
            self.skip_newlines();
            while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
                if self.check(&TokenKind::Indent) || self.check(&TokenKind::Dedent) {
                    self.advance();
                    self.skip_newlines();
                    continue;
                }
                children.push(self.parse_ui_node()?);
                self.skip_newlines();
            }
            self.expect(&TokenKind::RBrace, "Expected '}' to close UI block")?;
            return Ok(children);
        }

        if self.match_tok(&TokenKind::Colon) {
            self.expect(&TokenKind::Newline, "Expected newline after ':' in UI block")?;
            if !self.match_tok(&TokenKind::Indent) {
                return Ok(children);
            }
            self.skip_newlines();
            while !self.check(&TokenKind::Dedent) && !self.check(&TokenKind::Eof) {
                children.push(self.parse_ui_node()?);
                self.skip_newlines();
            }
            self.match_tok(&TokenKind::Dedent);
        }
        Ok(children)
    }

    fn parse_ui_node(&mut self) -> Result<UiNode, String> {
        let tok = self.peek().clone();
        let widget = self.expect_ident("Expected UI widget name")?;
        let props = self.parse_ui_props()?;
        let children = if self.check(&TokenKind::Colon) || self.check(&TokenKind::LBrace) {
            self.parse_ui_children_block()?
        } else {
            Vec::new()
        };
        Ok(UiNode {
            widget,
            props,
            children,
            line: tok.line,
            col: tok.col,
        })
    }

    fn parse_ui_decl(&mut self) -> Result<UiDecl, String> {
        let kw = self.advance();
        let kind = match &kw.kind {
            TokenKind::Ident(s) => match s.as_str() {
                "panel" => UiKind::Panel,
                "menu" => UiKind::Menu,
                "screen" => UiKind::Screen,
                "dialog" => UiKind::Dialog,
                "component" => UiKind::Component,
                _ => return Err(format!("Unknown UI declaration keyword '{}'", s)),
            },
            _ => return Err("Expected UI declaration keyword".to_string()),
        };
        let name = self.expect_ident("Expected UI declaration name")?;
        let props = self.parse_ui_props()?;
        let children = self.parse_ui_children_block()?;
        Ok(UiDecl {
            kind,
            name,
            props,
            children,
            line: kw.line,
            col: kw.col,
        })
    }

    fn parse_native_lib_decl(&mut self) -> Result<NativeLibDecl, String> {
        let kw = self.advance();
        let is_extern = matches!(&kw.kind, TokenKind::Ident(s) if s == "extern");
        let mut abi = "C".to_string();

        let lib_path = if is_extern {
            if let TokenKind::StringLit(s) = &self.peek().kind {
                abi = s.clone();
                self.advance();
            }
            self.expect(&TokenKind::From, "Expected 'from \"<lib.so>\"' in extern declaration")?;
            match self.advance().kind {
                TokenKind::StringLit(s) => s,
                other => {
                    return Err(format!(
                        "Expected native library path string, got {:?} at line {}",
                        other, kw.line
                    ))
                }
            }
        } else {
            match self.advance().kind {
                TokenKind::StringLit(s) => s,
                other => {
                    return Err(format!(
                        "Expected native library path string, got {:?} at line {}",
                        other, kw.line
                    ))
                }
            }
        };

        let alias = if self.match_tok(&TokenKind::As) {
            self.expect_ident("Expected alias identifier after 'as'")?
        } else {
            // Derive alias from library filename: "libs/libfast_math.so" -> "fast_math"
            let stem = std::path::Path::new(&lib_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("native_lib");
            stem.strip_prefix("lib").unwrap_or(stem).to_string()
        };

        let mut functions = Vec::new();
        let braced = self.match_tok(&TokenKind::LBrace);
        if !braced {
            self.expect(&TokenKind::Colon, "Expected ':' or '{' after native library declaration")?;
            self.expect(&TokenKind::Newline, "Expected newline after ':' in native block")?;
            self.expect(&TokenKind::Indent, "Expected indented block in native declaration")?;
        }
        self.skip_newlines();
        while !self.check(&TokenKind::Eof)
            && ((braced && !self.check(&TokenKind::RBrace))
                || (!braced && !self.check(&TokenKind::Dedent)))
        {
            if self.check(&TokenKind::Indent) || self.check(&TokenKind::Dedent) {
                self.advance();
                self.skip_newlines();
                continue;
            }
            let fn_tok = self.peek().clone();
            let mut symbol_override = None;
            if self.match_tok(&TokenKind::At) {
                let dec = self.expect_ident("Expected decorator name in native block")?;
                if dec == "symbol" && self.match_tok(&TokenKind::LParen) {
                    if let TokenKind::StringLit(sym) = self.advance().kind {
                        symbol_override = Some(sym);
                    }
                    self.expect(&TokenKind::RParen, "Expected ')' after @symbol")?;
                }
                self.skip_newlines();
            }
            if !self.match_tok(&TokenKind::Fn) && !self.match_tok(&TokenKind::Def) {
                return Err(format!(
                    "Expected 'fn' inside native block at line {}, col {}",
                    self.peek().line,
                    self.peek().col
                ));
            }
            let name = self.expect_ident("Expected native function name")?;
            self.expect(&TokenKind::LParen, "Expected '(' after native function name")?;
            let mut params = Vec::new();
            while !self.check(&TokenKind::RParen) && !self.check(&TokenKind::Eof) {
                let pname = self.expect_ident("Expected parameter name")?;
                self.expect(&TokenKind::Colon, "Expected ':' after parameter name")?;
                let pty = self.parse_type()?;
                params.push(Param {
                    name: pname,
                    param_type: pty,
                    default_value: None,
                    is_consume: false,
                });
                if !self.match_tok(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "Expected ')' after native function parameters")?;
            let return_type = if self.match_tok(&TokenKind::Arrow) {
                self.parse_type()?
            } else {
                Type::Void
            };
            self.match_tok(&TokenKind::Semicolon);
            functions.push(NativeFnSig {
                name,
                symbol: symbol_override,
                params,
                return_type,
                line: fn_tok.line,
                col: fn_tok.col,
            });
            self.skip_newlines();
        }
        if braced {
            self.expect(&TokenKind::RBrace, "Expected '}' to close native block")?;
        } else {
            self.match_tok(&TokenKind::Dedent);
        }

        Ok(NativeLibDecl {
            lib_path,
            alias,
            abi,
            functions,
            line: kw.line,
            col: kw.col,
        })
    }
}
