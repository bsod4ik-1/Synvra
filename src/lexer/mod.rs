//! Lexer for Synvra.
//! Supports Python-style indentation (INDENT / DEDENT / NEWLINE),
//! decorators (@hook), Zig-style keywords (defer, struct), and modern literals.

#[derive(Clone, Debug, PartialEq)]
pub enum TokenKind {
    // Indentation & Structure
    Newline,
    Indent,
    Dedent,
    Eof,

    // Keywords
    Fn,
    Def,
    Struct,
    Class,
    Object,
    Enum,
    Value,
    Const,
    Static,
    When,
    Defer,
    ErrDefer,
    Guard,
    Extend,
    With,
    Throw,
    If,
    Else,
    Elif,
    While,
    For,
    In,
    Break,
    Continue,
    Try,
    Catch,
    Return,
    Import,
    From,
    As,
    Async,
    Await,
    Sync,
    Mut,
    True,
    False,
    Null,
    Unsafe,
    Comptime,
    Inline,
    Pre,
    Post,
    Assert,
    Old,
    Invariant,
    Arena,
    Drop,
    Asm,
    Test,
    Error,
    Not,
    Package,
    Module,
    Init,
    Volatile,
    Is,
    Lock,
    Stub,
    Linear,
    Consume,

    // Identifiers & Literals
    Ident(String),
    IntLit(i64),
    FloatLit(f64),
    StringLit(String),
    FString(Vec<(bool, String)>),

    // Symbols & Operators
    At,               // @
    Colon,            // :
    Semicolon,        // ;
    Comma,            // ,
    Dot,              // .
    DotDot,           // ..
    Arrow,     // ->
    LParen,    // (
    RParen,    // )
    LBracket,  // [
    RBracket,  // ]
    LBrace,    // {
    RBrace,    // }
    Eq,        // =
    EqEq,      // ==
    Ne,        // !=
    Lt,        // <
    Le,        // <=
    Gt,        // >
    Ge,        // >=
    Plus,      // +
    PlusEq,    // +=
    Minus,     // -
    MinusEq,   // -=
    Star,      // *
    StarEq,    // *=
    Slash,     // /
    SlashEq,   // /=
    Percent,   // %
    Amp,       // &
    AndAnd,    // && / and
    Pipe,      // |
    OrOr,      // || / or
    Caret,     // ^
    Shl,              // <<
    Shr,              // >>
    Ushr,             // >>>
    Question,         // ?
    QuestionQuestion, // ??
    SafeDot,          // ?.
    Bang,             // !
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub col: usize,
}

pub struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
    indent_stack: Vec<usize>,
    pending_tokens: Vec<Token>,
    at_line_start: bool,
    paren_depth: usize,
}

impl Lexer {
    pub fn new(input: &str) -> Self {
        Self {
            chars: input.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
            indent_stack: vec![0],
            pending_tokens: Vec::new(),
            at_line_start: true,
            paren_depth: 0,
        }
    }

    pub fn tokenize(mut self) -> Result<Vec<Token>, String> {
        let mut tokens = Vec::new();
        loop {
            let tok = self.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            tokens.push(tok);
            if is_eof {
                break;
            }
        }
        Ok(tokens)
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<char> {
        self.chars.get(self.pos + 1).copied()
    }

    fn advance(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn next_token(&mut self) -> Result<Token, String> {
        if !self.pending_tokens.is_empty() {
            return Ok(self.pending_tokens.remove(0));
        }

        // Handle indentation at start of lines (only when not inside (), [], {})
        while self.at_line_start && self.paren_depth == 0 {
            let mut indent = 0usize;
            while let Some(ch) = self.peek() {
                if ch == ' ' {
                    indent += 1;
                    self.advance();
                } else if ch == '\t' {
                    indent += 4;
                    self.advance();
                } else {
                    break;
                }
            }

            // Skip blank lines or comment lines
            if let Some(ch) = self.peek() {
                if ch == '\r' {
                    self.advance();
                    if self.peek() == Some('\n') {
                        self.advance();
                    }
                    continue;
                }
                if ch == '\n' {
                    self.advance();
                    continue;
                }
                if ch == '#' || (ch == '/' && self.peek_next() == Some('/')) {
                    while let Some(c) = self.peek() {
                        if c == '\n' {
                            break;
                        }
                        self.advance();
                    }
                    if self.peek() == Some('\n') {
                        self.advance();
                    }
                    continue;
                }
            } else {
                // EOF reached at line start: emit remaining DEDENTs
                while self.indent_stack.len() > 1 {
                    self.indent_stack.pop();
                    self.pending_tokens.push(Token {
                        kind: TokenKind::Dedent,
                        line: self.line,
                        col: self.col,
                    });
                }
                self.pending_tokens.push(Token {
                    kind: TokenKind::Eof,
                    line: self.line,
                    col: self.col,
                });
                self.at_line_start = false;
                return Ok(self.pending_tokens.remove(0));
            }

            self.at_line_start = false;
            let current_indent = *self.indent_stack.last().unwrap();
            if indent > current_indent {
                self.indent_stack.push(indent);
                return Ok(Token {
                    kind: TokenKind::Indent,
                    line: self.line,
                    col: 1,
                });
            } else if indent < current_indent {
                while let Some(&top) = self.indent_stack.last() {
                    if top > indent {
                        self.indent_stack.pop();
                        self.pending_tokens.push(Token {
                            kind: TokenKind::Dedent,
                            line: self.line,
                            col: 1,
                        });
                    } else if top == indent {
                        break;
                    } else {
                        return Err(format!("Indentation error at line {}", self.line));
                    }
                }
                if !self.pending_tokens.is_empty() {
                    return Ok(self.pending_tokens.remove(0));
                }
            }
            break;
        }

        // Skip horizontal whitespace
        while let Some(ch) = self.peek() {
            if ch == ' ' || ch == '\t' || ch == '\r' {
                self.advance();
            } else {
                break;
            }
        }

        // Comments
        if self.peek() == Some('#') || (self.peek() == Some('/') && self.peek_next() == Some('/')) {
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    break;
                }
                self.advance();
            }
        }

        let start_line = self.line;
        let start_col = self.col;

        let ch = match self.peek() {
            Some(c) => c,
            None => {
                while self.indent_stack.len() > 1 {
                    self.indent_stack.pop();
                    self.pending_tokens.push(Token {
                        kind: TokenKind::Dedent,
                        line: start_line,
                        col: start_col,
                    });
                }
                self.pending_tokens.push(Token {
                    kind: TokenKind::Eof,
                    line: start_line,
                    col: start_col,
                });
                return Ok(self.pending_tokens.remove(0));
            }
        };

        if ch == '\n' {
            self.advance();
            if self.paren_depth == 0 {
                self.at_line_start = true;
                return Ok(Token {
                    kind: TokenKind::Newline,
                    line: start_line,
                    col: start_col,
                });
            } else {
                return self.next_token();
            }
        }

        // Interpolated f-string literal (`f"..."` / `f'...'`)
        if ch == 'f' && matches!(self.peek_next(), Some('"') | Some('\'')) {
            self.advance(); // 'f'
            let quote = self.advance().unwrap();
            return self.read_fstring(quote, start_line, start_col);
        }

        // String literal
        if ch == '"' || ch == '\'' {
            return self.read_string(ch, start_line, start_col);
        }

        // Numbers
        if ch.is_ascii_digit() {
            return self.read_number(start_line, start_col);
        }

        // Identifiers / Keywords
        if ch.is_alphabetic() || ch == '_' {
            return self.read_ident(start_line, start_col);
        }

        // Operators and symbols
        self.advance();
        let kind = match ch {
            '@' => TokenKind::At,
            ':' => TokenKind::Colon,
            ';' => TokenKind::Semicolon,
            ',' => TokenKind::Comma,
            '.' => {
                if self.peek() == Some('.') {
                    self.advance();
                    TokenKind::DotDot
                } else {
                    TokenKind::Dot
                }
            }
            '?' => {
                if self.peek() == Some('?') {
                    self.advance();
                    TokenKind::QuestionQuestion
                } else if self.peek() == Some('.') {
                    self.advance();
                    TokenKind::SafeDot
                } else {
                    TokenKind::Question
                }
            }
            '+' => {
                if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::PlusEq
                } else {
                    TokenKind::Plus
                }
            }
            '*' => {
                if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::StarEq
                } else {
                    TokenKind::Star
                }
            }
            '/' => {
                if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::SlashEq
                } else {
                    TokenKind::Slash
                }
            }
            '%' => TokenKind::Percent,
            '&' => {
                if self.peek() == Some('&') {
                    self.advance();
                    TokenKind::AndAnd
                } else {
                    TokenKind::Amp
                }
            }
            '|' => {
                if self.peek() == Some('|') {
                    self.advance();
                    TokenKind::OrOr
                } else {
                    TokenKind::Pipe
                }
            }
            '^' => TokenKind::Caret,
            '(' => {
                self.paren_depth += 1;
                TokenKind::LParen
            }
            ')' => {
                self.paren_depth = self.paren_depth.saturating_sub(1);
                TokenKind::RParen
            }
            '[' => {
                self.paren_depth += 1;
                TokenKind::LBracket
            }
            ']' => {
                self.paren_depth = self.paren_depth.saturating_sub(1);
                TokenKind::RBracket
            }
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '-' => {
                if self.peek() == Some('>') {
                    self.advance();
                    TokenKind::Arrow
                } else if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::MinusEq
                } else {
                    TokenKind::Minus
                }
            }
            '=' => {
                if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::EqEq
                } else {
                    TokenKind::Eq
                }
            }
            '!' => {
                if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::Ne
                } else {
                    TokenKind::Bang
                }
            }
            '<' => {
                if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::Le
                } else if self.peek() == Some('<') {
                    self.advance();
                    TokenKind::Shl
                } else {
                    TokenKind::Lt
                }
            }
            '>' => {
                if self.peek() == Some('=') {
                    self.advance();
                    TokenKind::Ge
                } else if self.peek() == Some('>') {
                    self.advance();
                    if self.peek() == Some('>') {
                        self.advance();
                        TokenKind::Ushr
                    } else {
                        TokenKind::Shr
                    }
                } else {
                    TokenKind::Gt
                }
            }
            other => {
                return Err(format!(
                    "Unexpected character '{}' at line {}, col {}",
                    other, start_line, start_col
                ));
            }
        };

        Ok(Token {
            kind,
            line: start_line,
            col: start_col,
        })
    }

    fn read_string(&mut self, quote: char, start_line: usize, start_col: usize) -> Result<Token, String> {
        self.advance(); // consume opening quote
        let mut s = String::new();
        while let Some(ch) = self.peek() {
            if ch == quote {
                self.advance();
                return Ok(Token {
                    kind: TokenKind::StringLit(s),
                    line: start_line,
                    col: start_col,
                });
            } else if ch == '\\' {
                self.advance();
                match self.advance() {
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some('r') => s.push('\r'),
                    Some('\\') => s.push('\\'),
                    Some('"') => s.push('"'),
                    Some('\'') => s.push('\''),
                    Some(c) => s.push(c),
                    None => return Err(format!("Unterminated escape in string at line {}", start_line)),
                }
            } else if ch == '\n' {
                return Err(format!("Unterminated string literal at line {}", start_line));
            } else {
                s.push(ch);
                self.advance();
            }
        }
        Err(format!("Unterminated string literal at line {}", start_line))
    }

    fn read_fstring(&mut self, quote: char, start_line: usize, start_col: usize) -> Result<Token, String> {
        let mut parts: Vec<(bool, String)> = Vec::new();
        let mut lit = String::new();
        while let Some(ch) = self.peek() {
            if ch == quote {
                self.advance();
                if !lit.is_empty() {
                    parts.push((false, lit));
                }
                return Ok(Token {
                    kind: TokenKind::FString(parts),
                    line: start_line,
                    col: start_col,
                });
            } else if ch == '\\' {
                self.advance();
                match self.advance() {
                    Some('n') => lit.push('\n'),
                    Some('t') => lit.push('\t'),
                    Some('r') => lit.push('\r'),
                    Some('\\') => lit.push('\\'),
                    Some('"') => lit.push('"'),
                    Some('\'') => lit.push('\''),
                    Some(c) => lit.push(c),
                    None => return Err(format!("Unterminated escape in f-string at line {}", start_line)),
                }
            } else if ch == '{' {
                self.advance();
                if self.peek() == Some('{') {
                    self.advance();
                    lit.push('{');
                    continue;
                }
                if !lit.is_empty() {
                    parts.push((false, std::mem::take(&mut lit)));
                }
                let mut expr_src = String::new();
                let mut depth = 1usize;
                let mut in_str: Option<char> = None;
                while let Some(ec) = self.peek() {
                    if let Some(q) = in_str {
                        expr_src.push(ec);
                        self.advance();
                        if ec == '\\' {
                            if let Some(esc) = self.advance() {
                                expr_src.push(esc);
                            }
                        } else if ec == q {
                            in_str = None;
                        }
                        continue;
                    }
                    if ec == '\n' {
                        return Err(format!("Unterminated interpolation in f-string at line {}", start_line));
                    }
                    if ec == '"' || ec == '\'' {
                        in_str = Some(ec);
                        expr_src.push(ec);
                        self.advance();
                    } else if ec == '{' {
                        depth += 1;
                        expr_src.push(ec);
                        self.advance();
                    } else if ec == '}' {
                        depth -= 1;
                        self.advance();
                        if depth == 0 {
                            break;
                        }
                        expr_src.push(ec);
                    } else {
                        expr_src.push(ec);
                        self.advance();
                    }
                }
                if depth != 0 {
                    return Err(format!("Unterminated '{{' in f-string at line {}", start_line));
                }
                if expr_src.trim().is_empty() {
                    return Err(format!("Empty '{{}}' in f-string at line {}", start_line));
                }
                parts.push((true, expr_src));
            } else if ch == '}' {
                self.advance();
                if self.peek() == Some('}') {
                    self.advance();
                    lit.push('}');
                } else {
                    return Err(format!(
                        "Unmatched '}}' in f-string at line {} (use '}}}}' for literal)",
                        start_line
                    ));
                }
            } else if ch == '\n' {
                return Err(format!("Unterminated f-string literal at line {}", start_line));
            } else {
                lit.push(ch);
                self.advance();
            }
        }
        Err(format!("Unterminated f-string literal at line {}", start_line))
    }

    fn read_number(&mut self, start_line: usize, start_col: usize) -> Result<Token, String> {
        let mut s = String::new();
        let mut is_float = false;

        // Hex literal
        if self.peek() == Some('0') && (self.peek_next() == Some('x') || self.peek_next() == Some('X')) {
            self.advance();
            self.advance();
            while let Some(ch) = self.peek() {
                if ch.is_ascii_hexdigit() || ch == '_' {
                    if ch != '_' {
                        s.push(ch);
                    }
                    self.advance();
                } else {
                    break;
                }
            }
            let val = i64::from_str_radix(&s, 16)
                .map_err(|_| format!("Invalid hex number at line {}", start_line))?;
            return Ok(Token {
                kind: TokenKind::IntLit(val),
                line: start_line,
                col: start_col,
            });
        }

        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() || ch == '_' {
                if ch != '_' {
                    s.push(ch);
                }
                self.advance();
            } else if ch == '.' && !is_float && self.peek_next().map_or(false, |c| c.is_ascii_digit()) {
                is_float = true;
                s.push('.');
                self.advance();
            } else {
                break;
            }
        }
        if matches!(self.peek(), Some('f') | Some('F'))
            && !self
                .peek_next()
                .map_or(false, |c| c.is_alphanumeric() || c == '_')
        {
            is_float = true;
            self.advance();
        }

        if is_float {
            let val: f64 = s.parse()
                .map_err(|_| format!("Invalid float '{}' at line {}", s, start_line))?;
            Ok(Token {
                kind: TokenKind::FloatLit(val),
                line: start_line,
                col: start_col,
            })
        } else {
            let val: i64 = s.parse()
                .map_err(|_| format!("Invalid integer '{}' at line {}", s, start_line))?;
            Ok(Token {
                kind: TokenKind::IntLit(val),
                line: start_line,
                col: start_col,
            })
        }
    }

    fn read_ident(&mut self, start_line: usize, start_col: usize) -> Result<Token, String> {
        let mut s = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                s.push(ch);
                self.advance();
            } else {
                break;
            }
        }

        let kind = match s.as_str() {
            "fn" => TokenKind::Fn,
            "def" => TokenKind::Def,
            "struct" => TokenKind::Struct,
            "class" => TokenKind::Class,
            "object" => TokenKind::Object,
            "enum" => TokenKind::Enum,
            "value" => TokenKind::Value,
            "const" => TokenKind::Const,
            "static" => TokenKind::Static,
            "when" => TokenKind::When,
            "defer" => TokenKind::Defer,
            "errdefer" => TokenKind::ErrDefer,
            "guard" => TokenKind::Guard,
            "extend" => TokenKind::Extend,
            "with" => TokenKind::With,
            "throw" => TokenKind::Throw,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "elif" => TokenKind::Elif,
            "while" => TokenKind::While,
            "for" => TokenKind::For,
            "in" => TokenKind::In,
            "break" => TokenKind::Break,
            "continue" => TokenKind::Continue,
            "try" => TokenKind::Try,
            "catch" => TokenKind::Catch,
            "return" => TokenKind::Return,
            "import" => TokenKind::Import,
            "from" => TokenKind::From,
            "as" => TokenKind::As,
            "async" => TokenKind::Async,
            "await" => TokenKind::Await,
            "sync" => TokenKind::Sync,
            "mut" => TokenKind::Mut,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "null" | "None" => TokenKind::Null,
            "unsafe" => TokenKind::Unsafe,
            "comptime" => TokenKind::Comptime,
            "inline" => TokenKind::Inline,
            "pre" => TokenKind::Pre,
            "post" => TokenKind::Post,
            "assert" => TokenKind::Assert,
            "old" => TokenKind::Old,
            "invariant" => TokenKind::Invariant,
            "arena" => TokenKind::Arena,
            "drop" => TokenKind::Drop,
            "asm" => TokenKind::Asm,
            "test" => TokenKind::Test,
            "error" => TokenKind::Error,
            "and" => TokenKind::AndAnd,
            "or" => TokenKind::OrOr,
            "not" => TokenKind::Not,
            "package" => TokenKind::Package,
            "module" => TokenKind::Module,
            "init" => TokenKind::Init,
            "volatile" => TokenKind::Volatile,
            "is" => TokenKind::Is,
            "lock" => TokenKind::Lock,
            "stub" => TokenKind::Stub,
            "linear" => TokenKind::Linear,
            "consume" => TokenKind::Consume,
            _ => TokenKind::Ident(s),
        };

        Ok(Token {
            kind,
            line: start_line,
            col: start_col,
        })
    }
}
