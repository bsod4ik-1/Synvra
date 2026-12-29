//! Lightweight, robust KDL 2.0+ parser for Synvra package manifests (`synvra.kdl`).
//! Supports KDL 2.0 nodes, arguments, named properties, children blocks,
//! slashdash comments `/-`, line comments `//`, block comments `/* */`, and raw/escaped strings.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum KdlValue {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

impl KdlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            KdlValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            KdlValue::Int(i) => Some(*i),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            KdlValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct KdlNode {
    pub name: String,
    pub type_annotation: Option<String>,
    pub args: Vec<KdlValue>,
    pub props: HashMap<String, KdlValue>,
    pub children: Vec<KdlNode>,
}

impl KdlNode {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            type_annotation: None,
            args: Vec::new(),
            props: HashMap::new(),
            children: Vec::new(),
        }
    }

    pub fn get_arg_str(&self, index: usize) -> Option<&str> {
        self.args.get(index).and_then(|v| v.as_str())
    }

    pub fn get_prop_str(&self, key: &str) -> Option<&str> {
        self.props.get(key).and_then(|v| v.as_str())
    }

    pub fn find_child(&self, name: &str) -> Option<&KdlNode> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn find_children(&self, name: &str) -> impl Iterator<Item = &KdlNode> {
        self.children.iter().filter(move |c| c.name == name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct KdlDocument {
    pub nodes: Vec<KdlNode>,
}

impl KdlDocument {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut parser = KdlParser::new(input);
        parser.parse_document()
    }

    pub fn find_node(&self, name: &str) -> Option<&KdlNode> {
        self.nodes.iter().find(|n| n.name == name)
    }
}

struct KdlParser<'a> {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
    _phantom: std::marker::PhantomData<&'a str>,
}

impl<'a> KdlParser<'a> {
    fn new(input: &str) -> Self {
        Self {
            chars: input.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
            _phantom: std::marker::PhantomData,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_ahead(&self, n: usize) -> Option<char> {
        self.chars.get(self.pos + n).copied()
    }

    fn advance(&mut self) -> Option<char> {
        if let Some(ch) = self.peek() {
            self.pos += 1;
            if ch == '\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
            Some(ch)
        } else {
            None
        }
    }

    fn parse_document(&mut self) -> Result<KdlDocument, String> {
        let mut nodes = Vec::new();
        self.skip_whitespace_and_comments(true)?;
        while self.peek().is_some() {
            if let Some(node) = self.parse_node()? {
                nodes.push(node);
            }
            self.skip_whitespace_and_comments(true)?;
        }
        Ok(KdlDocument { nodes })
    }

    fn skip_whitespace_and_comments(&mut self, allow_newline: bool) -> Result<(), String> {
        loop {
            match self.peek() {
                Some(' ' | '\t' | '\r') => {
                    self.advance();
                }
                Some('\n') if allow_newline => {
                    self.advance();
                }
                Some(';') if allow_newline => {
                    self.advance();
                }
                Some('/') => {
                    if self.peek_ahead(1) == Some('/') {
                        // Line comment
                        self.advance();
                        self.advance();
                        while let Some(ch) = self.peek() {
                            if ch == '\n' {
                                if allow_newline {
                                    self.advance();
                                }
                                break;
                            }
                            self.advance();
                        }
                    } else if self.peek_ahead(1) == Some('*') {
                        // Block comment
                        self.advance();
                        self.advance();
                        let mut depth = 1;
                        while depth > 0 {
                            match (self.peek(), self.peek_ahead(1)) {
                                (Some('/'), Some('*')) => {
                                    self.advance();
                                    self.advance();
                                    depth += 1;
                                }
                                (Some('*'), Some('/')) => {
                                    self.advance();
                                    self.advance();
                                    depth -= 1;
                                }
                                (Some(_), _) => {
                                    self.advance();
                                }
                                (None, _) => {
                                    return Err(format!(
                                        "Unterminated block comment at line {}",
                                        self.line
                                    ));
                                }
                            }
                        }
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn parse_node(&mut self) -> Result<Option<KdlNode>, String> {
        self.skip_whitespace_and_comments(false)?;

        // Check for slashdash comment on node `/-`
        let slashdash_node = if self.peek() == Some('/') && self.peek_ahead(1) == Some('-') {
            self.advance();
            self.advance();
            true
        } else {
            false
        };

        self.skip_whitespace_and_comments(false)?;
        if self.peek().is_none() || self.peek() == Some('}') || self.peek() == Some('\n') || self.peek() == Some(';') {
            return Ok(None);
        }

        // Optional type annotation: `(type)node_name`
        let type_annotation = if self.peek() == Some('(') {
            self.advance();
            let ty = self.parse_ident_or_string()?;
            if self.peek() != Some(')') {
                return Err(format!("Expected ')' after type annotation at line {}", self.line));
            }
            self.advance();
            Some(ty)
        } else {
            None
        };

        let node_name = self.parse_ident_or_string()?;
        let mut node = KdlNode::new(&node_name);
        node.type_annotation = type_annotation;

        loop {
            self.skip_whitespace_and_comments(false)?;
            match self.peek() {
                None | Some('\n') | Some(';') => break,
                Some('}') => break,
                Some('{') => {
                    self.advance();
                    node.children = self.parse_children_block()?;
                    break;
                }
                Some('/') if self.peek_ahead(1) == Some('-') => {
                    // Slashdash on argument, property, or children
                    self.advance();
                    self.advance();
                    self.skip_whitespace_and_comments(false)?;
                    if self.peek() == Some('{') {
                        self.advance();
                        let _ = self.parse_children_block()?;
                    } else {
                        let _ = self.parse_entry_or_value()?;
                    }
                }
                _ => {
                    let entry = self.parse_entry_or_value()?;
                    match entry {
                        Entry::Prop(k, v) => {
                            node.props.insert(k, v);
                        }
                        Entry::Arg(v) => {
                            node.args.push(v);
                        }
                    }
                }
            }
        }

        if slashdash_node {
            Ok(None)
        } else {
            Ok(Some(node))
        }
    }

    fn parse_children_block(&mut self) -> Result<Vec<KdlNode>, String> {
        let mut children = Vec::new();
        self.skip_whitespace_and_comments(true)?;
        while let Some(ch) = self.peek() {
            if ch == '}' {
                self.advance();
                return Ok(children);
            }
            if let Some(child) = self.parse_node()? {
                children.push(child);
            }
            self.skip_whitespace_and_comments(true)?;
        }
        Err(format!("Unclosed '{{' block at line {}", self.line))
    }

    fn parse_entry_or_value(&mut self) -> Result<Entry, String> {
        let first = self.parse_token_value()?;
        self.skip_whitespace_and_comments(false)?;
        if self.peek() == Some('=') {
            self.advance();
            let key = match first {
                KdlValue::String(s) => s,
                _ => return Err(format!("Expected property name before '=' at line {}", self.line)),
            };
            self.skip_whitespace_and_comments(false)?;
            let val = self.parse_token_value()?;
            Ok(Entry::Prop(key, val))
        } else {
            Ok(Entry::Arg(first))
        }
    }

    fn parse_ident_or_string(&mut self) -> Result<String, String> {
        let val = self.parse_token_value()?;
        match val {
            KdlValue::String(s) => Ok(s),
            _ => Err(format!("Expected identifier or string at line {}", self.line)),
        }
    }

    fn parse_token_value(&mut self) -> Result<KdlValue, String> {
        match self.peek() {
            Some('"') => self.parse_quoted_string(),
            Some('#') => self.parse_raw_string(),
            Some(ch) if ch.is_ascii_digit() || ch == '-' || ch == '+' => self.parse_number_or_ident(),
            Some(_) => {
                let s = self.parse_bare_identifier();
                match s.as_str() {
                    "true" => Ok(KdlValue::Bool(true)),
                    "false" => Ok(KdlValue::Bool(false)),
                    "null" => Ok(KdlValue::Null),
                    _ => Ok(KdlValue::String(s)),
                }
            }
            None => Err(format!("Unexpected EOF at line {}", self.line)),
        }
    }

    fn parse_quoted_string(&mut self) -> Result<KdlValue, String> {
        self.advance(); // consume opening '"'
        let mut s = String::new();
        while let Some(ch) = self.advance() {
            match ch {
                '"' => return Ok(KdlValue::String(s)),
                '\\' => {
                    match self.advance() {
                        Some('n') => s.push('\n'),
                        Some('r') => s.push('\r'),
                        Some('t') => s.push('\t'),
                        Some('\\') => s.push('\\'),
                        Some('"') => s.push('"'),
                        Some('u') => {
                            // Unicode escape \u{...}
                            if self.peek() == Some('{') {
                                self.advance();
                                let mut hex = String::new();
                                while let Some(h) = self.peek() {
                                    if h == '}' {
                                        self.advance();
                                        break;
                                    }
                                    hex.push(h);
                                    self.advance();
                                }
                                let u = u32::from_str_radix(&hex, 16).map_err(|e| {
                                    format!("Invalid unicode escape \\u{{{}}}: {}", hex, e)
                                })?;
                                if let Some(uc) = char::from_u32(u) {
                                    s.push(uc);
                                }
                            }
                        }
                        Some(other) => s.push(other),
                        None => return Err(format!("Unexpected EOF in escape at line {}", self.line)),
                    }
                }
                other => s.push(other),
            }
        }
        Err(format!("Unterminated string at line {}", self.line))
    }

    fn parse_raw_string(&mut self) -> Result<KdlValue, String> {
        let mut hashes = 0;
        while self.peek() == Some('#') {
            hashes += 1;
            self.advance();
        }
        if self.peek() != Some('"') {
            return Err(format!("Expected '\"' in raw string at line {}", self.line));
        }
        self.advance(); // consume '"'

        let mut s = String::new();
        loop {
            match self.advance() {
                Some('"') => {
                    let mut matched = true;
                    for _ in 0..hashes {
                        if self.peek() == Some('#') {
                            self.advance();
                        } else {
                            matched = false;
                            break;
                        }
                    }
                    if matched {
                        return Ok(KdlValue::String(s));
                    }
                    s.push('"');
                }
                Some(ch) => s.push(ch),
                None => return Err(format!("Unterminated raw string at line {}", self.line)),
            }
        }
    }

    fn parse_bare_identifier(&mut self) -> String {
        let mut s = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_whitespace()
                || ch == '{'
                || ch == '}'
                || ch == '('
                || ch == ')'
                || ch == '='
                || ch == ';'
                || ch == '/'
            {
                break;
            }
            s.push(ch);
            self.advance();
        }
        s
    }

    fn parse_number_or_ident(&mut self) -> Result<KdlValue, String> {
        let raw = self.parse_bare_identifier();
        if raw == "-" || raw == "+" {
            return Ok(KdlValue::String(raw));
        }
        if raw.starts_with("0x") || raw.starts_with("0X") {
            if let Ok(i) = i64::from_str_radix(&raw[2..], 16) {
                return Ok(KdlValue::Int(i));
            }
        }
        if let Ok(i) = raw.parse::<i64>() {
            return Ok(KdlValue::Int(i));
        }
        if let Ok(f) = raw.parse::<f64>() {
            return Ok(KdlValue::Float(f));
        }
        Ok(KdlValue::String(raw))
    }
}

enum Entry {
    Arg(KdlValue),
    Prop(String, KdlValue),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_synvra_kdl_application_no_package() {
        let src = r#"
// Application manifest (no package block)
dependencies {
    color-blend "0.2.1"
    telegram-hooks git="https://github.com/swaga/telegram-hooks" branch="main"
    local-utils path="../utils"
}
"#;
        let doc = KdlDocument::parse(src).expect("Parse KDL");
        assert!(doc.find_node("package").is_none());

        let deps = doc.find_node("dependencies").expect("dependencies node");
        assert_eq!(deps.children.len(), 3);

        let blend = &deps.children[0];
        assert_eq!(blend.name, "color-blend");
        assert_eq!(blend.get_arg_str(0), Some("0.2.1"));

        let tg = &deps.children[1];
        assert_eq!(tg.name, "telegram-hooks");
        assert_eq!(tg.get_prop_str("git"), Some("https://github.com/swaga/telegram-hooks"));
        assert_eq!(tg.get_prop_str("branch"), Some("main"));

        let loc = &deps.children[2];
        assert_eq!(loc.name, "local-utils");
        assert_eq!(loc.get_prop_str("path"), Some("../utils"));
    }

    #[test]
    fn test_parse_synvra_kdl_library_with_package() {
        let src = r#"
package {
    name "blur-utils"
    version "1.0.0"
    authors "Sterepando"
    license "MIT"
    description "High performance blur helpers for Android DEX"
}

dependencies {
    vector-math "1.2.0"
}
"#;
        let doc = KdlDocument::parse(src).expect("Parse KDL");
        let pkg = doc.find_node("package").expect("package node");
        let name_child = pkg.find_child("name").expect("name child");
        assert_eq!(name_child.get_arg_str(0), Some("blur-utils"));

        let ver_child = pkg.find_child("version").expect("version child");
        assert_eq!(ver_child.get_arg_str(0), Some("1.0.0"));
    }
}
