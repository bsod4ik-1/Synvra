//! DEX String Pool management with Modified UTF-8 (MUTF-8) encoding.
//! Strings in the string_ids table MUST be sorted lexicographically by string content.

use std::collections::HashMap;
use super::leb128::write_uleb128;

/// Encodes a standard Rust &str into DEX Modified UTF-8 (MUTF-8).
/// Null characters '\0' are encoded as 0xC0 0x80.
/// Does NOT include the terminating 0x00 byte (that is appended separately).
pub fn encode_mutf8(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(s.len() + 4);
    for ch in s.chars() {
        let code = ch as u32;
        if code == 0 {
            // Null byte in MUTF-8
            bytes.push(0xC0);
            bytes.push(0x80);
        } else if code <= 0x7F {
            bytes.push(code as u8);
        } else if code <= 0x07FF {
            bytes.push((0xC0 | ((code >> 6) & 0x1F)) as u8);
            bytes.push((0x80 | (code & 0x3F)) as u8);
        } else if code <= 0xFFFF {
            bytes.push((0xE0 | ((code >> 12) & 0x0F)) as u8);
            bytes.push((0x80 | ((code >> 6) & 0x3F)) as u8);
            bytes.push((0x80 | (code & 0x3F)) as u8);
        } else {
            // Surrogate pairs for codepoints > 0xFFFF
            let code_prime = code - 0x10000;
            let high = 0xD800 + ((code_prime >> 10) & 0x3FF);
            let low = 0xDC00 + (code_prime & 0x3FF);

            // Encode high surrogate
            bytes.push((0xE0 | ((high >> 12) & 0x0F)) as u8);
            bytes.push((0x80 | ((high >> 6) & 0x3F)) as u8);
            bytes.push((0x80 | (high & 0x3F)) as u8);

            // Encode low surrogate
            bytes.push((0xE0 | ((low >> 12) & 0x0F)) as u8);
            bytes.push((0x80 | ((low >> 6) & 0x3F)) as u8);
            bytes.push((0x80 | (low & 0x3F)) as u8);
        }
    }
    bytes
}

/// Computes the UTF-16 code unit length of a string (needed for DEX string_data header).
pub fn utf16_len(s: &str) -> u32 {
    let mut len = 0u32;
    for ch in s.chars() {
        let code = ch as u32;
        if code <= 0xFFFF {
            len += 1;
        } else {
            len += 2; // Surrogate pair
        }
    }
    len
}

#[derive(Default, Debug)]
pub struct StringPool {
    /// Ordered list of unique strings.
    strings: Vec<String>,
    /// Quick lookup map.
    lookup: HashMap<String, u32>,
    /// Whether the pool has been finalized and sorted.
    is_frozen: bool,
}

impl StringPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Interns a string and returns a temporary or permanent index.
    pub fn get_or_insert(&mut self, s: &str) -> u32 {
        assert!(!self.is_frozen, "Cannot insert into frozen StringPool");
        if let Some(&idx) = self.lookup.get(s) {
            return idx;
        }
        let idx = self.strings.len() as u32;
        self.strings.push(s.to_string());
        self.lookup.insert(s.to_string(), idx);
        idx
    }

    /// Finalizes string pool by sorting strings lexicographically (as required by the DEX specification).
    /// Updates the internal lookup map with the final sorted indices.
    pub fn freeze_and_sort(&mut self) {
        if self.is_frozen {
            return;
        }
        // DEX sort order: strings are compared as UTF-16 code unit sequences
        self.strings.sort_by(|a, b| {
            let a_utf16: Vec<u16> = a.encode_utf16().collect();
            let b_utf16: Vec<u16> = b.encode_utf16().collect();
            a_utf16.cmp(&b_utf16)
        });
        self.lookup.clear();
        for (i, s) in self.strings.iter().enumerate() {
            self.lookup.insert(s.clone(), i as u32);
        }
        self.is_frozen = true;
    }

    /// Looks up the final index of a string after freeze.
    pub fn index_of(&self, s: &str) -> Option<u32> {
        self.lookup.get(s).copied()
    }

    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    pub fn len(&self) -> usize {
        self.strings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }

    /// Writes string data item into `data_section` and returns the offset.
    pub fn write_string_data(s: &str, data_section: &mut Vec<u8>) -> u32 {
        let offset = data_section.len() as u32;
        let u16_len = utf16_len(s);
        write_uleb128(data_section, u16_len);
        let mut mutf8 = encode_mutf8(s);
        data_section.append(&mut mutf8);
        data_section.push(0x00); // 0-terminated
        offset
    }
}
