//! DEX Type Pool.
//! Represents type_id_item: uint descriptor_idx.
//! Sorted in ascending order of descriptor_idx.

use std::collections::HashMap;
use super::string_pool::StringPool;

#[derive(Default, Debug)]
pub struct TypePool {
    /// Descriptors of registered types.
    types: Vec<String>,
    lookup: HashMap<String, u32>,
    is_frozen: bool,
}

impl TypePool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a type descriptor (e.g. "I", "V", "Ljava/lang/String;").
    pub fn get_or_insert(&mut self, descriptor: &str, string_pool: &mut StringPool) -> u32 {
        string_pool.get_or_insert(descriptor);
        if let Some(&idx) = self.lookup.get(descriptor) {
            return idx;
        }
        let idx = self.types.len() as u32;
        self.types.push(descriptor.to_string());
        self.lookup.insert(descriptor.to_string(), idx);
        idx
    }

    /// Sorts type descriptors by their descriptor_idx in string_pool.
    pub fn freeze_and_sort(&mut self, string_pool: &StringPool) {
        if self.is_frozen {
            return;
        }
        self.types.sort_by_key(|desc| {
            string_pool.index_of(desc).unwrap_or(0)
        });
        self.lookup.clear();
        for (i, desc) in self.types.iter().enumerate() {
            self.lookup.insert(desc.clone(), i as u32);
        }
        self.is_frozen = true;
    }

    pub fn index_of(&self, descriptor: &str) -> Option<u32> {
        self.lookup.get(descriptor).copied()
    }

    pub fn types(&self) -> &[String] {
        &self.types
    }

    pub fn len(&self) -> usize {
        self.types.len()
    }

    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }
}
