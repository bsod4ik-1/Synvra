//! DEX Field Pool.
//! field_id_item:
//!   ushort class_idx
//!   ushort type_idx
//!   uint name_idx
//! Sorted by class_idx, name_idx, type_idx.

use std::collections::HashMap;
use super::string_pool::StringPool;
use super::type_pool::TypePool;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FieldKey {
    pub class_desc: String,
    pub field_type_desc: String,
    pub name: String,
}

#[derive(Default, Debug)]
pub struct FieldPool {
    fields: Vec<FieldKey>,
    lookup: HashMap<FieldKey, u32>,
    is_frozen: bool,
}

impl FieldPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_insert(
        &mut self,
        class_desc: &str,
        field_type_desc: &str,
        name: &str,
        string_pool: &mut StringPool,
        type_pool: &mut TypePool,
    ) -> u32 {
        type_pool.get_or_insert(class_desc, string_pool);
        type_pool.get_or_insert(field_type_desc, string_pool);
        string_pool.get_or_insert(name);

        let key = FieldKey {
            class_desc: class_desc.to_string(),
            field_type_desc: field_type_desc.to_string(),
            name: name.to_string(),
        };

        if let Some(&idx) = self.lookup.get(&key) {
            return idx;
        }

        let idx = self.fields.len() as u32;
        self.fields.push(key.clone());
        self.lookup.insert(key, idx);
        idx
    }

    pub fn freeze_and_sort(&mut self, string_pool: &StringPool, type_pool: &TypePool) {
        if self.is_frozen {
            return;
        }
        self.fields.sort_by(|a, b| {
            let a_class = type_pool.index_of(&a.class_desc).unwrap_or(0);
            let b_class = type_pool.index_of(&b.class_desc).unwrap_or(0);
            if a_class != b_class {
                return a_class.cmp(&b_class);
            }
            let a_name = string_pool.index_of(&a.name).unwrap_or(0);
            let b_name = string_pool.index_of(&b.name).unwrap_or(0);
            if a_name != b_name {
                return a_name.cmp(&b_name);
            }
            let a_type = type_pool.index_of(&a.field_type_desc).unwrap_or(0);
            let b_type = type_pool.index_of(&b.field_type_desc).unwrap_or(0);
            a_type.cmp(&b_type)
        });

        self.lookup.clear();
        for (i, field) in self.fields.iter().enumerate() {
            self.lookup.insert(field.clone(), i as u32);
        }
        self.is_frozen = true;
    }

    pub fn index_of(&self, key: &FieldKey) -> Option<u32> {
        self.lookup.get(key).copied()
    }

    pub fn fields(&self) -> &[FieldKey] {
        &self.fields
    }

    pub fn len(&self) -> usize {
        self.fields.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}
