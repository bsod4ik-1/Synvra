//! DEX Proto Pool (Method Prototypes).
//! proto_id_item:
//!   uint shorty_idx
//!   uint return_type_idx
//!   uint parameters_off
//! Sorted by return_type_idx, then parameter type_idx list.

use std::collections::HashMap;
use super::string_pool::StringPool;
use super::type_pool::TypePool;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProtoKey {
    pub return_type: String,
    pub parameters: Vec<String>,
}

impl ProtoKey {
    /// Generates shorty descriptor for this prototype (e.g. "V", "VI", "LI").
    pub fn shorty(&self) -> String {
        let mut s = String::new();
        s.push(type_to_shorty(&self.return_type));
        for param in &self.parameters {
            s.push(type_to_shorty(param));
        }
        s
    }
}

fn type_to_shorty(desc: &str) -> char {
    match desc.chars().next().unwrap_or('V') {
        'L' | '[' => 'L',
        c => c,
    }
}

#[derive(Default, Debug)]
pub struct ProtoPool {
    protos: Vec<ProtoKey>,
    lookup: HashMap<ProtoKey, u32>,
    is_frozen: bool,
}

impl ProtoPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_insert(
        &mut self,
        return_type: &str,
        parameters: &[String],
        string_pool: &mut StringPool,
        type_pool: &mut TypePool,
    ) -> u32 {
        type_pool.get_or_insert(return_type, string_pool);
        for p in parameters {
            type_pool.get_or_insert(p, string_pool);
        }

        let key = ProtoKey {
            return_type: return_type.to_string(),
            parameters: parameters.to_vec(),
        };

        string_pool.get_or_insert(&key.shorty());

        if let Some(&idx) = self.lookup.get(&key) {
            return idx;
        }

        let idx = self.protos.len() as u32;
        self.protos.push(key.clone());
        self.lookup.insert(key, idx);
        idx
    }

    pub fn freeze_and_sort(&mut self, type_pool: &TypePool) {
        if self.is_frozen {
            return;
        }
        self.protos.sort_by(|a, b| {
            let a_ret = type_pool.index_of(&a.return_type).unwrap_or(0);
            let b_ret = type_pool.index_of(&b.return_type).unwrap_or(0);
            if a_ret != b_ret {
                return a_ret.cmp(&b_ret);
            }
            // Compare parameter lists
            let a_params: Vec<u32> = a.parameters.iter().map(|p| type_pool.index_of(p).unwrap_or(0)).collect();
            let b_params: Vec<u32> = b.parameters.iter().map(|p| type_pool.index_of(p).unwrap_or(0)).collect();
            a_params.cmp(&b_params)
        });

        self.lookup.clear();
        for (i, proto) in self.protos.iter().enumerate() {
            self.lookup.insert(proto.clone(), i as u32);
        }
        self.is_frozen = true;
    }

    pub fn index_of(&self, key: &ProtoKey) -> Option<u32> {
        self.lookup.get(key).copied()
    }

    pub fn protos(&self) -> &[ProtoKey] {
        &self.protos
    }

    pub fn len(&self) -> usize {
        self.protos.len()
    }

    pub fn is_empty(&self) -> bool {
        self.protos.is_empty()
    }
}
