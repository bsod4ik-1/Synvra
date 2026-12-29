//! DEX Method Pool.
//! method_id_item:
//!   ushort class_idx
//!   ushort proto_idx
//!   uint name_idx
//! Sorted by class_idx, name_idx, proto_idx.

use std::collections::HashMap;
use super::proto_pool::{ProtoKey, ProtoPool};
use super::string_pool::StringPool;
use super::type_pool::TypePool;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MethodKey {
    pub class_desc: String,
    pub name: String,
    pub proto: ProtoKey,
}

#[derive(Default, Debug)]
pub struct MethodPool {
    methods: Vec<MethodKey>,
    lookup: HashMap<MethodKey, u32>,
    is_frozen: bool,
}

impl MethodPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_insert(
        &mut self,
        class_desc: &str,
        name: &str,
        return_type: &str,
        parameters: &[String],
        string_pool: &mut StringPool,
        type_pool: &mut TypePool,
        proto_pool: &mut ProtoPool,
    ) -> u32 {
        type_pool.get_or_insert(class_desc, string_pool);
        string_pool.get_or_insert(name);
        proto_pool.get_or_insert(return_type, parameters, string_pool, type_pool);

        let key = MethodKey {
            class_desc: class_desc.to_string(),
            name: name.to_string(),
            proto: ProtoKey {
                return_type: return_type.to_string(),
                parameters: parameters.to_vec(),
            },
        };

        if let Some(&idx) = self.lookup.get(&key) {
            return idx;
        }

        let idx = self.methods.len() as u32;
        self.methods.push(key.clone());
        self.lookup.insert(key, idx);
        idx
    }

    pub fn freeze_and_sort(
        &mut self,
        string_pool: &StringPool,
        type_pool: &TypePool,
        proto_pool: &ProtoPool,
    ) {
        if self.is_frozen {
            return;
        }
        self.methods.sort_by(|a, b| {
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
            let a_proto = proto_pool.index_of(&a.proto).unwrap_or(0);
            let b_proto = proto_pool.index_of(&b.proto).unwrap_or(0);
            a_proto.cmp(&b_proto)
        });

        self.lookup.clear();
        for (i, method) in self.methods.iter().enumerate() {
            self.lookup.insert(method.clone(), i as u32);
        }
        self.is_frozen = true;
    }

    pub fn index_of(&self, key: &MethodKey) -> Option<u32> {
        self.lookup.get(key).copied()
    }

    pub fn methods(&self) -> &[MethodKey] {
        &self.methods
    }

    pub fn len(&self) -> usize {
        self.methods.len()
    }

    pub fn is_empty(&self) -> bool {
        self.methods.is_empty()
    }
}
