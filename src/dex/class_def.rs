//! DEX Class Definition and Class Data Item serializer.

use super::code_item::CodeItem;
use super::field_pool::{FieldKey, FieldPool};
use super::leb128::write_uleb128;
use super::method_pool::{MethodKey, MethodPool};
use super::proto_pool::{ProtoKey, ProtoPool};
use super::string_pool::StringPool;
use super::type_pool::TypePool;

pub const NO_INDEX: u32 = 0xFFFFFFFF;

// Access flags
#[allow(dead_code)]
pub const ACC_PUBLIC: u32 = 0x0001;
#[allow(dead_code)]
pub const ACC_PRIVATE: u32 = 0x0002;
#[allow(dead_code)]
pub const ACC_PROTECTED: u32 = 0x0004;
#[allow(dead_code)]
pub const ACC_STATIC: u32 = 0x0008;
#[allow(dead_code)]
pub const ACC_FINAL: u32 = 0x0010;
#[allow(dead_code)]
pub const ACC_SYNCHRONIZED: u32 = 0x0020;
#[allow(dead_code)]
pub const ACC_VOLATILE: u32 = 0x0040;
#[allow(dead_code)]
pub const ACC_BRIDGE: u32 = 0x0040;
#[allow(dead_code)]
pub const ACC_VARARGS: u32 = 0x0080;
#[allow(dead_code)]
pub const ACC_NATIVE: u32 = 0x0100;
#[allow(dead_code)]
pub const ACC_INTERFACE: u32 = 0x0200;
#[allow(dead_code)]
pub const ACC_ABSTRACT: u32 = 0x0400;
#[allow(dead_code)]
pub const ACC_STRICT: u32 = 0x0800;
#[allow(dead_code)]
pub const ACC_SYNTHETIC: u32 = 0x1000;
#[allow(dead_code)]
pub const ACC_ANNOTATION: u32 = 0x2000;
#[allow(dead_code)]
pub const ACC_ENUM: u32 = 0x4000;
#[allow(dead_code)]
pub const ACC_CONSTRUCTOR: u32 = 0x10000;

#[derive(Clone, Debug)]
pub struct MethodDef {
    pub name: String,
    pub return_type: String,
    pub params: Vec<String>,
    pub access_flags: u32,
    pub code: Option<CodeItem>,
}

#[derive(Clone, Debug)]
pub struct FieldDef {
    pub name: String,
    pub field_type: String,
    pub access_flags: u32,
}

#[derive(Clone, Debug)]
pub struct ClassDef {
    pub class_desc: String,
    pub access_flags: u32,
    pub superclass_desc: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub static_fields: Vec<FieldDef>,
    pub instance_fields: Vec<FieldDef>,
    pub direct_methods: Vec<MethodDef>,
    pub virtual_methods: Vec<MethodDef>,
}

impl ClassDef {
    pub fn new(class_desc: &str) -> Self {
        Self {
            class_desc: class_desc.to_string(),
            access_flags: ACC_PUBLIC,
            superclass_desc: Some("Ljava/lang/Object;".to_string()),
            interfaces: Vec::new(),
            source_file: None,
            static_fields: Vec::new(),
            instance_fields: Vec::new(),
            direct_methods: Vec::new(),
            virtual_methods: Vec::new(),
        }
    }

    pub fn add_direct_method(
        &mut self,
        name: &str,
        return_type: &str,
        params: &[String],
        access_flags: u32,
        code: CodeItem,
    ) {
        self.direct_methods.push(MethodDef {
            name: name.to_string(),
            return_type: return_type.to_string(),
            params: params.to_vec(),
            access_flags,
            code: Some(code),
        });
    }

    pub fn add_native_direct_method(
        &mut self,
        name: &str,
        return_type: &str,
        params: &[String],
        access_flags: u32,
    ) {
        self.direct_methods.push(MethodDef {
            name: name.to_string(),
            return_type: return_type.to_string(),
            params: params.to_vec(),
            access_flags: access_flags | ACC_NATIVE,
            code: None,
        });
    }

    pub fn add_virtual_method(
        &mut self,
        name: &str,
        return_type: &str,
        params: &[String],
        access_flags: u32,
        code: CodeItem,
    ) {
        self.virtual_methods.push(MethodDef {
            name: name.to_string(),
            return_type: return_type.to_string(),
            params: params.to_vec(),
            access_flags,
            code: Some(code),
        });
    }

    pub fn register_symbols(
        &self,
        string_pool: &mut StringPool,
        type_pool: &mut TypePool,
        proto_pool: &mut ProtoPool,
        field_pool: &mut FieldPool,
        method_pool: &mut MethodPool,
    ) {
        type_pool.get_or_insert(&self.class_desc, string_pool);
        if let Some(super_desc) = &self.superclass_desc {
            type_pool.get_or_insert(super_desc, string_pool);
        }
        for iface in &self.interfaces {
            type_pool.get_or_insert(iface, string_pool);
        }
        if let Some(source_file) = &self.source_file {
            string_pool.get_or_insert(source_file);
        }

        for f in &self.static_fields {
            field_pool.get_or_insert(&self.class_desc, &f.field_type, &f.name, string_pool, type_pool);
        }
        for f in &self.instance_fields {
            field_pool.get_or_insert(&self.class_desc, &f.field_type, &f.name, string_pool, type_pool);
        }

        for m in &self.direct_methods {
            method_pool.get_or_insert(
                &self.class_desc,
                &m.name,
                &m.return_type,
                &m.params,
                string_pool,
                type_pool,
                proto_pool,
            );
            if let Some(code) = &m.code {
                code.register_symbols(string_pool, type_pool, method_pool, field_pool, proto_pool);
            }
        }

        for m in &self.virtual_methods {
            method_pool.get_or_insert(
                &self.class_desc,
                &m.name,
                &m.return_type,
                &m.params,
                string_pool,
                type_pool,
                proto_pool,
            );
            if let Some(code) = &m.code {
                code.register_symbols(string_pool, type_pool, method_pool, field_pool, proto_pool);
            }
        }
    }

    /// Phase 1 of data emission: Writes all code_items for this class contiguously (each 4-byte aligned),
    /// deduplicating identical code_items across methods/classes.
    /// Returns (direct_code_offs, virtual_code_offs, num_code_items_written).
    pub fn write_code_items(
        &self,
        data_section: &mut Vec<u8>,
        data_off: u32,
        string_pool: &StringPool,
        type_pool: &TypePool,
        field_pool: &FieldPool,
        method_pool: &MethodPool,
        code_item_cache: &mut std::collections::HashMap<Vec<u8>, u32>,
    ) -> (Vec<u32>, Vec<u32>, u32) {
        let mut resolved_direct = Vec::new();
        for m in &self.direct_methods {
            let key = MethodKey {
                class_desc: self.class_desc.clone(),
                name: m.name.clone(),
                proto: ProtoKey {
                    return_type: m.return_type.clone(),
                    parameters: m.params.clone(),
                },
            };
            let method_idx = method_pool.index_of(&key).expect("Direct method not in method_pool");
            resolved_direct.push((method_idx, m));
        }
        resolved_direct.sort_by_key(|(idx, _)| *idx);

        let mut resolved_virtual = Vec::new();
        for m in &self.virtual_methods {
            let key = MethodKey {
                class_desc: self.class_desc.clone(),
                name: m.name.clone(),
                proto: ProtoKey {
                    return_type: m.return_type.clone(),
                    parameters: m.params.clone(),
                },
            };
            let method_idx = method_pool.index_of(&key).expect("Virtual method not in method_pool");
            resolved_virtual.push((method_idx, m));
        }
        resolved_virtual.sort_by_key(|(idx, _)| *idx);

        let mut count = 0u32;
        let mut direct_code_offsets = Vec::new();
        for (_, m) in &resolved_direct {
            let file_off = if let Some(code) = &m.code {
                let mut temp_buf = Vec::new();
                code.write_to_data(&mut temp_buf, string_pool, type_pool, method_pool, field_pool);
                if let Some(&cached_off) = code_item_cache.get(&temp_buf) {
                    cached_off
                } else {
                    count += 1;
                    while data_section.len() % 4 != 0 {
                        data_section.push(0);
                    }
                    let rel_off = data_section.len() as u32;
                    data_section.extend_from_slice(&temp_buf);
                    let off = data_off + rel_off;
                    code_item_cache.insert(temp_buf, off);
                    off
                }
            } else {
                0
            };
            direct_code_offsets.push(file_off);
        }

        let mut virtual_code_offsets = Vec::new();
        for (_, m) in &resolved_virtual {
            let file_off = if let Some(code) = &m.code {
                let mut temp_buf = Vec::new();
                code.write_to_data(&mut temp_buf, string_pool, type_pool, method_pool, field_pool);
                if let Some(&cached_off) = code_item_cache.get(&temp_buf) {
                    cached_off
                } else {
                    count += 1;
                    while data_section.len() % 4 != 0 {
                        data_section.push(0);
                    }
                    let rel_off = data_section.len() as u32;
                    data_section.extend_from_slice(&temp_buf);
                    let off = data_off + rel_off;
                    code_item_cache.insert(temp_buf, off);
                    off
                }
            } else {
                0
            };
            virtual_code_offsets.push(file_off);
        }

        (direct_code_offsets, virtual_code_offsets, count)
    }

    /// Phase 2 of data emission: Writes class_data_item using pre-computed code_item file offsets.
    pub fn write_class_data_only(
        &self,
        data_section: &mut Vec<u8>,
        direct_code_offsets: &[u32],
        virtual_code_offsets: &[u32],
        field_pool: &FieldPool,
        method_pool: &MethodPool,
    ) -> u32 {
        if self.static_fields.is_empty()
            && self.instance_fields.is_empty()
            && self.direct_methods.is_empty()
            && self.virtual_methods.is_empty()
        {
            return 0;
        }

        let mut resolved_direct = Vec::new();
        for m in &self.direct_methods {
            let key = MethodKey {
                class_desc: self.class_desc.clone(),
                name: m.name.clone(),
                proto: ProtoKey {
                    return_type: m.return_type.clone(),
                    parameters: m.params.clone(),
                },
            };
            let method_idx = method_pool.index_of(&key).expect("Direct method not in method_pool");
            resolved_direct.push((method_idx, m));
        }
        resolved_direct.sort_by_key(|(idx, _)| *idx);

        let mut resolved_virtual = Vec::new();
        for m in &self.virtual_methods {
            let key = MethodKey {
                class_desc: self.class_desc.clone(),
                name: m.name.clone(),
                proto: ProtoKey {
                    return_type: m.return_type.clone(),
                    parameters: m.params.clone(),
                },
            };
            let method_idx = method_pool.index_of(&key).expect("Virtual method not in method_pool");
            resolved_virtual.push((method_idx, m));
        }
        resolved_virtual.sort_by_key(|(idx, _)| *idx);

        let class_data_offset = data_section.len() as u32;

        // Header counts in ULEB128
        write_uleb128(data_section, self.static_fields.len() as u32);
        write_uleb128(data_section, self.instance_fields.len() as u32);
        write_uleb128(data_section, resolved_direct.len() as u32);
        write_uleb128(data_section, resolved_virtual.len() as u32);

        // Resolve and sort static fields by field_idx
        let mut resolved_static = Vec::new();
        for f in &self.static_fields {
            let key = FieldKey {
                class_desc: self.class_desc.clone(),
                field_type_desc: f.field_type.clone(),
                name: f.name.clone(),
            };
            let field_idx = field_pool.index_of(&key).expect("Static field not in field_pool");
            resolved_static.push((field_idx, f));
        }
        resolved_static.sort_by_key(|(idx, _)| *idx);

        let mut prev_field_idx = 0;
        for (field_idx, f) in resolved_static {
            let diff = field_idx - prev_field_idx;
            write_uleb128(data_section, diff);
            write_uleb128(data_section, f.access_flags);
            prev_field_idx = field_idx;
        }

        // Resolve and sort instance fields by field_idx
        let mut resolved_instance = Vec::new();
        for f in &self.instance_fields {
            let key = FieldKey {
                class_desc: self.class_desc.clone(),
                field_type_desc: f.field_type.clone(),
                name: f.name.clone(),
            };
            let field_idx = field_pool.index_of(&key).expect("Instance field not in field_pool");
            resolved_instance.push((field_idx, f));
        }
        resolved_instance.sort_by_key(|(idx, _)| *idx);

        prev_field_idx = 0;
        for (field_idx, f) in resolved_instance {
            let diff = field_idx - prev_field_idx;
            write_uleb128(data_section, diff);
            write_uleb128(data_section, f.access_flags);
            prev_field_idx = field_idx;
        }

        // Direct methods
        let mut prev_method_idx = 0;
        for (i, (method_idx, m)) in resolved_direct.iter().enumerate() {
            let diff = method_idx - prev_method_idx;
            write_uleb128(data_section, diff);
            write_uleb128(data_section, m.access_flags);
            write_uleb128(data_section, direct_code_offsets[i]);
            prev_method_idx = *method_idx;
        }

        // Virtual methods
        prev_method_idx = 0;
        for (i, (method_idx, m)) in resolved_virtual.iter().enumerate() {
            let diff = method_idx - prev_method_idx;
            write_uleb128(data_section, diff);
            write_uleb128(data_section, m.access_flags);
            write_uleb128(data_section, virtual_code_offsets[i]);
            prev_method_idx = *method_idx;
        }

        class_data_offset
    }
}
