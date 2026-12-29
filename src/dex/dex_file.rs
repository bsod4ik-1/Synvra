//! Complete DEX Binary File Builder.
//! Handles layout, string/type/proto/field/method/class sections,
//! data section, map_list, SHA-1 signature, and Adler-32 checksum.

use sha1::{Digest, Sha1};
use std::collections::HashMap;

use super::class_def::{ClassDef, NO_INDEX};
use super::field_pool::FieldPool;
use super::method_pool::MethodPool;
use super::proto_pool::ProtoPool;
use super::string_pool::StringPool;
use super::type_pool::TypePool;

pub const DEX_MAGIC_039: [u8; 8] = [b'd', b'e', b'x', b'\n', b'0', b'3', b'9', 0x00];
pub const ENDIAN_CONSTANT: u32 = 0x12345678;

// Map item type codes
pub const TYPE_HEADER_ITEM: u16 = 0x0000;
pub const TYPE_STRING_ID_ITEM: u16 = 0x0001;
pub const TYPE_TYPE_ID_ITEM: u16 = 0x0002;
pub const TYPE_PROTO_ID_ITEM: u16 = 0x0003;
pub const TYPE_FIELD_ID_ITEM: u16 = 0x0004;
pub const TYPE_METHOD_ID_ITEM: u16 = 0x0005;
pub const TYPE_CLASS_DEF_ITEM: u16 = 0x0006;
pub const TYPE_MAP_LIST: u16 = 0x1000;
pub const TYPE_TYPE_LIST: u16 = 0x1001;
pub const TYPE_CLASS_DATA_ITEM: u16 = 0x2000;
pub const TYPE_CODE_ITEM: u16 = 0x2001;
pub const TYPE_STRING_DATA_ITEM: u16 = 0x2002;

#[derive(Default)]
pub struct DexBuilder {
    pub string_pool: StringPool,
    pub type_pool: TypePool,
    pub proto_pool: ProtoPool,
    pub field_pool: FieldPool,
    pub method_pool: MethodPool,
    pub classes: Vec<ClassDef>,
}

impl DexBuilder {
    pub fn new() -> Self {
        let mut builder = Self::default();
        builder.type_pool.get_or_insert("Ljava/lang/Object;", &mut builder.string_pool);
        builder
    }

    pub fn add_class(&mut self, class: ClassDef) {
        self.classes.push(class);
    }

    /// Compiles everything into a valid DEX binary passing ART's dex_file_verifier.
    pub fn build(mut self) -> Result<Vec<u8>, String> {
        // Step 0: Register all symbols from all classes & instructions
        for class in &self.classes {
            class.register_symbols(
                &mut self.string_pool,
                &mut self.type_pool,
                &mut self.proto_pool,
                &mut self.field_pool,
                &mut self.method_pool,
            );
        }

        // Step 1: Freeze and sort pools according to DEX spec
        self.string_pool.freeze_and_sort();
        self.type_pool.freeze_and_sort(&self.string_pool);
        self.proto_pool.freeze_and_sort(&self.type_pool);
        self.field_pool.freeze_and_sort(&self.string_pool, &self.type_pool);
        self.method_pool.freeze_and_sort(&self.string_pool, &self.type_pool, &self.proto_pool);

        // Sort classes by class_idx
        let type_pool = &self.type_pool;
        self.classes.sort_by_key(|c| type_pool.index_of(&c.class_desc).unwrap_or(0));

        // Step 2: Compute table section offsets
        let header_size = 0x70u32;
        let string_ids_off = header_size;
        let string_ids_size = self.string_pool.len() as u32;

        let type_ids_off = string_ids_off + string_ids_size * 4;
        let type_ids_size = self.type_pool.len() as u32;

        let proto_ids_off = type_ids_off + type_ids_size * 4;
        let proto_ids_size = self.proto_pool.len() as u32;

        let field_ids_off = proto_ids_off + proto_ids_size * 12;
        let field_ids_size = self.field_pool.len() as u32;

        let method_ids_off = field_ids_off + field_ids_size * 8;
        let method_ids_size = self.method_pool.len() as u32;

        let class_defs_off = method_ids_off + method_ids_size * 8;
        let class_defs_size = self.classes.len() as u32;

        let data_off = class_defs_off + class_defs_size * 32;

        // Step 3: Build Data Section with strictly contiguous, non-interleaved sections!
        let mut data_section = Vec::new();
        let mut data_map_entries: Vec<(u16, u32, u32)> = Vec::new(); // (type, size, file_offset)

        // 3a: TYPE_TYPE_LIST (4-byte aligned, deduplicated)
        let mut type_list_cache: HashMap<Vec<String>, u32> = HashMap::new();
        let mut proto_param_offsets: Vec<Option<u32>> = Vec::with_capacity(self.proto_pool.len());
        let mut class_iface_offsets: Vec<Option<u32>> = Vec::with_capacity(self.classes.len());
        let mut type_list_start: Option<u32> = None;
        let mut type_list_count = 0u32;

        let type_pool_ref = &self.type_pool;
        let mut write_type_list = |items: &[String]| -> Result<Option<u32>, String> {
            if items.is_empty() {
                return Ok(None);
            }
            if let Some(&cached_off) = type_list_cache.get(items) {
                return Ok(Some(cached_off));
            }
            while data_section.len() % 4 != 0 {
                data_section.push(0);
            }
            let rel_off = data_section.len() as u32;
            if type_list_start.is_none() {
                type_list_start = Some(data_off + rel_off);
            }
            type_list_count += 1;

            data_section.extend_from_slice(&(items.len() as u32).to_le_bytes());
            for desc in items {
                let type_idx = type_pool_ref
                    .index_of(desc)
                    .ok_or_else(|| format!("Unknown type in type_list: {}", desc))?
                    as u16;
                data_section.extend_from_slice(&type_idx.to_le_bytes());
            }
            type_list_cache.insert(items.to_vec(), rel_off);
            Ok(Some(rel_off))
        };

        for proto in self.proto_pool.protos() {
            proto_param_offsets.push(write_type_list(&proto.parameters)?);
        }
        for class in &self.classes {
            class_iface_offsets.push(write_type_list(&class.interfaces)?);
        }
        if let Some(start) = type_list_start {
            data_map_entries.push((TYPE_TYPE_LIST, type_list_count, start));
        }

        // 3b: TYPE_CODE_ITEM (4-byte aligned)
        while data_section.len() % 4 != 0 {
            data_section.push(0);
        }
        let code_items_start = data_off + data_section.len() as u32;
        let mut total_code_items = 0u32;
        let mut all_class_code_offs = Vec::with_capacity(self.classes.len());
        let mut code_item_cache: std::collections::HashMap<Vec<u8>, u32> = std::collections::HashMap::new();

        for class in &self.classes {
            let (d_offs, v_offs, count) = class.write_code_items(
                &mut data_section,
                data_off,
                &self.string_pool,
                &self.type_pool,
                &self.field_pool,
                &self.method_pool,
                &mut code_item_cache,
            );
            total_code_items += count;
            all_class_code_offs.push((d_offs, v_offs));
        }
        if total_code_items > 0 {
            data_map_entries.push((TYPE_CODE_ITEM, total_code_items, code_items_start));
        }

        // 3c: TYPE_STRING_DATA_ITEM (1-byte aligned — NO padding before!)
        let string_data_start = data_off + data_section.len() as u32;
        let mut string_data_offsets = Vec::with_capacity(self.string_pool.len());
        for s in self.string_pool.strings() {
            let off = StringPool::write_string_data(s, &mut data_section);
            string_data_offsets.push(off);
        }
        if !self.string_pool.is_empty() {
            data_map_entries.push((TYPE_STRING_DATA_ITEM, self.string_pool.len() as u32, string_data_start));
        }

        // 3d: TYPE_CLASS_DATA_ITEM (1-byte aligned — NO padding before!)
        let class_data_start = data_off + data_section.len() as u32;
        let mut class_data_offsets = Vec::with_capacity(self.classes.len());
        let mut class_data_count = 0u32;
        for (i, class) in self.classes.iter().enumerate() {
            let (d_offs, v_offs) = &all_class_code_offs[i];
            let off = class.write_class_data_only(
                &mut data_section,
                d_offs,
                v_offs,
                &self.field_pool,
                &self.method_pool,
            );
            if off != 0 {
                class_data_count += 1;
            }
            class_data_offsets.push(off);
        }
        if class_data_count > 0 {
            data_map_entries.push((TYPE_CLASS_DATA_ITEM, class_data_count, class_data_start));
        }

        // Align data_section to 4 bytes before map_list
        while data_section.len() % 4 != 0 {
            data_section.push(0);
        }

        // Step 4: Write Map List inside data section (4-byte aligned)
        let map_off = data_off + data_section.len() as u32;
        let mut map_items: Vec<(u16, u32, u32)> = Vec::new();

        map_items.push((TYPE_HEADER_ITEM, 1, 0));
        if string_ids_size > 0 {
            map_items.push((TYPE_STRING_ID_ITEM, string_ids_size, string_ids_off));
        }
        if type_ids_size > 0 {
            map_items.push((TYPE_TYPE_ID_ITEM, type_ids_size, type_ids_off));
        }
        if proto_ids_size > 0 {
            map_items.push((TYPE_PROTO_ID_ITEM, proto_ids_size, proto_ids_off));
        }
        if field_ids_size > 0 {
            map_items.push((TYPE_FIELD_ID_ITEM, field_ids_size, field_ids_off));
        }
        if method_ids_size > 0 {
            map_items.push((TYPE_METHOD_ID_ITEM, method_ids_size, method_ids_off));
        }
        if class_defs_size > 0 {
            map_items.push((TYPE_CLASS_DEF_ITEM, class_defs_size, class_defs_off));
        }

        // Append data section entries in exact ascending offset order
        map_items.extend(data_map_entries);
        map_items.push((TYPE_MAP_LIST, 1, map_off));

        data_section.extend_from_slice(&(map_items.len() as u32).to_le_bytes());
        for (item_type, size, offset) in &map_items {
            data_section.extend_from_slice(&item_type.to_le_bytes());
            data_section.extend_from_slice(&0u16.to_le_bytes());
            data_section.extend_from_slice(&size.to_le_bytes());
            data_section.extend_from_slice(&offset.to_le_bytes());
        }

        let data_size = data_section.len() as u32;
        let file_size = data_off + data_size;

        // Step 5: Assemble the complete binary
        let mut dex = Vec::with_capacity(file_size as usize);

        // Header placeholder (0x70 bytes)
        dex.extend_from_slice(&DEX_MAGIC_039);
        dex.extend_from_slice(&0u32.to_le_bytes());
        dex.extend_from_slice(&[0u8; 20]);
        dex.extend_from_slice(&file_size.to_le_bytes());
        dex.extend_from_slice(&header_size.to_le_bytes());
        dex.extend_from_slice(&ENDIAN_CONSTANT.to_le_bytes());
        dex.extend_from_slice(&0u32.to_le_bytes());
        dex.extend_from_slice(&0u32.to_le_bytes());
        dex.extend_from_slice(&map_off.to_le_bytes());
        dex.extend_from_slice(&string_ids_size.to_le_bytes());
        dex.extend_from_slice(&(if string_ids_size > 0 { string_ids_off } else { 0 }).to_le_bytes());
        dex.extend_from_slice(&type_ids_size.to_le_bytes());
        dex.extend_from_slice(&(if type_ids_size > 0 { type_ids_off } else { 0 }).to_le_bytes());
        dex.extend_from_slice(&proto_ids_size.to_le_bytes());
        dex.extend_from_slice(&(if proto_ids_size > 0 { proto_ids_off } else { 0 }).to_le_bytes());
        dex.extend_from_slice(&field_ids_size.to_le_bytes());
        dex.extend_from_slice(&(if field_ids_size > 0 { field_ids_off } else { 0 }).to_le_bytes());
        dex.extend_from_slice(&method_ids_size.to_le_bytes());
        dex.extend_from_slice(&(if method_ids_size > 0 { method_ids_off } else { 0 }).to_le_bytes());
        dex.extend_from_slice(&class_defs_size.to_le_bytes());
        dex.extend_from_slice(&(if class_defs_size > 0 { class_defs_off } else { 0 }).to_le_bytes());
        dex.extend_from_slice(&data_size.to_le_bytes());
        dex.extend_from_slice(&data_off.to_le_bytes());

        assert_eq!(dex.len(), 0x70);

        // String IDs
        for &off in &string_data_offsets {
            let abs_off = data_off + off;
            dex.extend_from_slice(&abs_off.to_le_bytes());
        }

        // Type IDs
        for desc in self.type_pool.types() {
            let str_idx = self.string_pool.index_of(desc).unwrap();
            dex.extend_from_slice(&str_idx.to_le_bytes());
        }

        // Proto IDs
        for (i, proto) in self.proto_pool.protos().iter().enumerate() {
            let shorty_idx = self.string_pool.index_of(&proto.shorty()).unwrap();
            let ret_type_idx = self.type_pool.index_of(&proto.return_type).unwrap();
            let param_off = match proto_param_offsets[i] {
                Some(rel_off) => data_off + rel_off,
                None => 0,
            };
            dex.extend_from_slice(&shorty_idx.to_le_bytes());
            dex.extend_from_slice(&ret_type_idx.to_le_bytes());
            dex.extend_from_slice(&param_off.to_le_bytes());
        }

        // Field IDs
        for field in self.field_pool.fields() {
            let class_idx = self.type_pool.index_of(&field.class_desc).unwrap() as u16;
            let type_idx = self.type_pool.index_of(&field.field_type_desc).unwrap() as u16;
            let name_idx = self.string_pool.index_of(&field.name).unwrap();
            dex.extend_from_slice(&class_idx.to_le_bytes());
            dex.extend_from_slice(&type_idx.to_le_bytes());
            dex.extend_from_slice(&name_idx.to_le_bytes());
        }

        // Method IDs
        for method in self.method_pool.methods() {
            let class_idx = self.type_pool.index_of(&method.class_desc).unwrap() as u16;
            let proto_idx = self.proto_pool.index_of(&method.proto).unwrap() as u16;
            let name_idx = self.string_pool.index_of(&method.name).unwrap();
            dex.extend_from_slice(&class_idx.to_le_bytes());
            dex.extend_from_slice(&proto_idx.to_le_bytes());
            dex.extend_from_slice(&name_idx.to_le_bytes());
        }

        // Class Defs
        for (i, class) in self.classes.iter().enumerate() {
            let class_idx = self.type_pool.index_of(&class.class_desc).unwrap();
            let superclass_idx = if let Some(sup) = &class.superclass_desc {
                self.type_pool.index_of(sup).unwrap_or(NO_INDEX)
            } else {
                NO_INDEX
            };
            let source_file_idx = if let Some(src) = &class.source_file {
                self.string_pool.index_of(src).unwrap_or(NO_INDEX)
            } else {
                NO_INDEX
            };
            let interfaces_off = if let Some(rel) = class_iface_offsets[i] {
                data_off + rel
            } else {
                0
            };
            let class_data_off = if class_data_offsets[i] != 0 {
                data_off + class_data_offsets[i]
            } else {
                0
            };

            dex.extend_from_slice(&class_idx.to_le_bytes());
            dex.extend_from_slice(&class.access_flags.to_le_bytes());
            dex.extend_from_slice(&superclass_idx.to_le_bytes());
            dex.extend_from_slice(&interfaces_off.to_le_bytes());
            dex.extend_from_slice(&source_file_idx.to_le_bytes());
            dex.extend_from_slice(&0u32.to_le_bytes());
            dex.extend_from_slice(&class_data_off.to_le_bytes());
            dex.extend_from_slice(&0u32.to_le_bytes());
        }

        assert_eq!(dex.len(), data_off as usize);

        // Data section
        dex.extend_from_slice(&data_section);

        // SHA-1 signature
        let mut hasher = Sha1::new();
        hasher.update(&dex[32..]);
        let sha1_result = hasher.finalize();
        dex[12..32].copy_from_slice(&sha1_result);

        // Adler-32 checksum
        let mut adler_calc = adler::Adler32::new();
        adler_calc.write_slice(&dex[12..]);
        let checksum = adler_calc.checksum();
        dex[8..12].copy_from_slice(&checksum.to_le_bytes());

        Ok(dex)
    }
}
