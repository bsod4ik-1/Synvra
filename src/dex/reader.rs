//! Binary DEX v035..v040 reader for indexing APK/DEX targets directly into Synvra Stubs / SDK resolution.

use std::collections::HashMap;

use super::class_def::{ACC_INTERFACE, ACC_PRIVATE, ACC_PUBLIC, ACC_STATIC, NO_INDEX};

#[derive(Clone, Debug)]
pub struct ParsedDexField {
    pub name: String,
    pub descriptor: String,
    pub is_static: bool,
    pub is_private: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedDexMethod {
    pub name: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub is_static: bool,
    pub is_private: bool,
    pub is_public: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedDexClass {
    pub internal_name: String,
    pub descriptor: String,
    pub super_internal_name: Option<String>,
    pub interfaces: Vec<String>,
    pub is_interface: bool,
    pub fields: Vec<ParsedDexField>,
    pub methods: Vec<ParsedDexMethod>,
}

#[derive(Clone, Debug)]
struct DexClassMeta {
    access_flags: u32,
    super_internal_name: Option<String>,
    interfaces: Vec<String>,
    class_data_off: u32,
}

pub struct DexIndex {
    data: Vec<u8>,
    strings: Vec<String>,
    type_str_idxs: Vec<u32>,
    protos: Vec<(u32, Vec<u16>)>,       // (return_type_idx, param_type_idxs)
    fields: Vec<(u16, u16, u32)>,       // (class_type_idx, type_idx, name_str_idx)
    methods: Vec<(u16, u16, u32)>,      // (class_type_idx, proto_idx, name_str_idx)
    class_map: HashMap<String, DexClassMeta>,
}

impl DexIndex {
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < 0x70 || &data[0..5] != b"dex\n0" {
            return Err("Invalid DEX binary header".to_string());
        }

        let str_size = read_u32(&data, 56)? as usize;
        let str_off = read_u32(&data, 60)? as usize;
        let type_size = read_u32(&data, 64)? as usize;
        let type_off = read_u32(&data, 68)? as usize;
        let proto_size = read_u32(&data, 72)? as usize;
        let proto_off = read_u32(&data, 76)? as usize;
        let field_size = read_u32(&data, 80)? as usize;
        let field_off = read_u32(&data, 84)? as usize;
        let method_size = read_u32(&data, 88)? as usize;
        let method_off = read_u32(&data, 92)? as usize;
        let class_size = read_u32(&data, 96)? as usize;
        let class_off = read_u32(&data, 100)? as usize;

        let mut strings = Vec::with_capacity(str_size);
        for i in 0..str_size {
            let item_off = read_u32(&data, str_off + i * 4)? as usize;
            let s = read_dex_string(&data, item_off)?;
            strings.push(s);
        }

        let mut type_str_idxs = Vec::with_capacity(type_size);
        for i in 0..type_size {
            type_str_idxs.push(read_u32(&data, type_off + i * 4)?);
        }

        let mut protos = Vec::with_capacity(proto_size);
        for i in 0..proto_size {
            let base = proto_off + i * 12;
            let _shorty = read_u32(&data, base)?;
            let ret_type_idx = read_u32(&data, base + 4)?;
            let params_off = read_u32(&data, base + 8)? as usize;
            let params = if params_off == 0 {
                Vec::new()
            } else {
                let len = read_u32(&data, params_off)? as usize;
                let mut ps = Vec::with_capacity(len);
                for j in 0..len {
                    ps.push(read_u16(&data, params_off + 4 + j * 2)?);
                }
                ps
            };
            protos.push((ret_type_idx, params));
        }

        let mut fields = Vec::with_capacity(field_size);
        for i in 0..field_size {
            let base = field_off + i * 8;
            fields.push((
                read_u16(&data, base)?,
                read_u16(&data, base + 2)?,
                read_u32(&data, base + 4)?,
            ));
        }

        let mut methods = Vec::with_capacity(method_size);
        for i in 0..method_size {
            let base = method_off + i * 8;
            methods.push((
                read_u16(&data, base)?,
                read_u16(&data, base + 2)?,
                read_u32(&data, base + 4)?,
            ));
        }

        let mut class_map = HashMap::with_capacity(class_size);
        for i in 0..class_size {
            let base = class_off + i * 32;
            let class_idx = read_u32(&data, base)? as usize;
            let access_flags = read_u32(&data, base + 4)?;
            let super_idx = read_u32(&data, base + 8)?;
            let ifaces_off = read_u32(&data, base + 12)? as usize;
            let class_data_off = read_u32(&data, base + 24)?;

            let desc = type_desc(&strings, &type_str_idxs, class_idx);
            let internal_name = desc_to_internal(&desc);

            let super_internal_name = if super_idx == NO_INDEX {
                None
            } else {
                let sdesc = type_desc(&strings, &type_str_idxs, super_idx as usize);
                if sdesc.is_empty() {
                    None
                } else {
                    Some(desc_to_internal(&sdesc))
                }
            };

            let interfaces = if ifaces_off == 0 {
                Vec::new()
            } else {
                let len = read_u32(&data, ifaces_off).unwrap_or(0) as usize;
                let mut out = Vec::with_capacity(len);
                for j in 0..len {
                    if let Ok(tidx) = read_u16(&data, ifaces_off + 4 + j * 2) {
                        let idesc = type_desc(&strings, &type_str_idxs, tidx as usize);
                        if !idesc.is_empty() {
                            out.push(desc_to_internal(&idesc));
                        }
                    }
                }
                out
            };

            class_map.insert(
                internal_name,
                DexClassMeta {
                    access_flags,
                    super_internal_name,
                    interfaces,
                    class_data_off,
                },
            );
        }

        Ok(Self {
            data,
            strings,
            type_str_idxs,
            protos,
            fields,
            methods,
            class_map,
        })
    }

    #[allow(dead_code)]
    pub fn has_class(&self, internal_name: &str) -> bool {
        self.class_map.contains_key(internal_name)
    }

    #[allow(dead_code)]
    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    #[allow(dead_code)]
    pub fn has_string(&self, s: &str) -> bool {
        self.strings.iter().any(|x| x == s)
    }

    pub fn class_names(&self) -> impl Iterator<Item = &str> {
        self.class_map.keys().map(String::as_str)
    }

    pub fn get_class(&self, internal_name: &str) -> Option<ParsedDexClass> {
        let meta = self.class_map.get(internal_name)?;
        let mut parsed = ParsedDexClass {
            internal_name: internal_name.to_string(),
            descriptor: format!("L{};", internal_name),
            super_internal_name: meta.super_internal_name.clone(),
            interfaces: meta.interfaces.clone(),
            is_interface: (meta.access_flags & ACC_INTERFACE) != 0,
            fields: Vec::new(),
            methods: Vec::new(),
        };

        if meta.class_data_off == 0 {
            return Some(parsed);
        }

        let mut p = meta.class_data_off as usize;
        let sf_count = read_uleb(&self.data, &mut p).ok()?;
        let if_count = read_uleb(&self.data, &mut p).ok()?;
        let dm_count = read_uleb(&self.data, &mut p).ok()?;
        let vm_count = read_uleb(&self.data, &mut p).ok()?;

        let mut field_idx = 0u32;
        for _ in 0..sf_count {
            field_idx += read_uleb(&self.data, &mut p).ok()?;
            let flags = read_uleb(&self.data, &mut p).ok()?;
            if let Some(&( _, t_idx, name_idx )) = self.fields.get(field_idx as usize) {
                parsed.fields.push(ParsedDexField {
                    name: self.strings.get(name_idx as usize).cloned().unwrap_or_default(),
                    descriptor: type_desc(&self.strings, &self.type_str_idxs, t_idx as usize),
                    is_static: true,
                    is_private: (flags & ACC_PRIVATE) != 0 || (flags & ACC_PUBLIC) == 0,
                });
            }
        }

        let mut field_idx = 0u32;
        for _ in 0..if_count {
            field_idx += read_uleb(&self.data, &mut p).ok()?;
            let flags = read_uleb(&self.data, &mut p).ok()?;
            if let Some(&( _, t_idx, name_idx )) = self.fields.get(field_idx as usize) {
                parsed.fields.push(ParsedDexField {
                    name: self.strings.get(name_idx as usize).cloned().unwrap_or_default(),
                    descriptor: type_desc(&self.strings, &self.type_str_idxs, t_idx as usize),
                    is_static: false,
                    is_private: (flags & ACC_PRIVATE) != 0 || (flags & ACC_PUBLIC) == 0,
                });
            }
        }

        for count in [dm_count, vm_count] {
            let mut m_idx = 0u32;
            for _ in 0..count {
                m_idx += read_uleb(&self.data, &mut p).ok()?;
                let flags = read_uleb(&self.data, &mut p).ok()?;
                let _code_off = read_uleb(&self.data, &mut p).ok()?;
                if let Some(&( _, proto_idx, name_idx )) = self.methods.get(m_idx as usize) {
                    if let Some((ret_tidx, param_tidxs)) = self.protos.get(proto_idx as usize) {
                        let name = self.strings.get(name_idx as usize).cloned().unwrap_or_default();
                        let return_type =
                            type_desc(&self.strings, &self.type_str_idxs, *ret_tidx as usize);
                        let params = param_tidxs
                            .iter()
                            .map(|&ti| type_desc(&self.strings, &self.type_str_idxs, ti as usize))
                            .collect();
                        parsed.methods.push(ParsedDexMethod {
                            name,
                            params,
                            return_type,
                            is_static: (flags & ACC_STATIC) != 0,
                            is_private: (flags & ACC_PRIVATE) != 0,
                            is_public: (flags & ACC_PUBLIC) != 0,
                        });
                    }
                }
            }
        }

        Some(parsed)
    }
}

fn desc_to_internal(desc: &str) -> String {
    desc.strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(desc)
        .to_string()
}

fn type_desc(strings: &[String], type_str_idxs: &[u32], type_idx: usize) -> String {
    type_str_idxs
        .get(type_idx)
        .and_then(|&sidx| strings.get(sidx as usize))
        .cloned()
        .unwrap_or_default()
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, String> {
    let bytes = data
        .get(off..off + 2)
        .ok_or_else(|| format!("Unexpected EOF reading u16 at {:#x}", off))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let bytes = data
        .get(off..off + 4)
        .ok_or_else(|| format!("Unexpected EOF reading u32 at {:#x}", off))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_uleb(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        let b = *data
            .get(*pos)
            .ok_or_else(|| format!("Unexpected EOF reading uleb128 at {:#x}", *pos))?;
        *pos += 1;
        result |= ((b & 0x7f) as u32) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 35 {
            return Err("Malformed uleb128".to_string());
        }
    }
}

fn read_dex_string(data: &[u8], mut off: usize) -> Result<String, String> {
    let _utf16_len = read_uleb(data, &mut off)?;
    let start = off;
    while off < data.len() && data[off] != 0 {
        off += 1;
    }
    Ok(String::from_utf8_lossy(&data[start..off]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::class_def::{ClassDef, FieldDef, MethodDef};
    use crate::dex::code_item::CodeAsm;
    use crate::dex::dex_file::DexBuilder;
    use crate::dex::opcodes::Insn;
    use std::io::Read;
    use std::path::Path;

    #[test]
    fn test_dex_reader_roundtrip_builder() {
        let mut dex = DexBuilder::new();
        let mut cls = ClassDef::new("Lcom/test/Hello;");
        cls.static_fields.push(FieldDef {
            name: "FLAG".to_string(),
            field_type: "I".to_string(),
            access_flags: 0x0009,
        });
        let mut asm = CodeAsm::new(1, 1, 0);
        asm.emit(Insn::Return { reg: 0 });
        cls.direct_methods.push(MethodDef {
            name: "ping".to_string(),
            return_type: "I".to_string(),
            params: vec!["I".to_string()],
            access_flags: 0x0009,
            code: Some(asm.finish()),
        });
        dex.add_class(cls);

        let bytes = dex.build().expect("DexBuilder should succeed");
        let idx = DexIndex::from_bytes(bytes).expect("DexIndex should parse generated DEX");
        assert!(idx.has_class("com/test/Hello"));
        let parsed = idx.get_class("com/test/Hello").unwrap();
        assert_eq!(parsed.super_internal_name.as_deref(), Some("java/lang/Object"));
        assert!(parsed
            .fields
            .iter()
            .any(|f| f.name == "FLAG" && f.descriptor == "I" && f.is_static));
        assert!(parsed
            .methods
            .iter()
            .any(|m| m.name == "ping" && m.params == vec!["I"] && m.return_type == "I"));
    }

    #[test]
    fn test_dex_reader_exteragram_apk_smoke() {
        let apk_path = Path::new("exteraGram-full-universal-20261102.apk");
        if !apk_path.exists() {
            return;
        }
        let file = std::fs::File::open(apk_path).unwrap();
        let mut zip = zip::ZipArchive::new(file).unwrap();
        let mut entry = zip.by_name("classes6.dex").unwrap();
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut buf).unwrap();
        let idx = DexIndex::from_bytes(buf).expect("parse classes6.dex");
        let md = idx
            .get_class("org/telegram/ui/ActionBar/MessageDrawable")
            .expect("MessageDrawable present in classes6.dex");
        assert_eq!(
            md.super_internal_name.as_deref(),
            Some("android/graphics/drawable/Drawable")
        );
        assert!(md
            .methods
            .iter()
            .any(|m| m.name == "draw" && m.params == vec!["Landroid/graphics/Canvas;", "Landroid/graphics/Paint;"]));
    }
}
