//! Dalvik instruction set with symbolic references.

use super::field_pool::{FieldKey, FieldPool};
use super::method_pool::{MethodKey, MethodPool};
use super::proto_pool::ProtoKey;
use super::string_pool::StringPool;
use super::type_pool::TypePool;

#[derive(Clone, Debug, PartialEq)]
pub enum Insn {
    Nop,
    Move { dst: u8, src: u8 },
    MoveFrom16 { dst: u8, src: u16 },
    MoveWide { dst: u8, src: u8 },
    MoveWideFrom16 { dst: u8, src: u16 },
    MoveObject { dst: u8, src: u8 },
    MoveObjectFrom16 { dst: u8, src: u16 },
    MoveResult { dst: u8 },
    MoveResultWide { dst: u8 },
    MoveResultObject { dst: u8 },
    MoveException { dst: u8 },
    MonitorEnter { reg: u8 },
    MonitorExit { reg: u8 },
    ReturnVoid,
    Return { reg: u8 },
    ReturnWide { reg: u8 },
    ReturnObject { reg: u8 },
    Const4 { reg: u8, val: i8 },
    Const16 { reg: u8, val: i16 },
    Const { reg: u8, val: i32 },
    ConstWide16 { reg: u8, val: i16 },
    ConstWide32 { reg: u8, val: i32 },
    ConstWide { reg: u8, val: i64 },
    ConstString { reg: u8, string: String },
    ConstClass { reg: u8, type_desc: String },
    CheckCast { reg: u8, type_desc: String },
    InstanceOf { dst: u8, obj: u8, type_desc: String },
    NewInstance { reg: u8, type_desc: String },
    NewArray { dst: u8, size_reg: u8, type_desc: String },
    ArrayLength { dst: u8, array: u8 },
    Throw { reg: u8 },
    Aget { dst: u8, array: u8, index: u8 },
    AgetWide { dst: u8, array: u8, index: u8 },
    AgetObject { dst: u8, array: u8, index: u8 },
    AgetBoolean { dst: u8, array: u8, index: u8 },
    AgetByte { dst: u8, array: u8, index: u8 },
    AgetChar { dst: u8, array: u8, index: u8 },
    AgetShort { dst: u8, array: u8, index: u8 },
    Aput { src: u8, array: u8, index: u8 },
    AputWide { src: u8, array: u8, index: u8 },
    AputObject { src: u8, array: u8, index: u8 },
    AputBoolean { src: u8, array: u8, index: u8 },
    AputByte { src: u8, array: u8, index: u8 },
    AputChar { src: u8, array: u8, index: u8 },
    AputShort { src: u8, array: u8, index: u8 },
    Goto { offset: i8 },
    Goto16 { offset: i16 },
    Goto32 { offset: i32 },
    IfEq { reg_a: u8, reg_b: u8, offset: i16 },
    IfNe { reg_a: u8, reg_b: u8, offset: i16 },
    IfLt { reg_a: u8, reg_b: u8, offset: i16 },
    IfGe { reg_a: u8, reg_b: u8, offset: i16 },
    IfGt { reg_a: u8, reg_b: u8, offset: i16 },
    IfLe { reg_a: u8, reg_b: u8, offset: i16 },
    IfEqz { reg: u8, offset: i16 },
    IfNez { reg: u8, offset: i16 },
    IfLtz { reg: u8, offset: i16 },
    IfGez { reg: u8, offset: i16 },
    IfGtz { reg: u8, offset: i16 },
    IfLez { reg: u8, offset: i16 },
    Sget { reg: u8, class_desc: String, name: String, type_desc: String },
    SgetWide { reg: u8, class_desc: String, name: String, type_desc: String },
    SgetBoolean { reg: u8, class_desc: String, name: String, type_desc: String },
    SgetByte { reg: u8, class_desc: String, name: String, type_desc: String },
    SgetChar { reg: u8, class_desc: String, name: String, type_desc: String },
    SgetShort { reg: u8, class_desc: String, name: String, type_desc: String },
    SgetObject { reg: u8, class_desc: String, name: String, type_desc: String },
    Sput { reg: u8, class_desc: String, name: String, type_desc: String },
    SputWide { reg: u8, class_desc: String, name: String, type_desc: String },
    SputBoolean { reg: u8, class_desc: String, name: String, type_desc: String },
    SputByte { reg: u8, class_desc: String, name: String, type_desc: String },
    SputChar { reg: u8, class_desc: String, name: String, type_desc: String },
    SputShort { reg: u8, class_desc: String, name: String, type_desc: String },
    SputObject { reg: u8, class_desc: String, name: String, type_desc: String },
    Iget { dst: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IgetWide { dst: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IgetBoolean { dst: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IgetByte { dst: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IgetChar { dst: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IgetShort { dst: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IgetObject { dst: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    Iput { src: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IputWide { src: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IputBoolean { src: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IputByte { src: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IputChar { src: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IputShort { src: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    IputObject { src: u8, obj: u8, class_desc: String, name: String, type_desc: String },
    InvokeVirtual {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        args: Vec<u8>,
    },
    InvokeSuper {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        args: Vec<u8>,
    },
    InvokeDirect {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        args: Vec<u8>,
    },
    InvokeStatic {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        args: Vec<u8>,
    },
    InvokeInterface {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        args: Vec<u8>,
    },
    InvokeVirtualRange {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        first_reg: u8,
        count: u8,
    },
    InvokeDirectRange {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        first_reg: u8,
        count: u8,
    },
    InvokeStaticRange {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        first_reg: u8,
        count: u8,
    },
    InvokeInterfaceRange {
        class_desc: String,
        name: String,
        return_type: String,
        params: Vec<String>,
        first_reg: u8,
        count: u8,
    },
    NegInt { dst: u8, src: u8 },
    NegLong { dst: u8, src: u8 },
    NegFloat { dst: u8, src: u8 },
    NegDouble { dst: u8, src: u8 },
    IntToLong { dst: u8, src: u8 },
    IntToFloat { dst: u8, src: u8 },
    IntToDouble { dst: u8, src: u8 },
    LongToInt { dst: u8, src: u8 },
    LongToFloat { dst: u8, src: u8 },
    LongToDouble { dst: u8, src: u8 },
    FloatToInt { dst: u8, src: u8 },
    FloatToLong { dst: u8, src: u8 },
    FloatToDouble { dst: u8, src: u8 },
    DoubleToInt { dst: u8, src: u8 },
    DoubleToLong { dst: u8, src: u8 },
    DoubleToFloat { dst: u8, src: u8 },
    AddInt { dst: u8, src1: u8, src2: u8 },
    SubInt { dst: u8, src1: u8, src2: u8 },
    MulInt { dst: u8, src1: u8, src2: u8 },
    DivInt { dst: u8, src1: u8, src2: u8 },
    RemInt { dst: u8, src1: u8, src2: u8 },
    AndInt { dst: u8, src1: u8, src2: u8 },
    OrInt { dst: u8, src1: u8, src2: u8 },
    XorInt { dst: u8, src1: u8, src2: u8 },
    ShlInt { dst: u8, src1: u8, src2: u8 },
    ShrInt { dst: u8, src1: u8, src2: u8 },
    UshrInt { dst: u8, src1: u8, src2: u8 },
    AddLong { dst: u8, src1: u8, src2: u8 },
    SubLong { dst: u8, src1: u8, src2: u8 },
    MulLong { dst: u8, src1: u8, src2: u8 },
    DivLong { dst: u8, src1: u8, src2: u8 },
    RemLong { dst: u8, src1: u8, src2: u8 },
    AndLong { dst: u8, src1: u8, src2: u8 },
    OrLong { dst: u8, src1: u8, src2: u8 },
    XorLong { dst: u8, src1: u8, src2: u8 },
    ShlLong { dst: u8, src1: u8, src2: u8 },
    ShrLong { dst: u8, src1: u8, src2: u8 },
    UshrLong { dst: u8, src1: u8, src2: u8 },
    AddFloat { dst: u8, src1: u8, src2: u8 },
    SubFloat { dst: u8, src1: u8, src2: u8 },
    MulFloat { dst: u8, src1: u8, src2: u8 },
    DivFloat { dst: u8, src1: u8, src2: u8 },
    RemFloat { dst: u8, src1: u8, src2: u8 },
    AddDouble { dst: u8, src1: u8, src2: u8 },
    SubDouble { dst: u8, src1: u8, src2: u8 },
    MulDouble { dst: u8, src1: u8, src2: u8 },
    DivDouble { dst: u8, src1: u8, src2: u8 },
    RemDouble { dst: u8, src1: u8, src2: u8 },
    CmplFloat { dst: u8, src1: u8, src2: u8 },
    CmpgFloat { dst: u8, src1: u8, src2: u8 },
    CmplDouble { dst: u8, src1: u8, src2: u8 },
    CmpgDouble { dst: u8, src1: u8, src2: u8 },
    CmpLong { dst: u8, src1: u8, src2: u8 },
    AddIntLit8 { dst: u8, src: u8, lit: i8 },
    MulIntLit8 { dst: u8, src: u8, lit: i8 },
    DivIntLit8 { dst: u8, src: u8, lit: i8 },
    RemIntLit8 { dst: u8, src: u8, lit: i8 },
    AndIntLit8 { dst: u8, src: u8, lit: i8 },
    OrIntLit8 { dst: u8, src: u8, lit: i8 },
    XorIntLit8 { dst: u8, src: u8, lit: i8 },
    ShlIntLit8 { dst: u8, src: u8, lit: i8 },
    ShrIntLit8 { dst: u8, src: u8, lit: i8 },
    UshrIntLit8 { dst: u8, src: u8, lit: i8 },
    PackedSwitch { reg: u8, target_offset: i32 },
    PackedSwitchPayload { first_key: i32, targets: Vec<i32> },
}

impl Insn {
    /// Remaps register numbers using a mapping closure.
    pub fn remap_registers<F: Fn(u8) -> u8>(&mut self, f: &F) {
        match self {
            Insn::Move { dst, src }
            | Insn::MoveWide { dst, src }
            | Insn::MoveObject { dst, src } => {
                *dst = f(*dst);
                *src = f(*src);
            }
            Insn::MoveFrom16 { dst, src }
            | Insn::MoveWideFrom16 { dst, src }
            | Insn::MoveObjectFrom16 { dst, src } => {
                *dst = f(*dst);
                if *src <= 255 {
                    *src = f(*src as u8) as u16;
                }
            }
            Insn::MoveResult { dst }
            | Insn::MoveResultWide { dst }
            | Insn::MoveResultObject { dst }
            | Insn::MoveException { dst } => {
                *dst = f(*dst);
            }
            Insn::MonitorEnter { reg } | Insn::MonitorExit { reg } => {
                *reg = f(*reg);
            }
            Insn::Return { reg } | Insn::ReturnWide { reg } | Insn::ReturnObject { reg } => {
                *reg = f(*reg);
            }
            Insn::Const4 { reg, .. }
            | Insn::Const16 { reg, .. }
            | Insn::Const { reg, .. }
            | Insn::ConstWide16 { reg, .. }
            | Insn::ConstWide32 { reg, .. }
            | Insn::ConstWide { reg, .. } => {
                *reg = f(*reg);
            }
            Insn::ConstString { reg, .. }
            | Insn::ConstClass { reg, .. }
            | Insn::CheckCast { reg, .. }
            | Insn::NewInstance { reg, .. } => {
                *reg = f(*reg);
            }
            Insn::NewArray { dst, size_reg, .. }
            | Insn::ArrayLength { dst, array: size_reg }
            | Insn::InstanceOf { dst, obj: size_reg, .. }
            | Insn::NegInt { dst, src: size_reg }
            | Insn::NegLong { dst, src: size_reg }
            | Insn::NegFloat { dst, src: size_reg }
            | Insn::NegDouble { dst, src: size_reg }
            | Insn::IntToLong { dst, src: size_reg }
            | Insn::IntToFloat { dst, src: size_reg }
            | Insn::IntToDouble { dst, src: size_reg }
            | Insn::LongToInt { dst, src: size_reg }
            | Insn::LongToFloat { dst, src: size_reg }
            | Insn::LongToDouble { dst, src: size_reg }
            | Insn::FloatToInt { dst, src: size_reg }
            | Insn::FloatToLong { dst, src: size_reg }
            | Insn::FloatToDouble { dst, src: size_reg }
            | Insn::DoubleToInt { dst, src: size_reg }
            | Insn::DoubleToLong { dst, src: size_reg }
            | Insn::DoubleToFloat { dst, src: size_reg } => {
                *dst = f(*dst);
                *size_reg = f(*size_reg);
            }
            Insn::Throw { reg } => {
                *reg = f(*reg);
            }
            Insn::Aget { dst, array, index }
            | Insn::AgetWide { dst, array, index }
            | Insn::AgetObject { dst, array, index }
            | Insn::AgetBoolean { dst, array, index }
            | Insn::AgetByte { dst, array, index }
            | Insn::AgetChar { dst, array, index }
            | Insn::AgetShort { dst, array, index } => {
                *dst = f(*dst);
                *array = f(*array);
                *index = f(*index);
            }
            Insn::Aput { src, array, index }
            | Insn::AputWide { src, array, index }
            | Insn::AputObject { src, array, index }
            | Insn::AputBoolean { src, array, index }
            | Insn::AputByte { src, array, index }
            | Insn::AputChar { src, array, index }
            | Insn::AputShort { src, array, index } => {
                *src = f(*src);
                *array = f(*array);
                *index = f(*index);
            }
            Insn::IfEq { reg_a, reg_b, .. }
            | Insn::IfNe { reg_a, reg_b, .. }
            | Insn::IfLt { reg_a, reg_b, .. }
            | Insn::IfGe { reg_a, reg_b, .. }
            | Insn::IfGt { reg_a, reg_b, .. }
            | Insn::IfLe { reg_a, reg_b, .. } => {
                *reg_a = f(*reg_a);
                *reg_b = f(*reg_b);
            }
            Insn::IfEqz { reg, .. } | Insn::IfNez { reg, .. } | Insn::IfLtz { reg, .. }
            | Insn::IfGez { reg, .. } | Insn::IfGtz { reg, .. } | Insn::IfLez { reg, .. } => {
                *reg = f(*reg);
            }
            Insn::Sget { reg, .. }
            | Insn::SgetWide { reg, .. }
            | Insn::SgetBoolean { reg, .. }
            | Insn::SgetByte { reg, .. }
            | Insn::SgetChar { reg, .. }
            | Insn::SgetShort { reg, .. }
            | Insn::SgetObject { reg, .. }
            | Insn::Sput { reg, .. }
            | Insn::SputWide { reg, .. }
            | Insn::SputBoolean { reg, .. }
            | Insn::SputByte { reg, .. }
            | Insn::SputChar { reg, .. }
            | Insn::SputShort { reg, .. }
            | Insn::SputObject { reg, .. } => {
                *reg = f(*reg);
            }
            Insn::Iget { dst, obj, .. }
            | Insn::IgetWide { dst, obj, .. }
            | Insn::IgetBoolean { dst, obj, .. }
            | Insn::IgetByte { dst, obj, .. }
            | Insn::IgetChar { dst, obj, .. }
            | Insn::IgetShort { dst, obj, .. }
            | Insn::IgetObject { dst, obj, .. } => {
                *dst = f(*dst);
                *obj = f(*obj);
            }
            Insn::Iput { src, obj, .. }
            | Insn::IputWide { src, obj, .. }
            | Insn::IputBoolean { src, obj, .. }
            | Insn::IputByte { src, obj, .. }
            | Insn::IputChar { src, obj, .. }
            | Insn::IputShort { src, obj, .. }
            | Insn::IputObject { src, obj, .. } => {
                *src = f(*src);
                *obj = f(*obj);
            }
            Insn::InvokeVirtual { args, .. }
            | Insn::InvokeSuper { args, .. }
            | Insn::InvokeDirect { args, .. }
            | Insn::InvokeStatic { args, .. }
            | Insn::InvokeInterface { args, .. } => {
                for arg in args {
                    *arg = f(*arg);
                }
            }
            Insn::InvokeVirtualRange { first_reg, .. }
            | Insn::InvokeDirectRange { first_reg, .. }
            | Insn::InvokeStaticRange { first_reg, .. }
            | Insn::InvokeInterfaceRange { first_reg, .. } => {
                *first_reg = f(*first_reg);
            }
            Insn::AddInt { dst, src1, src2 } | Insn::SubInt { dst, src1, src2 }
            | Insn::MulInt { dst, src1, src2 } | Insn::DivInt { dst, src1, src2 }
            | Insn::RemInt { dst, src1, src2 }
            | Insn::AndInt { dst, src1, src2 } | Insn::OrInt { dst, src1, src2 }
            | Insn::XorInt { dst, src1, src2 }
            | Insn::ShlInt { dst, src1, src2 } | Insn::ShrInt { dst, src1, src2 }
            | Insn::UshrInt { dst, src1, src2 }
            | Insn::AddLong { dst, src1, src2 } | Insn::SubLong { dst, src1, src2 }
            | Insn::MulLong { dst, src1, src2 } | Insn::DivLong { dst, src1, src2 }
            | Insn::RemLong { dst, src1, src2 }
            | Insn::AndLong { dst, src1, src2 } | Insn::OrLong { dst, src1, src2 }
            | Insn::XorLong { dst, src1, src2 }
            | Insn::ShlLong { dst, src1, src2 } | Insn::ShrLong { dst, src1, src2 }
            | Insn::UshrLong { dst, src1, src2 }
            | Insn::AddFloat { dst, src1, src2 } | Insn::SubFloat { dst, src1, src2 }
            | Insn::MulFloat { dst, src1, src2 } | Insn::DivFloat { dst, src1, src2 }
            | Insn::RemFloat { dst, src1, src2 }
            | Insn::AddDouble { dst, src1, src2 } | Insn::SubDouble { dst, src1, src2 }
            | Insn::MulDouble { dst, src1, src2 } | Insn::DivDouble { dst, src1, src2 }
            | Insn::RemDouble { dst, src1, src2 }
            | Insn::CmplFloat { dst, src1, src2 } | Insn::CmpgFloat { dst, src1, src2 }
            | Insn::CmplDouble { dst, src1, src2 } | Insn::CmpgDouble { dst, src1, src2 }
            | Insn::CmpLong { dst, src1, src2 } => {
                *dst = f(*dst);
                *src1 = f(*src1);
                *src2 = f(*src2);
            }
            Insn::AddIntLit8 { dst, src, .. }
            | Insn::MulIntLit8 { dst, src, .. }
            | Insn::DivIntLit8 { dst, src, .. }
            | Insn::RemIntLit8 { dst, src, .. }
            | Insn::AndIntLit8 { dst, src, .. }
            | Insn::OrIntLit8 { dst, src, .. }
            | Insn::XorIntLit8 { dst, src, .. }
            | Insn::ShlIntLit8 { dst, src, .. }
            | Insn::ShrIntLit8 { dst, src, .. }
            | Insn::UshrIntLit8 { dst, src, .. } => {
                *dst = f(*dst);
                *src = f(*src);
            }
            Insn::PackedSwitch { reg, .. } => {
                *reg = f(*reg);
            }
            Insn::Nop
            | Insn::ReturnVoid
            | Insn::Goto { .. }
            | Insn::Goto16 { .. }
            | Insn::Goto32 { .. }
            | Insn::PackedSwitchPayload { .. } => {}
        }
    }

    pub fn register_symbols(
        &self,
        string_pool: &mut StringPool,
        type_pool: &mut TypePool,
        method_pool: &mut MethodPool,
        field_pool: &mut FieldPool,
        proto_pool: &mut super::proto_pool::ProtoPool,
    ) {
        match self {
            Insn::ConstString { string, .. } => {
                string_pool.get_or_insert(string);
            }
            Insn::ConstClass { type_desc, .. }
            | Insn::CheckCast { type_desc, .. }
            | Insn::InstanceOf { type_desc, .. }
            | Insn::NewInstance { type_desc, .. }
            | Insn::NewArray { type_desc, .. } => {
                type_pool.get_or_insert(type_desc, string_pool);
            }
            Insn::Sget { class_desc, name, type_desc, .. }
            | Insn::SgetWide { class_desc, name, type_desc, .. }
            | Insn::SgetBoolean { class_desc, name, type_desc, .. }
            | Insn::SgetByte { class_desc, name, type_desc, .. }
            | Insn::SgetChar { class_desc, name, type_desc, .. }
            | Insn::SgetShort { class_desc, name, type_desc, .. }
            | Insn::SgetObject { class_desc, name, type_desc, .. }
            | Insn::Sput { class_desc, name, type_desc, .. }
            | Insn::SputWide { class_desc, name, type_desc, .. }
            | Insn::SputBoolean { class_desc, name, type_desc, .. }
            | Insn::SputByte { class_desc, name, type_desc, .. }
            | Insn::SputChar { class_desc, name, type_desc, .. }
            | Insn::SputShort { class_desc, name, type_desc, .. }
            | Insn::SputObject { class_desc, name, type_desc, .. }
            | Insn::Iget { class_desc, name, type_desc, .. }
            | Insn::IgetWide { class_desc, name, type_desc, .. }
            | Insn::IgetBoolean { class_desc, name, type_desc, .. }
            | Insn::IgetByte { class_desc, name, type_desc, .. }
            | Insn::IgetChar { class_desc, name, type_desc, .. }
            | Insn::IgetShort { class_desc, name, type_desc, .. }
            | Insn::IgetObject { class_desc, name, type_desc, .. }
            | Insn::Iput { class_desc, name, type_desc, .. }
            | Insn::IputWide { class_desc, name, type_desc, .. }
            | Insn::IputBoolean { class_desc, name, type_desc, .. }
            | Insn::IputByte { class_desc, name, type_desc, .. }
            | Insn::IputChar { class_desc, name, type_desc, .. }
            | Insn::IputShort { class_desc, name, type_desc, .. }
            | Insn::IputObject { class_desc, name, type_desc, .. } => {
                field_pool.get_or_insert(class_desc, type_desc, name, string_pool, type_pool);
            }
            Insn::InvokeVirtual { class_desc, name, return_type, params, .. }
            | Insn::InvokeSuper { class_desc, name, return_type, params, .. }
            | Insn::InvokeDirect { class_desc, name, return_type, params, .. }
            | Insn::InvokeStatic { class_desc, name, return_type, params, .. }
            | Insn::InvokeInterface { class_desc, name, return_type, params, .. }
            | Insn::InvokeVirtualRange { class_desc, name, return_type, params, .. }
            | Insn::InvokeDirectRange { class_desc, name, return_type, params, .. }
            | Insn::InvokeStaticRange { class_desc, name, return_type, params, .. }
            | Insn::InvokeInterfaceRange { class_desc, name, return_type, params, .. } => {
                method_pool.get_or_insert(
                    class_desc,
                    name,
                    return_type,
                    params,
                    string_pool,
                    type_pool,
                    proto_pool,
                );
            }
            _ => {}
        }
    }

    pub fn encode(
        &self,
        string_pool: &StringPool,
        type_pool: &TypePool,
        method_pool: &MethodPool,
        field_pool: &FieldPool,
    ) -> Vec<u16> {
        let mut units = Vec::new();
        match self {
            Insn::Nop => units.push(0x0000),
            Insn::Move { dst, src } => {
                units.push(0x01 | ((*dst as u16 & 0x0F) << 8) | ((*src as u16 & 0x0F) << 12));
            }
            Insn::MoveFrom16 { dst, src } => {
                units.push(0x02 | ((*dst as u16) << 8));
                units.push(*src);
            }
            Insn::MoveWide { dst, src } => {
                units.push(0x04 | ((*dst as u16 & 0x0F) << 8) | ((*src as u16 & 0x0F) << 12));
            }
            Insn::MoveWideFrom16 { dst, src } => {
                units.push(0x05 | ((*dst as u16) << 8));
                units.push(*src);
            }
            Insn::MoveObject { dst, src } => {
                units.push(0x07 | ((*dst as u16 & 0x0F) << 8) | ((*src as u16 & 0x0F) << 12));
            }
            Insn::MoveObjectFrom16 { dst, src } => {
                units.push(0x08 | ((*dst as u16) << 8));
                units.push(*src);
            }
            Insn::MoveResult { dst } => {
                units.push(0x0a | ((*dst as u16) << 8));
            }
            Insn::MoveResultWide { dst } => {
                units.push(0x0b | ((*dst as u16) << 8));
            }
            Insn::MoveResultObject { dst } => {
                units.push(0x0c | ((*dst as u16) << 8));
            }
            Insn::MoveException { dst } => {
                units.push(0x0d | ((*dst as u16) << 8));
            }
            Insn::MonitorEnter { reg } => {
                units.push(0x1d | ((*reg as u16) << 8));
            }
            Insn::MonitorExit { reg } => {
                units.push(0x1e | ((*reg as u16) << 8));
            }
            Insn::ReturnVoid => {
                units.push(0x000e);
            }
            Insn::Return { reg } => {
                units.push(0x0f | ((*reg as u16) << 8));
            }
            Insn::ReturnWide { reg } => {
                units.push(0x10 | ((*reg as u16) << 8));
            }
            Insn::ReturnObject { reg } => {
                units.push(0x11 | ((*reg as u16) << 8));
            }
            Insn::Const4 { reg, val } => {
                let b = (*val as u16) & 0x0F;
                let a = (*reg as u16) & 0x0F;
                units.push(0x12 | (a << 8) | (b << 12));
            }
            Insn::Const16 { reg, val } => {
                units.push(0x13 | ((*reg as u16) << 8));
                units.push(*val as u16);
            }
            Insn::Const { reg, val } => {
                units.push(0x14 | ((*reg as u16) << 8));
                units.push((*val & 0xFFFF) as u16);
                units.push(((*val >> 16) & 0xFFFF) as u16);
            }
            Insn::ConstWide16 { reg, val } => {
                units.push(0x16 | ((*reg as u16) << 8));
                units.push(*val as u16);
            }
            Insn::ConstWide32 { reg, val } => {
                units.push(0x17 | ((*reg as u16) << 8));
                units.push((*val & 0xFFFF) as u16);
                units.push(((*val >> 16) & 0xFFFF) as u16);
            }
            Insn::ConstWide { reg, val } => {
                units.push(0x18 | ((*reg as u16) << 8));
                units.push((*val & 0xFFFF) as u16);
                units.push(((*val >> 16) & 0xFFFF) as u16);
                units.push(((*val >> 32) & 0xFFFF) as u16);
                units.push(((*val >> 48) & 0xFFFF) as u16);
            }
            Insn::ConstString { reg, string } => {
                let idx = string_pool.index_of(string).expect("String not in pool");
                if idx <= 0xFFFF {
                    units.push(0x1a | ((*reg as u16) << 8));
                    units.push(idx as u16);
                } else {
                    units.push(0x1b | ((*reg as u16) << 8));
                    units.push((idx & 0xFFFF) as u16);
                    units.push(((idx >> 16) & 0xFFFF) as u16);
                }
            }
            Insn::ConstClass { reg, type_desc } => {
                let idx = type_pool.index_of(type_desc).expect("Type not in pool") as u16;
                units.push(0x1c | ((*reg as u16) << 8));
                units.push(idx);
            }
            Insn::CheckCast { reg, type_desc } => {
                let idx = type_pool.index_of(type_desc).expect("Type not in pool") as u16;
                units.push(0x1f | ((*reg as u16) << 8));
                units.push(idx);
            }
            Insn::InstanceOf { dst, obj, type_desc } => {
                let idx = type_pool.index_of(type_desc).expect("Type not in pool") as u16;
                let a = (*dst as u16) & 0x0F;
                let b = (*obj as u16) & 0x0F;
                units.push(0x20 | (a << 8) | (b << 12));
                units.push(idx);
            }
            Insn::NewInstance { reg, type_desc } => {
                let idx = type_pool.index_of(type_desc).expect("Type not in pool") as u16;
                units.push(0x22 | ((*reg as u16) << 8));
                units.push(idx);
            }
            Insn::NewArray { dst, size_reg, type_desc } => {
                let idx = type_pool.index_of(type_desc).expect("Type not in pool") as u16;
                let a = (*dst as u16) & 0x0F;
                let b = (*size_reg as u16) & 0x0F;
                units.push(0x23 | (a << 8) | (b << 12));
                units.push(idx);
            }
            Insn::ArrayLength { dst, array } => {
                let a = (*dst as u16) & 0x0F;
                let b = (*array as u16) & 0x0F;
                units.push(0x21 | (a << 8) | (b << 12));
            }
            Insn::Throw { reg } => {
                units.push(0x27 | ((*reg as u16) << 8));
            }
            Insn::Aget { dst, array, index } => {
                units.push(0x44 | ((*dst as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AgetWide { dst, array, index } => {
                units.push(0x45 | ((*dst as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AgetObject { dst, array, index } => {
                units.push(0x46 | ((*dst as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AgetBoolean { dst, array, index } => {
                units.push(0x47 | ((*dst as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AgetByte { dst, array, index } => {
                units.push(0x48 | ((*dst as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AgetChar { dst, array, index } => {
                units.push(0x49 | ((*dst as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AgetShort { dst, array, index } => {
                units.push(0x4a | ((*dst as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::Aput { src, array, index } => {
                units.push(0x4b | ((*src as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AputWide { src, array, index } => {
                units.push(0x4c | ((*src as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AputObject { src, array, index } => {
                units.push(0x4d | ((*src as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AputBoolean { src, array, index } => {
                units.push(0x4e | ((*src as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AputByte { src, array, index } => {
                units.push(0x4f | ((*src as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AputChar { src, array, index } => {
                units.push(0x50 | ((*src as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::AputShort { src, array, index } => {
                units.push(0x51 | ((*src as u16) << 8));
                units.push((*array as u16) | ((*index as u16) << 8));
            }
            Insn::Goto { offset } => {
                units.push(0x28 | (((*offset as u8) as u16) << 8));
            }
            Insn::Goto16 { offset } => {
                units.push(0x0029);
                units.push(*offset as u16);
            }
            Insn::Goto32 { offset } => {
                units.push(0x002a);
                units.push((*offset & 0xFFFF) as u16);
                units.push(((*offset >> 16) & 0xFFFF) as u16);
            }
            Insn::IfEq { reg_a, reg_b, offset } => {
                let b = (*reg_b as u16) & 0x0F;
                let a = (*reg_a as u16) & 0x0F;
                units.push(0x32 | (a << 8) | (b << 12));
                units.push(*offset as u16);
            }
            Insn::IfNe { reg_a, reg_b, offset } => {
                let b = (*reg_b as u16) & 0x0F;
                let a = (*reg_a as u16) & 0x0F;
                units.push(0x33 | (a << 8) | (b << 12));
                units.push(*offset as u16);
            }
            Insn::IfLt { reg_a, reg_b, offset } => {
                let b = (*reg_b as u16) & 0x0F;
                let a = (*reg_a as u16) & 0x0F;
                units.push(0x34 | (a << 8) | (b << 12));
                units.push(*offset as u16);
            }
            Insn::IfGe { reg_a, reg_b, offset } => {
                let b = (*reg_b as u16) & 0x0F;
                let a = (*reg_a as u16) & 0x0F;
                units.push(0x35 | (a << 8) | (b << 12));
                units.push(*offset as u16);
            }
            Insn::IfGt { reg_a, reg_b, offset } => {
                let b = (*reg_b as u16) & 0x0F;
                let a = (*reg_a as u16) & 0x0F;
                units.push(0x36 | (a << 8) | (b << 12));
                units.push(*offset as u16);
            }
            Insn::IfLe { reg_a, reg_b, offset } => {
                let b = (*reg_b as u16) & 0x0F;
                let a = (*reg_a as u16) & 0x0F;
                units.push(0x37 | (a << 8) | (b << 12));
                units.push(*offset as u16);
            }
            Insn::IfEqz { reg, offset } => {
                units.push(0x38 | ((*reg as u16) << 8));
                units.push(*offset as u16);
            }
            Insn::IfNez { reg, offset } => {
                units.push(0x39 | ((*reg as u16) << 8));
                units.push(*offset as u16);
            }
            Insn::IfLtz { reg, offset } => {
                units.push(0x3a | ((*reg as u16) << 8));
                units.push(*offset as u16);
            }
            Insn::IfGez { reg, offset } => {
                units.push(0x3b | ((*reg as u16) << 8));
                units.push(*offset as u16);
            }
            Insn::IfGtz { reg, offset } => {
                units.push(0x3c | ((*reg as u16) << 8));
                units.push(*offset as u16);
            }
            Insn::IfLez { reg, offset } => {
                units.push(0x3d | ((*reg as u16) << 8));
                units.push(*offset as u16);
            }
            Insn::Sget { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x60, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SgetWide { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x61, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SgetObject { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x62, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SgetBoolean { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x63, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SgetByte { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x64, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SgetChar { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x65, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SgetShort { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x66, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::Sput { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x67, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SputWide { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x68, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SputObject { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x69, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SputBoolean { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x6a, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SputByte { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x6b, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SputChar { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x6c, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::SputShort { reg, class_desc, name, type_desc } => {
                units.extend(encode_field_21c(0x6d, *reg, class_desc, name, type_desc, field_pool));
            }
            Insn::Iget { dst, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x52, *dst, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IgetWide { dst, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x53, *dst, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IgetObject { dst, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x54, *dst, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IgetBoolean { dst, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x55, *dst, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IgetByte { dst, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x56, *dst, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IgetChar { dst, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x57, *dst, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IgetShort { dst, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x58, *dst, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::Iput { src, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x59, *src, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IputWide { src, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x5a, *src, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IputObject { src, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x5b, *src, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IputBoolean { src, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x5c, *src, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IputByte { src, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x5d, *src, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IputChar { src, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x5e, *src, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::IputShort { src, obj, class_desc, name, type_desc } => {
                units.extend(encode_field_22c(0x5f, *src, *obj, class_desc, name, type_desc, field_pool));
            }
            Insn::InvokeVirtual { class_desc, name, return_type, params, args } => {
                let key = MethodKey {
                    class_desc: class_desc.clone(),
                    name: name.clone(),
                    proto: ProtoKey {
                        return_type: return_type.clone(),
                        parameters: params.clone(),
                    },
                };
                let idx = method_pool.index_of(&key).expect("Method not in pool") as u16;
                units.extend(encode_invoke_35c(0x6e, idx, args));
            }
            Insn::InvokeSuper { class_desc, name, return_type, params, args } => {
                let key = MethodKey {
                    class_desc: class_desc.clone(),
                    name: name.clone(),
                    proto: ProtoKey {
                        return_type: return_type.clone(),
                        parameters: params.clone(),
                    },
                };
                let idx = method_pool.index_of(&key).expect("Method not in pool") as u16;
                units.extend(encode_invoke_35c(0x6f, idx, args));
            }
            Insn::InvokeDirect { class_desc, name, return_type, params, args } => {
                let key = MethodKey {
                    class_desc: class_desc.clone(),
                    name: name.clone(),
                    proto: ProtoKey {
                        return_type: return_type.clone(),
                        parameters: params.clone(),
                    },
                };
                let idx = method_pool.index_of(&key).expect("Method not in pool") as u16;
                units.extend(encode_invoke_35c(0x70, idx, args));
            }
            Insn::InvokeStatic { class_desc, name, return_type, params, args } => {
                let key = MethodKey {
                    class_desc: class_desc.clone(),
                    name: name.clone(),
                    proto: ProtoKey {
                        return_type: return_type.clone(),
                        parameters: params.clone(),
                    },
                };
                let idx = method_pool.index_of(&key).expect("Method not in pool") as u16;
                units.extend(encode_invoke_35c(0x71, idx, args));
            }
            Insn::InvokeInterface { class_desc, name, return_type, params, args } => {
                let idx = method_idx(class_desc, name, return_type, params, method_pool);
                units.extend(encode_invoke_35c(0x72, idx, args));
            }
            Insn::InvokeVirtualRange { class_desc, name, return_type, params, first_reg, count } => {
                let idx = method_idx(class_desc, name, return_type, params, method_pool);
                units.extend(encode_invoke_3rc(0x74, idx, *first_reg, *count));
            }
            Insn::InvokeDirectRange { class_desc, name, return_type, params, first_reg, count } => {
                let idx = method_idx(class_desc, name, return_type, params, method_pool);
                units.extend(encode_invoke_3rc(0x76, idx, *first_reg, *count));
            }
            Insn::InvokeStaticRange { class_desc, name, return_type, params, first_reg, count } => {
                let idx = method_idx(class_desc, name, return_type, params, method_pool);
                units.extend(encode_invoke_3rc(0x77, idx, *first_reg, *count));
            }
            Insn::InvokeInterfaceRange { class_desc, name, return_type, params, first_reg, count } => {
                let idx = method_idx(class_desc, name, return_type, params, method_pool);
                units.extend(encode_invoke_3rc(0x78, idx, *first_reg, *count));
            }
            Insn::NegInt { dst, src } => units.push(encode_12x(0x7b, *dst, *src)),
            Insn::NegLong { dst, src } => units.push(encode_12x(0x7d, *dst, *src)),
            Insn::NegFloat { dst, src } => units.push(encode_12x(0x7f, *dst, *src)),
            Insn::NegDouble { dst, src } => units.push(encode_12x(0x80, *dst, *src)),
            Insn::IntToLong { dst, src } => units.push(encode_12x(0x81, *dst, *src)),
            Insn::IntToFloat { dst, src } => units.push(encode_12x(0x82, *dst, *src)),
            Insn::IntToDouble { dst, src } => units.push(encode_12x(0x83, *dst, *src)),
            Insn::LongToInt { dst, src } => units.push(encode_12x(0x84, *dst, *src)),
            Insn::LongToFloat { dst, src } => units.push(encode_12x(0x85, *dst, *src)),
            Insn::LongToDouble { dst, src } => units.push(encode_12x(0x86, *dst, *src)),
            Insn::FloatToInt { dst, src } => units.push(encode_12x(0x87, *dst, *src)),
            Insn::FloatToLong { dst, src } => units.push(encode_12x(0x88, *dst, *src)),
            Insn::FloatToDouble { dst, src } => units.push(encode_12x(0x89, *dst, *src)),
            Insn::DoubleToInt { dst, src } => units.push(encode_12x(0x8a, *dst, *src)),
            Insn::DoubleToLong { dst, src } => units.push(encode_12x(0x8b, *dst, *src)),
            Insn::DoubleToFloat { dst, src } => units.push(encode_12x(0x8c, *dst, *src)),
            Insn::AddInt { dst, src1, src2 } => units.extend(encode_23x(0x90, *dst, *src1, *src2)),
            Insn::SubInt { dst, src1, src2 } => units.extend(encode_23x(0x91, *dst, *src1, *src2)),
            Insn::MulInt { dst, src1, src2 } => units.extend(encode_23x(0x92, *dst, *src1, *src2)),
            Insn::DivInt { dst, src1, src2 } => units.extend(encode_23x(0x93, *dst, *src1, *src2)),
            Insn::RemInt { dst, src1, src2 } => units.extend(encode_23x(0x94, *dst, *src1, *src2)),
            Insn::AndInt { dst, src1, src2 } => units.extend(encode_23x(0x95, *dst, *src1, *src2)),
            Insn::OrInt { dst, src1, src2 } => units.extend(encode_23x(0x96, *dst, *src1, *src2)),
            Insn::XorInt { dst, src1, src2 } => units.extend(encode_23x(0x97, *dst, *src1, *src2)),
            Insn::ShlInt { dst, src1, src2 } => units.extend(encode_23x(0x98, *dst, *src1, *src2)),
            Insn::ShrInt { dst, src1, src2 } => units.extend(encode_23x(0x99, *dst, *src1, *src2)),
            Insn::UshrInt { dst, src1, src2 } => units.extend(encode_23x(0x9a, *dst, *src1, *src2)),
            Insn::AddLong { dst, src1, src2 } => units.extend(encode_23x(0x9b, *dst, *src1, *src2)),
            Insn::SubLong { dst, src1, src2 } => units.extend(encode_23x(0x9c, *dst, *src1, *src2)),
            Insn::MulLong { dst, src1, src2 } => units.extend(encode_23x(0x9d, *dst, *src1, *src2)),
            Insn::DivLong { dst, src1, src2 } => units.extend(encode_23x(0x9e, *dst, *src1, *src2)),
            Insn::RemLong { dst, src1, src2 } => units.extend(encode_23x(0x9f, *dst, *src1, *src2)),
            Insn::AndLong { dst, src1, src2 } => units.extend(encode_23x(0xa0, *dst, *src1, *src2)),
            Insn::OrLong { dst, src1, src2 } => units.extend(encode_23x(0xa1, *dst, *src1, *src2)),
            Insn::XorLong { dst, src1, src2 } => units.extend(encode_23x(0xa2, *dst, *src1, *src2)),
            Insn::ShlLong { dst, src1, src2 } => units.extend(encode_23x(0xa3, *dst, *src1, *src2)),
            Insn::ShrLong { dst, src1, src2 } => units.extend(encode_23x(0xa4, *dst, *src1, *src2)),
            Insn::UshrLong { dst, src1, src2 } => units.extend(encode_23x(0xa5, *dst, *src1, *src2)),
            Insn::AddFloat { dst, src1, src2 } => units.extend(encode_23x(0xa6, *dst, *src1, *src2)),
            Insn::SubFloat { dst, src1, src2 } => units.extend(encode_23x(0xa7, *dst, *src1, *src2)),
            Insn::MulFloat { dst, src1, src2 } => units.extend(encode_23x(0xa8, *dst, *src1, *src2)),
            Insn::DivFloat { dst, src1, src2 } => units.extend(encode_23x(0xa9, *dst, *src1, *src2)),
            Insn::RemFloat { dst, src1, src2 } => units.extend(encode_23x(0xaa, *dst, *src1, *src2)),
            Insn::AddDouble { dst, src1, src2 } => units.extend(encode_23x(0xab, *dst, *src1, *src2)),
            Insn::SubDouble { dst, src1, src2 } => units.extend(encode_23x(0xac, *dst, *src1, *src2)),
            Insn::MulDouble { dst, src1, src2 } => units.extend(encode_23x(0xad, *dst, *src1, *src2)),
            Insn::DivDouble { dst, src1, src2 } => units.extend(encode_23x(0xae, *dst, *src1, *src2)),
            Insn::RemDouble { dst, src1, src2 } => units.extend(encode_23x(0xaf, *dst, *src1, *src2)),
            Insn::CmplFloat { dst, src1, src2 } => units.extend(encode_23x(0x2d, *dst, *src1, *src2)),
            Insn::CmpgFloat { dst, src1, src2 } => units.extend(encode_23x(0x2e, *dst, *src1, *src2)),
            Insn::CmplDouble { dst, src1, src2 } => units.extend(encode_23x(0x2f, *dst, *src1, *src2)),
            Insn::CmpgDouble { dst, src1, src2 } => units.extend(encode_23x(0x30, *dst, *src1, *src2)),
            Insn::CmpLong { dst, src1, src2 } => units.extend(encode_23x(0x31, *dst, *src1, *src2)),
            Insn::AddIntLit8 { dst, src, lit } => units.extend(encode_22b(0xd8, *dst, *src, *lit)),
            Insn::MulIntLit8 { dst, src, lit } => units.extend(encode_22b(0xda, *dst, *src, *lit)),
            Insn::DivIntLit8 { dst, src, lit } => units.extend(encode_22b(0xdb, *dst, *src, *lit)),
            Insn::RemIntLit8 { dst, src, lit } => units.extend(encode_22b(0xdc, *dst, *src, *lit)),
            Insn::AndIntLit8 { dst, src, lit } => units.extend(encode_22b(0xdd, *dst, *src, *lit)),
            Insn::OrIntLit8 { dst, src, lit } => units.extend(encode_22b(0xde, *dst, *src, *lit)),
            Insn::XorIntLit8 { dst, src, lit } => units.extend(encode_22b(0xdf, *dst, *src, *lit)),
            Insn::ShlIntLit8 { dst, src, lit } => units.extend(encode_22b(0xe0, *dst, *src, *lit)),
            Insn::ShrIntLit8 { dst, src, lit } => units.extend(encode_22b(0xe1, *dst, *src, *lit)),
            Insn::UshrIntLit8 { dst, src, lit } => units.extend(encode_22b(0xe2, *dst, *src, *lit)),
            Insn::PackedSwitch { reg, target_offset } => {
                units.push(0x2b | ((*reg as u16) << 8));
                units.push((*target_offset & 0xFFFF) as u16);
                units.push(((*target_offset >> 16) & 0xFFFF) as u16);
            }
            Insn::PackedSwitchPayload { first_key, targets } => {
                units.push(0x0100);
                units.push(targets.len() as u16);
                units.push((*first_key & 0xFFFF) as u16);
                units.push(((*first_key >> 16) & 0xFFFF) as u16);
                for &t in targets {
                    units.push((t & 0xFFFF) as u16);
                    units.push(((t >> 16) & 0xFFFF) as u16);
                }
            }
        }
        units
    }

    /// Returns the number of 16-bit code units emitted by this instruction.
    pub fn code_units(&self) -> u16 {
        match self {
            Insn::Nop
            | Insn::Move { .. }
            | Insn::MoveWide { .. }
            | Insn::MoveObject { .. }
            | Insn::MoveResult { .. }
            | Insn::MoveResultWide { .. }
            | Insn::MoveResultObject { .. }
            | Insn::MoveException { .. }
            | Insn::MonitorEnter { .. }
            | Insn::MonitorExit { .. }
            | Insn::ReturnVoid
            | Insn::Return { .. }
            | Insn::ReturnWide { .. }
            | Insn::ReturnObject { .. }
            | Insn::Const4 { .. }
            | Insn::ArrayLength { .. }
            | Insn::NegInt { .. }
            | Insn::NegLong { .. }
            | Insn::NegFloat { .. }
            | Insn::NegDouble { .. }
            | Insn::IntToLong { .. }
            | Insn::IntToFloat { .. }
            | Insn::IntToDouble { .. }
            | Insn::LongToInt { .. }
            | Insn::LongToFloat { .. }
            | Insn::LongToDouble { .. }
            | Insn::FloatToInt { .. }
            | Insn::FloatToLong { .. }
            | Insn::FloatToDouble { .. }
            | Insn::DoubleToInt { .. }
            | Insn::DoubleToLong { .. }
            | Insn::DoubleToFloat { .. }
            | Insn::Throw { .. }
            | Insn::Goto { .. } => 1,
            Insn::MoveFrom16 { .. }
            | Insn::MoveWideFrom16 { .. }
            | Insn::MoveObjectFrom16 { .. }
            | Insn::Const16 { .. }
            | Insn::ConstWide16 { .. }
            | Insn::ConstString { .. }
            | Insn::ConstClass { .. }
            | Insn::CheckCast { .. }
            | Insn::InstanceOf { .. }
            | Insn::NewInstance { .. }
            | Insn::NewArray { .. }
            | Insn::Aget { .. }
            | Insn::AgetWide { .. }
            | Insn::AgetObject { .. }
            | Insn::AgetBoolean { .. }
            | Insn::AgetByte { .. }
            | Insn::AgetChar { .. }
            | Insn::AgetShort { .. }
            | Insn::Aput { .. }
            | Insn::AputWide { .. }
            | Insn::AputObject { .. }
            | Insn::AputBoolean { .. }
            | Insn::AputByte { .. }
            | Insn::AputChar { .. }
            | Insn::AputShort { .. }
            | Insn::Goto16 { .. }
            | Insn::IfEq { .. }
            | Insn::IfNe { .. }
            | Insn::IfLt { .. }
            | Insn::IfGe { .. }
            | Insn::IfGt { .. }
            | Insn::IfLe { .. }
            | Insn::IfEqz { .. }
            | Insn::IfNez { .. }
            | Insn::IfLtz { .. }
            | Insn::IfGez { .. }
            | Insn::IfGtz { .. }
            | Insn::IfLez { .. }
            | Insn::Sget { .. }
            | Insn::SgetWide { .. }
            | Insn::SgetBoolean { .. }
            | Insn::SgetByte { .. }
            | Insn::SgetChar { .. }
            | Insn::SgetShort { .. }
            | Insn::SgetObject { .. }
            | Insn::Sput { .. }
            | Insn::SputWide { .. }
            | Insn::SputBoolean { .. }
            | Insn::SputByte { .. }
            | Insn::SputChar { .. }
            | Insn::SputShort { .. }
            | Insn::SputObject { .. }
            | Insn::Iget { .. }
            | Insn::IgetWide { .. }
            | Insn::IgetBoolean { .. }
            | Insn::IgetByte { .. }
            | Insn::IgetChar { .. }
            | Insn::IgetShort { .. }
            | Insn::IgetObject { .. }
            | Insn::Iput { .. }
            | Insn::IputWide { .. }
            | Insn::IputBoolean { .. }
            | Insn::IputByte { .. }
            | Insn::IputChar { .. }
            | Insn::IputShort { .. }
            | Insn::IputObject { .. }
            | Insn::AddInt { .. }
            | Insn::SubInt { .. }
            | Insn::MulInt { .. }
            | Insn::DivInt { .. }
            | Insn::RemInt { .. }
            | Insn::AndInt { .. }
            | Insn::OrInt { .. }
            | Insn::XorInt { .. }
            | Insn::ShlInt { .. }
            | Insn::ShrInt { .. }
            | Insn::UshrInt { .. }
            | Insn::AddLong { .. }
            | Insn::SubLong { .. }
            | Insn::MulLong { .. }
            | Insn::DivLong { .. }
            | Insn::RemLong { .. }
            | Insn::AndLong { .. }
            | Insn::OrLong { .. }
            | Insn::XorLong { .. }
            | Insn::ShlLong { .. }
            | Insn::ShrLong { .. }
            | Insn::UshrLong { .. }
            | Insn::AddFloat { .. }
            | Insn::SubFloat { .. }
            | Insn::MulFloat { .. }
            | Insn::DivFloat { .. }
            | Insn::RemFloat { .. }
            | Insn::AddDouble { .. }
            | Insn::SubDouble { .. }
            | Insn::MulDouble { .. }
            | Insn::DivDouble { .. }
            | Insn::RemDouble { .. }
            | Insn::CmplFloat { .. }
            | Insn::CmpgFloat { .. }
            | Insn::CmplDouble { .. }
            | Insn::CmpgDouble { .. }
            | Insn::CmpLong { .. }
            | Insn::AddIntLit8 { .. }
            | Insn::MulIntLit8 { .. }
            | Insn::DivIntLit8 { .. }
            | Insn::RemIntLit8 { .. }
            | Insn::AndIntLit8 { .. }
            | Insn::OrIntLit8 { .. }
            | Insn::XorIntLit8 { .. }
            | Insn::ShlIntLit8 { .. }
            | Insn::ShrIntLit8 { .. }
            | Insn::UshrIntLit8 { .. } => 2,
            Insn::Const { .. }
            | Insn::ConstWide32 { .. }
            | Insn::Goto32 { .. }
            | Insn::InvokeVirtual { .. }
            | Insn::InvokeSuper { .. }
            | Insn::InvokeDirect { .. }
            | Insn::InvokeStatic { .. }
            | Insn::InvokeInterface { .. }
            | Insn::InvokeVirtualRange { .. }
            | Insn::InvokeDirectRange { .. }
            | Insn::InvokeStaticRange { .. }
            | Insn::InvokeInterfaceRange { .. }
            | Insn::PackedSwitch { .. } => 3,
            Insn::ConstWide { .. } => 5,
            Insn::PackedSwitchPayload { targets, .. } => (4 + targets.len() * 2) as u16,
        }
    }
}

fn encode_field_21c(
    opcode: u8,
    reg: u8,
    class_desc: &str,
    name: &str,
    type_desc: &str,
    field_pool: &FieldPool,
) -> [u16; 2] {
    let key = FieldKey {
        class_desc: class_desc.to_string(),
        field_type_desc: type_desc.to_string(),
        name: name.to_string(),
    };
    let idx = field_pool.index_of(&key).expect("Field not in pool") as u16;
    [(opcode as u16) | ((reg as u16) << 8), idx]
}

fn encode_field_22c(
    opcode: u8,
    reg_a: u8,
    reg_b: u8,
    class_desc: &str,
    name: &str,
    type_desc: &str,
    field_pool: &FieldPool,
) -> [u16; 2] {
    let key = FieldKey {
        class_desc: class_desc.to_string(),
        field_type_desc: type_desc.to_string(),
        name: name.to_string(),
    };
    let idx = field_pool.index_of(&key).expect("Field not in pool") as u16;
    let a = (reg_a as u16) & 0x0F;
    let b = (reg_b as u16) & 0x0F;
    [(opcode as u16) | (a << 8) | (b << 12), idx]
}

fn method_idx(
    class_desc: &str,
    name: &str,
    return_type: &str,
    params: &[String],
    method_pool: &MethodPool,
) -> u16 {
    let key = MethodKey {
        class_desc: class_desc.to_string(),
        name: name.to_string(),
        proto: ProtoKey {
            return_type: return_type.to_string(),
            parameters: params.to_vec(),
        },
    };
    method_pool.index_of(&key).expect("Method not in pool") as u16
}

fn encode_12x(opcode: u8, dst: u8, src: u8) -> u16 {
    (opcode as u16) | (((dst as u16) & 0x0F) << 8) | (((src as u16) & 0x0F) << 12)
}

fn encode_22b(opcode: u8, dst: u8, src: u8, lit: i8) -> [u16; 2] {
    [
        (opcode as u16) | ((dst as u16) << 8),
        (src as u16) | (((lit as u8) as u16) << 8),
    ]
}

fn encode_23x(opcode: u8, dst: u8, src1: u8, src2: u8) -> [u16; 2] {
    [
        (opcode as u16) | ((dst as u16) << 8),
        (src1 as u16) | ((src2 as u16) << 8),
    ]
}

fn encode_invoke_3rc(opcode: u8, method_idx: u16, first_reg: u8, count: u8) -> [u16; 3] {
    [
        (opcode as u16) | ((count as u16) << 8),
        method_idx,
        first_reg as u16,
    ]
}

fn encode_invoke_35c(opcode: u8, method_idx: u16, args: &[u8]) -> [u16; 3] {
    let count = args.len().min(5) as u16;
    let reg_g = if count >= 5 { (args[4] & 0x0F) as u16 } else { 0 };
    let reg_c = if count >= 1 { (args[0] & 0x0F) as u16 } else { 0 };
    let reg_d = if count >= 2 { (args[1] & 0x0F) as u16 } else { 0 };
    let reg_e = if count >= 3 { (args[2] & 0x0F) as u16 } else { 0 };
    let reg_f = if count >= 4 { (args[3] & 0x0F) as u16 } else { 0 };

    let unit0 = (opcode as u16) | (reg_g << 8) | (count << 12);
    let unit1 = method_idx;
    let unit2 = reg_c | (reg_d << 4) | (reg_e << 8) | (reg_f << 12);

    [unit0, unit1, unit2]
}
