//! Vector/LSPosed-style Hook Runtime & Android 12-17 (API 31-37) Compatibility Bridge.
//! Generates Synvra runtime classes directly in DEX for:
//! 1. Hidden API Bypass (API 31..37): double-reflection meta-call unsealing VMRuntime.
//! 2. Unsafe acquisition + private/hidden field & method invocation (`getField`/`setField`/`callMethod`).
//! 3. W^X compliant in-memory DEX loading (`loadDexBytes` via `InMemoryDexClassLoader`).
//! 4. Vector (`libxposed` API 100 / LSPlant) Interceptor Chain & Priority Registry (`Lsynvra/hook/SynvraBridge;`).
//! 5. C++26-inspired Contract runtime diagnostics (`onContractViolation`).

use crate::ast::{HookDef, HookPhase, Type};
use crate::dex::class_def::{
    ClassDef, FieldDef, ACC_CONSTRUCTOR, ACC_PRIVATE, ACC_PUBLIC, ACC_STATIC, ACC_VOLATILE,
};
use crate::dex::code_item::{CodeAsm, CodeItem};
use crate::dex::dex_file::DexBuilder;
use crate::dex::opcodes::Insn;
use std::collections::{HashMap, HashSet};

const PARAM_DESC: &str = "Lsynvra/hook/MethodHookParam;";
const ENTRY_DESC: &str = "Lsynvra/hook/HookEntry;";
const PROXY_DESC: &str = "Lsynvra/hook/HookInvocationHandler;";
const XPOSED_HOOK_DESC: &str = "Lsynvra/hook/SynvraXposedHook;";
const XC_METHOD_HOOK_DESC: &str = "Lde/robv/android/xposed/XC_MethodHook;";
const XC_METHOD_HOOK_PARAM_DESC: &str = "Lde/robv/android/xposed/XC_MethodHook$MethodHookParam;";
const BRIDGE_DESC: &str = "Lsynvra/hook/SynvraBridge;";

/// Converts DEX class descriptor (`Lpkg/Cls;`) to JVM binary name (`pkg.Cls`).
fn dex_desc_to_java_name(desc: &str) -> String {
    let stripped = desc.strip_prefix('L').unwrap_or(desc);
    let stripped = stripped.strip_suffix(';').unwrap_or(stripped);
    stripped.replace('/', ".")
}

/// Generates `Lsynvra/hook/MethodHookParam;` (Vector `XposedInterface.Chain` + `XC_MethodHook.MethodHookParam`).
pub fn build_hook_param_class() -> ClassDef {
    let mut cls = ClassDef::new(PARAM_DESC);
    cls.source_file = Some("SynvraHook.syn".to_string());

    for (name, field_type) in [
        ("method", "Ljava/lang/reflect/Member;"),
        ("backupMethod", "Ljava/lang/reflect/Method;"),
        ("thisObject", "Ljava/lang/Object;"),
        ("args", "[Ljava/lang/Object;"),
        ("result", "Ljava/lang/Object;"),
        ("throwable", "Ljava/lang/Throwable;"),
        ("returnEarly", "Z"),
        ("chainIndex", "I"),
        ("hookKey", "Ljava/lang/String;"),
    ] {
        cls.instance_fields.push(FieldDef {
            name: name.to_string(),
            field_type: field_type.to_string(),
            access_flags: ACC_PUBLIC,
        });
    }

    // <init>()V
    let mut init_code = CodeItem::new(1, 1, 1);
    init_code.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    init_code.emit(Insn::ReturnVoid);
    cls.add_direct_method("<init>", "V", &[], ACC_PUBLIC | ACC_CONSTRUCTOR, init_code);

    cls.add_virtual_method(
        "setResult",
        "V",
        &["Ljava/lang/Object;".to_string()],
        ACC_PUBLIC,
        emit_param_early_setter("result", "Ljava/lang/Object;"),
    );
    cls.add_virtual_method(
        "setThrowable",
        "V",
        &["Ljava/lang/Throwable;".to_string()],
        ACC_PUBLIC,
        emit_param_early_setter("throwable", "Ljava/lang/Throwable;"),
    );

    cls.add_virtual_method(
        "getResult",
        "Ljava/lang/Object;",
        &[],
        ACC_PUBLIC,
        emit_param_obj_getter("result", "Ljava/lang/Object;"),
    );
    cls.add_virtual_method(
        "getThrowable",
        "Ljava/lang/Throwable;",
        &[],
        ACC_PUBLIC,
        emit_param_obj_getter("throwable", "Ljava/lang/Throwable;"),
    );

    // hasThrowable()Z -> p0=v1
    let mut has_throwable = CodeAsm::new(2, 1, 0);
    let lbl_false = has_throwable.new_label();
    has_throwable.emit(Insn::IgetObject {
        dst: 0,
        obj: 1,
        class_desc: PARAM_DESC.to_string(),
        name: "throwable".to_string(),
        type_desc: "Ljava/lang/Throwable;".to_string(),
    });
    has_throwable.branch_if_eqz(0, lbl_false);
    has_throwable.emit(Insn::Const4 { reg: 0, val: 1 });
    has_throwable.emit(Insn::Return { reg: 0 });
    has_throwable.bind_label(lbl_false);
    has_throwable.emit(Insn::Const4 { reg: 0, val: 0 });
    has_throwable.emit(Insn::Return { reg: 0 });
    cls.add_virtual_method("hasThrowable", "Z", &[], ACC_PUBLIC, has_throwable.finish());

    cls.add_virtual_method(
        "arg",
        "Ljava/lang/Object;",
        &["I".to_string()],
        ACC_PUBLIC,
        emit_param_arg_get(),
    );
    cls.add_virtual_method(
        "setArg",
        "V",
        &["I".to_string(), "Ljava/lang/Object;".to_string()],
        ACC_PUBLIC,
        emit_param_arg_set(),
    );
    cls.add_virtual_method(
        "proceed",
        "Ljava/lang/Object;",
        &[],
        ACC_PUBLIC,
        emit_param_proceed(),
    );
    cls.add_virtual_method(
        "proceedWith",
        "Ljava/lang/Object;",
        &["[Ljava/lang/Object;".to_string()],
        ACC_PUBLIC,
        emit_param_proceed_with(),
    );

    cls
}

/// Shared object-field getter on `MethodHookParam`.
fn emit_param_obj_getter(field_name: &str, field_desc: &str) -> CodeItem {
    let mut code = CodeItem::new(2, 1, 0);
    code.emit(Insn::IgetObject {
        dst: 0,
        obj: 1,
        class_desc: PARAM_DESC.to_string(),
        name: field_name.to_string(),
        type_desc: field_desc.to_string(),
    });
    code.emit(Insn::ReturnObject { reg: 0 });
    code
}

/// Shared emitter for `setResult` and `setThrowable`, setting the field and `returnEarly = true`.
fn emit_param_early_setter(field_name: &str, field_desc: &str) -> CodeItem {
    // regs=3, ins=2: v0=local, v1=this, v2=arg0
    let mut code = CodeItem::new(3, 2, 0);
    code.emit(Insn::IputObject {
        src: 2,
        obj: 1,
        class_desc: PARAM_DESC.to_string(),
        name: field_name.to_string(),
        type_desc: field_desc.to_string(),
    });
    code.emit(Insn::Const4 { reg: 0, val: 1 });
    code.emit(Insn::IputBoolean {
        src: 0,
        obj: 1,
        class_desc: PARAM_DESC.to_string(),
        name: "returnEarly".to_string(),
        type_desc: "Z".to_string(),
    });
    code.emit(Insn::ReturnVoid);
    code
}

/// `arg(int index) -> Object`: bounds-checked argument lookup on `this.args`.
fn emit_param_arg_get() -> CodeItem {
    // regs=4, ins=2: v0..v1 locals, v2=this, v3=index
    let mut asm = CodeAsm::new(4, 2, 0);
    let lbl_null = asm.new_label();

    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_null);
    asm.branch_if_ltz(3, lbl_null);
    asm.emit(Insn::ArrayLength { dst: 1, array: 0 });
    asm.branch_if_ge(3, 1, lbl_null);
    asm.emit(Insn::AgetObject {
        dst: 0,
        array: 0,
        index: 3,
    });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// `setArg(int index, Object value) -> void`: bounds-checked mutation of `this.args`.
fn emit_param_arg_set() -> CodeItem {
    // regs=5, ins=3: v0..v1 locals, v2=this, v3=index, v4=val
    let mut asm = CodeAsm::new(5, 3, 0);
    let lbl_done = asm.new_label();

    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_done);
    asm.branch_if_ltz(3, lbl_done);
    asm.emit(Insn::ArrayLength { dst: 1, array: 0 });
    asm.branch_if_ge(3, 1, lbl_done);
    asm.emit(Insn::AputObject {
        src: 4,
        array: 0,
        index: 3,
    });

    asm.bind_label(lbl_done);
    asm.emit(Insn::ReturnVoid);
    asm.finish()
}

/// `proceed() -> Object`: advances the Vector hook interceptor chain.
fn emit_param_proceed() -> CodeItem {
    // regs=2, ins=1: v0=local, v1=this
    let mut code = CodeItem::new(2, 1, 1);
    code.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "proceedChain".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![PARAM_DESC.to_string()],
        args: vec![1],
    });
    code.emit(Insn::MoveResultObject { dst: 0 });
    code.emit(Insn::ReturnObject { reg: 0 });
    code
}

/// `proceedWith(Object[] newArgs) -> Object`: replaces `this.args` and advances the chain.
fn emit_param_proceed_with() -> CodeItem {
    // regs=3, ins=2: v0=local, v1=this, v2=newArgs
    let mut code = CodeItem::new(3, 2, 1);
    code.emit(Insn::IputObject {
        src: 2,
        obj: 1,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    code.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "proceedChain".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![PARAM_DESC.to_string()],
        args: vec![1],
    });
    code.emit(Insn::MoveResultObject { dst: 0 });
    code.emit(Insn::ReturnObject { reg: 0 });
    code
}

/// Generates `Lsynvra/hook/HookEntry;`: registered target/handler metadata ordered by priority.
pub fn build_hook_entry_class() -> ClassDef {
    let mut cls = ClassDef::new(ENTRY_DESC);
    cls.source_file = Some("SynvraHookEntry.syn".to_string());

    let fields = [
        ("targetClass", "Ljava/lang/String;"),
        ("targetMethod", "Ljava/lang/String;"),
        ("targetSignature", "Ljava/lang/String;"),
        ("handlerClass", "Ljava/lang/String;"),
        ("handlerMethod", "Ljava/lang/String;"),
        ("priority", "I"),
        ("targetMember", "Ljava/lang/reflect/Member;"),
        ("handlerReflectMethod", "Ljava/lang/reflect/Method;"),
    ];
    for (name, field_type) in fields {
        cls.instance_fields.push(FieldDef {
            name: name.to_string(),
            field_type: field_type.to_string(),
            access_flags: ACC_PUBLIC,
        });
    }

    for (name, field_type) in [
        ("phase", "I"),
        ("hookKey", "Ljava/lang/String;"),
        ("directIndex", "I"),
    ] {
        cls.instance_fields.push(FieldDef {
            name: name.to_string(),
            field_type: field_type.to_string(),
            access_flags: ACC_PUBLIC,
        });
    }

    // <init>(8 args)V -> regs=10, ins=9 (v0 local, v1=this, v2..v9=args)
    let mut init = CodeItem::new(10, 9, 1);
    init.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![1],
    });
    for (idx, (name, field_type)) in fields.iter().enumerate() {
        let src_reg = (2 + idx) as u8;
        if *field_type == "I" {
            init.emit(Insn::Iput {
                src: src_reg,
                obj: 1,
                class_desc: ENTRY_DESC.to_string(),
                name: (*name).to_string(),
                type_desc: (*field_type).to_string(),
            });
        } else {
            init.emit(Insn::IputObject {
                src: src_reg,
                obj: 1,
                class_desc: ENTRY_DESC.to_string(),
                name: (*name).to_string(),
                type_desc: (*field_type).to_string(),
            });
        }
    }
    init.emit(Insn::ReturnVoid);

    let init_params: Vec<String> = fields.iter().map(|(_, t)| (*t).to_string()).collect();
    cls.add_direct_method(
        "<init>",
        "V",
        &init_params,
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        init,
    );
    cls
}

/// Generates `Lsynvra/hook/SynvraXposedHook;` extending `de.robv.android.xposed.XC_MethodHook`
/// so `@before`, `@after`, and `@hook` handlers run natively through Xposed/LSPosed/Vector/Aliucord bridges.
pub fn build_xposed_hook_class() -> ClassDef {
    let mut cls = ClassDef::new(XPOSED_HOOK_DESC);
    cls.superclass_desc = Some(XC_METHOD_HOOK_DESC.to_string());
    cls.source_file = Some("SynvraXposedHook.syn".to_string());

    cls.instance_fields.push(FieldDef {
        name: "entry".to_string(),
        field_type: ENTRY_DESC.to_string(),
        access_flags: ACC_PUBLIC,
    });

    // <init>(HookEntry entry)V -> regs=2, ins=2 (v0=this, v1=entry)
    let mut init = CodeItem::new(2, 2, 1);
    init.emit(Insn::InvokeDirect {
        class_desc: XC_METHOD_HOOK_DESC.to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    init.emit(Insn::IputObject {
        src: 1,
        obj: 0,
        class_desc: XPOSED_HOOK_DESC.to_string(),
        name: "entry".to_string(),
        type_desc: ENTRY_DESC.to_string(),
    });
    init.emit(Insn::ReturnVoid);
    cls.add_direct_method(
        "<init>",
        "V",
        &[ENTRY_DESC.to_string()],
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        init,
    );

    let emit_phase_cb = |phase_val: i8| -> CodeItem {
        // regs=5, ins=2, outs=3: v0..v2 locals, v3=this, v4=xParam
        let mut c = CodeItem::new(5, 2, 3);
        c.emit(Insn::IgetObject {
            dst: 0,
            obj: 3,
            class_desc: XPOSED_HOOK_DESC.to_string(),
            name: "entry".to_string(),
            type_desc: ENTRY_DESC.to_string(),
        });
        c.emit(Insn::MoveObject { dst: 1, src: 4 });
        c.emit(Insn::Const4 {
            reg: 2,
            val: phase_val,
        });
        c.emit(Insn::InvokeStatic {
            class_desc: BRIDGE_DESC.to_string(),
            name: "invokeXposedCallback".to_string(),
            return_type: "V".to_string(),
            params: vec![
                ENTRY_DESC.to_string(),
                "Ljava/lang/Object;".to_string(),
                "I".to_string(),
            ],
            args: vec![0, 1, 2],
        });
        c.emit(Insn::ReturnVoid);
        c
    };

    cls.add_virtual_method(
        "beforeHookedMethod",
        "V",
        &[XC_METHOD_HOOK_PARAM_DESC.to_string()],
        ACC_PUBLIC,
        emit_phase_cb(1),
    );
    cls.add_virtual_method(
        "afterHookedMethod",
        "V",
        &[XC_METHOD_HOOK_PARAM_DESC.to_string()],
        ACC_PUBLIC,
        emit_phase_cb(2),
    );
    cls
}

/// Generates `Lsynvra/hook/HookInvocationHandler;` implementing `java.lang.reflect.InvocationHandler`
/// for zero-compile-dependency Vector/Xposed dynamic Proxy attachment.
pub fn build_hook_invocation_handler_class() -> ClassDef {
    let mut cls = ClassDef::new(PROXY_DESC);
    cls.source_file = Some("SynvraHookProxy.syn".to_string());
    cls.interfaces
        .push("Ljava/lang/reflect/InvocationHandler;".to_string());

    cls.instance_fields.push(FieldDef {
        name: "hookKey".to_string(),
        field_type: "Ljava/lang/String;".to_string(),
        access_flags: ACC_PUBLIC,
    });

    // <init>(String hookKey)V -> regs=3, ins=2: v0=local, v1=this, v2=hookKey
    let mut init = CodeItem::new(3, 2, 1);
    init.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![1],
    });
    init.emit(Insn::IputObject {
        src: 2,
        obj: 1,
        class_desc: PROXY_DESC.to_string(),
        name: "hookKey".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    init.emit(Insn::ReturnVoid);
    cls.add_direct_method(
        "<init>",
        "V",
        &["Ljava/lang/String;".to_string()],
        ACC_PUBLIC | ACC_CONSTRUCTOR,
        init,
    );

    cls.add_virtual_method(
        "invoke",
        "Ljava/lang/Object;",
        &[
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/reflect/Method;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC,
        emit_proxy_invoke(),
    );

    cls
}

fn emit_proxy_invoke() -> CodeItem {
    // regs=11, ins=4: v0..v6 locals, v7=this, v8=proxy, v9=method, v10=args
    let mut asm = CodeAsm::new(11, 4, 3);
    let lbl_check_hash = asm.new_label();
    let lbl_check_eq = asm.new_label();
    let lbl_dispatch = asm.new_label();
    let lbl_eq_false = asm.new_label();
    let lbl_try_args = asm.new_label();
    let lbl_have_param = asm.new_label();
    let lbl_check_throw = asm.new_label();
    let lbl_check_early = asm.new_label();
    let lbl_ret_param_res = asm.new_label();
    let lbl_ret_null = asm.new_label();
    let lbl_catch = asm.new_label();

    asm.emit(Insn::IgetObject {
        dst: 6,
        obj: 7,
        class_desc: PROXY_DESC.to_string(),
        name: "hookKey".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });

    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![9],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });

    // toString() -> "SynvraVectorProxy(" + hookKey + ")"
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "toString".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.branch_if_eqz(1, lbl_check_hash);
    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: "Ljava/lang/StringBuilder;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "SynvraVectorProxy(".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "append".to_string(),
        return_type: "Ljava/lang/StringBuilder;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "append".to_string(),
        return_type: "Ljava/lang/StringBuilder;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0, 6],
    });
    asm.emit(Insn::ConstString {
        reg: 1,
        string: ")".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "append".to_string(),
        return_type: "Ljava/lang/StringBuilder;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "toString".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    // hashCode() -> Integer.valueOf(hookKey.hashCode())
    asm.bind_label(lbl_check_hash);
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "hashCode".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.branch_if_eqz(1, lbl_check_eq);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "hashCode".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResult { dst: 0 });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Integer;".to_string(),
        name: "valueOf".to_string(),
        return_type: "Ljava/lang/Integer;".to_string(),
        params: vec!["I".to_string()],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    // equals(other)
    asm.bind_label(lbl_check_eq);
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "equals".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.branch_if_eqz(1, lbl_dispatch);
    asm.branch_if_eqz(10, lbl_eq_false);
    asm.emit(Insn::ArrayLength { dst: 0, array: 10 });
    asm.branch_if_eqz(0, lbl_eq_false);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::AgetObject {
        dst: 1,
        array: 10,
        index: 0,
    });
    asm.branch_if_ne(8, 1, lbl_eq_false);
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Boolean;".to_string(),
        name: "valueOf".to_string(),
        return_type: "Ljava/lang/Boolean;".to_string(),
        params: vec!["Z".to_string()],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.bind_label(lbl_eq_false);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Boolean;".to_string(),
        name: "valueOf".to_string(),
        return_type: "Ljava/lang/Boolean;".to_string(),
        params: vec!["Z".to_string()],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    // Vector/Xposed callback method dispatch:
    // Extract args[0] as callback object (`Chain` / `MethodHookParam`), extract thisObject + args,
    // dispatch via SynvraBridge.dispatchHookParamKey, propagate results/throwable back!
    asm.bind_label(lbl_dispatch);
    let try_start = asm.pc();
    asm.emit(Insn::Const4 { reg: 1, val: 0 }); // v1 = callbackObj
    asm.emit(Insn::Const4 { reg: 2, val: 0 }); // v2 = thisObj
    asm.emit(Insn::Const4 { reg: 3, val: 0 }); // v3 = cbArgs (Object[])
    asm.emit(Insn::Const4 { reg: 4, val: 0 }); // v4 = raw args probe
    asm.branch_if_eqz(10, lbl_have_param);
    asm.emit(Insn::ArrayLength { dst: 0, array: 10 });
    asm.branch_if_eqz(0, lbl_have_param);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::AgetObject {
        dst: 1,
        array: 10,
        index: 0,
    });
    asm.branch_if_eqz(1, lbl_have_param);

    // Try reading `thisObject` field (Xposed) or `getThisObject()` (libxposed Chain)
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "thisObject".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "getField".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![1, 4],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });
    asm.branch_if_nez(2, lbl_try_args);
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "getThisObject".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 5, val: 0 });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 4, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });

    // Try reading `args` field or `getArgs()`
    asm.bind_label(lbl_try_args);
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "args".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "getField".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![1, 4],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.branch_if_nez(4, lbl_have_param);
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "getArgs".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 5, val: 0 });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 4, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });

    asm.bind_label(lbl_have_param);
    // Cast v4 -> [Ljava/lang/Object; in v3 if non-null
    asm.branch_if_eqz(4, lbl_check_throw);
    asm.emit(Insn::InstanceOf {
        dst: 5,
        obj: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.branch_if_eqz(5, lbl_check_throw);
    asm.emit(Insn::MoveObject { dst: 3, src: 4 });
    asm.emit(Insn::CheckCast {
        reg: 3,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });

    asm.bind_label(lbl_check_throw);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "dispatchHookParamKey".to_string(),
        return_type: PARAM_DESC.to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![6, 2, 3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 }); // v0 = MethodHookParam
    asm.branch_if_eqz(0, lbl_ret_null);
    asm.branch_if_eqz(1, lbl_ret_param_res);

    // Sync mutated args / result / throwable back to callback object
    asm.emit(Insn::IgetObject {
        dst: 3,
        obj: 0,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "args".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "setField".to_string(),
        return_type: "Z".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 4, 3],
    });

    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "hasThrowable".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResult { dst: 4 });
    asm.branch_if_eqz(4, lbl_check_early);
    asm.emit(Insn::Const4 { reg: 4, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 5,
        size_reg: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "getThrowable".to_string(),
        return_type: "Ljava/lang/Throwable;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::Const4 { reg: 4, val: 0 });
    asm.emit(Insn::AputObject {
        src: 3,
        array: 5,
        index: 4,
    });
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "setThrowable".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 4, 5],
    });
    asm.jump(lbl_ret_param_res);

    asm.bind_label(lbl_check_early);
    asm.emit(Insn::IgetBoolean {
        dst: 4,
        obj: 0,
        class_desc: PARAM_DESC.to_string(),
        name: "returnEarly".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.branch_if_eqz(4, lbl_ret_param_res);
    asm.emit(Insn::Const4 { reg: 4, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 5,
        size_reg: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "getResult".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::Const4 { reg: 4, val: 0 });
    asm.emit(Insn::AputObject {
        src: 3,
        array: 5,
        index: 4,
    });
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "setResult".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 4, 5],
    });

    asm.bind_label(lbl_ret_param_res);
    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "getResult".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_ret_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

fn is_direct_param_hook_ast(hook: &HookDef) -> bool {
    if hook.function.params.len() != 1 || !matches!(hook.function.return_type, Type::Void) {
        return false;
    }
    match &hook.function.params[0].param_type {
        Type::Inferred => true,
        Type::Custom(s) => s == "MethodHookParam" || s == "synvra.hook.MethodHookParam",
        _ => false,
    }
}

fn compute_direct_flags(classes: &[ClassDef], hooks: &[(String, HookDef)]) -> Vec<bool> {
    hooks
        .iter()
        .map(|(host_desc, hook)| {
            if let Some(cls) = classes.iter().find(|c| c.class_desc == *host_desc) {
                cls.direct_methods.iter().any(|m| {
                    m.name == hook.function.name
                        && m.return_type == "V"
                        && m.params.len() == 1
                        && m.params[0] == PARAM_DESC
                })
            } else {
                is_direct_param_hook_ast(hook)
            }
        })
        .collect()
}

/// Generates `Lsynvra/hook/SynvraBridge;` for Android 12..17 (API 31..37) unsealing,
/// Unsafe access, invasive private/`@hide` reflection, Vector interceptor chain, Xposed attach/unhook, and Contracts.
#[allow(dead_code)]
pub fn build_bridge_class(hooks: &[(String, HookDef)]) -> ClassDef {
    let flags = compute_direct_flags(&[], hooks);
    build_bridge_class_with_flags(hooks, &flags, true)
}

fn build_bridge_class_with_flags(
    hooks: &[(String, HookDef)],
    direct_flags: &[bool],
    include_default_clinit: bool,
) -> ClassDef {
    let mut cls = ClassDef::new(BRIDGE_DESC);
    cls.source_file = Some("SynvraBridge.syn".to_string());
    let has_direct_hooks = direct_flags.iter().any(|&f| f);

    for (name, field_type) in [
        ("unsafeInstance", "Ljava/lang/Object;"),
        ("hiddenApiUnsealed", "Z"),
        ("isVectorActive", "Z"),
        ("vectorApiVersion", "I"),
        ("hookRegistry", "Ljava/util/HashMap;"),
        ("hookEntries", "Ljava/util/ArrayList;"),
        ("unhookHandles", "Ljava/util/ArrayList;"),
        ("targetClassLoader", "Ljava/lang/ClassLoader;"),
        ("hooksAttached", "Z"),
    ] {
        cls.static_fields.push(FieldDef {
            name: name.to_string(),
            field_type: field_type.to_string(),
            access_flags: ACC_PUBLIC | ACC_STATIC,
        });
    }

    for (name, field_type, flags) in [
        ("fieldCache", "Ljava/util/concurrent/ConcurrentHashMap;", ACC_PRIVATE | ACC_STATIC),
        ("methodCache", "Ljava/util/concurrent/ConcurrentHashMap;", ACC_PRIVATE | ACC_STATIC),
        ("emptyObjArgs", "[Ljava/lang/Object;", ACC_PRIVATE | ACC_STATIC),
        ("xpClass", "Ljava/lang/Class;", ACC_PRIVATE | ACC_STATIC | ACC_VOLATILE),
        ("xpFieldMethod", "Ljava/lang/reflect/Field;", ACC_PRIVATE | ACC_STATIC),
        ("xpFieldThis", "Ljava/lang/reflect/Field;", ACC_PRIVATE | ACC_STATIC),
        ("xpFieldArgs", "Ljava/lang/reflect/Field;", ACC_PRIVATE | ACC_STATIC),
        ("xpMethGetResult", "Ljava/lang/reflect/Method;", ACC_PRIVATE | ACC_STATIC),
        ("xpMethSetResult", "Ljava/lang/reflect/Method;", ACC_PRIVATE | ACC_STATIC),
        ("xpMethSetThrowable", "Ljava/lang/reflect/Method;", ACC_PRIVATE | ACC_STATIC),
    ] {
        cls.static_fields.push(FieldDef {
            name: name.to_string(),
            field_type: field_type.to_string(),
            access_flags: flags,
        });
    }

    if include_default_clinit {
        cls.add_direct_method(
            "<clinit>",
            "V",
            &[],
            ACC_PRIVATE | ACC_STATIC | ACC_CONSTRUCTOR,
            emit_bridge_clinit(true, true, true),
        );
    }

    cls.add_direct_method(
        "unsealHiddenApi",
        "Z",
        &[],
        ACC_PUBLIC | ACC_STATIC,
        emit_unseal_hidden_api(),
    );
    cls.add_direct_method(
        "getUnsafe",
        "Ljava/lang/Object;",
        &[],
        ACC_PUBLIC | ACC_STATIC,
        emit_get_unsafe(),
    );
    cls.add_direct_method(
        "findField",
        "Ljava/lang/reflect/Field;",
        &["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        ACC_PRIVATE | ACC_STATIC,
        emit_find_field(),
    );
    cls.add_direct_method(
        "lookupField",
        "Ljava/lang/reflect/Field;",
        &["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        ACC_PRIVATE | ACC_STATIC,
        emit_lookup_field(),
    );
    cls.add_direct_method(
        "lookupMethods",
        "[Ljava/lang/Object;",
        &["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        ACC_PRIVATE | ACC_STATIC,
        emit_lookup_methods(),
    );
    cls.add_direct_method(
        "findMethod",
        "Ljava/lang/reflect/Method;",
        &[
            "Ljava/lang/Class;".to_string(),
            "Ljava/lang/String;".to_string(),
            "I".to_string(),
        ],
        ACC_PRIVATE | ACC_STATIC,
        emit_find_method(),
    );
    cls.add_direct_method(
        "getField",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;".to_string(), "Ljava/lang/String;".to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_get_field(),
    );
    cls.add_direct_method(
        "setField",
        "Z",
        &[
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_set_field(),
    );
    cls.add_direct_method(
        "loadDexBytes",
        "Ljava/lang/ClassLoader;",
        &["[B".to_string(), "Ljava/lang/ClassLoader;".to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_load_dex_bytes(),
    );
    cls.add_direct_method(
        "ensureRegistry",
        "V",
        &[],
        ACC_PRIVATE | ACC_STATIC,
        emit_ensure_registry(),
    );
    cls.add_direct_method(
        "classToDexDesc",
        "Ljava/lang/String;",
        &["Ljava/lang/Class;".to_string()],
        ACC_PRIVATE | ACC_STATIC,
        emit_class_to_dex_desc(),
    );
    cls.add_direct_method(
        "executableDexDesc",
        "Ljava/lang/String;",
        &["Ljava/lang/reflect/Member;".to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_executable_dex_desc(),
    );
    cls.add_direct_method(
        "matchesSignature",
        "Z",
        &["Ljava/lang/reflect/Member;".to_string(), "Ljava/lang/String;".to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_matches_signature(),
    );
    cls.add_direct_method(
        "resolveMember",
        "Ljava/lang/reflect/Member;",
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_resolve_member(),
    );
    cls.add_direct_method(
        "callMethod",
        "Ljava/lang/Object;",
        &[
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_call_method(),
    );
    cls.add_direct_method(
        "invokeOriginal",
        "Ljava/lang/Object;",
        &[
            "Ljava/lang/reflect/Member;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_invoke_original(),
    );
    cls.add_direct_method(
        "deoptimize",
        "Z",
        &["Ljava/lang/reflect/Member;".to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_deoptimize(),
    );
    cls.add_direct_method(
        "createVectorProxy",
        "Ljava/lang/Object;",
        &["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_create_vector_proxy(),
    );
    cls.add_direct_method(
        "registerVectorHook",
        ENTRY_DESC,
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "I".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_register_vector_hook(),
    );
    cls.add_direct_method(
        "registerArtHook",
        "V",
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_register_art_hook(),
    );
    cls.add_direct_method(
        "proceedChain",
        "Ljava/lang/Object;",
        &[PARAM_DESC.to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_proceed_chain(has_direct_hooks),
    );
    if has_direct_hooks {
        cls.add_direct_method(
            "dispatchDirectHook",
            "Z",
            &["I".to_string(), PARAM_DESC.to_string()],
            ACC_PRIVATE | ACC_STATIC,
            emit_dispatch_direct_hook(hooks, direct_flags),
        );
    }
    cls.add_direct_method(
        "dispatchHookParamKey",
        PARAM_DESC,
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_dispatch_hook_param_key(),
    );
    cls.add_direct_method(
        "dispatchHookParam",
        PARAM_DESC,
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_dispatch_hook_param(),
    );
    cls.add_direct_method(
        "dispatchHook",
        "Ljava/lang/Object;",
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_dispatch_hook(),
    );
    cls.add_direct_method(
        "getHookCount",
        "I",
        &[],
        ACC_PUBLIC | ACC_STATIC,
        emit_get_hook_count(),
    );
    cls.add_direct_method(
        "onContractViolation",
        "V",
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Z".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_on_contract_violation(),
    );
    cls.add_direct_method(
        "registerVectorHookPhase",
        ENTRY_DESC,
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "I".to_string(),
            "I".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_register_vector_hook_phase(),
    );
    cls.add_direct_method(
        "resolveClassInLoader",
        "Ljava/lang/Class;",
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_resolve_class_in_loader(),
    );
    cls.add_direct_method(
        "resolveMembersInLoader",
        "Ljava/util/ArrayList;",
        &[
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_resolve_members_in_loader(),
    );
    cls.add_direct_method(
        "resolveBridgeHookMethod",
        "[Ljava/lang/Object;",
        &[
            "Ljava/lang/ClassLoader;".to_string(),
            "Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_resolve_bridge_hook_method(),
    );
    cls.add_direct_method(
        "invokeXposedCallback",
        "V",
        &[
            ENTRY_DESC.to_string(),
            "Ljava/lang/Object;".to_string(),
            "I".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_invoke_xposed_callback(has_direct_hooks),
    );
    cls.add_direct_method(
        "attachHooks",
        "I",
        &["Ljava/lang/ClassLoader;".to_string()],
        ACC_PUBLIC | ACC_STATIC,
        emit_attach_hooks_1(),
    );
    cls.add_direct_method(
        "attachHooks",
        "I",
        &[
            "Ljava/lang/ClassLoader;".to_string(),
            "Ljava/lang/Object;".to_string(),
        ],
        ACC_PUBLIC | ACC_STATIC,
        emit_attach_hooks_2(),
    );
    cls.add_direct_method(
        "unhookAll",
        "V",
        &[],
        ACC_PUBLIC | ACC_STATIC,
        emit_unhook_all(),
    );
    cls.add_direct_method(
        "isHooksAttached",
        "Z",
        &[],
        ACC_PUBLIC | ACC_STATIC,
        emit_is_hooks_attached(),
    );
    cls.add_direct_method(
        "installHooks",
        "V",
        &[],
        ACC_PUBLIC | ACC_STATIC,
        emit_install_hooks(hooks, direct_flags),
    );

    cls
}

/// Emits Android 12-17 (API 31-37) double-reflection Hidden API unsealing:
/// `Class.class.getDeclaredMethod("forName"/"getDeclaredMethod") -> VMRuntime.setHiddenApiExemptions(["L"])`.
fn emit_unseal_hidden_api() -> CodeItem {
    let mut asm = CodeAsm::new(8, 0, 3);
    let lbl_try = asm.new_label();
    let lbl_catch = asm.new_label();

    asm.emit(Insn::SgetBoolean {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hiddenApiUnsealed".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.branch_if_eqz(0, lbl_try);
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::Return { reg: 0 });

    asm.bind_label(lbl_try);
    let try_start = asm.pc();

    // v0 = Class.class, v3 = 0/null, v5 = 1
    asm.emit(Insn::ConstClass {
        reg: 0,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 3, val: 0 });
    asm.emit(Insn::Const4 { reg: 5, val: 1 });

    // forName = Class.class.getDeclaredMethod("forName", new Class[]{ String.class })
    asm.emit(Insn::NewArray {
        dst: 2,
        size_reg: 5,
        type_desc: "[Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::ConstClass {
        reg: 4,
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 4,
        array: 2,
        index: 3,
    });
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "forName".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredMethod".to_string(),
        return_type: "Ljava/lang/reflect/Method;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Class;".to_string(),
        ],
        args: vec![0, 4, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });

    // getDeclaredMethod = Class.class.getDeclaredMethod("getDeclaredMethod", new Class[]{ String.class, Class[].class })
    asm.emit(Insn::Const4 { reg: 2, val: 2 });
    asm.emit(Insn::NewArray {
        dst: 4,
        size_reg: 2,
        type_desc: "[Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::ConstClass {
        reg: 6,
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 6,
        array: 4,
        index: 3,
    });
    asm.emit(Insn::ConstClass {
        reg: 6,
        type_desc: "[Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 6,
        array: 4,
        index: 5,
    });
    asm.emit(Insn::ConstString {
        reg: 6,
        string: "getDeclaredMethod".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredMethod".to_string(),
        return_type: "Ljava/lang/reflect/Method;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Class;".to_string(),
        ],
        args: vec![0, 6, 4],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });

    // vmRtCls = forName.invoke(null, new Object[]{ "dalvik.system.VMRuntime" })
    asm.emit(Insn::NewArray {
        dst: 4,
        size_reg: 5,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ConstString {
        reg: 6,
        string: "dalvik.system.VMRuntime".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 6,
        array: 4,
        index: 3,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 3, 4],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });

    // getRt = (Method) getDeclaredMethod.invoke(vmRtCls, new Object[]{ "getRuntime", null })
    asm.emit(Insn::Const4 { reg: 4, val: 2 });
    asm.emit(Insn::NewArray {
        dst: 6,
        size_reg: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ConstString {
        reg: 7,
        string: "getRuntime".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 7,
        array: 6,
        index: 3,
    });
    asm.emit(Insn::AputObject {
        src: 3,
        array: 6,
        index: 5,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![2, 0, 6],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::CheckCast {
        reg: 1,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });

    // vmRt = getRt.invoke(null, null)
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 3, 3],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });

    // setExempt = (Method) getDeclaredMethod.invoke(vmRtCls, new Object[]{ "setHiddenApiExemptions", new Class[]{ String[].class } })
    asm.emit(Insn::NewArray {
        dst: 4,
        size_reg: 5,
        type_desc: "[Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::ConstClass {
        reg: 6,
        type_desc: "[Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 6,
        array: 4,
        index: 3,
    });
    asm.emit(Insn::Const4 { reg: 7, val: 2 });
    asm.emit(Insn::NewArray {
        dst: 6,
        size_reg: 7,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ConstString {
        reg: 7,
        string: "setHiddenApiExemptions".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 7,
        array: 6,
        index: 3,
    });
    asm.emit(Insn::AputObject {
        src: 4,
        array: 6,
        index: 5,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![2, 0, 6],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });

    // setExempt.invoke(vmRt, new Object[]{ new String[]{ "L" } })
    asm.emit(Insn::NewArray {
        dst: 4,
        size_reg: 5,
        type_desc: "[Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::ConstString {
        reg: 6,
        string: "L".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 6,
        array: 4,
        index: 3,
    });
    asm.emit(Insn::NewArray {
        dst: 6,
        size_reg: 5,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::AputObject {
        src: 4,
        array: 6,
        index: 3,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![0, 1, 6],
    });

    asm.emit(Insn::SputBoolean {
        reg: 5,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hiddenApiUnsealed".to_string(),
        type_desc: "Z".to_string(),
    });
    let try_end = asm.pc();
    asm.emit(Insn::Return { reg: 5 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::Return { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Fetches and caches `sun.misc.Unsafe.theUnsafe`.
fn emit_get_unsafe() -> CodeItem {
    let mut asm = CodeAsm::new(4, 0, 2);
    let lbl_fetch = asm.new_label();
    let lbl_catch = asm.new_label();

    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsafeInstance".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_fetch);
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_fetch);
    let try_start = asm.pc();
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "sun.misc.Unsafe".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "theUnsafe".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredField".to_string(),
        return_type: "Ljava/lang/reflect/Field;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::Const4 { reg: 1, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::Const4 { reg: 1, val: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 1],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::SputObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsafeInstance".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Walks superclass hierarchy to locate a declared field by name.
fn emit_find_field() -> CodeItem {
    // regs=4, ins=2: v0..v1 locals, v2=cls (p0), v3=name (p1)
    let mut asm = CodeAsm::new(4, 2, 2);
    let lbl_loop = asm.new_label();
    let lbl_not_found = asm.new_label();
    let lbl_catch = asm.new_label();

    asm.bind_label(lbl_loop);
    asm.branch_if_eqz(2, lbl_not_found);

    let try_start = asm.pc();
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredField".to_string(),
        return_type: "Ljava/lang/reflect/Field;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![2, 3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getSuperclass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![2],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });
    asm.jump(lbl_loop);

    asm.bind_label(lbl_not_found);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Emits `<clinit>()V` initializing only the static runtime caches kept by tree-shaking.
fn emit_bridge_clinit(
    init_field_cache: bool,
    init_method_cache: bool,
    init_empty_args: bool,
) -> CodeItem {
    let mut asm = CodeAsm::new(2, 0, 1);
    if init_field_cache {
        asm.emit(Insn::NewInstance {
            reg: 0,
            type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        });
        asm.emit(Insn::InvokeDirect {
            class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
            name: "<init>".to_string(),
            return_type: "V".to_string(),
            params: vec![],
            args: vec![0],
        });
        asm.emit(Insn::SputObject {
            reg: 0,
            class_desc: BRIDGE_DESC.to_string(),
            name: "fieldCache".to_string(),
            type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        });
    }
    if init_method_cache {
        asm.emit(Insn::NewInstance {
            reg: 0,
            type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        });
        asm.emit(Insn::InvokeDirect {
            class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
            name: "<init>".to_string(),
            return_type: "V".to_string(),
            params: vec![],
            args: vec![0],
        });
        asm.emit(Insn::SputObject {
            reg: 0,
            class_desc: BRIDGE_DESC.to_string(),
            name: "methodCache".to_string(),
            type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        });
    }
    if init_empty_args {
        asm.emit(Insn::Const4 { reg: 0, val: 0 });
        asm.emit(Insn::NewArray {
            dst: 1,
            size_reg: 0,
            type_desc: "[Ljava/lang/Object;".to_string(),
        });
        asm.emit(Insn::SputObject {
            reg: 1,
            class_desc: BRIDGE_DESC.to_string(),
            name: "emptyObjArgs".to_string(),
            type_desc: "[Ljava/lang/Object;".to_string(),
        });
    }
    asm.emit(Insn::ReturnVoid);
    asm.finish()
}

/// Emits double-checked `ConcurrentHashMap<Class, ConcurrentHashMap<String, V>>` insertion
/// with `CheckCast` placed after control-flow merges so ART's verifier sees a concrete map receiver.
fn emit_cache_put_if_absent(
    asm: &mut CodeAsm,
    cache_field: &str,
    cache_reg: u8,
    inner_map_reg: u8,
    outer_key_reg: u8,
    inner_key_reg: u8,
    val_reg: u8,
    tmp_reg: u8,
) {
    let lbl_have_inner = asm.new_label();
    asm.emit(Insn::SgetObject {
        reg: cache_reg,
        class_desc: BRIDGE_DESC.to_string(),
        name: cache_field.to_string(),
        type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
    });
    asm.branch_if_nez(inner_map_reg, lbl_have_inner);
    asm.emit(Insn::NewInstance {
        reg: inner_map_reg,
        type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![inner_map_reg],
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        name: "putIfAbsent".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/Object;".to_string()],
        args: vec![cache_reg, outer_key_reg, inner_map_reg],
    });
    asm.emit(Insn::MoveResultObject { dst: tmp_reg });
    asm.branch_if_eqz(tmp_reg, lbl_have_inner);
    asm.emit(Insn::MoveObject { dst: inner_map_reg, src: tmp_reg });

    asm.bind_label(lbl_have_inner);
    asm.emit(Insn::CheckCast {
        reg: inner_map_reg,
        type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        name: "putIfAbsent".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/Object;".to_string()],
        args: vec![inner_map_reg, inner_key_reg, val_reg],
    });
}

/// Thread-safe cached field resolver: `lookupField(Class cls, String name) -> Field`.
fn emit_lookup_field() -> CodeItem {
    // regs=7, ins=2, outs=3: v0..v4 locals, v5=cls, v6=name
    let mut asm = CodeAsm::new(7, 2, 3);
    let lbl_miss = asm.new_label();
    let lbl_catch = asm.new_label();
    let lbl_null = asm.new_label();

    asm.branch_if_eqz(5, lbl_null);
    asm.branch_if_eqz(6, lbl_null);

    let try_start = asm.pc();
    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "fieldCache".to_string(),
        type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.branch_if_eqz(1, lbl_miss);
    asm.emit(Insn::CheckCast {
        reg: 1,
        type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![1, 6],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });
    asm.branch_if_eqz(2, lbl_miss);
    asm.emit(Insn::CheckCast {
        reg: 2,
        type_desc: "Ljava/lang/reflect/Field;".to_string(),
    });
    asm.emit(Insn::ReturnObject { reg: 2 });

    asm.bind_label(lbl_miss);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsealHiddenApi".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![],
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "findField".to_string(),
        return_type: "Ljava/lang/reflect/Field;".to_string(),
        params: vec!["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![5, 6],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });
    asm.branch_if_eqz(2, lbl_null);
    asm.emit(Insn::Const4 { reg: 3, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![2, 3],
    });

    emit_cache_put_if_absent(&mut asm, "fieldCache", 0, 1, 5, 6, 2, 4);
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 2 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Invasive private/hidden field getter: `getField(Object target, String name) -> Object`.
fn emit_get_field() -> CodeItem {
    // regs=4, ins=2, outs=2: v0..v1 locals, v2=target (p0), v3=name (p1)
    let mut asm = CodeAsm::new(4, 2, 2);
    let lbl_catch = asm.new_label();
    let lbl_fail = asm.new_label();
    let lbl_get_cls = asm.new_label();
    let lbl_has_cls = asm.new_label();

    asm.branch_if_eqz(2, lbl_fail);
    let try_start = asm.pc();
    asm.emit(Insn::InstanceOf {
        dst: 0,
        obj: 2,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_get_cls);
    asm.emit(Insn::MoveObject { dst: 0, src: 2 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.jump(lbl_has_cls);
    asm.bind_label(lbl_get_cls);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "getClass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![2],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.bind_label(lbl_has_cls);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "lookupField".to_string(),
        return_type: "Ljava/lang/reflect/Field;".to_string(),
        params: vec!["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![0, 3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.branch_if_eqz(0, lbl_fail);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_fail);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Invasive private/hidden field setter: `setField(Object target, String name, Object value) -> boolean`.
fn emit_set_field() -> CodeItem {
    // regs=5, ins=3, outs=3: v0..v1 locals, v2=target (p0), v3=name (p1), v4=value (p2)
    let mut asm = CodeAsm::new(5, 3, 3);
    let lbl_catch = asm.new_label();
    let lbl_fail = asm.new_label();
    let lbl_get_cls = asm.new_label();
    let lbl_has_cls = asm.new_label();

    asm.branch_if_eqz(2, lbl_fail);
    let try_start = asm.pc();
    asm.emit(Insn::InstanceOf {
        dst: 0,
        obj: 2,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_get_cls);
    asm.emit(Insn::MoveObject { dst: 0, src: 2 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.jump(lbl_has_cls);
    asm.bind_label(lbl_get_cls);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "getClass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![2],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.bind_label(lbl_has_cls);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "lookupField".to_string(),
        return_type: "Ljava/lang/reflect/Field;".to_string(),
        params: vec!["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![0, 3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.branch_if_eqz(0, lbl_fail);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "set".to_string(),
        return_type: "V".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/Object;".to_string()],
        args: vec![0, 2, 4],
    });
    let try_end = asm.pc();
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::Return { reg: 0 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_fail);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::Return { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// W^X-compliant dynamic DEX loader (Android 14-17 safe): `new InMemoryDexClassLoader(ByteBuffer.wrap(bytes), parent)`.
fn emit_load_dex_bytes() -> CodeItem {
    // regs=4, ins=2: v0..v1 locals, v2=bytes (p0), v3=parent (p1)
    let mut asm = CodeAsm::new(4, 2, 3);
    let lbl_catch = asm.new_label();

    let try_start = asm.pc();
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/nio/ByteBuffer;".to_string(),
        name: "wrap".to_string(),
        return_type: "Ljava/nio/ByteBuffer;".to_string(),
        params: vec!["[B".to_string()],
        args: vec![2],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::NewInstance {
        reg: 1,
        type_desc: "Ldalvik/system/InMemoryDexClassLoader;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ldalvik/system/InMemoryDexClassLoader;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![
            "Ljava/nio/ByteBuffer;".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        args: vec![1, 0, 3],
    });
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 1 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Lazily initializes static `hookRegistry` and `hookEntries`.
fn emit_ensure_registry() -> CodeItem {
    let mut asm = CodeAsm::new(2, 0, 1);
    let lbl_check_entries = asm.new_label();
    let lbl_done = asm.new_label();

    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookRegistry".to_string(),
        type_desc: "Ljava/util/HashMap;".to_string(),
    });
    asm.branch_if_nez(0, lbl_check_entries);
    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: "Ljava/util/HashMap;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/util/HashMap;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::SputObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookRegistry".to_string(),
        type_desc: "Ljava/util/HashMap;".to_string(),
    });

    asm.bind_label(lbl_check_entries);
    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookEntries".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.branch_if_nez(0, lbl_done);
    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::SputObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookEntries".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });

    asm.bind_label(lbl_done);
    asm.emit(Insn::ReturnVoid);
    asm.finish()
}

/// Shared DEX helper: `append(sb_reg, str_reg)` on `java.lang.StringBuilder`.
fn emit_sb_append_str(asm: &mut CodeAsm, sb_reg: u8, str_reg: u8) {
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "append".to_string(),
        return_type: "Ljava/lang/StringBuilder;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![sb_reg, str_reg],
    });
}

/// Shared DEX helper: builds `"<a>-><b>"` in `dst_reg` using `sb_reg` and `tmp_reg` scratch.
fn emit_concat_key(asm: &mut CodeAsm, dst_reg: u8, tmp_reg: u8, cls_reg: u8, method_reg: u8) {
    asm.emit(Insn::NewInstance {
        reg: dst_reg,
        type_desc: "Ljava/lang/StringBuilder;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![dst_reg],
    });
    emit_sb_append_str(asm, dst_reg, cls_reg);
    asm.emit(Insn::ConstString {
        reg: tmp_reg,
        string: "->".to_string(),
    });
    emit_sb_append_str(asm, dst_reg, tmp_reg);
    emit_sb_append_str(asm, dst_reg, method_reg);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "toString".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![dst_reg],
    });
    asm.emit(Insn::MoveResultObject { dst: dst_reg });
}

/// Converts a `Class<?>` into its DEX type descriptor (e.g. `int.class -> "I"`, `String.class -> "Ljava/lang/String;"`).
fn emit_class_to_dex_desc() -> CodeItem {
    // regs=4, ins=1: v0..v2 locals, v3=cls
    let mut asm = CodeAsm::new(4, 1, 3);
    let lbl_nonnull = asm.new_label();
    let lbl_wrap_obj = asm.new_label();

    asm.branch_if_nez(3, lbl_nonnull);
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_nonnull);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });

    for (java_name, dex_desc) in [
        ("int", "I"),
        ("boolean", "Z"),
        ("void", "V"),
        ("long", "J"),
        ("float", "F"),
        ("double", "D"),
        ("byte", "B"),
        ("short", "S"),
        ("char", "C"),
    ] {
        let lbl_next = asm.new_label();
        asm.emit(Insn::ConstString {
            reg: 1,
            string: java_name.to_string(),
        });
        asm.emit(Insn::InvokeVirtual {
            class_desc: "Ljava/lang/String;".to_string(),
            name: "equals".to_string(),
            return_type: "Z".to_string(),
            params: vec!["Ljava/lang/Object;".to_string()],
            args: vec![0, 1],
        });
        asm.emit(Insn::MoveResult { dst: 2 });
        asm.branch_if_eqz(2, lbl_next);
        asm.emit(Insn::ConstString {
            reg: 0,
            string: dex_desc.to_string(),
        });
        asm.emit(Insn::ReturnObject { reg: 0 });
        asm.bind_label(lbl_next);
    }

    asm.emit(Insn::Const16 { reg: 1, val: b'.' as i16 });
    asm.emit(Insn::Const16 { reg: 2, val: b'/' as i16 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "replace".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec!["C".to_string(), "C".to_string()],
        args: vec![0, 1, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });

    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "isArray".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.branch_if_eqz(1, lbl_wrap_obj);
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_wrap_obj);
    asm.emit(Insn::NewInstance {
        reg: 1,
        type_desc: "Ljava/lang/StringBuilder;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::ConstString {
        reg: 2,
        string: "L".to_string(),
    });
    emit_sb_append_str(&mut asm, 1, 2);
    emit_sb_append_str(&mut asm, 1, 0);
    asm.emit(Insn::ConstString {
        reg: 2,
        string: ";".to_string(),
    });
    emit_sb_append_str(&mut asm, 1, 2);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "toString".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// Builds DEX method descriptor `"(P...)R"` for a `Member` (`Method`/`Constructor`).
fn emit_executable_dex_desc() -> CodeItem {
    // regs=8, ins=1: v0..v6 locals, v7=member
    let mut asm = CodeAsm::new(8, 1, 2);
    let lbl_nonnull = asm.new_label();
    let lbl_exec = asm.new_label();
    let lbl_loop = asm.new_label();
    let lbl_after_params = asm.new_label();
    let lbl_ctor = asm.new_label();
    let lbl_done = asm.new_label();
    let lbl_empty = asm.new_label();

    asm.branch_if_nez(7, lbl_nonnull);
    asm.bind_label(lbl_empty);
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "".to_string(),
    });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_nonnull);
    asm.emit(Insn::InstanceOf {
        dst: 0,
        obj: 7,
        type_desc: "Ljava/lang/reflect/Executable;".to_string(),
    });
    asm.branch_if_nez(0, lbl_exec);
    asm.jump(lbl_empty);

    asm.bind_label(lbl_exec);
    asm.emit(Insn::MoveObject { dst: 6, src: 7 });
    asm.emit(Insn::CheckCast {
        reg: 6,
        type_desc: "Ljava/lang/reflect/Executable;".to_string(),
    });
    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: "Ljava/lang/StringBuilder;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "(".to_string(),
    });
    emit_sb_append_str(&mut asm, 0, 1);

    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Executable;".to_string(),
        name: "getParameterTypes".to_string(),
        return_type: "[Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::ArrayLength { dst: 2, array: 1 });
    asm.emit(Insn::Const4 { reg: 3, val: 0 });

    asm.bind_label(lbl_loop);
    asm.branch_if_ge(3, 2, lbl_after_params);
    asm.emit(Insn::AgetObject {
        dst: 4,
        array: 1,
        index: 3,
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "classToDexDesc".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec!["Ljava/lang/Class;".to_string()],
        args: vec![4],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    emit_sb_append_str(&mut asm, 0, 4);
    asm.emit(Insn::AddIntLit8 {
        dst: 3,
        src: 3,
        lit: 1,
    });
    asm.jump(lbl_loop);

    asm.bind_label(lbl_after_params);
    asm.emit(Insn::ConstString {
        reg: 1,
        string: ")".to_string(),
    });
    emit_sb_append_str(&mut asm, 0, 1);

    asm.emit(Insn::InstanceOf {
        dst: 1,
        obj: 7,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(1, lbl_ctor);
    asm.emit(Insn::MoveObject { dst: 4, src: 7 });
    asm.emit(Insn::CheckCast {
        reg: 4,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getReturnType".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![4],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "classToDexDesc".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec!["Ljava/lang/Class;".to_string()],
        args: vec![4],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    emit_sb_append_str(&mut asm, 0, 4);
    asm.jump(lbl_done);

    asm.bind_label(lbl_ctor);
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "V".to_string(),
    });
    emit_sb_append_str(&mut asm, 0, 1);

    asm.bind_label(lbl_done);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "toString".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// Checks whether `member` matches `sig` (`""`, `"*"`, DEX descriptor, or substring of `toString()`).
fn emit_matches_signature() -> CodeItem {
    // regs=5, ins=2: v0..v2 locals, v3=member, v4=sig
    let mut asm = CodeAsm::new(5, 2, 2);
    let lbl_true = asm.new_label();
    let lbl_check_len = asm.new_label();
    let lbl_check_star = asm.new_label();
    let lbl_check_desc = asm.new_label();

    asm.branch_if_nez(4, lbl_check_len);
    asm.bind_label(lbl_true);
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::Return { reg: 0 });

    asm.bind_label(lbl_check_len);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "length".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![4],
    });
    asm.emit(Insn::MoveResult { dst: 0 });
    asm.branch_if_eqz(0, lbl_true);

    asm.bind_label(lbl_check_star);
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "*".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![4, 0],
    });
    asm.emit(Insn::MoveResult { dst: 0 });
    asm.branch_if_nez(0, lbl_true);

    asm.bind_label(lbl_check_desc);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "executableDexDesc".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec!["Ljava/lang/reflect/Member;".to_string()],
        args: vec![3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "startsWith".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0, 4],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.branch_if_nez(1, lbl_true);

    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "toString".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "contains".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/CharSequence;".to_string()],
        args: vec![0, 4],
    });
    asm.emit(Insn::MoveResult { dst: 0 });
    asm.emit(Insn::Return { reg: 0 });
    asm.finish()
}

/// Resolves target `Method`/`Constructor` up superclass chain using unsealed reflection & descriptor match.
fn emit_resolve_member() -> CodeItem {
    // regs=11, ins=3: v0..v7 locals, v8=targetClass, v9=methodName, v10=sig
    let mut asm = CodeAsm::new(11, 3, 2);
    let lbl_null = asm.new_label();
    let lbl_catch = asm.new_label();
    let lbl_methods = asm.new_label();
    let lbl_ctor_loop = asm.new_label();
    let lbl_ctor_next = asm.new_label();
    let lbl_cls_loop = asm.new_label();
    let lbl_m_loop = asm.new_label();
    let lbl_m_next = asm.new_label();
    let lbl_next_cls = asm.new_label();

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsealHiddenApi".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![],
    });
    asm.branch_if_eqz(8, lbl_null);
    asm.branch_if_eqz(9, lbl_null);

    let try_start = asm.pc();
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![8],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });

    asm.emit(Insn::ConstString {
        reg: 1,
        string: "<init>".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![9, 1],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.branch_if_eqz(1, lbl_methods);

    // Constructor resolution
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredConstructors".to_string(),
        return_type: "[Ljava/lang/reflect/Constructor;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::ArrayLength { dst: 2, array: 1 });
    asm.emit(Insn::Const4 { reg: 3, val: 0 });

    asm.bind_label(lbl_ctor_loop);
    asm.branch_if_ge(3, 2, lbl_null);
    asm.emit(Insn::AgetObject {
        dst: 4,
        array: 1,
        index: 3,
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "matchesSignature".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/reflect/Member;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![4, 10],
    });
    asm.emit(Insn::MoveResult { dst: 5 });
    asm.branch_if_eqz(5, lbl_ctor_next);
    asm.emit(Insn::Const4 { reg: 5, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Constructor;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![4, 5],
    });
    asm.emit(Insn::ReturnObject { reg: 4 });

    asm.bind_label(lbl_ctor_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 3,
        src: 3,
        lit: 1,
    });
    asm.jump(lbl_ctor_loop);

    // Method resolution up superclass chain
    asm.bind_label(lbl_methods);
    asm.bind_label(lbl_cls_loop);
    asm.branch_if_eqz(0, lbl_null);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredMethods".to_string(),
        return_type: "[Ljava/lang/reflect/Method;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::ArrayLength { dst: 2, array: 1 });
    asm.emit(Insn::Const4 { reg: 3, val: 0 });

    asm.bind_label(lbl_m_loop);
    asm.branch_if_ge(3, 2, lbl_next_cls);
    asm.emit(Insn::AgetObject {
        dst: 4,
        array: 1,
        index: 3,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![4],
    });
    asm.emit(Insn::MoveResultObject { dst: 5 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![5, 9],
    });
    asm.emit(Insn::MoveResult { dst: 5 });
    asm.branch_if_eqz(5, lbl_m_next);

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "matchesSignature".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/reflect/Member;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![4, 10],
    });
    asm.emit(Insn::MoveResult { dst: 5 });
    asm.branch_if_eqz(5, lbl_m_next);

    asm.emit(Insn::Const4 { reg: 5, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![4, 5],
    });
    asm.emit(Insn::ReturnObject { reg: 4 });

    asm.bind_label(lbl_m_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 3,
        src: 3,
        lit: 1,
    });
    asm.jump(lbl_m_loop);

    asm.bind_label(lbl_next_cls);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getSuperclass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.jump(lbl_cls_loop);

    let try_end = asm.pc();
    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Shared DEX helper: emits `throw (ite.getCause() != null ? ite.getCause() : ite)`.
fn emit_throw_unwrapped_ite(asm: &mut CodeAsm, exc_reg: u8, tmp_reg: u8) {
    let lbl_rethrow = asm.new_label();
    asm.emit(Insn::MoveException { dst: exc_reg });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/InvocationTargetException;".to_string(),
        name: "getCause".to_string(),
        return_type: "Ljava/lang/Throwable;".to_string(),
        params: vec![],
        args: vec![exc_reg],
    });
    asm.emit(Insn::MoveResultObject { dst: tmp_reg });
    asm.branch_if_eqz(tmp_reg, lbl_rethrow);
    asm.emit(Insn::Throw { reg: tmp_reg });
    asm.bind_label(lbl_rethrow);
    asm.emit(Insn::Throw { reg: exc_reg });
}

/// Thread-safe cached method resolver walking class hierarchy once per `(cls, name)`:
/// `lookupMethods(Class cls, String methodName) -> Object[]` of `Method`s already `setAccessible(true)`.
fn emit_lookup_methods() -> CodeItem {
    // regs=11, ins=2, outs=3: v0..v8 locals, v9=cls (p0), v10=name (p1)
    let mut asm = CodeAsm::new(11, 2, 3);
    asm.enable_register_optimization();
    let lbl_miss = asm.new_label();
    let lbl_cls_loop = asm.new_label();
    let lbl_m_loop = asm.new_label();
    let lbl_m_next = asm.new_label();
    let lbl_next_cls = asm.new_label();
    let lbl_cls_done = asm.new_label();
    let lbl_not_empty = asm.new_label();
    let lbl_store_cache = asm.new_label();
    let lbl_catch = asm.new_label();
    let lbl_null = asm.new_label();

    asm.branch_if_eqz(9, lbl_null);
    asm.branch_if_eqz(10, lbl_null);

    let try_start = asm.pc();
    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "methodCache".to_string(),
        type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 9],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.branch_if_eqz(1, lbl_miss);
    asm.emit(Insn::CheckCast {
        reg: 1,
        type_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/concurrent/ConcurrentHashMap;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![1, 10],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });
    asm.branch_if_eqz(2, lbl_miss);
    asm.emit(Insn::CheckCast {
        reg: 2,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ReturnObject { reg: 2 });

    asm.bind_label(lbl_miss);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsealHiddenApi".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![],
    });
    asm.emit(Insn::NewInstance {
        reg: 2,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![2],
    });
    asm.emit(Insn::MoveObject { dst: 3, src: 9 });

    asm.bind_label(lbl_cls_loop);
    asm.branch_if_eqz(3, lbl_cls_done);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredMethods".to_string(),
        return_type: "[Ljava/lang/reflect/Method;".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::ArrayLength { dst: 5, array: 4 });
    asm.emit(Insn::Const4 { reg: 6, val: 0 });

    asm.bind_label(lbl_m_loop);
    asm.branch_if_ge(6, 5, lbl_next_cls);
    asm.emit(Insn::AgetObject {
        dst: 7,
        array: 4,
        index: 6,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![7],
    });
    asm.emit(Insn::MoveResultObject { dst: 8 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![8, 10],
    });
    asm.emit(Insn::MoveResult { dst: 8 });
    asm.branch_if_eqz(8, lbl_m_next);
    asm.emit(Insn::Const4 { reg: 8, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![7, 8],
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "add".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![2, 7],
    });

    asm.bind_label(lbl_m_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 6,
        src: 6,
        lit: 1,
    });
    asm.jump(lbl_m_loop);

    asm.bind_label(lbl_next_cls);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getSuperclass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.jump(lbl_cls_loop);

    asm.bind_label(lbl_cls_done);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![2],
    });
    asm.emit(Insn::MoveResult { dst: 4 });
    asm.branch_if_nez(4, lbl_not_empty);
    asm.emit(Insn::SgetObject {
        reg: 2,
        class_desc: BRIDGE_DESC.to_string(),
        name: "emptyObjArgs".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.jump(lbl_store_cache);

    asm.bind_label(lbl_not_empty);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "toArray".to_string(),
        return_type: "[Ljava/lang/Object;".to_string(),
        params: vec![],
        args: vec![2],
    });
    asm.emit(Insn::MoveResultObject { dst: 2 });

    asm.bind_label(lbl_store_cache);
    emit_cache_put_if_absent(&mut asm, "methodCache", 0, 1, 9, 10, 2, 4);
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 2 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));

    asm.finish()
}

/// Cached single-method resolver by name and parameter count: `findMethod(Class cls, String name, int argc) -> Method`.
fn emit_find_method() -> CodeItem {
    // regs=8, ins=3, outs=2: v0..v4 locals, v5=cls, v6=name, v7=argc
    let mut asm = CodeAsm::new(8, 3, 2);
    let lbl_loop = asm.new_label();
    let lbl_next = asm.new_label();
    let lbl_null = asm.new_label();

    asm.branch_if_eqz(5, lbl_null);
    asm.branch_if_eqz(6, lbl_null);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "lookupMethods".to_string(),
        return_type: "[Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![5, 6],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.branch_if_eqz(0, lbl_null);
    asm.emit(Insn::ArrayLength { dst: 1, array: 0 });
    asm.emit(Insn::Const4 { reg: 2, val: 0 });

    asm.bind_label(lbl_loop);
    asm.branch_if_ge(2, 1, lbl_null);
    asm.emit(Insn::AgetObject {
        dst: 3,
        array: 0,
        index: 2,
    });
    asm.emit(Insn::CheckCast {
        reg: 3,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getParameterCount".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResult { dst: 4 });
    asm.branch_if_ne(4, 7, lbl_next);
    asm.emit(Insn::ReturnObject { reg: 3 });

    asm.bind_label(lbl_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 2,
        src: 2,
        lit: 1,
    });
    asm.jump(lbl_loop);

    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// Invasive private/`@hide` method caller:
/// `callMethod(Object targetOrClassOrName, String methodName, Object[] args) -> Object`.
fn emit_call_method() -> CodeItem {
    // regs=10, ins=3, outs=3: v0..v6 locals, v7=target, v8=methodName, v9=args
    let mut asm = CodeAsm::new(10, 3, 3);
    asm.enable_register_optimization();
    let lbl_null = asm.new_label();
    let lbl_check_class = asm.new_label();
    let lbl_obj_target = asm.new_label();
    let lbl_got_cls = asm.new_label();
    let lbl_catch_forname = asm.new_label();
    let lbl_have_args = asm.new_label();
    let lbl_lookup = asm.new_label();
    let lbl_m_loop = asm.new_label();
    let lbl_m_next = asm.new_label();
    let lbl_catch_ite = asm.new_label();
    let lbl_catch_other = asm.new_label();

    asm.branch_if_eqz(7, lbl_null);
    asm.branch_if_eqz(8, lbl_null);

    // Resolve Class & receiver (String -> static, Class -> static, Object -> instance)
    let fn_start = asm.pc();
    asm.emit(Insn::InstanceOf {
        dst: 2,
        obj: 7,
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.branch_if_eqz(2, lbl_check_class);
    asm.emit(Insn::MoveObject { dst: 0, src: 7 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::Const4 { reg: 1, val: 0 });
    let fn_end = asm.pc();
    asm.jump(lbl_got_cls);

    asm.bind_label(lbl_check_class);
    asm.emit(Insn::InstanceOf {
        dst: 2,
        obj: 7,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.branch_if_eqz(2, lbl_obj_target);
    asm.emit(Insn::MoveObject { dst: 0, src: 7 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 1, val: 0 });
    asm.jump(lbl_got_cls);

    asm.bind_label(lbl_obj_target);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "getClass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![7],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::MoveObject { dst: 1, src: 7 });

    asm.bind_label(lbl_got_cls);
    asm.branch_if_eqz(0, lbl_null);
    asm.branch_if_nez(9, lbl_have_args);
    asm.emit(Insn::Const4 { reg: 2, val: 0 });
    asm.jump(lbl_lookup);
    asm.bind_label(lbl_have_args);
    asm.emit(Insn::ArrayLength { dst: 2, array: 9 });

    asm.bind_label(lbl_lookup);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "lookupMethods".to_string(),
        return_type: "[Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![0, 8],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.branch_if_eqz(3, lbl_null);
    asm.emit(Insn::ArrayLength { dst: 4, array: 3 });
    asm.emit(Insn::Const4 { reg: 5, val: 0 });

    asm.bind_label(lbl_m_loop);
    asm.branch_if_ge(5, 4, lbl_null);
    asm.emit(Insn::AgetObject {
        dst: 6,
        array: 3,
        index: 5,
    });
    asm.emit(Insn::CheckCast {
        reg: 6,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getParameterCount".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResult { dst: 0 });
    asm.branch_if_ne(0, 2, lbl_m_next);

    let inv_start = asm.pc();
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "[Ljava/lang/Object;".to_string()],
        args: vec![6, 1, 9],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    let inv_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_catch_ite);
    emit_throw_unwrapped_ite(&mut asm, 0, 1);

    asm.bind_label(lbl_catch_other);
    asm.emit(Insn::MoveException { dst: 0 });

    asm.bind_label(lbl_m_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 5,
        src: 5,
        lit: 1,
    });
    asm.jump(lbl_m_loop);

    asm.bind_label(lbl_catch_forname);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.add_try(fn_start, fn_end, vec![], Some(lbl_catch_forname));
    asm.add_try(
        inv_start,
        inv_end,
        vec![("Ljava/lang/reflect/InvocationTargetException;".to_string(), lbl_catch_ite)],
        Some(lbl_catch_other),
    );

    asm.finish()
}

/// Invokes the unhooked/original `Method` or `Constructor`, unwrapping `InvocationTargetException`.
fn emit_invoke_original() -> CodeItem {
    // regs=6, ins=3: v0..v2 locals, v3=member, v4=thisObj, v5=args
    let mut asm = CodeAsm::new(6, 3, 3);
    let lbl_null = asm.new_label();
    let lbl_chk_m = asm.new_label();
    let lbl_chk_ctor = asm.new_label();
    let lbl_ite1 = asm.new_label();
    let lbl_ite2 = asm.new_label();

    asm.branch_if_eqz(3, lbl_null);
    asm.emit(Insn::InstanceOf {
        dst: 0,
        obj: 3,
        type_desc: "Ljava/lang/reflect/AccessibleObject;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_chk_m);
    asm.emit(Insn::MoveObject { dst: 0, src: 3 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/reflect/AccessibleObject;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 1, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/AccessibleObject;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![0, 1],
    });

    asm.bind_label(lbl_chk_m);
    asm.emit(Insn::InstanceOf {
        dst: 0,
        obj: 3,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_chk_ctor);
    asm.emit(Insn::MoveObject { dst: 0, src: 3 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    let t1_start = asm.pc();
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "[Ljava/lang/Object;".to_string()],
        args: vec![0, 4, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    let t1_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 1 });

    asm.bind_label(lbl_chk_ctor);
    asm.emit(Insn::InstanceOf {
        dst: 0,
        obj: 3,
        type_desc: "Ljava/lang/reflect/Constructor;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_null);
    asm.emit(Insn::MoveObject { dst: 0, src: 3 });
    asm.emit(Insn::CheckCast {
        reg: 0,
        type_desc: "Ljava/lang/reflect/Constructor;".to_string(),
    });
    let t2_start = asm.pc();
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Constructor;".to_string(),
        name: "newInstance".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["[Ljava/lang/Object;".to_string()],
        args: vec![0, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    let t2_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 1 });

    asm.bind_label(lbl_ite1);
    emit_throw_unwrapped_ite(&mut asm, 0, 1);

    asm.bind_label(lbl_ite2);
    emit_throw_unwrapped_ite(&mut asm, 0, 1);

    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.add_try(
        t1_start,
        t1_end,
        vec![("Ljava/lang/reflect/InvocationTargetException;".to_string(), lbl_ite1)],
        None,
    );
    asm.add_try(
        t2_start,
        t2_end,
        vec![("Ljava/lang/reflect/InvocationTargetException;".to_string(), lbl_ite2)],
        None,
    );
    asm.finish()
}

/// Vector/LSPlant `deoptimize(Member) -> boolean`: forwards to `XposedBridge.deoptimizeMethod` when active.
fn emit_deoptimize() -> CodeItem {
    // regs=4, ins=1: v0..v2 locals, v3=member
    let mut asm = CodeAsm::new(4, 1, 3);
    let lbl_false = asm.new_label();
    let lbl_catch = asm.new_label();

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsealHiddenApi".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![],
    });
    asm.branch_if_eqz(3, lbl_false);
    asm.emit(Insn::SgetBoolean {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "isVectorActive".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.branch_if_eqz(0, lbl_false);

    let t_start = asm.pc();
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 1,
        size_reg: 0,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 2, val: 0 });
    asm.emit(Insn::AputObject {
        src: 3,
        array: 1,
        index: 2,
    });
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "de.robv.android.xposed.XposedBridge".to_string(),
    });
    asm.emit(Insn::ConstString {
        reg: 2,
        string: "deoptimizeMethod".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![0, 2, 1],
    });
    let t_end = asm.pc();
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::Return { reg: 0 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_false);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::Return { reg: 0 });
    asm.add_try(t_start, t_end, vec![], Some(lbl_catch));
    asm.finish()
}

/// Builds dynamic `Proxy` implementing `iface` backed by `Lsynvra/hook/HookInvocationHandler;`.
fn emit_create_vector_proxy() -> CodeItem {
    // regs=6, ins=2: v0..v3 locals, v4=iface (Class<?>), v5=hookKey (String)
    let mut asm = CodeAsm::new(6, 2, 3);
    let lbl_null = asm.new_label();
    let lbl_catch = asm.new_label();

    asm.branch_if_eqz(4, lbl_null);
    asm.branch_if_eqz(5, lbl_null);

    let try_start = asm.pc();
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getClassLoader".to_string(),
        return_type: "Ljava/lang/ClassLoader;".to_string(),
        params: vec![],
        args: vec![4],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });

    asm.emit(Insn::Const4 { reg: 1, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 2,
        size_reg: 1,
        type_desc: "[Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 1, val: 0 });
    asm.emit(Insn::AputObject {
        src: 4,
        array: 2,
        index: 1,
    });

    asm.emit(Insn::NewInstance {
        reg: 3,
        type_desc: PROXY_DESC.to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: PROXY_DESC.to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![3, 5],
    });

    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/reflect/Proxy;".to_string(),
        name: "newProxyInstance".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/ClassLoader;".to_string(),
            "[Ljava/lang/Class;".to_string(),
            "Ljava/lang/reflect/InvocationHandler;".to_string(),
        ],
        args: vec![0, 2, 3],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    let try_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(try_start, try_end, vec![], Some(lbl_catch));
    asm.finish()
}

/// Registers a Vector hook entry into `SynvraBridge.hookRegistry` sorted descending by `priority`.
fn emit_register_vector_hook() -> CodeItem {
    // regs=15, ins=6, outs=9:
    // v0..v8 locals, v9=targetClass, v10=targetMethod, v11=sig, v12=handlerClass, v13=handlerMethod, v14=priority
    let mut asm = CodeAsm::new(15, 6, 9);
    let lbl_catch_lsp = asm.new_label();
    let lbl_try_xposed = asm.new_label();
    let lbl_catch_xposed = asm.new_label();
    let lbl_after_probe = asm.new_label();
    let lbl_resolve_handler = asm.new_label();
    let lbl_h_loop = asm.new_label();
    let lbl_h_next = asm.new_label();
    let lbl_catch_handler = asm.new_label();
    let lbl_handler_done = asm.new_label();
    let lbl_have_bucket = asm.new_label();
    let lbl_ins_loop = asm.new_label();
    let lbl_ins_next = asm.new_label();
    let lbl_append = asm.new_label();
    let lbl_after_insert = asm.new_label();

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "ensureRegistry".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![],
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsealHiddenApi".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![],
    });

    // Probe Vector API 100 (libxposed) or legacy XposedBridge (API 82)
    let t_lsp_start = asm.pc();
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "io.github.libxposed.api.XposedInterface".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0],
    });
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::SputBoolean {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "isVectorActive".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.emit(Insn::Const16 { reg: 0, val: 100 });
    asm.emit(Insn::Sput {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "vectorApiVersion".to_string(),
        type_desc: "I".to_string(),
    });
    let t_lsp_end = asm.pc();
    asm.jump(lbl_after_probe);

    asm.bind_label(lbl_catch_lsp);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_try_xposed);
    let t_xp_start = asm.pc();
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "de.robv.android.xposed.XposedBridge".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![0],
    });
    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::SputBoolean {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "isVectorActive".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.emit(Insn::Const16 { reg: 0, val: 82 });
    asm.emit(Insn::Sput {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "vectorApiVersion".to_string(),
        type_desc: "I".to_string(),
    });
    let t_xp_end = asm.pc();
    asm.jump(lbl_after_probe);

    asm.bind_label(lbl_catch_xposed);
    asm.emit(Insn::MoveException { dst: 0 });

    asm.bind_label(lbl_after_probe);
    // v7 = resolveMember(targetClass, targetMethod, sig)
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "resolveMember".to_string(),
        return_type: "Ljava/lang/reflect/Member;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
        ],
        args: vec![9, 10, 11],
    });
    asm.emit(Insn::MoveResultObject { dst: 7 });

    // v8 = resolved handler java.lang.reflect.Method (1-arg MethodHookParam)
    asm.emit(Insn::Const4 { reg: 8, val: 0 });
    asm.branch_if_eqz(12, lbl_handler_done);
    asm.branch_if_eqz(13, lbl_handler_done);

    asm.bind_label(lbl_resolve_handler);
    let t_h_start = asm.pc();
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![12],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredMethods".to_string(),
        return_type: "[Ljava/lang/reflect/Method;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::ArrayLength { dst: 2, array: 1 });
    asm.emit(Insn::Const4 { reg: 3, val: 0 });

    asm.bind_label(lbl_h_loop);
    asm.branch_if_ge(3, 2, lbl_handler_done);
    asm.emit(Insn::AgetObject {
        dst: 4,
        array: 1,
        index: 3,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![4],
    });
    asm.emit(Insn::MoveResultObject { dst: 5 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![5, 13],
    });
    asm.emit(Insn::MoveResult { dst: 5 });
    asm.branch_if_eqz(5, lbl_h_next);
    asm.emit(Insn::Const4 { reg: 5, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![4, 5],
    });
    asm.emit(Insn::MoveObject { dst: 8, src: 4 });
    asm.jump(lbl_handler_done);

    asm.bind_label(lbl_h_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 3,
        src: 3,
        lit: 1,
    });
    asm.jump(lbl_h_loop);
    let t_h_end = asm.pc();

    asm.bind_label(lbl_catch_handler);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_handler_done);

    // Construct HookEntry(targetClass, targetMethod, sig, handlerClass, handlerMethod, priority, targetMember, handlerReflectMethod)
    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: ENTRY_DESC.to_string(),
    });
    asm.emit(Insn::MoveObject { dst: 1, src: 9 });
    asm.emit(Insn::MoveObject { dst: 2, src: 10 });
    asm.emit(Insn::MoveObject { dst: 3, src: 11 });
    asm.emit(Insn::MoveObject { dst: 4, src: 12 });
    asm.emit(Insn::MoveObject { dst: 5, src: 13 });
    asm.emit(Insn::Move { dst: 6, src: 14 });
    // v7=targetMember, v8=handlerReflectMethod already in place
    asm.emit(Insn::InvokeDirectRange {
        class_desc: ENTRY_DESC.to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "I".to_string(),
            "Ljava/lang/reflect/Member;".to_string(),
            "Ljava/lang/reflect/Method;".to_string(),
        ],
        first_reg: 0,
        count: 9,
    });

    // Deoptimize target if Vector runtime is present
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "deoptimize".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/reflect/Member;".to_string()],
        args: vec![7],
    });

    // Insert into hookRegistry under `targetClass->targetMethod` sorted descending by priority
    emit_concat_key(&mut asm, 1, 2, 9, 10); // v1 = hookKey
    asm.emit(Insn::IputObject {
        src: 1,
        obj: 0,
        class_desc: ENTRY_DESC.to_string(),
        name: "hookKey".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::SgetObject {
        reg: 2,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookRegistry".to_string(),
        type_desc: "Ljava/util/HashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/HashMap;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![2, 1],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.branch_if_nez(3, lbl_have_bucket);
    asm.emit(Insn::NewInstance {
        reg: 3,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/HashMap;".to_string(),
        name: "put".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/Object;".to_string()],
        args: vec![2, 1, 3],
    });

    asm.bind_label(lbl_have_bucket);
    asm.emit(Insn::CheckCast {
        reg: 3,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResult { dst: 4 });
    asm.emit(Insn::Const4 { reg: 5, val: 0 });

    asm.bind_label(lbl_ins_loop);
    asm.branch_if_ge(5, 4, lbl_append);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["I".to_string()],
        args: vec![3, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 6 });
    asm.emit(Insn::CheckCast {
        reg: 6,
        type_desc: ENTRY_DESC.to_string(),
    });
    asm.emit(Insn::Iget {
        dst: 6,
        obj: 6,
        class_desc: ENTRY_DESC.to_string(),
        name: "priority".to_string(),
        type_desc: "I".to_string(),
    });
    asm.branch_if_le(14, 6, lbl_ins_next);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "add".to_string(),
        return_type: "V".to_string(),
        params: vec!["I".to_string(), "Ljava/lang/Object;".to_string()],
        args: vec![3, 5, 0],
    });
    asm.jump(lbl_after_insert);

    asm.bind_label(lbl_ins_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 5,
        src: 5,
        lit: 1,
    });
    asm.jump(lbl_ins_loop);

    asm.bind_label(lbl_append);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "add".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![3, 0],
    });

    asm.bind_label(lbl_after_insert);
    asm.emit(Insn::SgetObject {
        reg: 2,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookEntries".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "add".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![2, 0],
    });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.add_try(t_lsp_start, t_lsp_end, vec![], Some(lbl_catch_lsp));
    asm.add_try(t_xp_start, t_xp_end, vec![], Some(lbl_catch_xposed));
    asm.add_try(t_h_start, t_h_end, vec![], Some(lbl_catch_handler));
    asm.finish()
}

/// Legacy compatibility wrapper delegating to `registerVectorHook(..., priority = 50)`.
fn emit_register_art_hook() -> CodeItem {
    // regs=10, ins=4, outs=6: v0..v5 build range args, v6=targetClass, v7=targetMethod, v8=sig, v9=handler
    let mut code = CodeItem::new(10, 4, 6);
    code.emit(Insn::MoveObject { dst: 0, src: 6 });
    code.emit(Insn::MoveObject { dst: 1, src: 7 });
    code.emit(Insn::MoveObject { dst: 2, src: 8 });
    code.emit(Insn::MoveObject { dst: 3, src: 6 });
    code.emit(Insn::MoveObject { dst: 4, src: 9 });
    code.emit(Insn::Const16 { reg: 5, val: 50 });
    code.emit(Insn::InvokeStaticRange {
        class_desc: BRIDGE_DESC.to_string(),
        name: "registerVectorHook".to_string(),
        return_type: ENTRY_DESC.to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "I".to_string(),
        ],
        first_reg: 0,
        count: 6,
    });
    code.emit(Insn::ReturnVoid);
    code
}

/// Vector OkHttp-style interceptor chain executor (`proceedChain(MethodHookParam) -> Object`).
fn emit_proceed_chain(has_direct_hooks: bool) -> CodeItem {
    // regs=8, ins=1, outs=3: v0..v6 locals, v7=param
    let mut asm = CodeAsm::new(8, 1, 3);
    asm.enable_register_optimization();
    let lbl_ret_null = asm.new_label();
    let lbl_got_bucket = asm.new_label();
    let lbl_have_size = asm.new_label();
    let lbl_base_case = asm.new_label();
    let lbl_after_hook = asm.new_label();
    let lbl_catch_hook_ite = asm.new_label();
    let lbl_catch_orig = asm.new_label();
    let lbl_ret_result = asm.new_label();

    asm.branch_if_eqz(7, lbl_ret_null);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "ensureRegistry".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![],
    });

    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "hookKey".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 1, val: 0 });
    asm.branch_if_eqz(0, lbl_got_bucket);

    asm.emit(Insn::SgetObject {
        reg: 2,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookRegistry".to_string(),
        type_desc: "Ljava/util/HashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/HashMap;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![2, 0],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::CheckCast {
        reg: 1,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });

    asm.bind_label(lbl_got_bucket);
    asm.emit(Insn::Iget {
        dst: 2,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "chainIndex".to_string(),
        type_desc: "I".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 3, val: 0 });
    asm.branch_if_eqz(1, lbl_have_size);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResult { dst: 3 });

    asm.bind_label(lbl_have_size);
    asm.emit(Insn::AddIntLit8 {
        dst: 4,
        src: 2,
        lit: 1,
    });
    asm.emit(Insn::Iput {
        src: 4,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "chainIndex".to_string(),
        type_desc: "I".to_string(),
    });
    asm.branch_if_ge(2, 3, lbl_base_case);

    // Invoke registered hook handler at index v2
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["I".to_string()],
        args: vec![1, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 5 });
    asm.emit(Insn::CheckCast {
        reg: 5,
        type_desc: ENTRY_DESC.to_string(),
    });
    if has_direct_hooks {
        let lbl_chain_reflect = asm.new_label();
        asm.emit(Insn::Iget {
            dst: 6,
            obj: 5,
            class_desc: ENTRY_DESC.to_string(),
            name: "directIndex".to_string(),
            type_desc: "I".to_string(),
        });
        asm.branch_if_lez(6, lbl_chain_reflect);
        asm.emit(Insn::InvokeStatic {
            class_desc: BRIDGE_DESC.to_string(),
            name: "dispatchDirectHook".to_string(),
            return_type: "Z".to_string(),
            params: vec!["I".to_string(), PARAM_DESC.to_string()],
            args: vec![6, 7],
        });
        asm.emit(Insn::MoveResult { dst: 0 });
        asm.branch_if_nez(0, lbl_after_hook);
        asm.bind_label(lbl_chain_reflect);
    }
    asm.emit(Insn::IgetObject {
        dst: 6,
        obj: 5,
        class_desc: ENTRY_DESC.to_string(),
        name: "handlerReflectMethod".to_string(),
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(6, lbl_after_hook);

    asm.emit(Insn::Const4 { reg: 0, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 0,
        size_reg: 0,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 1, val: 0 });
    asm.emit(Insn::AputObject {
        src: 7,
        array: 0,
        index: 1,
    });
    let t_hook_start = asm.pc();
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "[Ljava/lang/Object;".to_string()],
        args: vec![6, 1, 0],
    });
    let t_hook_end = asm.pc();
    asm.jump(lbl_after_hook);

    asm.bind_label(lbl_catch_hook_ite);
    emit_throw_unwrapped_ite(&mut asm, 0, 1);

    // If hook did NOT call proceed() and did NOT set returnEarly, continue chain automatically
    asm.bind_label(lbl_after_hook);
    asm.emit(Insn::IgetBoolean {
        dst: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "returnEarly".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.branch_if_nez(0, lbl_ret_result);
    asm.emit(Insn::Iget {
        dst: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "chainIndex".to_string(),
        type_desc: "I".to_string(),
    });
    asm.branch_if_ne(0, 4, lbl_ret_result);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "proceedChain".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![PARAM_DESC.to_string()],
        args: vec![7],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    // Base case (end of interceptor chain): execute original method unless returnEarly/throwable set
    asm.bind_label(lbl_base_case);
    asm.emit(Insn::IgetBoolean {
        dst: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "returnEarly".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.branch_if_nez(0, lbl_ret_result);
    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "throwable".to_string(),
        type_desc: "Ljava/lang/Throwable;".to_string(),
    });
    asm.branch_if_nez(0, lbl_ret_result);
    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "method".to_string(),
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_ret_result);
    asm.emit(Insn::IgetObject {
        dst: 1,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "thisObject".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::IgetObject {
        dst: 2,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });

    let t_orig_start = asm.pc();
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "invokeOriginal".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/reflect/Member;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![0, 1, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::IputObject {
        src: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "result".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    let t_orig_end = asm.pc();
    asm.jump(lbl_ret_result);

    asm.bind_label(lbl_catch_orig);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "setThrowable".to_string(),
        return_type: "V".to_string(),
        params: vec!["Ljava/lang/Throwable;".to_string()],
        args: vec![7, 0],
    });

    asm.bind_label(lbl_ret_result);
    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 7,
        class_desc: PARAM_DESC.to_string(),
        name: "result".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_ret_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.add_try(
        t_hook_start,
        t_hook_end,
        vec![("Ljava/lang/reflect/InvocationTargetException;".to_string(), lbl_catch_hook_ite)],
        None,
    );
    asm.add_try(t_orig_start, t_orig_end, vec![], Some(lbl_catch_orig));
    asm.finish()
}

/// `dispatchHookParamKey(String hookKey, Object thisObj, Object[] args) -> MethodHookParam`.
fn emit_dispatch_hook_param_key() -> CodeItem {
    // regs=8, ins=3, outs=2: v0..v4 locals, v5=hookKey, v6=thisObj, v7=args
    let mut asm = CodeAsm::new(8, 3, 2);
    let lbl_run_chain = asm.new_label();

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "ensureRegistry".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![],
    });

    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: PARAM_DESC.to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: PARAM_DESC.to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::IputObject {
        src: 5,
        obj: 0,
        class_desc: PARAM_DESC.to_string(),
        name: "hookKey".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::IputObject {
        src: 6,
        obj: 0,
        class_desc: PARAM_DESC.to_string(),
        name: "thisObject".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::IputObject {
        src: 7,
        obj: 0,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 1, val: 0 });
    asm.emit(Insn::Iput {
        src: 1,
        obj: 0,
        class_desc: PARAM_DESC.to_string(),
        name: "chainIndex".to_string(),
        type_desc: "I".to_string(),
    });

    asm.branch_if_eqz(5, lbl_run_chain);
    asm.emit(Insn::SgetObject {
        reg: 1,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookRegistry".to_string(),
        type_desc: "Ljava/util/HashMap;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/HashMap;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![1, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.branch_if_eqz(1, lbl_run_chain);
    asm.emit(Insn::CheckCast {
        reg: 1,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResult { dst: 2 });
    asm.branch_if_eqz(2, lbl_run_chain);

    asm.emit(Insn::Const4 { reg: 2, val: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["I".to_string()],
        args: vec![1, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::CheckCast {
        reg: 1,
        type_desc: ENTRY_DESC.to_string(),
    });
    asm.emit(Insn::IgetObject {
        dst: 2,
        obj: 1,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetMember".to_string(),
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.emit(Insn::IputObject {
        src: 2,
        obj: 0,
        class_desc: PARAM_DESC.to_string(),
        name: "method".to_string(),
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });

    asm.bind_label(lbl_run_chain);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "proceedChain".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![PARAM_DESC.to_string()],
        args: vec![0],
    });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// `dispatchHookParam(String targetClass, String targetMethod, Object thisObj, Object[] args) -> MethodHookParam`.
fn emit_dispatch_hook_param() -> CodeItem {
    // regs=6, ins=4, outs=3: v0..v1 locals, v2=cls, v3=method, v4=thisObj, v5=args
    let mut asm = CodeAsm::new(6, 4, 3);
    emit_concat_key(&mut asm, 0, 1, 2, 3);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "dispatchHookParamKey".to_string(),
        return_type: PARAM_DESC.to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![0, 4, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// `dispatchHook(String targetClass, String targetMethod, Object thisObj, Object[] args) -> Object`:
/// executes full Vector interceptor chain and returns result or throws target throwable.
fn emit_dispatch_hook() -> CodeItem {
    // regs=6, ins=4, outs=4: v0..v1 locals, v2=cls, v3=method, v4=thisObj, v5=args
    let mut asm = CodeAsm::new(6, 4, 4);
    let lbl_ok = asm.new_label();

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "dispatchHookParam".to_string(),
        return_type: PARAM_DESC.to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![2, 3, 4, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "hasThrowable".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.branch_if_eqz(1, lbl_ok);
    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "getThrowable".to_string(),
        return_type: "Ljava/lang/Throwable;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::Throw { reg: 1 });

    asm.bind_label(lbl_ok);
    asm.emit(Insn::InvokeVirtual {
        class_desc: PARAM_DESC.to_string(),
        name: "getResult".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// Returns the total number of registered `@hook` entries.
fn emit_get_hook_count() -> CodeItem {
    let mut asm = CodeAsm::new(1, 0, 1);
    let lbl_zero = asm.new_label();

    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookEntries".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_zero);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResult { dst: 0 });
    asm.emit(Insn::Return { reg: 0 });

    asm.bind_label(lbl_zero);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::Return { reg: 0 });
    asm.finish()
}

/// Runtime contract violation handler used by `pre`, `post`, and `assert`.
/// Prints to `System.err` + Android `Log.e` and throws `AssertionError` when `fatal` is true.
fn emit_on_contract_violation() -> CodeItem {
    // regs=6, ins=3, outs=2: v0..v2 locals, v3=kind, v4=detail, v5=fatal
    let mut asm = CodeAsm::new(6, 3, 2);
    let lbl_catch_log = asm.new_label();
    let lbl_after_log = asm.new_label();
    let lbl_done = asm.new_label();

    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: "Ljava/lang/StringBuilder;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "[SynvraContract][".to_string(),
    });
    emit_sb_append_str(&mut asm, 0, 1);
    emit_sb_append_str(&mut asm, 0, 3);
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "] ".to_string(),
    });
    emit_sb_append_str(&mut asm, 0, 1);
    emit_sb_append_str(&mut asm, 0, 4);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/StringBuilder;".to_string(),
        name: "toString".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });

    // Always report on System.err (works in dalvikvm + app_process)
    asm.emit(Insn::SgetObject {
        reg: 1,
        class_desc: "Ljava/lang/System;".to_string(),
        name: "err".to_string(),
        type_desc: "Ljava/io/PrintStream;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/io/PrintStream;".to_string(),
        name: "println".to_string(),
        return_type: "V".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![1, 0],
    });

    // Best-effort Android Log.e
    let t_start = asm.pc();
    asm.emit(Insn::ConstString {
        reg: 1,
        string: "SynvraContract".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Landroid/util/Log;".to_string(),
        name: "e".to_string(),
        return_type: "I".to_string(),
        params: vec!["Ljava/lang/String;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![1, 0],
    });
    let t_end = asm.pc();
    asm.jump(lbl_after_log);
    asm.bind_label(lbl_catch_log);
    asm.emit(Insn::MoveException { dst: 1 });
    asm.bind_label(lbl_after_log);

    asm.branch_if_eqz(5, lbl_done);
    asm.emit(Insn::NewInstance {
        reg: 1,
        type_desc: "Ljava/lang/AssertionError;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/lang/AssertionError;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![1, 0],
    });
    asm.emit(Insn::Throw { reg: 1 });

    asm.bind_label(lbl_done);
    asm.emit(Insn::ReturnVoid);
    asm.add_try(t_start, t_end, vec![], Some(lbl_catch_log));
    asm.finish()
}

/// Emits `installHooks()V`: unseals hidden APIs and registers each `@hook`/`@before`/`@after` into priority registry.
fn emit_register_vector_hook_phase() -> CodeItem {
    // regs=8, ins=7, outs=6: v0=entry, v1..v6=args forwarded, v7=phase
    let mut asm = CodeAsm::new(8, 7, 6);
    asm.emit(Insn::InvokeStaticRange {
        class_desc: BRIDGE_DESC.to_string(),
        name: "registerVectorHook".to_string(),
        return_type: ENTRY_DESC.to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "I".to_string(),
        ],
        first_reg: 1,
        count: 6,
    });
    asm.emit(Insn::MoveResultObject { dst: 0 });
    let lbl_done = asm.new_label();
    asm.branch_if_eqz(0, lbl_done);
    asm.emit(Insn::Iput {
        src: 7,
        obj: 0,
        class_desc: ENTRY_DESC.to_string(),
        name: "phase".to_string(),
        type_desc: "I".to_string(),
    });
    asm.bind_label(lbl_done);
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.finish()
}

/// Loads the first matching candidate class from `"ClassA|ClassB"` using `ClassLoader` (or default).
fn emit_resolve_class_in_loader() -> CodeItem {
    // regs=9, ins=2, outs=3: v0..v6 locals, v7=clsSpec, v8=cl
    let mut asm = CodeAsm::new(9, 2, 3);
    let lbl_loop = asm.new_label();
    let lbl_has_sep = asm.new_label();
    let lbl_after_split = asm.new_label();
    let lbl_forname_default = asm.new_label();
    let lbl_catch = asm.new_label();
    let lbl_next = asm.new_label();
    let lbl_ret_null = asm.new_label();

    asm.branch_if_eqz(7, lbl_ret_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 }); // start = 0
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "length".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![7],
    });
    asm.emit(Insn::MoveResult { dst: 1 }); // len

    asm.bind_label(lbl_loop);
    asm.branch_if_ge(0, 1, lbl_ret_null);
    asm.emit(Insn::Const16 { reg: 2, val: '|' as i16 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "indexOf".to_string(),
        return_type: "I".to_string(),
        params: vec!["I".to_string(), "I".to_string()],
        args: vec![7, 2, 0],
    });
    asm.emit(Insn::MoveResult { dst: 2 }); // idx
    asm.branch_if_gez(2, lbl_has_sep);

    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "substring".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec!["I".to_string()],
        args: vec![7, 0],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::Move { dst: 4, src: 1 });
    asm.jump(lbl_after_split);

    asm.bind_label(lbl_has_sep);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "substring".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec!["I".to_string(), "I".to_string()],
        args: vec![7, 0, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::AddIntLit8 {
        dst: 4,
        src: 2,
        lit: 1,
    });

    asm.bind_label(lbl_after_split);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "trim".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "length".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResult { dst: 5 });
    asm.branch_if_eqz(5, lbl_next);

    let t_start = asm.pc();
    asm.branch_if_eqz(8, lbl_forname_default);
    asm.emit(Insn::Const4 { reg: 5, val: 0 });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Z".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        args: vec![3, 5, 8],
    });
    asm.emit(Insn::MoveResultObject { dst: 6 });
    asm.emit(Insn::ReturnObject { reg: 6 });

    asm.bind_label(lbl_forname_default);
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "forName".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec!["Ljava/lang/String;".to_string()],
        args: vec![3],
    });
    asm.emit(Insn::MoveResultObject { dst: 6 });
    let t_end = asm.pc();
    asm.emit(Insn::ReturnObject { reg: 6 });

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 5 });
    asm.bind_label(lbl_next);
    asm.emit(Insn::Move { dst: 0, src: 4 });
    asm.jump(lbl_loop);

    asm.bind_label(lbl_ret_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.add_try(t_start, t_end, vec![], Some(lbl_catch));
    asm.finish()
}

/// Resolves all matching methods or constructors across `"|"` candidate classes and superclass chain.
fn emit_resolve_members_in_loader() -> CodeItem {
    // regs=15, ins=4, outs=4: v0..v10 locals, v11=clsSpec, v12=methodName, v13=sig, v14=cl
    let mut asm = CodeAsm::new(15, 4, 4);
    let lbl_not_all = asm.new_label();
    let lbl_match_flag = asm.new_label();
    let lbl_super_loop = asm.new_label();
    let lbl_not_ctor = asm.new_label();
    let lbl_got_arr = asm.new_label();
    let lbl_mem_loop = asm.new_label();
    let lbl_check_sig = asm.new_label();
    let lbl_add_mem = asm.new_label();
    let lbl_mem_next = asm.new_label();
    let lbl_mem_done = asm.new_label();
    let lbl_catch_cls = asm.new_label();
    let lbl_after_try = asm.new_label();
    let lbl_done = asm.new_label();

    // v0 = new ArrayList()
    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });

    // v1 = resolveClassInLoader(clsSpec, cl)
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "resolveClassInLoader".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        args: vec![11, 14],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.branch_if_eqz(1, lbl_done);

    // v2 = "<init>".equals(methodName)
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "<init>".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![4, 12],
    });
    asm.emit(Insn::MoveResult { dst: 2 });

    // v3 = (sig == null || "*".equals(sig) || sig.length() == 0)
    asm.emit(Insn::Const4 { reg: 3, val: 1 });
    asm.branch_if_eqz(13, lbl_match_flag);
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "*".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![4, 13],
    });
    asm.emit(Insn::MoveResult { dst: 4 });
    asm.branch_if_nez(4, lbl_match_flag);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "length".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![13],
    });
    asm.emit(Insn::MoveResult { dst: 4 });
    asm.branch_if_eqz(4, lbl_match_flag);
    asm.bind_label(lbl_not_all);
    asm.emit(Insn::Const4 { reg: 3, val: 0 });
    asm.bind_label(lbl_match_flag);

    asm.bind_label(lbl_super_loop);
    asm.branch_if_eqz(1, lbl_done);

    let t_start = asm.pc();
    asm.branch_if_eqz(2, lbl_not_ctor);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredConstructors".to_string(),
        return_type: "[Ljava/lang/reflect/Constructor;".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.jump(lbl_got_arr);

    asm.bind_label(lbl_not_ctor);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredMethods".to_string(),
        return_type: "[Ljava/lang/reflect/Method;".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });

    asm.bind_label(lbl_got_arr);
    asm.emit(Insn::CheckCast {
        reg: 4,
        type_desc: "[Ljava/lang/reflect/Member;".to_string(),
    });
    asm.emit(Insn::ArrayLength { dst: 5, array: 4 });
    asm.emit(Insn::Const4 { reg: 6, val: 0 });

    asm.bind_label(lbl_mem_loop);
    asm.branch_if_ge(6, 5, lbl_mem_done);
    asm.emit(Insn::AgetObject {
        dst: 7,
        array: 4,
        index: 6,
    });
    asm.emit(Insn::CheckCast {
        reg: 7,
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.branch_if_nez(2, lbl_check_sig);
    asm.emit(Insn::ConstString {
        reg: 8,
        string: "*".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![8, 12],
    });
    asm.emit(Insn::MoveResult { dst: 9 });
    asm.branch_if_nez(9, lbl_check_sig);
    asm.emit(Insn::InvokeInterface {
        class_desc: "Ljava/lang/reflect/Member;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![7],
    });
    asm.emit(Insn::MoveResultObject { dst: 8 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![8, 12],
    });
    asm.emit(Insn::MoveResult { dst: 9 });
    asm.branch_if_eqz(9, lbl_mem_next);

    asm.bind_label(lbl_check_sig);
    asm.branch_if_nez(3, lbl_add_mem);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "matchesSignature".to_string(),
        return_type: "Z".to_string(),
        params: vec![
            "Ljava/lang/reflect/Member;".to_string(),
            "Ljava/lang/String;".to_string(),
        ],
        args: vec![7, 13],
    });
    asm.emit(Insn::MoveResult { dst: 9 });
    asm.branch_if_eqz(9, lbl_mem_next);

    asm.bind_label(lbl_add_mem);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "add".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![0, 7],
    });

    asm.bind_label(lbl_mem_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 6,
        src: 6,
        lit: 1,
    });
    asm.jump(lbl_mem_loop);

    asm.bind_label(lbl_mem_done);
    let t_end = asm.pc();
    asm.jump(lbl_after_try);

    asm.bind_label(lbl_catch_cls);
    asm.emit(Insn::MoveException { dst: 4 });

    asm.bind_label(lbl_after_try);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResult { dst: 8 });
    asm.branch_if_gtz(8, lbl_done);

    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getSuperclass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.jump(lbl_super_loop);

    asm.bind_label(lbl_done);
    asm.emit(Insn::ReturnObject { reg: 0 });
    asm.add_try(t_start, t_end, vec![], Some(lbl_catch_cls));
    asm.finish()
}

/// Resolves `[Method hookMethod, Object receiver]` from `hooksBridge` or `XposedBridge`.
fn emit_resolve_bridge_hook_method() -> CodeItem {
    // regs=13, ins=2, outs=3: v0..v10 locals, v11=cl, v12=hooksBridge
    let mut asm = CodeAsm::new(13, 2, 3);
    let lbl_try_xposed = asm.new_label();
    let lbl_bridge_not_cls = asm.new_label();
    let lbl_scan_class = asm.new_label();
    let lbl_scan_loop = asm.new_label();
    let lbl_scan_next = asm.new_label();
    let lbl_static_recv = asm.new_label();
    let lbl_ret_pair = asm.new_label();
    let lbl_catch_bridge = asm.new_label();
    let lbl_catch_xposed = asm.new_label();
    let lbl_scan_xposed = asm.new_label();
    let lbl_x_loop = asm.new_label();
    let lbl_x_next = asm.new_label();
    let lbl_ret_null = asm.new_label();

    // Try custom `hooksBridge` if non-null
    asm.branch_if_eqz(12, lbl_try_xposed);
    let t_b_start = asm.pc();
    asm.emit(Insn::InstanceOf {
        dst: 0,
        obj: 12,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_bridge_not_cls);
    asm.emit(Insn::CheckCast {
        reg: 12,
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.emit(Insn::MoveObject { dst: 1, src: 12 }); // cls
    asm.emit(Insn::Const4 { reg: 2, val: 0 }); // recv = null
    asm.jump(lbl_scan_class);

    asm.bind_label(lbl_bridge_not_cls);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "getClass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![12],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.emit(Insn::MoveObject { dst: 2, src: 12 });

    asm.bind_label(lbl_scan_class);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getMethods".to_string(),
        return_type: "[Ljava/lang/reflect/Method;".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::ArrayLength { dst: 4, array: 3 });
    asm.emit(Insn::Const4 { reg: 5, val: 0 });

    asm.bind_label(lbl_scan_loop);
    asm.branch_if_ge(5, 4, lbl_try_xposed);
    asm.emit(Insn::AgetObject {
        dst: 6,
        array: 3,
        index: 5,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResultObject { dst: 7 });
    asm.emit(Insn::ConstString {
        reg: 8,
        string: "hookMethod".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![7, 8],
    });
    asm.emit(Insn::MoveResult { dst: 9 });
    asm.branch_if_eqz(9, lbl_scan_next);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getParameterTypes".to_string(),
        return_type: "[Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResultObject { dst: 7 });
    asm.emit(Insn::ArrayLength { dst: 9, array: 7 });
    asm.emit(Insn::Const4 { reg: 10, val: 2 });
    asm.branch_if_ne(9, 10, lbl_scan_next);

    // Found matching 2-arg hookMethod in v6!
    asm.emit(Insn::Const4 { reg: 9, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![6, 9],
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getModifiers".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResult { dst: 9 });
    asm.emit(Insn::InvokeStatic {
        class_desc: "Ljava/lang/reflect/Modifier;".to_string(),
        name: "isStatic".to_string(),
        return_type: "Z".to_string(),
        params: vec!["I".to_string()],
        args: vec![9],
    });
    asm.emit(Insn::MoveResult { dst: 9 });
    asm.branch_if_nez(9, lbl_static_recv);
    asm.jump(lbl_ret_pair);

    asm.bind_label(lbl_static_recv);
    asm.emit(Insn::Const4 { reg: 2, val: 0 });
    asm.jump(lbl_ret_pair);

    asm.bind_label(lbl_scan_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 5,
        src: 5,
        lit: 1,
    });
    asm.jump(lbl_scan_loop);
    let t_b_end = asm.pc();

    asm.bind_label(lbl_catch_bridge);
    asm.emit(Insn::MoveException { dst: 0 });

    // Fallback: `de.robv.android.xposed.XposedBridge`
    asm.bind_label(lbl_try_xposed);
    let t_x_start = asm.pc();
    asm.emit(Insn::ConstString {
        reg: 0,
        string: "de.robv.android.xposed.XposedBridge".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "resolveClassInLoader".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        args: vec![0, 11],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.branch_if_nez(1, lbl_scan_xposed);
    asm.emit(Insn::Const4 { reg: 2, val: 0 });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "resolveClassInLoader".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        args: vec![0, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.branch_if_eqz(1, lbl_ret_null);

    asm.bind_label(lbl_scan_xposed);
    asm.emit(Insn::Const4 { reg: 2, val: 0 }); // static recv = null
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Class;".to_string(),
        name: "getDeclaredMethods".to_string(),
        return_type: "[Ljava/lang/reflect/Method;".to_string(),
        params: vec![],
        args: vec![1],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::ArrayLength { dst: 4, array: 3 });
    asm.emit(Insn::Const4 { reg: 5, val: 0 });

    asm.bind_label(lbl_x_loop);
    asm.branch_if_ge(5, 4, lbl_ret_null);
    asm.emit(Insn::AgetObject {
        dst: 6,
        array: 3,
        index: 5,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getName".to_string(),
        return_type: "Ljava/lang/String;".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResultObject { dst: 7 });
    asm.emit(Insn::ConstString {
        reg: 8,
        string: "hookMethod".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/String;".to_string(),
        name: "equals".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![7, 8],
    });
    asm.emit(Insn::MoveResult { dst: 9 });
    asm.branch_if_eqz(9, lbl_x_next);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "getParameterTypes".to_string(),
        return_type: "[Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![6],
    });
    asm.emit(Insn::MoveResultObject { dst: 7 });
    asm.emit(Insn::ArrayLength { dst: 9, array: 7 });
    asm.emit(Insn::Const4 { reg: 10, val: 2 });
    asm.branch_if_ne(9, 10, lbl_x_next);
    asm.emit(Insn::Const4 { reg: 9, val: 1 });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "setAccessible".to_string(),
        return_type: "V".to_string(),
        params: vec!["Z".to_string()],
        args: vec![6, 9],
    });
    asm.jump(lbl_ret_pair);

    asm.bind_label(lbl_x_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 5,
        src: 5,
        lit: 1,
    });
    asm.jump(lbl_x_loop);
    let t_x_end = asm.pc();

    asm.bind_label(lbl_catch_xposed);
    asm.emit(Insn::MoveException { dst: 0 });
    asm.bind_label(lbl_ret_null);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.bind_label(lbl_ret_pair);
    asm.emit(Insn::Const4 { reg: 9, val: 2 });
    asm.emit(Insn::NewArray {
        dst: 0,
        size_reg: 9,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 9, val: 0 });
    asm.emit(Insn::AputObject {
        src: 6,
        array: 0,
        index: 9,
    });
    asm.emit(Insn::Const4 { reg: 9, val: 1 });
    asm.emit(Insn::AputObject {
        src: 2,
        array: 0,
        index: 9,
    });
    asm.emit(Insn::ReturnObject { reg: 0 });

    asm.add_try(t_b_start, t_b_end, vec![], Some(lbl_catch_bridge));
    asm.add_try(t_x_start, t_x_end, vec![], Some(lbl_catch_xposed));
    asm.finish()
}

/// Executes a `@before`, `@after`, or `@hook` Synvra callback inside `SynvraXposedHook`.
/// O(1) direct hook dispatcher (`dispatchDirectHook(int directIndex, MethodHookParam mp) -> boolean`),
/// eliminating `Object[1]` allocation and `Method.invoke` reflection on `(MethodHookParam)V` hooks.
fn emit_dispatch_direct_hook(hooks: &[(String, HookDef)], direct_flags: &[bool]) -> CodeItem {
    // regs=3, ins=2, outs=1: v0=ret, v1=directIdx (p0), v2=param (p1)
    let mut asm = CodeAsm::new(3, 2, 1);
    let direct_targets: Vec<(&str, &str)> = hooks
        .iter()
        .zip(direct_flags.iter().copied())
        .filter_map(|((host_desc, hook), is_direct)| {
            if is_direct {
                Some((host_desc.as_str(), hook.function.name.as_str()))
            } else {
                None
            }
        })
        .collect();

    let case_labels: Vec<usize> = (0..direct_targets.len()).map(|_| asm.new_label()).collect();
    asm.packed_switch(1, 1, case_labels.clone());
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::Return { reg: 0 });

    for (lbl, (host_desc, fn_name)) in case_labels.into_iter().zip(direct_targets) {
        asm.bind_label(lbl);
        asm.emit(Insn::InvokeStatic {
            class_desc: host_desc.to_string(),
            name: fn_name.to_string(),
            return_type: "V".to_string(),
            params: vec![PARAM_DESC.to_string()],
            args: vec![2],
        });
        asm.emit(Insn::Const4 { reg: 0, val: 1 });
        asm.emit(Insn::Return { reg: 0 });
    }
    asm.finish()
}

/// Shared runtime dispatcher invoked from `SynvraXposedHook.beforeHookedMethod` (`cbPhase=1`) and `afterHookedMethod` (`cbPhase=2`).
fn emit_invoke_xposed_callback(has_direct_hooks: bool) -> CodeItem {
    // regs=15, ins=3, outs=3: v0..v11 locals, v12=entry, v13=xParam, v14=cbPhase
    let mut asm = CodeAsm::new(15, 3, 3);
    asm.enable_register_optimization();
    let lbl_done = asm.new_label();
    let lbl_check_phase = asm.new_label();
    let lbl_check_after = asm.new_label();
    let lbl_run = asm.new_label();
    let lbl_set_hook_key = asm.new_label();
    let lbl_xp_fast = asm.new_label();
    let lbl_xp_slow = asm.new_label();
    let lbl_fast_skip_mem = asm.new_label();
    let lbl_fast_skip_this = asm.new_label();
    let lbl_fast_skip_args = asm.new_label();
    let lbl_slow_skip_mem = asm.new_label();
    let lbl_slow_skip_args = asm.new_label();
    let lbl_dispatch = asm.new_label();
    let lbl_reflect_invoke = asm.new_label();
    let lbl_after_invoke = asm.new_label();
    let lbl_wb_args_slow = asm.new_label();
    let lbl_skip_args_wb = asm.new_label();
    let lbl_wb_throw_slow = asm.new_label();
    let lbl_check_early = asm.new_label();
    let lbl_wb_res_slow = asm.new_label();
    let lbl_catch = asm.new_label();

    asm.branch_if_eqz(12, lbl_done);
    asm.branch_if_eqz(13, lbl_done);
    if has_direct_hooks {
        asm.emit(Insn::Iget {
            dst: 0,
            obj: 12,
            class_desc: ENTRY_DESC.to_string(),
            name: "directIndex".to_string(),
            type_desc: "I".to_string(),
        });
        asm.branch_if_gtz(0, lbl_check_phase);
    }
    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 12,
        class_desc: ENTRY_DESC.to_string(),
        name: "handlerReflectMethod".to_string(),
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_done);

    asm.bind_label(lbl_check_phase);
    asm.emit(Insn::Iget {
        dst: 1,
        obj: 12,
        class_desc: ENTRY_DESC.to_string(),
        name: "phase".to_string(),
        type_desc: "I".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 2, val: 1 });
    asm.branch_if_ne(14, 2, lbl_check_after);
    // cbPhase == 1: accept entry.phase == 0 (Chain) or 1 (Before)
    asm.branch_if_eqz(1, lbl_run);
    asm.branch_if_eq(1, 2, lbl_run);
    asm.jump(lbl_done);

    asm.bind_label(lbl_check_after);
    asm.emit(Insn::Const4 { reg: 2, val: 2 });
    asm.branch_if_ne(1, 2, lbl_done);

    asm.bind_label(lbl_run);
    let t_start = asm.pc();
    asm.emit(Insn::NewInstance {
        reg: 2,
        type_desc: PARAM_DESC.to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: PARAM_DESC.to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![2],
    });
    asm.emit(Insn::IgetObject {
        dst: 3,
        obj: 12,
        class_desc: ENTRY_DESC.to_string(),
        name: "hookKey".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.branch_if_nez(3, lbl_set_hook_key);
    asm.emit(Insn::IgetObject {
        dst: 5,
        obj: 12,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetClass".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::IgetObject {
        dst: 6,
        obj: 12,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetMethod".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    emit_concat_key(&mut asm, 3, 4, 5, 6);
    asm.bind_label(lbl_set_hook_key);
    asm.emit(Insn::IputObject {
        src: 3,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "hookKey".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });

    // v11 = origArgs (null until loaded)
    asm.emit(Insn::Const4 { reg: 11, val: 0 });

    // Check/populate cached xParam reflection handles on SynvraBridge
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/Object;".to_string(),
        name: "getClass".to_string(),
        return_type: "Ljava/lang/Class;".to_string(),
        params: vec![],
        args: vec![13],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.emit(Insn::SgetObject {
        reg: 4,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpClass".to_string(),
        type_desc: "Ljava/lang/Class;".to_string(),
    });
    asm.branch_if_eq(3, 4, lbl_xp_fast);
    asm.branch_if_nez(4, lbl_xp_slow);

    for (member, field_name) in [
        ("method", "xpFieldMethod"),
        ("thisObject", "xpFieldThis"),
        ("args", "xpFieldArgs"),
    ] {
        asm.emit(Insn::ConstString {
            reg: 5,
            string: member.to_string(),
        });
        asm.emit(Insn::InvokeStatic {
            class_desc: BRIDGE_DESC.to_string(),
            name: "lookupField".to_string(),
            return_type: "Ljava/lang/reflect/Field;".to_string(),
            params: vec!["Ljava/lang/Class;".to_string(), "Ljava/lang/String;".to_string()],
            args: vec![3, 5],
        });
        asm.emit(Insn::MoveResultObject { dst: 6 });
        asm.emit(Insn::SputObject {
            reg: 6,
            class_desc: BRIDGE_DESC.to_string(),
            name: field_name.to_string(),
            type_desc: "Ljava/lang/reflect/Field;".to_string(),
        });
    }
    for (member, argc, field_name) in [
        ("getResult", 0i8, "xpMethGetResult"),
        ("setResult", 1i8, "xpMethSetResult"),
        ("setThrowable", 1i8, "xpMethSetThrowable"),
    ] {
        asm.emit(Insn::ConstString {
            reg: 5,
            string: member.to_string(),
        });
        asm.emit(Insn::Const4 { reg: 6, val: argc });
        asm.emit(Insn::InvokeStatic {
            class_desc: BRIDGE_DESC.to_string(),
            name: "findMethod".to_string(),
            return_type: "Ljava/lang/reflect/Method;".to_string(),
            params: vec![
                "Ljava/lang/Class;".to_string(),
                "Ljava/lang/String;".to_string(),
                "I".to_string(),
            ],
            args: vec![3, 5, 6],
        });
        asm.emit(Insn::MoveResultObject { dst: 6 });
        asm.emit(Insn::SputObject {
            reg: 6,
            class_desc: BRIDGE_DESC.to_string(),
            name: field_name.to_string(),
            type_desc: "Ljava/lang/reflect/Method;".to_string(),
        });
    }
    asm.emit(Insn::SputObject {
        reg: 3,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpClass".to_string(),
        type_desc: "Ljava/lang/Class;".to_string(),
    });

    // Fast path using cached xParam Field/Method handles + shared emptyObjArgs (v10 = 1)
    asm.bind_label(lbl_xp_fast);
    asm.emit(Insn::Const4 { reg: 10, val: 1 });

    asm.emit(Insn::SgetObject {
        reg: 4,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpFieldMethod".to_string(),
        type_desc: "Ljava/lang/reflect/Field;".to_string(),
    });
    asm.branch_if_eqz(4, lbl_fast_skip_mem);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![4, 13],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::InstanceOf {
        dst: 6,
        obj: 4,
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.branch_if_eqz(6, lbl_fast_skip_mem);
    asm.emit(Insn::CheckCast {
        reg: 4,
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "method".to_string(),
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.bind_label(lbl_fast_skip_mem);

    asm.emit(Insn::SgetObject {
        reg: 4,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpFieldThis".to_string(),
        type_desc: "Ljava/lang/reflect/Field;".to_string(),
    });
    asm.branch_if_eqz(4, lbl_fast_skip_this);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![4, 13],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "thisObject".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    asm.bind_label(lbl_fast_skip_this);

    asm.emit(Insn::SgetObject {
        reg: 4,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpFieldArgs".to_string(),
        type_desc: "Ljava/lang/reflect/Field;".to_string(),
    });
    asm.branch_if_eqz(4, lbl_fast_skip_args);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![4, 13],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::InstanceOf {
        dst: 6,
        obj: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.branch_if_eqz(6, lbl_fast_skip_args);
    asm.emit(Insn::CheckCast {
        reg: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::MoveObject { dst: 11, src: 4 });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.bind_label(lbl_fast_skip_args);

    asm.emit(Insn::SgetObject {
        reg: 4,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpMethGetResult".to_string(),
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(4, lbl_dispatch);
    asm.emit(Insn::SgetObject {
        reg: 5,
        class_desc: BRIDGE_DESC.to_string(),
        name: "emptyObjArgs".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![4, 13, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "result".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    asm.jump(lbl_dispatch);

    // Fallback path when multiple xParam implementations exist (v10 = 0)
    asm.bind_label(lbl_xp_slow);
    asm.emit(Insn::Const4 { reg: 10, val: 0 });
    asm.emit(Insn::ConstString {
        reg: 5,
        string: "method".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "getField".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![13, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::InstanceOf {
        dst: 6,
        obj: 4,
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.branch_if_eqz(6, lbl_slow_skip_mem);
    asm.emit(Insn::CheckCast {
        reg: 4,
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "method".to_string(),
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.bind_label(lbl_slow_skip_mem);

    asm.emit(Insn::ConstString {
        reg: 5,
        string: "thisObject".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "getField".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![13, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "thisObject".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });

    asm.emit(Insn::ConstString {
        reg: 5,
        string: "args".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "getField".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/String;".to_string()],
        args: vec![13, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::InstanceOf {
        dst: 6,
        obj: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.branch_if_eqz(6, lbl_slow_skip_args);
    asm.emit(Insn::CheckCast {
        reg: 4,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::MoveObject { dst: 11, src: 4 });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.bind_label(lbl_slow_skip_args);

    asm.emit(Insn::SgetObject {
        reg: 5,
        class_desc: BRIDGE_DESC.to_string(),
        name: "emptyObjArgs".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::ConstString {
        reg: 7,
        string: "getResult".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![13, 7, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 4 });
    asm.emit(Insn::IputObject {
        src: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "result".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });

    // Dispatch to Synvra hook handler: O(1) direct packed-switch or Method.invoke fallback
    asm.bind_label(lbl_dispatch);
    if has_direct_hooks {
        asm.emit(Insn::Iget {
            dst: 4,
            obj: 12,
            class_desc: ENTRY_DESC.to_string(),
            name: "directIndex".to_string(),
            type_desc: "I".to_string(),
        });
        asm.branch_if_lez(4, lbl_reflect_invoke);
        asm.emit(Insn::InvokeStatic {
            class_desc: BRIDGE_DESC.to_string(),
            name: "dispatchDirectHook".to_string(),
            return_type: "Z".to_string(),
            params: vec!["I".to_string(), PARAM_DESC.to_string()],
            args: vec![4, 2],
        });
        asm.emit(Insn::MoveResult { dst: 0 });
        asm.branch_if_nez(0, lbl_after_invoke);
    }

    asm.bind_label(lbl_reflect_invoke);
    asm.emit(Insn::IgetObject {
        dst: 0,
        obj: 12,
        class_desc: ENTRY_DESC.to_string(),
        name: "handlerReflectMethod".to_string(),
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_after_invoke);
    asm.emit(Insn::Const4 { reg: 6, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 5,
        size_reg: 6,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 6, val: 0 });
    asm.emit(Insn::AputObject {
        src: 2,
        array: 5,
        index: 6,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![0, 6, 5],
    });

    // Write back `args` only if its array reference was replaced
    asm.bind_label(lbl_after_invoke);
    asm.emit(Insn::IgetObject {
        dst: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "args".to_string(),
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.branch_if_eqz(4, lbl_skip_args_wb);
    asm.branch_if_eq(4, 11, lbl_skip_args_wb);
    asm.branch_if_eqz(10, lbl_wb_args_slow);
    asm.emit(Insn::SgetObject {
        reg: 5,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpFieldArgs".to_string(),
        type_desc: "Ljava/lang/reflect/Field;".to_string(),
    });
    asm.branch_if_eqz(5, lbl_skip_args_wb);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Field;".to_string(),
        name: "set".to_string(),
        return_type: "V".to_string(),
        params: vec!["Ljava/lang/Object;".to_string(), "Ljava/lang/Object;".to_string()],
        args: vec![5, 13, 4],
    });
    asm.jump(lbl_skip_args_wb);

    asm.bind_label(lbl_wb_args_slow);
    asm.emit(Insn::ConstString {
        reg: 7,
        string: "args".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "setField".to_string(),
        return_type: "Z".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/Object;".to_string(),
        ],
        args: vec![13, 7, 4],
    });
    asm.bind_label(lbl_skip_args_wb);

    // Propagate throwable or early result (lazy Object[1] allocation only when triggered)
    asm.emit(Insn::IgetObject {
        dst: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "throwable".to_string(),
        type_desc: "Ljava/lang/Throwable;".to_string(),
    });
    asm.branch_if_eqz(4, lbl_check_early);
    asm.emit(Insn::Const4 { reg: 6, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 5,
        size_reg: 6,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 6, val: 0 });
    asm.emit(Insn::AputObject {
        src: 4,
        array: 5,
        index: 6,
    });
    asm.branch_if_eqz(10, lbl_wb_throw_slow);
    asm.emit(Insn::SgetObject {
        reg: 6,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpMethSetThrowable".to_string(),
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(6, lbl_done);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![6, 13, 5],
    });
    asm.jump(lbl_done);

    asm.bind_label(lbl_wb_throw_slow);
    asm.emit(Insn::ConstString {
        reg: 7,
        string: "setThrowable".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![13, 7, 5],
    });
    asm.jump(lbl_done);

    asm.bind_label(lbl_check_early);
    asm.emit(Insn::IgetBoolean {
        dst: 8,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "returnEarly".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.branch_if_eqz(8, lbl_done);
    asm.emit(Insn::IgetObject {
        dst: 4,
        obj: 2,
        class_desc: PARAM_DESC.to_string(),
        name: "result".to_string(),
        type_desc: "Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 6, val: 1 });
    asm.emit(Insn::NewArray {
        dst: 5,
        size_reg: 6,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 6, val: 0 });
    asm.emit(Insn::AputObject {
        src: 4,
        array: 5,
        index: 6,
    });
    asm.branch_if_eqz(10, lbl_wb_res_slow);
    asm.emit(Insn::SgetObject {
        reg: 6,
        class_desc: BRIDGE_DESC.to_string(),
        name: "xpMethSetResult".to_string(),
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    });
    asm.branch_if_eqz(6, lbl_done);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![6, 13, 5],
    });
    asm.jump(lbl_done);

    asm.bind_label(lbl_wb_res_slow);
    asm.emit(Insn::ConstString {
        reg: 7,
        string: "setResult".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![13, 7, 5],
    });
    let t_end = asm.pc();
    asm.jump(lbl_done);

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 0 });

    asm.bind_label(lbl_done);
    asm.emit(Insn::ReturnVoid);
    asm.add_try(t_start, t_end, vec![], Some(lbl_catch));
    asm.finish()
}

fn emit_attach_hooks_1() -> CodeItem {
    // regs=2, ins=1, outs=2: v0=null, v1=cl
    let mut asm = CodeAsm::new(2, 1, 2);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "attachHooks".to_string(),
        return_type: "I".to_string(),
        params: vec![
            "Ljava/lang/ClassLoader;".to_string(),
            "Ljava/lang/Object;".to_string(),
        ],
        args: vec![1, 0],
    });
    asm.emit(Insn::MoveResult { dst: 0 });
    asm.emit(Insn::Return { reg: 0 });
    asm.finish()
}

/// Attaches all registered hooks via `hooksBridge` or `XposedBridge.hookMethod` against `cl`.
fn emit_attach_hooks_2() -> CodeItem {
    // regs=17, ins=2, outs=4: v0..v14 locals, v15=cl, v16=hooksBridge
    let mut asm = CodeAsm::new(17, 2, 4);
    asm.enable_register_optimization();
    let lbl_have_unhook_list = asm.new_label();
    let lbl_have_entries = asm.new_label();
    let lbl_outer_loop = asm.new_label();
    let lbl_inner_loop = asm.new_label();
    let lbl_has_target_mem = asm.new_label();
    let lbl_skip_add_handle = asm.new_label();
    let lbl_inner_catch = asm.new_label();
    let lbl_inner_next = asm.new_label();
    let lbl_outer_next = asm.new_label();
    let lbl_finish = asm.new_label();

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "ensureRegistry".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![],
    });
    asm.emit(Insn::SputObject {
        reg: 15,
        class_desc: BRIDGE_DESC.to_string(),
        name: "targetClassLoader".to_string(),
        type_desc: "Ljava/lang/ClassLoader;".to_string(),
    });

    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "unhookHandles".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.branch_if_nez(0, lbl_have_unhook_list);
    asm.emit(Insn::NewInstance {
        reg: 0,
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::SputObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "unhookHandles".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.bind_label(lbl_have_unhook_list);

    asm.emit(Insn::SgetObject {
        reg: 3,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookEntries".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResult { dst: 4 });
    asm.branch_if_gtz(4, lbl_have_entries);
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "installHooks".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![],
    });
    asm.emit(Insn::SgetObject {
        reg: 3,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hookEntries".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![3],
    });
    asm.emit(Insn::MoveResult { dst: 4 });

    asm.bind_label(lbl_have_entries);
    asm.emit(Insn::Const4 { reg: 0, val: 0 }); // v0 = hooked count
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "resolveBridgeHookMethod".to_string(),
        return_type: "[Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/ClassLoader;".to_string(),
            "Ljava/lang/Object;".to_string(),
        ],
        args: vec![15, 16],
    });
    asm.emit(Insn::MoveResultObject { dst: 1 });
    asm.branch_if_eqz(1, lbl_finish);

    asm.emit(Insn::Const4 { reg: 13, val: 0 });
    asm.emit(Insn::AgetObject {
        dst: 2,
        array: 1,
        index: 13,
    });
    asm.emit(Insn::CheckCast {
        reg: 2,
        type_desc: "Ljava/lang/reflect/Method;".to_string(),
    }); // v2 = hookMethodFn
    asm.emit(Insn::Const4 { reg: 13, val: 1 });
    asm.emit(Insn::AgetObject {
        dst: 1,
        array: 1,
        index: 13,
    }); // v1 = receiver (after reading v2!)

    asm.emit(Insn::Const4 { reg: 5, val: 0 }); // v5 = i
    asm.bind_label(lbl_outer_loop);
    asm.branch_if_ge(5, 4, lbl_finish);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["I".to_string()],
        args: vec![3, 5],
    });
    asm.emit(Insn::MoveResultObject { dst: 6 });
    asm.emit(Insn::CheckCast {
        reg: 6,
        type_desc: ENTRY_DESC.to_string(),
    }); // v6 = HookEntry

    asm.emit(Insn::IgetObject {
        dst: 7,
        obj: 6,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetClass".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::IgetObject {
        dst: 8,
        obj: 6,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetMethod".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::IgetObject {
        dst: 9,
        obj: 6,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetSignature".to_string(),
        type_desc: "Ljava/lang/String;".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "resolveMembersInLoader".to_string(),
        return_type: "Ljava/util/ArrayList;".to_string(),
        params: vec![
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/String;".to_string(),
            "Ljava/lang/ClassLoader;".to_string(),
        ],
        args: vec![7, 8, 9, 15],
    });
    asm.emit(Insn::MoveResultObject { dst: 7 }); // v7 = targets
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![7],
    });
    asm.emit(Insn::MoveResult { dst: 8 });
    asm.emit(Insn::Const4 { reg: 9, val: 0 }); // v9 = j

    asm.bind_label(lbl_inner_loop);
    asm.branch_if_ge(9, 8, lbl_outer_next);

    let t_in_start = asm.pc();
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["I".to_string()],
        args: vec![7, 9],
    });
    asm.emit(Insn::MoveResultObject { dst: 10 });
    asm.emit(Insn::CheckCast {
        reg: 10,
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.emit(Insn::IgetObject {
        dst: 13,
        obj: 6,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetMember".to_string(),
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.branch_if_nez(13, lbl_has_target_mem);
    asm.emit(Insn::IputObject {
        src: 10,
        obj: 6,
        class_desc: ENTRY_DESC.to_string(),
        name: "targetMember".to_string(),
        type_desc: "Ljava/lang/reflect/Member;".to_string(),
    });
    asm.bind_label(lbl_has_target_mem);

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "deoptimize".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/reflect/Member;".to_string()],
        args: vec![10],
    });
    asm.emit(Insn::NewInstance {
        reg: 11,
        type_desc: XPOSED_HOOK_DESC.to_string(),
    });
    asm.emit(Insn::InvokeDirect {
        class_desc: XPOSED_HOOK_DESC.to_string(),
        name: "<init>".to_string(),
        return_type: "V".to_string(),
        params: vec![ENTRY_DESC.to_string()],
        args: vec![11, 6],
    });

    asm.emit(Insn::Const4 { reg: 13, val: 2 });
    asm.emit(Insn::NewArray {
        dst: 12,
        size_reg: 13,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });
    asm.emit(Insn::Const4 { reg: 13, val: 0 });
    asm.emit(Insn::AputObject {
        src: 10,
        array: 12,
        index: 13,
    });
    asm.emit(Insn::Const4 { reg: 13, val: 1 });
    asm.emit(Insn::AputObject {
        src: 11,
        array: 12,
        index: 13,
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/lang/reflect/Method;".to_string(),
        name: "invoke".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![2, 1, 12],
    });
    asm.emit(Insn::MoveResultObject { dst: 14 });
    asm.branch_if_eqz(14, lbl_skip_add_handle);
    asm.emit(Insn::SgetObject {
        reg: 13,
        class_desc: BRIDGE_DESC.to_string(),
        name: "unhookHandles".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "add".to_string(),
        return_type: "Z".to_string(),
        params: vec!["Ljava/lang/Object;".to_string()],
        args: vec![13, 14],
    });
    asm.bind_label(lbl_skip_add_handle);
    asm.emit(Insn::AddIntLit8 {
        dst: 0,
        src: 0,
        lit: 1,
    });
    let t_in_end = asm.pc();
    asm.jump(lbl_inner_next);

    asm.bind_label(lbl_inner_catch);
    asm.emit(Insn::MoveException { dst: 13 });

    asm.bind_label(lbl_inner_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 9,
        src: 9,
        lit: 1,
    });
    asm.jump(lbl_inner_loop);

    asm.bind_label(lbl_outer_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 5,
        src: 5,
        lit: 1,
    });
    asm.jump(lbl_outer_loop);

    asm.bind_label(lbl_finish);
    let lbl_ret_count = asm.new_label();
    asm.branch_if_eqz(0, lbl_ret_count);
    asm.emit(Insn::Const4 { reg: 1, val: 1 });
    asm.emit(Insn::SputBoolean {
        reg: 1,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hooksAttached".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.bind_label(lbl_ret_count);
    asm.emit(Insn::Return { reg: 0 });

    asm.add_try(t_in_start, t_in_end, vec![], Some(lbl_inner_catch));
    asm.finish()
}

/// Unhooks every attached Xposed/Vector handle and resets attachment state.
fn emit_unhook_all() -> CodeItem {
    // regs=7, ins=0, outs=4
    let mut asm = CodeAsm::new(7, 0, 4);
    let lbl_done = asm.new_label();
    let lbl_loop = asm.new_label();
    let lbl_catch = asm.new_label();
    let lbl_next = asm.new_label();

    asm.emit(Insn::SgetObject {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "unhookHandles".to_string(),
        type_desc: "Ljava/util/ArrayList;".to_string(),
    });
    asm.branch_if_eqz(0, lbl_done);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "size".to_string(),
        return_type: "I".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.emit(Insn::MoveResult { dst: 1 });
    asm.emit(Insn::Const4 { reg: 2, val: 0 });
    asm.emit(Insn::Const4 { reg: 5, val: 0 });
    asm.emit(Insn::NewArray {
        dst: 6,
        size_reg: 5,
        type_desc: "[Ljava/lang/Object;".to_string(),
    });

    asm.bind_label(lbl_loop);
    asm.branch_if_ge(2, 1, lbl_done);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "get".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec!["I".to_string()],
        args: vec![0, 2],
    });
    asm.emit(Insn::MoveResultObject { dst: 3 });
    asm.branch_if_eqz(3, lbl_next);

    let t_start = asm.pc();
    asm.emit(Insn::ConstString {
        reg: 4,
        string: "unhook".to_string(),
    });
    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "callMethod".to_string(),
        return_type: "Ljava/lang/Object;".to_string(),
        params: vec![
            "Ljava/lang/Object;".to_string(),
            "Ljava/lang/String;".to_string(),
            "[Ljava/lang/Object;".to_string(),
        ],
        args: vec![3, 4, 6],
    });
    let t_end = asm.pc();
    asm.jump(lbl_next);

    asm.bind_label(lbl_catch);
    asm.emit(Insn::MoveException { dst: 3 });
    asm.bind_label(lbl_next);
    asm.emit(Insn::AddIntLit8 {
        dst: 2,
        src: 2,
        lit: 1,
    });
    asm.jump(lbl_loop);

    asm.bind_label(lbl_done);
    let lbl_ret = asm.new_label();
    asm.branch_if_eqz(0, lbl_ret);
    asm.emit(Insn::InvokeVirtual {
        class_desc: "Ljava/util/ArrayList;".to_string(),
        name: "clear".to_string(),
        return_type: "V".to_string(),
        params: vec![],
        args: vec![0],
    });
    asm.bind_label(lbl_ret);
    asm.emit(Insn::Const4 { reg: 0, val: 0 });
    asm.emit(Insn::SputBoolean {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hooksAttached".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.emit(Insn::ReturnVoid);
    asm.add_try(t_start, t_end, vec![], Some(lbl_catch));
    asm.finish()
}

fn emit_is_hooks_attached() -> CodeItem {
    let mut asm = CodeAsm::new(1, 0, 0);
    asm.emit(Insn::SgetBoolean {
        reg: 0,
        class_desc: BRIDGE_DESC.to_string(),
        name: "hooksAttached".to_string(),
        type_desc: "Z".to_string(),
    });
    asm.emit(Insn::Return { reg: 0 });
    asm.finish()
}

/// Emits `installHooks()V`: unseals hidden APIs and registers each `@hook`/`@before`/`@after` into priority registry.
fn emit_install_hooks(hooks: &[(String, HookDef)], direct_flags: &[bool]) -> CodeItem {
    let mut asm = CodeAsm::new(8, 0, 7);

    asm.emit(Insn::InvokeStatic {
        class_desc: BRIDGE_DESC.to_string(),
        name: "unsealHiddenApi".to_string(),
        return_type: "Z".to_string(),
        params: vec![],
        args: vec![],
    });

    let mut direct_idx: i32 = 0;
    for (idx, (host_class_desc, hook)) in hooks.iter().enumerate() {
        let host_java_name = dex_desc_to_java_name(host_class_desc);
        let lbl_log_catch = asm.new_label();
        let lbl_after_log = asm.new_label();
        let t_log_start = asm.pc();
        asm.emit(Insn::ConstString {
            reg: 0,
            string: "SynvraHook".to_string(),
        });
        asm.emit(Insn::ConstString {
            reg: 1,
            string: format!(
                "Installing hook: {}->{} => {}->{}",
                hook.target_class, hook.target_method, host_class_desc, hook.function.name
            ),
        });
        asm.emit(Insn::InvokeStatic {
            class_desc: "Landroid/util/Log;".to_string(),
            name: "i".to_string(),
            return_type: "I".to_string(),
            params: vec!["Ljava/lang/String;".to_string(), "Ljava/lang/String;".to_string()],
            args: vec![0, 1],
        });
        let t_log_end = asm.pc();
        asm.jump(lbl_after_log);
        asm.bind_label(lbl_log_catch);
        asm.emit(Insn::MoveException { dst: 0 });
        asm.bind_label(lbl_after_log);
        asm.add_try(t_log_start, t_log_end, vec![], Some(lbl_log_catch));

        asm.emit(Insn::ConstString {
            reg: 0,
            string: hook.target_class.clone(),
        });
        asm.emit(Insn::ConstString {
            reg: 1,
            string: hook.target_method.clone(),
        });
        asm.emit(Insn::ConstString {
            reg: 2,
            string: hook.target_signature.clone().unwrap_or_else(|| "*".to_string()),
        });
        asm.emit(Insn::ConstString {
            reg: 3,
            string: host_java_name,
        });
        asm.emit(Insn::ConstString {
            reg: 4,
            string: hook.function.name.clone(),
        });
        asm.emit(Insn::Const {
            reg: 5,
            val: hook.priority,
        });
        let phase_val = match hook.phase {
            HookPhase::Chain => 0,
            HookPhase::Before => 1,
            HookPhase::After => 2,
        };
        asm.emit(Insn::Const4 {
            reg: 6,
            val: phase_val,
        });
        asm.emit(Insn::InvokeStaticRange {
            class_desc: BRIDGE_DESC.to_string(),
            name: "registerVectorHookPhase".to_string(),
            return_type: ENTRY_DESC.to_string(),
            params: vec![
                "Ljava/lang/String;".to_string(),
                "Ljava/lang/String;".to_string(),
                "Ljava/lang/String;".to_string(),
                "Ljava/lang/String;".to_string(),
                "Ljava/lang/String;".to_string(),
                "I".to_string(),
                "I".to_string(),
            ],
            first_reg: 0,
            count: 7,
        });

        if direct_flags.get(idx).copied().unwrap_or(false) {
            direct_idx += 1;
            let lbl_skip_direct = asm.new_label();
            asm.emit(Insn::MoveResultObject { dst: 0 });
            asm.branch_if_eqz(0, lbl_skip_direct);
            if direct_idx <= 7 {
                asm.emit(Insn::Const4 {
                    reg: 1,
                    val: direct_idx as i8,
                });
            } else {
                asm.emit(Insn::Const {
                    reg: 1,
                    val: direct_idx,
                });
            }
            asm.emit(Insn::Iput {
                src: 1,
                obj: 0,
                class_desc: ENTRY_DESC.to_string(),
                name: "directIndex".to_string(),
                type_desc: "I".to_string(),
            });
            asm.bind_label(lbl_skip_direct);
        }
    }

    asm.emit(Insn::ReturnVoid);
    asm.finish()
}

fn strip_array_prefix(desc: &str) -> &str {
    desc.trim_start_matches('[')
}

fn is_runtime_class(desc: &str) -> bool {
    matches!(
        desc,
        PARAM_DESC | ENTRY_DESC | PROXY_DESC | XPOSED_HOOK_DESC | BRIDGE_DESC
    )
}

fn method_sig_id(cls: &str, name: &str, params: &[String], ret: &str) -> String {
    format!("{}->{}({}){}", cls, name, params.concat(), ret)
}

/// Injects reachability-pruned Synvra Vector/Xposed hook runtime classes into the `DexBuilder`.
pub fn inject_hook_runtime(builder: &mut DexBuilder, hooks: &[(String, HookDef)]) {
    let direct_flags = compute_direct_flags(&builder.classes, hooks);
    let mut runtime_classes = vec![
        build_hook_param_class(),
        build_hook_entry_class(),
        build_hook_invocation_handler_class(),
        build_xposed_hook_class(),
        build_bridge_class_with_flags(hooks, &direct_flags, false),
    ];

    let mut method_index: HashMap<String, (usize, bool, usize)> = HashMap::new();
    for (ci, cls) in runtime_classes.iter().enumerate() {
        for (mi, m) in cls.direct_methods.iter().enumerate() {
            let key = method_sig_id(&cls.class_desc, &m.name, &m.params, &m.return_type);
            method_index.insert(key, (ci, true, mi));
        }
        for (mi, m) in cls.virtual_methods.iter().enumerate() {
            let key = method_sig_id(&cls.class_desc, &m.name, &m.params, &m.return_type);
            method_index.insert(key, (ci, false, mi));
        }
    }

    let mut used_classes: HashSet<String> = HashSet::new();
    let mut used_methods: HashSet<String> = HashSet::new();
    let mut used_fields: HashSet<(String, String)> = HashSet::new();
    let mut worklist: Vec<String> = Vec::new();

    let mark_type = |raw: &str, used_classes: &mut HashSet<String>| {
        let base = strip_array_prefix(raw);
        if is_runtime_class(base) {
            used_classes.insert(base.to_string());
        }
    };

    let enqueue_method = |sig: String,
                          used_methods: &mut HashSet<String>,
                          worklist: &mut Vec<String>,
                          method_index: &HashMap<String, (usize, bool, usize)>| {
        if method_index.contains_key(&sig) && used_methods.insert(sig.clone()) {
            worklist.push(sig);
        }
    };

    let scan_insns = |code: &crate::dex::code_item::CodeItem,
                      used_classes: &mut HashSet<String>,
                      used_methods: &mut HashSet<String>,
                      used_fields: &mut HashSet<(String, String)>,
                      worklist: &mut Vec<String>,
                      runtime_classes: &[ClassDef],
                      method_index: &HashMap<String, (usize, bool, usize)>| {
        for tc in &code.tries {
            for c in &tc.catches {
                mark_type(&c.type_desc, used_classes);
            }
        }
        for insn in &code.instructions {
            match insn {
                Insn::ConstClass { type_desc, .. }
                | Insn::CheckCast { type_desc, .. }
                | Insn::InstanceOf { type_desc, .. }
                | Insn::NewArray { type_desc, .. } => {
                    mark_type(type_desc, used_classes);
                }
                Insn::NewInstance { type_desc, .. } => {
                    mark_type(type_desc, used_classes);
                    if type_desc == XPOSED_HOOK_DESC || type_desc == PROXY_DESC {
                        if let Some(rc) = runtime_classes.iter().find(|c| c.class_desc == *type_desc) {
                            for vm in &rc.virtual_methods {
                                let key = method_sig_id(
                                    &rc.class_desc,
                                    &vm.name,
                                    &vm.params,
                                    &vm.return_type,
                                );
                                enqueue_method(key, used_methods, worklist, method_index);
                            }
                        }
                    }
                }
                Insn::Sget { class_desc, name, type_desc, .. }
                | Insn::SgetBoolean { class_desc, name, type_desc, .. }
                | Insn::SgetObject { class_desc, name, type_desc, .. }
                | Insn::Sput { class_desc, name, type_desc, .. }
                | Insn::SputBoolean { class_desc, name, type_desc, .. }
                | Insn::SputObject { class_desc, name, type_desc, .. }
                | Insn::Iget { class_desc, name, type_desc, .. }
                | Insn::IgetBoolean { class_desc, name, type_desc, .. }
                | Insn::IgetObject { class_desc, name, type_desc, .. }
                | Insn::Iput { class_desc, name, type_desc, .. }
                | Insn::IputBoolean { class_desc, name, type_desc, .. }
                | Insn::IputObject { class_desc, name, type_desc, .. } => {
                    mark_type(class_desc, used_classes);
                    mark_type(type_desc, used_classes);
                    if is_runtime_class(class_desc) {
                        used_fields.insert((class_desc.clone(), name.clone()));
                    }
                }
                Insn::InvokeVirtual { class_desc, name, return_type, params, .. }
                | Insn::InvokeSuper { class_desc, name, return_type, params, .. }
                | Insn::InvokeDirect { class_desc, name, return_type, params, .. }
                | Insn::InvokeStatic { class_desc, name, return_type, params, .. }
                | Insn::InvokeInterface { class_desc, name, return_type, params, .. }
                | Insn::InvokeVirtualRange { class_desc, name, return_type, params, .. }
                | Insn::InvokeDirectRange { class_desc, name, return_type, params, .. }
                | Insn::InvokeStaticRange { class_desc, name, return_type, params, .. } => {
                    mark_type(class_desc, used_classes);
                    mark_type(return_type, used_classes);
                    for p in params {
                        mark_type(p, used_classes);
                    }
                    if is_runtime_class(class_desc) {
                        let key = method_sig_id(class_desc, name, params, return_type);
                        enqueue_method(key, used_methods, worklist, method_index);
                    }
                }
                _ => {}
            }
        }
    };

    // Seed roots from all user-compiled classes already added to `DexBuilder`.
    for cls in &builder.classes {
        if let Some(sup) = &cls.superclass_desc {
            mark_type(sup, &mut used_classes);
        }
        for iface in &cls.interfaces {
            mark_type(iface, &mut used_classes);
        }
        for f in cls.static_fields.iter().chain(cls.instance_fields.iter()) {
            mark_type(&f.field_type, &mut used_classes);
        }
        for m in cls.direct_methods.iter().chain(cls.virtual_methods.iter()) {
            mark_type(&m.return_type, &mut used_classes);
            for p in &m.params {
                mark_type(p, &mut used_classes);
            }
            if let Some(code) = &m.code {
                scan_insns(
                    code,
                    &mut used_classes,
                    &mut used_methods,
                    &mut used_fields,
                    &mut worklist,
                    &runtime_classes,
                    &method_index,
                );
            }
        }
    }

    // BFS across reachable runtime methods.
    while let Some(key) = worklist.pop() {
        let Some(&(ci, is_direct, mi)) = method_index.get(&key) else {
            continue;
        };
        let cls = &runtime_classes[ci];
        let m = if is_direct {
            &cls.direct_methods[mi]
        } else {
            &cls.virtual_methods[mi]
        };
        if let Some(sup) = &cls.superclass_desc {
            mark_type(sup, &mut used_classes);
        }
        mark_type(&m.return_type, &mut used_classes);
        for p in &m.params {
            mark_type(p, &mut used_classes);
        }
        if let Some(code) = &m.code {
            scan_insns(
                code,
                &mut used_classes,
                &mut used_methods,
                &mut used_fields,
                &mut worklist,
                &runtime_classes,
                &method_index,
            );
        }
    }

    // Emit only reachable runtime classes, methods, and static fields.
    for mut cls in runtime_classes.drain(..) {
        if !used_classes.contains(&cls.class_desc) {
            continue;
        }
        let cls_desc = cls.class_desc.clone();
        cls.direct_methods.retain(|m| {
            let key = method_sig_id(&cls_desc, &m.name, &m.params, &m.return_type);
            used_methods.contains(&key)
        });
        cls.virtual_methods.retain(|m| {
            let key = method_sig_id(&cls_desc, &m.name, &m.params, &m.return_type);
            used_methods.contains(&key)
        });
        if cls_desc == BRIDGE_DESC {
            cls.static_fields
                .retain(|f| used_fields.contains(&(BRIDGE_DESC.to_string(), f.name.clone())));
            let need_fc = used_fields.contains(&(BRIDGE_DESC.to_string(), "fieldCache".to_string()));
            let need_mc = used_fields.contains(&(BRIDGE_DESC.to_string(), "methodCache".to_string()));
            let need_ea = used_fields.contains(&(BRIDGE_DESC.to_string(), "emptyObjArgs".to_string()));
            if need_fc || need_mc || need_ea {
                cls.add_direct_method(
                    "<clinit>",
                    "V",
                    &[],
                    ACC_PRIVATE | ACC_STATIC | ACC_CONSTRUCTOR,
                    emit_bridge_clinit(need_fc, need_mc, need_ea),
                );
            }
        }
        builder.add_class(cls);
    }
}
