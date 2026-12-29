//! DEX Code Item representation and byte emission.

use std::collections::HashMap;

use super::field_pool::FieldPool;
use super::leb128::{write_sleb128, write_uleb128};
use super::method_pool::MethodPool;
use super::opcodes::Insn;
use super::proto_pool::ProtoPool;
use super::string_pool::StringPool;
use super::type_pool::TypePool;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CatchPair {
    pub type_desc: String,
    pub handler_addr: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TryCatch {
    pub start_addr: u32,
    pub insn_count: u16,
    pub catches: Vec<CatchPair>,
    pub catch_all_addr: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub instructions: Vec<Insn>,
    pub tries: Vec<TryCatch>,
}

impl CodeItem {
    pub fn new(registers_size: u16, ins_size: u16, outs_size: u16) -> Self {
        Self {
            registers_size,
            ins_size,
            outs_size,
            instructions: Vec::new(),
            tries: Vec::new(),
        }
    }

    pub fn emit(&mut self, insn: Insn) {
        self.instructions.push(insn);
    }

    #[allow(dead_code)]
    pub fn add_try_catch_all(&mut self, start_addr: u32, insn_count: u16, catch_all_addr: u32) {
        self.tries.push(TryCatch {
            start_addr,
            insn_count,
            catches: Vec::new(),
            catch_all_addr: Some(catch_all_addr),
        });
    }

    #[allow(dead_code)]
    pub fn add_try_catch(&mut self, try_catch: TryCatch) {
        self.tries.push(try_catch);
    }

    pub fn register_symbols(
        &self,
        string_pool: &mut StringPool,
        type_pool: &mut TypePool,
        method_pool: &mut MethodPool,
        field_pool: &mut FieldPool,
        proto_pool: &mut ProtoPool,
    ) {
        for insn in &self.instructions {
            insn.register_symbols(string_pool, type_pool, method_pool, field_pool, proto_pool);
        }
        for t in &self.tries {
            for c in &t.catches {
                type_pool.get_or_insert(&c.type_desc, string_pool);
            }
        }
    }

    /// Assembles instructions into 16-bit units using sorted pools.
    pub fn assemble_insns(
        &self,
        string_pool: &StringPool,
        type_pool: &TypePool,
        method_pool: &MethodPool,
        field_pool: &FieldPool,
    ) -> Vec<u16> {
        let mut units = Vec::new();
        for insn in &self.instructions {
            units.extend(insn.encode(string_pool, type_pool, method_pool, field_pool));
        }
        units
    }

    /// Serializes code_item into the data section and returns the byte offset.
    /// Code items MUST be 4-byte aligned!
    pub fn write_to_data(
        &self,
        data_section: &mut Vec<u8>,
        string_pool: &StringPool,
        type_pool: &TypePool,
        method_pool: &MethodPool,
        field_pool: &FieldPool,
    ) -> u32 {
        while data_section.len() % 4 != 0 {
            data_section.push(0x00);
        }

        let offset = data_section.len() as u32;
        let insn_units = self.assemble_insns(string_pool, type_pool, method_pool, field_pool);

        // registers_size (u16)
        data_section.extend_from_slice(&self.registers_size.to_le_bytes());
        // ins_size (u16)
        data_section.extend_from_slice(&self.ins_size.to_le_bytes());
        // outs_size (u16)
        data_section.extend_from_slice(&self.outs_size.to_le_bytes());
        // tries_size (u16)
        let tries_size = self.tries.len() as u16;
        data_section.extend_from_slice(&tries_size.to_le_bytes());
        // debug_info_off (u32) = 0
        data_section.extend_from_slice(&0u32.to_le_bytes());
        // insns_size (u32)
        data_section.extend_from_slice(&(insn_units.len() as u32).to_le_bytes());

        // insns
        for &unit in &insn_units {
            data_section.extend_from_slice(&unit.to_le_bytes());
        }

        if !self.tries.is_empty() {
            // Optional 2-byte padding before try_item array if insns_size is odd
            if insn_units.len() % 2 != 0 {
                data_section.extend_from_slice(&0u16.to_le_bytes());
            }

            let mut sorted_tries = self.tries.clone();
            sorted_tries.sort_by_key(|t| t.start_addr);

            // Deduplicate encoded_catch_handler entries
            type HandlerKey = (Vec<CatchPair>, Option<u32>);
            let mut unique_handlers: Vec<HandlerKey> = Vec::new();
            let mut try_handler_indices = Vec::with_capacity(sorted_tries.len());

            for t in &sorted_tries {
                let key = (t.catches.clone(), t.catch_all_addr);
                if let Some(pos) = unique_handlers.iter().position(|h| h == &key) {
                    try_handler_indices.push(pos);
                } else {
                    try_handler_indices.push(unique_handlers.len());
                    unique_handlers.push(key);
                }
            }

            // Serialize encoded_catch_handler_list
            let mut handlers_buf = Vec::new();
            write_uleb128(&mut handlers_buf, unique_handlers.len() as u32);
            let mut handler_offsets = Vec::with_capacity(unique_handlers.len());

            for (catches, catch_all) in &unique_handlers {
                handler_offsets.push(handlers_buf.len() as u16);
                let count = catches.len() as i32;
                let encoded_size = if catch_all.is_some() { -count } else { count };
                write_sleb128(&mut handlers_buf, encoded_size);

                for c in catches {
                    let type_idx = type_pool
                        .index_of(&c.type_desc)
                        .expect("Exception type not in pool") as u32;
                    write_uleb128(&mut handlers_buf, type_idx);
                    write_uleb128(&mut handlers_buf, c.handler_addr);
                }

                if let Some(all_addr) = catch_all {
                    write_uleb128(&mut handlers_buf, *all_addr);
                }
            }

            // Emit try_item[tries_size]
            for (i, t) in sorted_tries.iter().enumerate() {
                let handler_off = handler_offsets[try_handler_indices[i]];
                data_section.extend_from_slice(&t.start_addr.to_le_bytes());
                data_section.extend_from_slice(&t.insn_count.to_le_bytes());
                data_section.extend_from_slice(&handler_off.to_le_bytes());
            }

            // Emit encoded_catch_handler_list
            data_section.extend_from_slice(&handlers_buf);
        }

        offset
    }
}

struct PendingSwitch {
    insn_idx: usize,
    first_key: i32,
    case_labels: Vec<usize>,
}

struct PendingTry {
    start_pc: u32,
    end_pc: u32,
    catches: Vec<(String, usize)>,
    catch_all_label: Option<usize>,
}

struct PendingTryInsn {
    start_insn: usize,
    end_insn: usize,
    catches: Vec<(String, usize)>,
    catch_all_label: Option<usize>,
}

/// Label-aware Dalvik assembler that computes branch offsets, aligns
/// `packed-switch-payload` tables, legalizes high (`>= 16`) registers,
/// and emits disjoint, sorted `try/catch` ranges.
pub struct CodeAsm {
    registers_size: u16,
    ins_size: u16,
    outs_size: u16,
    optimize_registers: bool,
    insns: Vec<Insn>,
    insn_pcs: Vec<u32>,
    pc: u32,
    labels: Vec<Option<u32>>,
    label_insns: Vec<Option<usize>>,
    pending_branches: Vec<(usize, usize)>,
    ref_cmp_insns: Vec<bool>,
    pending_switches: Vec<PendingSwitch>,
    pending_tries: Vec<PendingTry>,
}

impl CodeAsm {
    pub fn new(registers_size: u16, ins_size: u16, outs_size: u16) -> Self {
        Self {
            registers_size,
            ins_size,
            outs_size,
            optimize_registers: false,
            insns: Vec::new(),
            insn_pcs: Vec::new(),
            pc: 0,
            labels: Vec::new(),
            label_insns: Vec::new(),
            pending_branches: Vec::new(),
            ref_cmp_insns: Vec::new(),
            pending_switches: Vec::new(),
            pending_tries: Vec::new(),
        }
    }

    /// Enables CFG liveness-based local register compaction and move coalescing on `finish()`.
    pub fn enable_register_optimization(&mut self) {
        self.optimize_registers = true;
    }

    pub fn pc(&self) -> u32 {
        self.pc
    }

    pub fn set_counts(&mut self, registers_size: u16, ins_size: u16, outs_size: u16) {
        self.registers_size = registers_size;
        self.ins_size = ins_size;
        self.outs_size = outs_size;
    }

    pub fn remap_registers<F: Fn(u8) -> u8>(&mut self, f: F) {
        for insn in &mut self.insns {
            insn.remap_registers(&f);
        }
    }

    #[allow(dead_code)]
    pub fn last_insn(&self) -> Option<&Insn> {
        self.insns.last()
    }

    /// Returns `true` if any pending branch, switch, or catch handler targets the current end PC.
    pub fn is_end_targeted(&self) -> bool {
        let end_idx = self.insns.len();
        let end_pc = self.pc;
        self.pending_branches.iter().any(|(_, lbl)| {
            self.label_insns[*lbl] == Some(end_idx) || self.labels[*lbl] == Some(end_pc)
        }) || self.pending_switches.iter().any(|sw| {
            sw.case_labels.iter().any(|&lbl| {
                self.label_insns[lbl] == Some(end_idx) || self.labels[lbl] == Some(end_pc)
            })
        }) || self.pending_tries.iter().any(|t| {
            t.catch_all_label.map_or(false, |lbl| {
                self.label_insns[lbl] == Some(end_idx) || self.labels[lbl] == Some(end_pc)
            }) || t.catches.iter().any(|(_, lbl)| {
                self.label_insns[*lbl] == Some(end_idx) || self.labels[*lbl] == Some(end_pc)
            })
        })
    }

    /// Returns `true` if control cannot fall through past the current end of `insns`.
    pub fn ends_with_terminator(&self) -> bool {
        let is_term = matches!(
            self.insns.last(),
            Some(
                Insn::ReturnVoid
                    | Insn::Return { .. }
                    | Insn::ReturnWide { .. }
                    | Insn::ReturnObject { .. }
                    | Insn::Throw { .. }
                    | Insn::Goto { .. }
                    | Insn::Goto16 { .. }
                    | Insn::Goto32 { .. }
            )
        );
        is_term && !self.is_end_targeted()
    }

    pub fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        self.label_insns.push(None);
        id
    }

    pub fn bind_label(&mut self, label: usize) {
        assert!(self.labels[label].is_none(), "Label bound twice");
        self.labels[label] = Some(self.pc);
        self.label_insns[label] = Some(self.insns.len());
    }

    pub fn emit(&mut self, insn: Insn) -> usize {
        let idx = self.insns.len();
        self.insn_pcs.push(self.pc);
        self.pc += insn.code_units() as u32;
        self.insns.push(insn);
        self.ref_cmp_insns.push(false);
        idx
    }

    pub fn branch(&mut self, insn: Insn, label: usize) {
        let idx = self.emit(insn);
        self.pending_branches.push((idx, label));
    }

    pub fn branch_ref_cmp(&mut self, insn: Insn, label: usize, is_ref: bool) {
        let idx = self.emit(insn);
        self.ref_cmp_insns[idx] = is_ref;
        self.pending_branches.push((idx, label));
    }

    pub fn jump(&mut self, label: usize) {
        self.branch(Insn::Goto16 { offset: 0 }, label);
    }

    pub fn branch_if_eqz(&mut self, reg: u8, label: usize) {
        self.branch(Insn::IfEqz { reg, offset: 0 }, label);
    }

    pub fn branch_if_nez(&mut self, reg: u8, label: usize) {
        self.branch(Insn::IfNez { reg, offset: 0 }, label);
    }

    pub fn branch_if_ltz(&mut self, reg: u8, label: usize) {
        self.branch(Insn::IfLtz { reg, offset: 0 }, label);
    }

    pub fn branch_if_gez(&mut self, reg: u8, label: usize) {
        self.branch(Insn::IfGez { reg, offset: 0 }, label);
    }

    pub fn branch_if_gtz(&mut self, reg: u8, label: usize) {
        self.branch(Insn::IfGtz { reg, offset: 0 }, label);
    }

    pub fn branch_if_lez(&mut self, reg: u8, label: usize) {
        self.branch(Insn::IfLez { reg, offset: 0 }, label);
    }

    pub fn branch_if_eq(&mut self, reg_a: u8, reg_b: u8, label: usize) {
        self.branch(Insn::IfEq { reg_a, reg_b, offset: 0 }, label);
    }

    pub fn branch_if_ne(&mut self, reg_a: u8, reg_b: u8, label: usize) {
        self.branch(Insn::IfNe { reg_a, reg_b, offset: 0 }, label);
    }

    #[allow(dead_code)]
    pub fn branch_if_lt(&mut self, reg_a: u8, reg_b: u8, label: usize) {
        self.branch(Insn::IfLt { reg_a, reg_b, offset: 0 }, label);
    }

    pub fn branch_if_ge(&mut self, reg_a: u8, reg_b: u8, label: usize) {
        self.branch(Insn::IfGe { reg_a, reg_b, offset: 0 }, label);
    }

    #[allow(dead_code)]
    pub fn branch_if_gt(&mut self, reg_a: u8, reg_b: u8, label: usize) {
        self.branch(Insn::IfGt { reg_a, reg_b, offset: 0 }, label);
    }

    pub fn branch_if_le(&mut self, reg_a: u8, reg_b: u8, label: usize) {
        self.branch(Insn::IfLe { reg_a, reg_b, offset: 0 }, label);
    }

    pub fn packed_switch(&mut self, reg: u8, first_key: i32, case_labels: Vec<usize>) {
        let idx = self.emit(Insn::PackedSwitch { reg, target_offset: 0 });
        self.pending_switches.push(PendingSwitch {
            insn_idx: idx,
            first_key,
            case_labels,
        });
    }

    pub fn add_try(
        &mut self,
        start_pc: u32,
        end_pc: u32,
        catches: Vec<(String, usize)>,
        catch_all_label: Option<usize>,
    ) {
        if end_pc > start_pc {
            self.pending_tries.push(PendingTry {
                start_pc,
                end_pc,
                catches,
                catch_all_label,
            });
        }
    }

    pub fn finish(mut self) -> CodeItem {
        // Convert pending try PCs into instruction index spans so subsequent
        // register legalization and instruction sizing preserve exact boundaries.
        let mut try_insns: Vec<PendingTryInsn> = self
            .pending_tries
            .iter()
            .filter_map(|pt| {
                let s = self.pc_to_insn_idx(pt.start_pc);
                let e = self.pc_to_insn_idx(pt.end_pc);
                if e > s {
                    Some(PendingTryInsn {
                        start_insn: s,
                        end_insn: e,
                        catches: pt.catches.clone(),
                        catch_all_label: pt.catch_all_label,
                    })
                } else {
                    None
                }
            })
            .collect();

        // Remove redundant self-moves, fallthrough gotos, and unreachable dead tails.
        self.peephole_optimize(&mut try_insns);

        // Overlap identical instruction tails before register compaction.
        if self.merge_shared_tails(&try_insns) {
            self.peephole_optimize(&mut try_insns);
        }

        // Compact non-overlapping local registers & coalesce trivial moves when opted in.
        if self.optimize_registers && self.compact_registers(&try_insns) {
            self.peephole_optimize(&mut try_insns);
        }

        // Overlap any additional instruction tails that became identical after register compaction.
        if self.merge_shared_tails(&try_insns) {
            self.peephole_optimize(&mut try_insns);
        }

        // Legalize instructions when any operand uses a high register (>= 16)
        // in a 4-bit Dalvik encoding slot or >4-bit Move/Const4 slot.
        if self.needs_high_reg_lowering() {
            self.lower_high_registers(&mut try_insns);
        }

        // Recompute instruction PCs and label PCs after legalization.
        self.recompute_pcs();

        // Optimize `Goto16` -> `Goto` (1 unit) when target fits in `i8` (non-zero),
        // or widen to `Goto32` if target exceeds `i16`. Converges in <= 2 passes.
        for _ in 0..3 {
            let mut changed_size = false;
            for &(idx, label) in &self.pending_branches {
                let branch_pc = self.insn_pcs[idx] as i32;
                let target_pc = self.labels[label].expect("Unbound branch label") as i32;
                let rel = target_pc - branch_pc;
                match self.insns[idx] {
                    Insn::Goto16 { .. } if rel != 0 && (-128..=127).contains(&rel) => {
                        self.insns[idx] = Insn::Goto { offset: 0 };
                        changed_size = true;
                    }
                    Insn::Goto16 { .. } if !(-32768..=32767).contains(&rel) => {
                        self.insns[idx] = Insn::Goto32 { offset: 0 };
                        changed_size = true;
                    }
                    Insn::Goto { .. } if rel == 0 || !(-128..=127).contains(&rel) => {
                        self.insns[idx] = Insn::Goto16 { offset: 0 };
                        changed_size = true;
                    }
                    _ => {}
                }
            }
            if !changed_size {
                break;
            }
            self.recompute_pcs();
        }

        // Emit packed-switch payloads at the end (even code-unit aligned).
        let pending_switches = std::mem::take(&mut self.pending_switches);
        for sw in pending_switches {
            if self.pc % 2 != 0 {
                self.emit(Insn::Nop);
            }
            let payload_pc = self.pc as i32;
            let switch_pc = self.insn_pcs[sw.insn_idx] as i32;
            if let Insn::PackedSwitch { target_offset, .. } = &mut self.insns[sw.insn_idx] {
                *target_offset = payload_pc - switch_pc;
            }
            let targets: Vec<i32> = sw
                .case_labels
                .iter()
                .map(|&lbl| {
                    let target_pc = self.labels[lbl].expect("Unbound switch target label") as i32;
                    target_pc - switch_pc
                })
                .collect();
            self.emit(Insn::PackedSwitchPayload {
                first_key: sw.first_key,
                targets,
            });
        }

        // Resolve branch offsets.
        let pending_branches = std::mem::take(&mut self.pending_branches);
        for (idx, label) in pending_branches {
            let branch_pc = self.insn_pcs[idx] as i32;
            let target_pc = self.labels[label].expect("Unbound branch label") as i32;
            let rel32 = target_pc - branch_pc;
            match &mut self.insns[idx] {
                Insn::Goto { offset } => *offset = rel32 as i8,
                Insn::Goto32 { offset } => *offset = rel32,
                Insn::Goto16 { offset }
                | Insn::IfEqz { offset, .. }
                | Insn::IfNez { offset, .. }
                | Insn::IfLtz { offset, .. }
                | Insn::IfGez { offset, .. }
                | Insn::IfGtz { offset, .. }
                | Insn::IfLez { offset, .. }
                | Insn::IfEq { offset, .. }
                | Insn::IfNe { offset, .. }
                | Insn::IfLt { offset, .. }
                | Insn::IfGe { offset, .. }
                | Insn::IfGt { offset, .. }
                | Insn::IfLe { offset, .. } => *offset = rel32 as i16,
                other => panic!("Unsupported branch instruction in CodeAsm: {:?}", other),
            }
        }

        // Resolve try/catch spans into sorted, strictly non-overlapping intervals.
        let raw_tries: Vec<TryCatch> = try_insns
            .into_iter()
            .filter_map(|pt| {
                let start_addr = self.insn_idx_to_pc(pt.start_insn);
                let end_addr = self.insn_idx_to_pc(pt.end_insn);
                if end_addr <= start_addr {
                    return None;
                }
                Some(TryCatch {
                    start_addr,
                    insn_count: (end_addr - start_addr) as u16,
                    catches: pt
                        .catches
                        .into_iter()
                        .map(|(ty, lbl)| CatchPair {
                            type_desc: ty,
                            handler_addr: self.labels[lbl].expect("Unbound catch label"),
                        })
                        .collect(),
                    catch_all_addr: pt
                        .catch_all_label
                        .map(|lbl| self.labels[lbl].expect("Unbound catch-all label")),
                })
            })
            .collect();

        let tries = normalize_non_overlapping_tries(raw_tries);

        CodeItem {
            registers_size: self.registers_size,
            ins_size: self.ins_size,
            outs_size: self.outs_size,
            instructions: self.insns,
            tries,
        }
    }

    fn pc_to_insn_idx(&self, target_pc: u32) -> usize {
        if target_pc >= self.pc {
            return self.insns.len();
        }
        self.insn_pcs
            .iter()
            .position(|&p| p >= target_pc)
            .unwrap_or(self.insns.len())
    }

    fn insn_idx_to_pc(&self, idx: usize) -> u32 {
        if idx >= self.insns.len() {
            self.pc
        } else {
            self.insn_pcs[idx]
        }
    }

    fn recompute_pcs(&mut self) {
        self.insn_pcs.clear();
        let mut pc = 0u32;
        for insn in &self.insns {
            self.insn_pcs.push(pc);
            pc += insn.code_units() as u32;
        }
        self.pc = pc;
        for (lbl_idx, insn_opt) in self.label_insns.iter().enumerate() {
            if let Some(idx) = *insn_opt {
                let bound_pc = if idx >= self.insns.len() {
                    self.pc
                } else {
                    self.insn_pcs[idx]
                };
                self.labels[lbl_idx] = Some(bound_pc);
            }
        }
    }

    fn needs_high_reg_lowering(&self) -> bool {
        self.insns.iter().any(|insn| insn_uses_restricted_high_reg(insn))
    }

    /// Reserves 5 scratch registers (`v0..v4`) by shifting locals/ins by +5 when any
    /// 4-bit-encoded instruction operand exceeds `v15` (so `Invoke*`, `Iget*`, `Iput*`,
    /// `If*`, `Move*`, `Const4`, and unary `12x` ops remain 100% legal up to 250 regs).
    fn lower_high_registers(&mut self, try_insns: &mut [PendingTryInsn]) {
        let scratch_needed = self.insns.iter().any(insn_needs_scratch_spill);
        let shift: u8 = if scratch_needed { 5 } else { 0 };
        if shift > 0 {
            self.registers_size += shift as u16;
            for insn in &mut self.insns {
                insn.remap_registers(&|r| r + shift);
            }
        }

        let old_insns = std::mem::take(&mut self.insns);
        let old_ref_cmps = std::mem::take(&mut self.ref_cmp_insns);
        let old_branches = std::mem::take(&mut self.pending_branches);
        let old_switches = std::mem::take(&mut self.pending_switches);

        let mut branch_map: HashMap<usize, usize> = old_branches.into_iter().collect();
        let mut switch_map: HashMap<usize, usize> = old_switches
            .iter()
            .enumerate()
            .map(|(si, s)| (s.insn_idx, si))
            .collect();
        let mut updated_switches = old_switches;

        // Map old instruction index -> (first_new_idx, end_new_idx)
        let mut idx_map: Vec<(usize, usize)> = Vec::with_capacity(old_insns.len() + 1);

        for (old_i, insn) in old_insns.into_iter().enumerate() {
            let start_new = self.insns.len();
            let is_ref_cmp = old_ref_cmps.get(old_i).copied().unwrap_or(false);
            let branch_lbl = branch_map.remove(&old_i);
            let switch_idx = switch_map.remove(&old_i);

            let main_new_idx = emit_legalized_insn(&mut self.insns, insn, is_ref_cmp);
            while self.ref_cmp_insns.len() < self.insns.len() {
                self.ref_cmp_insns.push(false);
            }
            if let Some(lbl) = branch_lbl {
                self.pending_branches.push((main_new_idx, lbl));
            }
            if let Some(si) = switch_idx {
                updated_switches[si].insn_idx = main_new_idx;
            }
            idx_map.push((start_new, self.insns.len()));
        }
        idx_map.push((self.insns.len(), self.insns.len()));
        self.pending_switches = updated_switches;

        for li in &mut self.label_insns {
            if let Some(old_idx) = *li {
                *li = Some(idx_map.get(old_idx).map_or(self.insns.len(), |&(s, _)| s));
            }
        }
        for pt in try_insns.iter_mut() {
            pt.start_insn = idx_map.get(pt.start_insn).map_or(self.insns.len(), |&(s, _)| s);
            pt.end_insn = idx_map.get(pt.end_insn).map_or(self.insns.len(), |&(s, _)| s);
        }
    }
}

fn is_ref_descriptor(desc: &str) -> bool {
    desc.starts_with('L') || desc.starts_with('[')
}

fn invoke_arg_is_ref(has_receiver: bool, params: &[String]) -> Vec<bool> {
    let mut is_refs = Vec::new();
    if has_receiver {
        is_refs.push(true);
    }
    for p in params {
        if p == "J" || p == "D" {
            is_refs.push(false);
            is_refs.push(false);
        } else if is_ref_descriptor(p) {
            is_refs.push(true);
        } else {
            is_refs.push(false);
        }
    }
    is_refs
}

fn insn_uses_restricted_high_reg(insn: &Insn) -> bool {
    match insn {
        Insn::Move { dst, src }
        | Insn::MoveWide { dst, src }
        | Insn::MoveObject { dst, src } => *dst >= 16 || *src >= 16,
        Insn::Const4 { reg, .. } => *reg >= 16,
        _ => insn_needs_scratch_spill(insn),
    }
}

fn insn_needs_scratch_spill(insn: &Insn) -> bool {
    match insn {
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
        | Insn::DoubleToFloat { dst, src: size_reg } => *dst >= 16 || *size_reg >= 16,
        Insn::IfEq { reg_a, reg_b, .. }
        | Insn::IfNe { reg_a, reg_b, .. }
        | Insn::IfLt { reg_a, reg_b, .. }
        | Insn::IfGe { reg_a, reg_b, .. }
        | Insn::IfGt { reg_a, reg_b, .. }
        | Insn::IfLe { reg_a, reg_b, .. } => *reg_a >= 16 || *reg_b >= 16,
        Insn::Iget { dst, obj, .. }
        | Insn::IgetWide { dst, obj, .. }
        | Insn::IgetBoolean { dst, obj, .. }
        | Insn::IgetByte { dst, obj, .. }
        | Insn::IgetChar { dst, obj, .. }
        | Insn::IgetShort { dst, obj, .. }
        | Insn::IgetObject { dst, obj, .. }
        | Insn::Iput { src: dst, obj, .. }
        | Insn::IputWide { src: dst, obj, .. }
        | Insn::IputBoolean { src: dst, obj, .. }
        | Insn::IputByte { src: dst, obj, .. }
        | Insn::IputChar { src: dst, obj, .. }
        | Insn::IputShort { src: dst, obj, .. }
        | Insn::IputObject { src: dst, obj, .. } => *dst >= 16 || *obj >= 16,
        Insn::InvokeVirtual { args, .. }
        | Insn::InvokeSuper { args, .. }
        | Insn::InvokeDirect { args, .. }
        | Insn::InvokeStatic { args, .. }
        | Insn::InvokeInterface { args, .. } => args.iter().any(|&r| r >= 16),
        _ => false,
    }
}

fn emit_move_any(out: &mut Vec<Insn>, dst: u8, src: u8, is_ref: bool) {
    if dst == src {
        return;
    }
    if is_ref {
        if dst < 16 && src < 16 {
            out.push(Insn::MoveObject { dst, src });
        } else {
            out.push(Insn::MoveObjectFrom16 { dst, src: src as u16 });
        }
    } else if dst < 16 && src < 16 {
        out.push(Insn::Move { dst, src });
    } else {
        out.push(Insn::MoveFrom16 { dst, src: src as u16 });
    }
}

fn emit_move_wide_any(out: &mut Vec<Insn>, dst: u8, src: u8) {
    if dst == src {
        return;
    }
    if dst < 16 && src < 16 {
        out.push(Insn::MoveWide { dst, src });
    } else {
        out.push(Insn::MoveWideFrom16 { dst, src: src as u16 });
    }
}

fn spill_invoke_args(
    out: &mut Vec<Insn>,
    has_receiver: bool,
    params: &[String],
    args: &[u8],
) -> Vec<u8> {
    let mut new_args = Vec::with_capacity(args.len());
    let mut slot = 0usize;
    let mut p_idx = 0usize;
    if has_receiver && slot < args.len() {
        emit_move_any(out, 0, args[0], true);
        new_args.push(0);
        slot = 1;
    }
    while slot < args.len() {
        let p = params.get(p_idx).map(String::as_str).unwrap_or("Ljava/lang/Object;");
        p_idx += 1;
        if (p == "J" || p == "D") && slot + 1 < args.len() {
            let dst = slot as u8;
            emit_move_wide_any(out, dst, args[slot]);
            new_args.push(dst);
            new_args.push(dst + 1);
            slot += 2;
        } else {
            let dst = slot as u8;
            emit_move_any(out, dst, args[slot], is_ref_descriptor(p));
            new_args.push(dst);
            slot += 1;
        }
    }
    new_args
}

fn legalize_12x_op(
    out: &mut Vec<Insn>,
    dst: u8,
    src: u8,
    dst_wide: bool,
    src_wide: bool,
    build: impl FnOnce(u8, u8) -> Insn,
) -> usize {
    let s = if src >= 16 {
        if src_wide {
            emit_move_wide_any(out, 0, src);
        } else {
            emit_move_any(out, 0, src, false);
        }
        0
    } else {
        src
    };
    let d = if dst >= 16 {
        if dst_wide { 2 } else { 0 }
    } else {
        dst
    };
    let op_idx = out.len();
    out.push(build(d, s));
    if dst >= 16 {
        if dst_wide {
            emit_move_wide_any(out, dst, d);
        } else {
            emit_move_any(out, dst, d, false);
        }
    }
    op_idx
}

fn emit_legalized_insn(out: &mut Vec<Insn>, insn: Insn, is_ref_cmp: bool) -> usize {
    match insn {
        Insn::Move { dst, src } if dst >= 16 || src >= 16 => {
            let idx = out.len();
            out.push(Insn::MoveFrom16 { dst, src: src as u16 });
            idx
        }
        Insn::MoveWide { dst, src } if dst >= 16 || src >= 16 => {
            let idx = out.len();
            out.push(Insn::MoveWideFrom16 { dst, src: src as u16 });
            idx
        }
        Insn::MoveObject { dst, src } if dst >= 16 || src >= 16 => {
            let idx = out.len();
            out.push(Insn::MoveObjectFrom16 { dst, src: src as u16 });
            idx
        }
        Insn::Const4 { reg, val } if reg >= 16 => {
            let idx = out.len();
            out.push(Insn::Const16 { reg, val: val as i16 });
            idx
        }
        Insn::ArrayLength { dst, array } if dst >= 16 || array >= 16 => {
            let s = if array >= 16 { emit_move_any(out, 0, array, true); 0 } else { array };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::ArrayLength { dst: d, array: s });
            if dst >= 16 { emit_move_any(out, dst, d, false); }
            op_idx
        }
        Insn::InstanceOf { dst, obj, type_desc } if dst >= 16 || obj >= 16 => {
            let s = if obj >= 16 { emit_move_any(out, 0, obj, true); 0 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::InstanceOf { dst: d, obj: s, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, false); }
            op_idx
        }
        Insn::NewArray { dst, size_reg, type_desc } if dst >= 16 || size_reg >= 16 => {
            let s = if size_reg >= 16 { emit_move_any(out, 0, size_reg, false); 0 } else { size_reg };
            let d = if dst >= 16 { 1 } else { dst };
            let op_idx = out.len();
            out.push(Insn::NewArray { dst: d, size_reg: s, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, true); }
            op_idx
        }
        Insn::NegInt { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, false, |d, s| Insn::NegInt { dst: d, src: s })
        }
        Insn::NegLong { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, true, |d, s| Insn::NegLong { dst: d, src: s })
        }
        Insn::NegFloat { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, false, |d, s| Insn::NegFloat { dst: d, src: s })
        }
        Insn::NegDouble { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, true, |d, s| Insn::NegDouble { dst: d, src: s })
        }
        Insn::IntToLong { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, false, |d, s| Insn::IntToLong { dst: d, src: s })
        }
        Insn::IntToFloat { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, false, |d, s| Insn::IntToFloat { dst: d, src: s })
        }
        Insn::IntToDouble { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, false, |d, s| Insn::IntToDouble { dst: d, src: s })
        }
        Insn::LongToInt { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, true, |d, s| Insn::LongToInt { dst: d, src: s })
        }
        Insn::LongToFloat { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, true, |d, s| Insn::LongToFloat { dst: d, src: s })
        }
        Insn::LongToDouble { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, true, |d, s| Insn::LongToDouble { dst: d, src: s })
        }
        Insn::FloatToInt { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, false, |d, s| Insn::FloatToInt { dst: d, src: s })
        }
        Insn::FloatToLong { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, false, |d, s| Insn::FloatToLong { dst: d, src: s })
        }
        Insn::FloatToDouble { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, false, |d, s| Insn::FloatToDouble { dst: d, src: s })
        }
        Insn::DoubleToInt { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, true, |d, s| Insn::DoubleToInt { dst: d, src: s })
        }
        Insn::DoubleToLong { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, true, true, |d, s| Insn::DoubleToLong { dst: d, src: s })
        }
        Insn::DoubleToFloat { dst, src } if dst >= 16 || src >= 16 => {
            legalize_12x_op(out, dst, src, false, true, |d, s| Insn::DoubleToFloat { dst: d, src: s })
        }
        Insn::IfEq { reg_a, reg_b, offset } if reg_a >= 16 || reg_b >= 16 => {
            let a = if reg_a >= 16 { emit_move_any(out, 0, reg_a, is_ref_cmp); 0 } else { reg_a };
            let b = if reg_b >= 16 { emit_move_any(out, 1, reg_b, is_ref_cmp); 1 } else { reg_b };
            let op_idx = out.len();
            out.push(Insn::IfEq { reg_a: a, reg_b: b, offset });
            op_idx
        }
        Insn::IfNe { reg_a, reg_b, offset } if reg_a >= 16 || reg_b >= 16 => {
            let a = if reg_a >= 16 { emit_move_any(out, 0, reg_a, is_ref_cmp); 0 } else { reg_a };
            let b = if reg_b >= 16 { emit_move_any(out, 1, reg_b, is_ref_cmp); 1 } else { reg_b };
            let op_idx = out.len();
            out.push(Insn::IfNe { reg_a: a, reg_b: b, offset });
            op_idx
        }
        Insn::IfLt { reg_a, reg_b, offset } if reg_a >= 16 || reg_b >= 16 => {
            let a = if reg_a >= 16 { emit_move_any(out, 0, reg_a, false); 0 } else { reg_a };
            let b = if reg_b >= 16 { emit_move_any(out, 1, reg_b, false); 1 } else { reg_b };
            let op_idx = out.len();
            out.push(Insn::IfLt { reg_a: a, reg_b: b, offset });
            op_idx
        }
        Insn::IfGe { reg_a, reg_b, offset } if reg_a >= 16 || reg_b >= 16 => {
            let a = if reg_a >= 16 { emit_move_any(out, 0, reg_a, false); 0 } else { reg_a };
            let b = if reg_b >= 16 { emit_move_any(out, 1, reg_b, false); 1 } else { reg_b };
            let op_idx = out.len();
            out.push(Insn::IfGe { reg_a: a, reg_b: b, offset });
            op_idx
        }
        Insn::IfGt { reg_a, reg_b, offset } if reg_a >= 16 || reg_b >= 16 => {
            let a = if reg_a >= 16 { emit_move_any(out, 0, reg_a, false); 0 } else { reg_a };
            let b = if reg_b >= 16 { emit_move_any(out, 1, reg_b, false); 1 } else { reg_b };
            let op_idx = out.len();
            out.push(Insn::IfGt { reg_a: a, reg_b: b, offset });
            op_idx
        }
        Insn::IfLe { reg_a, reg_b, offset } if reg_a >= 16 || reg_b >= 16 => {
            let a = if reg_a >= 16 { emit_move_any(out, 0, reg_a, false); 0 } else { reg_a };
            let b = if reg_b >= 16 { emit_move_any(out, 1, reg_b, false); 1 } else { reg_b };
            let op_idx = out.len();
            out.push(Insn::IfLe { reg_a: a, reg_b: b, offset });
            op_idx
        }
        Insn::Iget { dst, obj, class_desc, name, type_desc } if dst >= 16 || obj >= 16 => {
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::Iget { dst: d, obj: o, class_desc, name, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, false); }
            op_idx
        }
        Insn::IgetWide { dst, obj, class_desc, name, type_desc } if dst >= 16 || obj >= 16 => {
            let o = if obj >= 16 { emit_move_any(out, 2, obj, true); 2 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::IgetWide { dst: d, obj: o, class_desc, name, type_desc });
            if dst >= 16 { emit_move_wide_any(out, dst, d); }
            op_idx
        }
        Insn::IgetBoolean { dst, obj, class_desc, name, type_desc } if dst >= 16 || obj >= 16 => {
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::IgetBoolean { dst: d, obj: o, class_desc, name, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, false); }
            op_idx
        }
        Insn::IgetByte { dst, obj, class_desc, name, type_desc } if dst >= 16 || obj >= 16 => {
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::IgetByte { dst: d, obj: o, class_desc, name, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, false); }
            op_idx
        }
        Insn::IgetChar { dst, obj, class_desc, name, type_desc } if dst >= 16 || obj >= 16 => {
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::IgetChar { dst: d, obj: o, class_desc, name, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, false); }
            op_idx
        }
        Insn::IgetShort { dst, obj, class_desc, name, type_desc } if dst >= 16 || obj >= 16 => {
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::IgetShort { dst: d, obj: o, class_desc, name, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, false); }
            op_idx
        }
        Insn::IgetObject { dst, obj, class_desc, name, type_desc } if dst >= 16 || obj >= 16 => {
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let d = if dst >= 16 { 0 } else { dst };
            let op_idx = out.len();
            out.push(Insn::IgetObject { dst: d, obj: o, class_desc, name, type_desc });
            if dst >= 16 { emit_move_any(out, dst, d, true); }
            op_idx
        }
        Insn::Iput { src, obj, class_desc, name, type_desc } if src >= 16 || obj >= 16 => {
            let s = if src >= 16 { emit_move_any(out, 0, src, false); 0 } else { src };
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let op_idx = out.len();
            out.push(Insn::Iput { src: s, obj: o, class_desc, name, type_desc });
            op_idx
        }
        Insn::IputWide { src, obj, class_desc, name, type_desc } if src >= 16 || obj >= 16 => {
            let s = if src >= 16 { emit_move_wide_any(out, 0, src); 0 } else { src };
            let o = if obj >= 16 { emit_move_any(out, 2, obj, true); 2 } else { obj };
            let op_idx = out.len();
            out.push(Insn::IputWide { src: s, obj: o, class_desc, name, type_desc });
            op_idx
        }
        Insn::IputBoolean { src, obj, class_desc, name, type_desc } if src >= 16 || obj >= 16 => {
            let s = if src >= 16 { emit_move_any(out, 0, src, false); 0 } else { src };
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let op_idx = out.len();
            out.push(Insn::IputBoolean { src: s, obj: o, class_desc, name, type_desc });
            op_idx
        }
        Insn::IputByte { src, obj, class_desc, name, type_desc } if src >= 16 || obj >= 16 => {
            let s = if src >= 16 { emit_move_any(out, 0, src, false); 0 } else { src };
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let op_idx = out.len();
            out.push(Insn::IputByte { src: s, obj: o, class_desc, name, type_desc });
            op_idx
        }
        Insn::IputChar { src, obj, class_desc, name, type_desc } if src >= 16 || obj >= 16 => {
            let s = if src >= 16 { emit_move_any(out, 0, src, false); 0 } else { src };
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let op_idx = out.len();
            out.push(Insn::IputChar { src: s, obj: o, class_desc, name, type_desc });
            op_idx
        }
        Insn::IputShort { src, obj, class_desc, name, type_desc } if src >= 16 || obj >= 16 => {
            let s = if src >= 16 { emit_move_any(out, 0, src, false); 0 } else { src };
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let op_idx = out.len();
            out.push(Insn::IputShort { src: s, obj: o, class_desc, name, type_desc });
            op_idx
        }
        Insn::IputObject { src, obj, class_desc, name, type_desc } if src >= 16 || obj >= 16 => {
            let s = if src >= 16 { emit_move_any(out, 0, src, true); 0 } else { src };
            let o = if obj >= 16 { emit_move_any(out, 1, obj, true); 1 } else { obj };
            let op_idx = out.len();
            out.push(Insn::IputObject { src: s, obj: o, class_desc, name, type_desc });
            op_idx
        }
        Insn::InvokeVirtual { class_desc, name, return_type, params, args } if args.iter().any(|&r| r >= 16) => {
            let new_args = spill_invoke_args(out, true, &params, &args);
            let op_idx = out.len();
            out.push(Insn::InvokeVirtual { class_desc, name, return_type, params, args: new_args });
            op_idx
        }
        Insn::InvokeSuper { class_desc, name, return_type, params, args } if args.iter().any(|&r| r >= 16) => {
            let new_args = spill_invoke_args(out, true, &params, &args);
            let op_idx = out.len();
            out.push(Insn::InvokeSuper { class_desc, name, return_type, params, args: new_args });
            op_idx
        }
        Insn::InvokeDirect { class_desc, name, return_type, params, args } if args.iter().any(|&r| r >= 16) => {
            let new_args = spill_invoke_args(out, true, &params, &args);
            let op_idx = out.len();
            out.push(Insn::InvokeDirect { class_desc, name, return_type, params, args: new_args });
            op_idx
        }
        Insn::InvokeInterface { class_desc, name, return_type, params, args } if args.iter().any(|&r| r >= 16) => {
            let new_args = spill_invoke_args(out, true, &params, &args);
            let op_idx = out.len();
            out.push(Insn::InvokeInterface { class_desc, name, return_type, params, args: new_args });
            op_idx
        }
        Insn::InvokeStatic { class_desc, name, return_type, params, args } if args.iter().any(|&r| r >= 16) => {
            let new_args = spill_invoke_args(out, false, &params, &args);
            let op_idx = out.len();
            out.push(Insn::InvokeStatic { class_desc, name, return_type, params, args: new_args });
            op_idx
        }
        other => {
            let idx = out.len();
            out.push(other);
            idx
        }
    }
}

impl CodeAsm {
    fn branch_map_to_insn_targets(&self) -> HashMap<usize, usize> {
        let mut map = HashMap::new();
        for &(insn_idx, lbl) in &self.pending_branches {
            if let Some(target_idx) = self.label_insns.get(lbl).copied().flatten() {
                map.insert(insn_idx, target_idx);
            }
        }
        map
    }

    /// Removes trivial self-moves, fallthrough gotos, and unreachable instructions right after
    /// unconditional terminators before label/switch/try PC resolution.
    fn peephole_optimize(&mut self, try_insns: &mut [PendingTryInsn]) {
        let n = self.insns.len();
        if n == 0 {
            return;
        }

        let mut target_indices = vec![false; n + 1];
        for &(_, lbl) in &self.pending_branches {
            if let Some(ti) = self.label_insns.get(lbl).copied().flatten() {
                target_indices[ti.min(n)] = true;
            }
        }
        for sw in &self.pending_switches {
            for &lbl in &sw.case_labels {
                if let Some(ti) = self.label_insns.get(lbl).copied().flatten() {
                    target_indices[ti.min(n)] = true;
                }
            }
        }
        for pt in try_insns.iter() {
            for &(_, lbl) in &pt.catches {
                if let Some(ti) = self.label_insns.get(lbl).copied().flatten() {
                    target_indices[ti.min(n)] = true;
                }
            }
            if let Some(lbl) = pt.catch_all_label {
                if let Some(ti) = self.label_insns.get(lbl).copied().flatten() {
                    target_indices[ti.min(n)] = true;
                }
            }
        }

        let branch_targets = self.branch_map_to_insn_targets();
        let mut keep = vec![true; n];
        let mut dead = false;
        for i in 0..n {
            if target_indices[i] {
                dead = false;
            }
            if dead {
                keep[i] = false;
                continue;
            }
            if is_trivial_self_move(&self.insns[i]) {
                keep[i] = false;
                continue;
            }
            if matches!(
                self.insns[i],
                Insn::ReturnVoid
                    | Insn::Return { .. }
                    | Insn::ReturnWide { .. }
                    | Insn::ReturnObject { .. }
                    | Insn::Throw { .. }
                    | Insn::Goto { .. }
                    | Insn::Goto16 { .. }
                    | Insn::Goto32 { .. }
            ) {
                dead = true;
            }
        }

        // Remove `Goto*` instructions whose target is the next live instruction in fallthrough order.
        let mut changed = true;
        while changed {
            changed = false;
            for i in 0..n {
                if !keep[i] {
                    continue;
                }
                if matches!(self.insns[i], Insn::Goto16 { .. } | Insn::Goto { .. } | Insn::Goto32 { .. }) {
                    if let Some(&tgt) = branch_targets.get(&i) {
                        if tgt > i && ((i + 1)..tgt).all(|k| !keep[k]) {
                            keep[i] = false;
                            changed = true;
                        }
                    }
                }
            }
        }

        if keep.iter().all(|&k| k) {
            return;
        }

        let mut idx_map = vec![0usize; n + 1];
        let old_insns = std::mem::take(&mut self.insns);
        let old_ref_cmps = std::mem::take(&mut self.ref_cmp_insns);
        let mut new_branches = Vec::with_capacity(self.pending_branches.len());
        let branch_lbl_map: HashMap<usize, usize> = self.pending_branches.iter().copied().collect();
        let mut switch_map: HashMap<usize, usize> = self
            .pending_switches
            .iter()
            .enumerate()
            .map(|(si, s)| (s.insn_idx, si))
            .collect();

        for (old_i, insn) in old_insns.into_iter().enumerate() {
            idx_map[old_i] = self.insns.len();
            if keep[old_i] {
                let new_idx = self.insns.len();
                self.insns.push(insn);
                self.ref_cmp_insns
                    .push(old_ref_cmps.get(old_i).copied().unwrap_or(false));
                if let Some(&lbl) = branch_lbl_map.get(&old_i) {
                    new_branches.push((new_idx, lbl));
                }
                if let Some(si) = switch_map.remove(&old_i) {
                    self.pending_switches[si].insn_idx = new_idx;
                }
            }
        }
        idx_map[n] = self.insns.len();
        self.pending_branches = new_branches;

        for li in &mut self.label_insns {
            if let Some(old_idx) = *li {
                *li = Some(idx_map[old_idx.min(n)]);
            }
        }
        for pt in try_insns.iter_mut() {
            pt.start_insn = idx_map[pt.start_insn.min(n)];
            pt.end_insn = idx_map[pt.end_insn.min(n)];
        }
    }

    fn tail_is_verifier_safe(&self, start: usize, end: usize, local_count: usize) -> bool {
        if start > end || end >= self.insns.len() {
            return false;
        }
        if matches!(
            self.insns[start],
            Insn::MoveResult { .. }
                | Insn::MoveResultWide { .. }
                | Insn::MoveResultObject { .. }
                | Insn::MoveException { .. }
        ) {
            return false;
        }
        let mut defined_in_tail = std::collections::BTreeSet::new();
        for idx in start..=end {
            let insn = &self.insns[idx];
            if insn_uses_wide_reg(insn) {
                return false;
            }
            if idx < end
                && matches!(
                    insn,
                    Insn::Goto { .. }
                        | Insn::Goto16 { .. }
                        | Insn::Goto32 { .. }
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
                        | Insn::PackedSwitch { .. }
                        | Insn::ReturnVoid
                        | Insn::Return { .. }
                        | Insn::ReturnWide { .. }
                        | Insn::ReturnObject { .. }
                        | Insn::Throw { .. }
                )
            {
                return false;
            }
            let is_ref_cmp = self.ref_cmp_insns.get(idx).copied().unwrap_or(false);
            let mut unsafe_use = false;
            let mut defs = Vec::new();
            visit_insn_regs(insn, is_ref_cmp, &mut |reg, is_use, is_def, _is_ref| {
                if is_use && !defined_in_tail.contains(&reg) && (reg as usize) < local_count {
                    unsafe_use = true;
                }
                if is_def {
                    defs.push(reg);
                }
            });
            if unsafe_use {
                return false;
            }
            for d in defs {
                defined_in_tail.insert(d);
            }
        }
        true
    }

    /// Overlaps identical instruction tails ending in `Return*` across basic blocks and switch cases,
    /// supporting offset entry points into longer canonical tails while preserving ART verifier safety.
    fn merge_shared_tails(&mut self, try_insns: &[PendingTryInsn]) -> bool {
        if !try_insns.is_empty() || self.insns.len() < 2 {
            return false;
        }
        let n = self.insns.len();
        let local_count = self.registers_size.saturating_sub(self.ins_size) as usize;
        let ret_sites: Vec<usize> = (0..n)
            .filter(|&i| {
                matches!(
                    self.insns[i],
                    Insn::ReturnVoid | Insn::Return { .. } | Insn::ReturnObject { .. }
                )
            })
            .collect();
        if ret_sites.len() < 2 {
            return false;
        }

        let mut modified = false;
        let mut redirected_site = vec![false; ret_sites.len()];

        for bi in 1..ret_sites.len() {
            if redirected_site[bi] {
                continue;
            }
            let end_b = ret_sites[bi];
            for ai in 0..bi {
                if redirected_site[ai] {
                    continue;
                }
                let end_a = ret_sites[ai];
                if self.insns[end_a] != self.insns[end_b] {
                    continue;
                }
                let max_possible = (end_a + 1).min(end_b - end_a);
                let mut best_len = 0usize;
                for len in 1..=max_possible {
                    let a_start = end_a + 1 - len;
                    let b_start = end_b + 1 - len;
                    if self.insns[a_start] != self.insns[b_start] {
                        break;
                    }
                    let internal_label_in_b = self
                        .label_insns
                        .iter()
                        .any(|&li| matches!(li, Some(idx) if idx > b_start && idx <= end_b));
                    if internal_label_in_b {
                        break;
                    }
                    if self.tail_is_verifier_safe(a_start, end_a, local_count) {
                        best_len = len;
                    }
                }
                if best_len == 0 {
                    continue;
                }
                let a_start = end_a + 1 - best_len;
                let b_start = end_b + 1 - best_len;
                let b_is_block_head = b_start == 0
                    || matches!(
                        self.insns[b_start - 1],
                        Insn::ReturnVoid
                            | Insn::Return { .. }
                            | Insn::ReturnObject { .. }
                            | Insn::Throw { .. }
                            | Insn::Goto { .. }
                            | Insn::Goto16 { .. }
                    );
                if b_is_block_head {
                    let mut rebound_any = false;
                    for li in &mut self.label_insns {
                        if *li == Some(b_start) {
                            *li = Some(a_start);
                            rebound_any = true;
                        }
                    }
                    if rebound_any {
                        redirected_site[bi] = true;
                        modified = true;
                        break;
                    }
                } else if best_len >= 2 {
                    let lbl_a = if let Some(existing) = self
                        .label_insns
                        .iter()
                        .position(|&li| li == Some(a_start))
                    {
                        existing
                    } else {
                        let id = self.labels.len();
                        self.labels.push(Some(0));
                        self.label_insns.push(Some(a_start));
                        id
                    };
                    for li in &mut self.label_insns {
                        if *li == Some(b_start) {
                            *li = Some(a_start);
                        }
                    }
                    self.insns[b_start] = Insn::Goto16 { offset: 0 };
                    self.ref_cmp_insns[b_start] = false;
                    self.pending_branches.push((b_start, lbl_a));
                    redirected_site[bi] = true;
                    modified = true;
                    break;
                }
            }
        }
        modified
    }

    /// Compacts non-interfering local virtual registers (`0..local_count`) via CFG liveness,
    /// def-use web splitting, and biased greedy graph coloring (preserving `Ref` vs `Prim`
    /// separation and leaving parameter slots `>= local_count` contiguous above locals).
    fn compact_registers(&mut self, try_insns: &[PendingTryInsn]) -> bool {
        let local_count = self.registers_size.saturating_sub(self.ins_size) as usize;
        let n = self.insns.len();
        if local_count <= 1 || n == 0 || local_count > 250 {
            return false;
        }
        let has_range_or_wide_src = self.insns.iter().any(|insn| {
            insn_uses_wide_reg(insn)
                || match insn {
                    Insn::InvokeVirtualRange { .. }
                    | Insn::InvokeDirectRange { .. }
                    | Insn::InvokeStaticRange { .. }
                    | Insn::InvokeInterfaceRange { .. } => true,
                    Insn::MoveFrom16 { src, .. }
                    | Insn::MoveWideFrom16 { src, .. }
                    | Insn::MoveObjectFrom16 { src, .. } => *src >= 256,
                    _ => false,
                }
        });
        if has_range_or_wide_src {
            return false;
        }

        // Build CFG normal successors/predecessors and try-catch exception edges.
        let branch_targets = self.branch_map_to_insn_targets();
        let mut switch_targets: HashMap<usize, Vec<usize>> = HashMap::new();
        for sw in &self.pending_switches {
            let mut ts = Vec::new();
            for &lbl in &sw.case_labels {
                if let Some(ti) = self.label_insns.get(lbl).copied().flatten() {
                    ts.push(ti);
                }
            }
            switch_targets.insert(sw.insn_idx, ts);
        }

        let mut succs = vec![Vec::<usize>::new(); n];
        let mut preds_normal = vec![Vec::<usize>::new(); n];
        for i in 0..n {
            match &self.insns[i] {
                Insn::Goto { .. } | Insn::Goto16 { .. } | Insn::Goto32 { .. } => {
                    if let Some(&t) = branch_targets.get(&i) {
                        if t < n {
                            succs[i].push(t);
                        }
                    }
                }
                Insn::ReturnVoid
                | Insn::Return { .. }
                | Insn::ReturnWide { .. }
                | Insn::ReturnObject { .. }
                | Insn::Throw { .. } => {}
                Insn::IfEq { .. }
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
                | Insn::IfLez { .. } => {
                    if i + 1 < n {
                        succs[i].push(i + 1);
                    }
                    if let Some(&t) = branch_targets.get(&i) {
                        if t < n && t != i + 1 {
                            succs[i].push(t);
                        }
                    }
                }
                Insn::PackedSwitch { .. } => {
                    if i + 1 < n {
                        succs[i].push(i + 1);
                    }
                    if let Some(ts) = switch_targets.get(&i) {
                        for &t in ts {
                            if t < n && !succs[i].contains(&t) {
                                succs[i].push(t);
                            }
                        }
                    }
                }
                _ => {
                    if i + 1 < n {
                        succs[i].push(i + 1);
                    }
                }
            }
            for &s in &succs[i] {
                preds_normal[s].push(i);
            }
        }

        let mut exc_handlers = vec![Vec::<usize>::new(); n];
        let mut preds_exc = vec![Vec::<usize>::new(); n];
        for pt in try_insns {
            let mut handlers = Vec::new();
            for &(_, lbl) in &pt.catches {
                if let Some(h) = self.label_insns.get(lbl).copied().flatten() {
                    if h < n && !handlers.contains(&h) {
                        handlers.push(h);
                    }
                }
            }
            if let Some(lbl) = pt.catch_all_label {
                if let Some(h) = self.label_insns.get(lbl).copied().flatten() {
                    if h < n && !handlers.contains(&h) {
                        handlers.push(h);
                    }
                }
            }
            if handlers.is_empty() {
                continue;
            }
            for i in pt.start_insn.min(n)..pt.end_insn.min(n) {
                for &h in &handlers {
                    if !exc_handlers[i].contains(&h) {
                        exc_handlers[i].push(h);
                        preds_exc[h].push(i);
                    }
                }
            }
        }

        // Collect per-instruction USE and DEF sets over local registers [0..local_count).
        let mut insn_uses_mask = vec![BitSet::new(local_count); n];
        let mut insn_defs_mask = vec![BitSet::new(local_count); n];
        // Occurrence records for DEF and USE sites over locals `< local_count`.
        #[derive(Clone, Copy)]
        struct DefSite {
            insn_idx: usize,
            orig_reg: u8,
            is_ref: bool,
        }
        #[derive(Clone, Copy)]
        struct UseSite {
            insn_idx: usize,
            op_ord: usize,
            orig_reg: u8,
            is_ref: bool,
            same_as_def: Option<usize>,
        }
        let mut def_sites: Vec<DefSite> = Vec::new();
        let mut use_sites: Vec<UseSite> = Vec::new();
        let mut def_at: Vec<Option<usize>> = vec![None; n];

        for i in 0..n {
            let is_ref_cmp = self.ref_cmp_insns.get(i).copied().unwrap_or(false);
            let mut ord = 0usize;
            visit_insn_regs(&self.insns[i], is_ref_cmp, &mut |reg, is_use, is_def, is_ref| {
                let cur_ord = ord;
                ord += 1;
                if (reg as usize) >= local_count {
                    return;
                }
                let mut cur_def_id = None;
                if is_def {
                    let did = def_sites.len();
                    def_sites.push(DefSite {
                        insn_idx: i,
                        orig_reg: reg,
                        is_ref,
                    });
                    def_at[i] = Some(did);
                    insn_defs_mask[i].set(reg as usize);
                    cur_def_id = Some(did);
                }
                if is_use {
                    insn_uses_mask[i].set(reg as usize);
                    use_sites.push(UseSite {
                        insn_idx: i,
                        op_ord: cur_ord,
                        orig_reg: reg,
                        is_ref,
                        same_as_def: cur_def_id,
                    });
                }
            });
        }

        if def_sites.is_empty() {
            return false;
        }

        // Backward liveness over original local registers to verify every local is initialized.
        let mut orig_live_in = vec![BitSet::new(local_count); n];
        let mut changed = true;
        while changed {
            changed = false;
            for i in (0..n).rev() {
                let mut exc_live = BitSet::new(local_count);
                for &h in &exc_handlers[i] {
                    exc_live.or_assign(&orig_live_in[h]);
                }
                let mut out = exc_live.clone();
                for &s in &succs[i] {
                    out.or_assign(&orig_live_in[s]);
                }
                let mut new_in = out;
                new_in.and_not_assign(&insn_defs_mask[i]);
                new_in.or_assign(&insn_uses_mask[i]);
                new_in.or_assign(&exc_live);
                if new_in != orig_live_in[i] {
                    orig_live_in[i] = new_in;
                    changed = true;
                }
            }
        }
        if !orig_live_in[0].is_empty() {
            return false;
        }

        let mut def_is_in_place = vec![false; def_sites.len()];
        for u in &use_sites {
            if let Some(d_id) = u.same_as_def {
                def_is_in_place[d_id] = true;
            }
        }

        // Link each USE of original register `r` to every DEF of `r` that reaches it -> def-use webs.
        let mut uf: Vec<usize> = (0..def_sites.len()).collect();
        let mut visited_norm = vec![0usize; n];
        let mut visited_exc = vec![0usize; n];
        let mut visit_stamp = 0usize;
        let mut stack: Vec<(usize, bool)> = Vec::new();
        let mut use_web_raw = vec![0usize; use_sites.len()];

        for (ui, u) in use_sites.iter().enumerate() {
            visit_stamp += 1;
            stack.clear();
            let mut first_def: Option<usize> = u.same_as_def.map(|d| uf_find(&mut uf, d));
            for &p in &preds_normal[u.insn_idx] {
                stack.push((p, false));
            }
            for &p in &preds_exc[u.insn_idx] {
                stack.push((p, true));
            }
            while let Some((cur, via_exc)) = stack.pop() {
                if !via_exc {
                    if visited_norm[cur] == visit_stamp {
                        continue;
                    }
                    visited_norm[cur] = visit_stamp;
                } else {
                    if visited_exc[cur] == visit_stamp {
                        continue;
                    }
                    visited_exc[cur] = visit_stamp;
                }
                if let Some(d_id) = def_at[cur] {
                    if def_sites[d_id].orig_reg == u.orig_reg {
                        let r_d = uf_find(&mut uf, d_id);
                        if let Some(prev) = first_def {
                            uf_union(&mut uf, prev, r_d);
                        } else {
                            first_def = Some(r_d);
                        }
                        if !via_exc && !def_is_in_place[d_id] {
                            continue;
                        }
                    }
                }
                for &p in &preds_normal[cur] {
                    stack.push((p, false));
                }
                for &p in &preds_exc[cur] {
                    stack.push((p, true));
                }
            }
            let Some(root) = first_def else {
                return false;
            };
            use_web_raw[ui] = uf_find(&mut uf, root);
        }

        // Renumber connected UF roots sequentially into dense web IDs `0..num_webs`.
        let mut root_to_web: HashMap<usize, usize> = HashMap::new();
        let mut web_is_ref: Vec<bool> = Vec::new();
        let mut def_to_web = vec![0usize; def_sites.len()];
        for (did, d) in def_sites.iter().enumerate() {
            let r = uf_find(&mut uf, did);
            let wid = *root_to_web.entry(r).or_insert_with(|| {
                let id = web_is_ref.len();
                web_is_ref.push(false);
                id
            });
            def_to_web[did] = wid;
            if d.is_ref {
                web_is_ref[wid] = true;
            }
        }
        let mut use_to_web = vec![0usize; use_sites.len()];
        for (ui, u) in use_sites.iter().enumerate() {
            let r = uf_find(&mut uf, use_web_raw[ui]);
            let wid = root_to_web[&r];
            use_to_web[ui] = wid;
            if u.is_ref {
                web_is_ref[wid] = true;
            }
        }

        let num_webs = web_is_ref.len();
        if num_webs == 0 {
            return false;
        }

        // Map `(insn_idx, op_ord) -> web_id` for fast operand lookup and rewrite.
        let mut op_web_map: HashMap<(usize, usize), usize> = HashMap::new();
        let mut use_by_insn: Vec<Vec<(usize, u8, usize)>> = vec![Vec::new(); n];
        let mut def_by_insn: Vec<Option<usize>> = vec![None; n];
        for (did, d) in def_sites.iter().enumerate() {
            def_by_insn[d.insn_idx] = Some(def_to_web[did]);
        }
        for (ui, u) in use_sites.iter().enumerate() {
            let wid = use_to_web[ui];
            op_web_map.insert((u.insn_idx, u.op_ord), wid);
            use_by_insn[u.insn_idx].push((wid, u.orig_reg, u.op_ord));
        }

        // Assign DEF operand ordinals in op_web_map by matching `visit_insn_regs` order.
        for i in 0..n {
            let is_ref_cmp = self.ref_cmp_insns.get(i).copied().unwrap_or(false);
            let mut ord = 0usize;
            visit_insn_regs(&self.insns[i], is_ref_cmp, &mut |reg, _is_use, is_def, _is_ref| {
                let cur_ord = ord;
                ord += 1;
                if is_def && (reg as usize) < local_count {
                    if let Some(wid) = def_by_insn[i] {
                        op_web_map.insert((i, cur_ord), wid);
                    }
                }
            });
        }

        // Compute backward liveness over webs.
        let mut web_uses = vec![BitSet::new(num_webs); n];
        let mut web_defs = vec![BitSet::new(num_webs); n];
        for i in 0..n {
            if let Some(w) = def_by_insn[i] {
                web_defs[i].set(w);
            }
            for &(w, _, _) in &use_by_insn[i] {
                web_uses[i].set(w);
            }
        }
        let mut web_live_in = vec![BitSet::new(num_webs); n];
        let mut web_live_out = vec![BitSet::new(num_webs); n];
        let mut web_exc_live = vec![BitSet::new(num_webs); n];
        changed = true;
        while changed {
            changed = false;
            for i in (0..n).rev() {
                let mut exc = BitSet::new(num_webs);
                for &h in &exc_handlers[i] {
                    exc.or_assign(&web_live_in[h]);
                }
                let mut out = exc.clone();
                for &s in &succs[i] {
                    out.or_assign(&web_live_in[s]);
                }
                let mut new_in = out.clone();
                new_in.and_not_assign(&web_defs[i]);
                new_in.or_assign(&web_uses[i]);
                new_in.or_assign(&exc);
                if new_in != web_live_in[i] || out != web_live_out[i] {
                    web_live_in[i] = new_in;
                    web_live_out[i] = out;
                    web_exc_live[i] = exc;
                    changed = true;
                }
            }
        }

        // Build interference graph and collect Move coalescing affinities.
        let mut adj = vec![BitSet::new(num_webs); num_webs];
        let mut affinities = vec![Vec::<usize>::new(); num_webs];
        let mut add_edge = |a: usize, b: usize| {
            if a != b {
                adj[a].set(b);
                adj[b].set(a);
            }
        };

        for i in 0..n {
            let move_pair = match &self.insns[i] {
                Insn::Move { .. }
                | Insn::MoveObject { .. }
                | Insn::MoveFrom16 { .. }
                | Insn::MoveObjectFrom16 { .. } => {
                    if let (Some(w_dst), Some(&(w_src, _, _))) = (def_by_insn[i], use_by_insn[i].first()) {
                        Some((w_dst, w_src))
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some(w_def) = def_by_insn[i] {
                let skip_src = move_pair.map(|(_, s)| s);
                for w in web_live_out[i].iter_ones() {
                    if Some(w) != skip_src || web_exc_live[i].contains(w) {
                        add_edge(w_def, w);
                    }
                }
                for w in web_exc_live[i].iter_ones() {
                    add_edge(w_def, w);
                }
            }

            if !exc_handlers[i].is_empty() && !web_exc_live[i].is_empty() {
                let exc_list: Vec<usize> = web_exc_live[i].iter_ones().collect();
                for &ea in &exc_list {
                    for w in web_live_in[i].iter_ones() {
                        add_edge(ea, w);
                    }
                }
            }
        }

        for i in 0..n {
            if matches!(
                self.insns[i],
                Insn::Move { .. }
                    | Insn::MoveObject { .. }
                    | Insn::MoveFrom16 { .. }
                    | Insn::MoveObjectFrom16 { .. }
            ) {
                if let (Some(w_dst), Some(&(w_src, _, _))) = (def_by_insn[i], use_by_insn[i].first()) {
                    if w_dst != w_src
                        && web_is_ref[w_dst] == web_is_ref[w_src]
                        && !adj[w_dst].contains(w_src)
                    {
                        affinities[w_dst].push(w_src);
                        affinities[w_src].push(w_dst);
                    }
                }
            }
        }

        // Greedy graph coloring sorted by descending degree, preferring move-coalesced colors.
        let mut order: Vec<usize> = (0..num_webs).collect();
        order.sort_by_key(|&w| std::cmp::Reverse((adj[w].count_ones(), affinities[w].len())));

        let mut web_color: Vec<Option<usize>> = vec![None; num_webs];
        let mut slot_is_ref: Vec<Option<bool>> = Vec::new();

        for w in order {
            let need_ref = web_is_ref[w];
            let mut chosen: Option<usize> = None;

            for &partner in &affinities[w] {
                if let Some(c) = web_color[partner] {
                    if slot_is_ref[c] == Some(need_ref)
                        && !adj[w].iter_ones().any(|nbr| web_color[nbr] == Some(c))
                    {
                        chosen = Some(c);
                        break;
                    }
                }
            }

            if chosen.is_none() {
                'search: for c in 0..slot_is_ref.len() {
                    if let Some(existing_ref) = slot_is_ref[c] {
                        if existing_ref != need_ref {
                            continue;
                        }
                    }
                    if !adj[w].iter_ones().any(|nbr| web_color[nbr] == Some(c)) {
                        chosen = Some(c);
                        break 'search;
                    }
                }
            }

            let c = match chosen {
                Some(c) => {
                    slot_is_ref[c] = Some(need_ref);
                    c
                }
                None => {
                    let c = slot_is_ref.len();
                    slot_is_ref.push(Some(need_ref));
                    c
                }
            };
            web_color[w] = Some(c);
        }

        let new_local_count = slot_is_ref.len();
        let can_eliminate_move = (0..n).any(|i| {
            matches!(self.insns[i], Insn::Move { .. } | Insn::MoveObject { .. })
                && def_by_insn[i].and_then(|wd| web_color[wd])
                    == use_by_insn[i].first().and_then(|&(ws, _, _)| web_color[ws])
        });
        if new_local_count > local_count || (new_local_count == local_count && !can_eliminate_move) {
            return false;
        }

        // Rewrite instruction operands and shift parameter registers down cleanly.
        for i in 0..n {
            let is_ref_cmp = self.ref_cmp_insns.get(i).copied().unwrap_or(false);
            let mut ord = 0usize;
            visit_insn_regs_mut(&mut self.insns[i], is_ref_cmp, &mut |reg, _is_use, _is_def, _is_ref| {
                let cur_ord = ord;
                ord += 1;
                if (*reg as usize) < local_count {
                    if let Some(&wid) = op_web_map.get(&(i, cur_ord)) {
                        if let Some(c) = web_color[wid] {
                            *reg = c as u8;
                        }
                    }
                } else {
                    *reg = (*reg as usize - local_count + new_local_count) as u8;
                }
            });
        }
        self.registers_size = new_local_count as u16 + self.ins_size;
        true
    }
}

#[derive(Clone, PartialEq, Eq)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(nbits: usize) -> Self {
        let nwords = (nbits + 63) / 64;
        Self {
            words: vec![0u64; nwords.max(1)],
        }
    }

    fn set(&mut self, bit: usize) {
        self.words[bit >> 6] |= 1u64 << (bit & 63);
    }

    fn contains(&self, bit: usize) -> bool {
        (self.words[bit >> 6] & (1u64 << (bit & 63))) != 0
    }

    fn or_assign(&mut self, other: &Self) {
        for (a, b) in self.words.iter_mut().zip(&other.words) {
            *a |= *b;
        }
    }

    fn and_not_assign(&mut self, other: &Self) {
        for (a, b) in self.words.iter_mut().zip(&other.words) {
            *a &= !*b;
        }
    }

    fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    fn count_ones(&self) -> u32 {
        self.words.iter().map(|w| w.count_ones()).sum()
    }

    fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &word)| {
            let mut w = word;
            std::iter::from_fn(move || {
                if w == 0 {
                    None
                } else {
                    let tz = w.trailing_zeros() as usize;
                    w &= w - 1;
                    Some((wi << 6) + tz)
                }
            })
        })
    }
}

fn uf_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn uf_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = uf_find(parent, a);
    let rb = uf_find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}

fn is_trivial_self_move(insn: &Insn) -> bool {
    match insn {
        Insn::Move { dst, src }
        | Insn::MoveWide { dst, src }
        | Insn::MoveObject { dst, src } => *dst == *src,
        Insn::MoveFrom16 { dst, src }
        | Insn::MoveWideFrom16 { dst, src }
        | Insn::MoveObjectFrom16 { dst, src } => {
            (*dst as u16) == *src
        }
        _ => false,
    }
}

fn visit_insn_regs(
    insn: &Insn,
    is_ref_cmp: bool,
    f: &mut dyn FnMut(u8, bool, bool, bool),
) {
    match insn {
        Insn::Move { dst, src } | Insn::MoveWide { dst, src } => {
            f(*src, true, false, false);
            f(*dst, false, true, false);
        }
        Insn::MoveObject { dst, src } => {
            f(*src, true, false, true);
            f(*dst, false, true, true);
        }
        Insn::MoveFrom16 { dst, src } | Insn::MoveWideFrom16 { dst, src } => {
            f(*src as u8, true, false, false);
            f(*dst, false, true, false);
        }
        Insn::MoveObjectFrom16 { dst, src } => {
            f(*src as u8, true, false, true);
            f(*dst, false, true, true);
        }
        Insn::MoveResult { dst } | Insn::MoveResultWide { dst } => f(*dst, false, true, false),
        Insn::MoveResultObject { dst } | Insn::MoveException { dst } => f(*dst, false, true, true),
        Insn::MonitorEnter { reg }
        | Insn::MonitorExit { reg }
        | Insn::Throw { reg }
        | Insn::ReturnObject { reg } => f(*reg, true, false, true),
        Insn::Return { reg } | Insn::ReturnWide { reg } | Insn::PackedSwitch { reg, .. } => {
            f(*reg, true, false, false)
        }
        Insn::Const4 { reg, .. }
        | Insn::Const16 { reg, .. }
        | Insn::Const { reg, .. }
        | Insn::ConstWide16 { reg, .. }
        | Insn::ConstWide32 { reg, .. }
        | Insn::ConstWide { reg, .. } => f(*reg, false, true, false),
        Insn::ConstString { reg, .. }
        | Insn::ConstClass { reg, .. }
        | Insn::NewInstance { reg, .. } => f(*reg, false, true, true),
        Insn::CheckCast { reg, .. } => f(*reg, true, true, true),
        Insn::InstanceOf { dst, obj, .. } | Insn::ArrayLength { dst, array: obj } => {
            f(*obj, true, false, true);
            f(*dst, false, true, false);
        }
        Insn::NewArray { dst, size_reg, .. } => {
            f(*size_reg, true, false, false);
            f(*dst, false, true, true);
        }
        Insn::Aget { dst, array, index }
        | Insn::AgetWide { dst, array, index }
        | Insn::AgetBoolean { dst, array, index }
        | Insn::AgetByte { dst, array, index }
        | Insn::AgetChar { dst, array, index }
        | Insn::AgetShort { dst, array, index } => {
            f(*array, true, false, true);
            f(*index, true, false, false);
            f(*dst, false, true, false);
        }
        Insn::AgetObject { dst, array, index } => {
            f(*array, true, false, true);
            f(*index, true, false, false);
            f(*dst, false, true, true);
        }
        Insn::Aput { src, array, index }
        | Insn::AputWide { src, array, index }
        | Insn::AputBoolean { src, array, index }
        | Insn::AputByte { src, array, index }
        | Insn::AputChar { src, array, index }
        | Insn::AputShort { src, array, index } => {
            f(*src, true, false, false);
            f(*array, true, false, true);
            f(*index, true, false, false);
        }
        Insn::AputObject { src, array, index } => {
            f(*src, true, false, true);
            f(*array, true, false, true);
            f(*index, true, false, false);
        }
        Insn::IfEq { reg_a, reg_b, .. } | Insn::IfNe { reg_a, reg_b, .. } => {
            f(*reg_a, true, false, is_ref_cmp);
            f(*reg_b, true, false, is_ref_cmp);
        }
        Insn::IfLt { reg_a, reg_b, .. }
        | Insn::IfGe { reg_a, reg_b, .. }
        | Insn::IfGt { reg_a, reg_b, .. }
        | Insn::IfLe { reg_a, reg_b, .. } => {
            f(*reg_a, true, false, false);
            f(*reg_b, true, false, false);
        }
        Insn::IfEqz { reg, .. }
        | Insn::IfNez { reg, .. }
        | Insn::IfLtz { reg, .. }
        | Insn::IfGez { reg, .. }
        | Insn::IfGtz { reg, .. }
        | Insn::IfLez { reg, .. } => f(*reg, true, false, false),
        Insn::Sget { reg, .. }
        | Insn::SgetWide { reg, .. }
        | Insn::SgetBoolean { reg, .. }
        | Insn::SgetByte { reg, .. }
        | Insn::SgetChar { reg, .. }
        | Insn::SgetShort { reg, .. } => f(*reg, false, true, false),
        Insn::SgetObject { reg, .. } => f(*reg, false, true, true),
        Insn::Sput { reg, .. }
        | Insn::SputWide { reg, .. }
        | Insn::SputBoolean { reg, .. }
        | Insn::SputByte { reg, .. }
        | Insn::SputChar { reg, .. }
        | Insn::SputShort { reg, .. } => f(*reg, true, false, false),
        Insn::SputObject { reg, .. } => f(*reg, true, false, true),
        Insn::Iget { dst, obj, .. }
        | Insn::IgetWide { dst, obj, .. }
        | Insn::IgetBoolean { dst, obj, .. }
        | Insn::IgetByte { dst, obj, .. }
        | Insn::IgetChar { dst, obj, .. }
        | Insn::IgetShort { dst, obj, .. } => {
            f(*obj, true, false, true);
            f(*dst, false, true, false);
        }
        Insn::IgetObject { dst, obj, .. } => {
            f(*obj, true, false, true);
            f(*dst, false, true, true);
        }
        Insn::Iput { src, obj, .. }
        | Insn::IputWide { src, obj, .. }
        | Insn::IputBoolean { src, obj, .. }
        | Insn::IputByte { src, obj, .. }
        | Insn::IputChar { src, obj, .. }
        | Insn::IputShort { src, obj, .. } => {
            f(*src, true, false, false);
            f(*obj, true, false, true);
        }
        Insn::IputObject { src, obj, .. } => {
            f(*src, true, false, true);
            f(*obj, true, false, true);
        }
        Insn::InvokeVirtual { params, args, .. }
        | Insn::InvokeSuper { params, args, .. }
        | Insn::InvokeDirect { params, args, .. }
        | Insn::InvokeInterface { params, args, .. } => {
            let is_refs = invoke_arg_is_ref(true, params);
            for (idx, &r) in args.iter().enumerate() {
                let is_r = is_refs.get(idx).copied().unwrap_or(true);
                f(r, true, false, is_r);
            }
        }
        Insn::InvokeStatic { params, args, .. } => {
            let is_refs = invoke_arg_is_ref(false, params);
            for (idx, &r) in args.iter().enumerate() {
                let is_r = is_refs.get(idx).copied().unwrap_or(true);
                f(r, true, false, is_r);
            }
        }
        Insn::NegInt { dst, src }
        | Insn::NegLong { dst, src }
        | Insn::NegFloat { dst, src }
        | Insn::NegDouble { dst, src }
        | Insn::IntToLong { dst, src }
        | Insn::IntToFloat { dst, src }
        | Insn::IntToDouble { dst, src }
        | Insn::LongToInt { dst, src }
        | Insn::LongToFloat { dst, src }
        | Insn::LongToDouble { dst, src }
        | Insn::FloatToInt { dst, src }
        | Insn::FloatToLong { dst, src }
        | Insn::FloatToDouble { dst, src }
        | Insn::DoubleToInt { dst, src }
        | Insn::DoubleToLong { dst, src }
        | Insn::DoubleToFloat { dst, src }
        | Insn::AddIntLit8 { dst, src, .. }
        | Insn::MulIntLit8 { dst, src, .. }
        | Insn::DivIntLit8 { dst, src, .. }
        | Insn::RemIntLit8 { dst, src, .. }
        | Insn::AndIntLit8 { dst, src, .. }
        | Insn::OrIntLit8 { dst, src, .. }
        | Insn::XorIntLit8 { dst, src, .. }
        | Insn::ShlIntLit8 { dst, src, .. }
        | Insn::ShrIntLit8 { dst, src, .. }
        | Insn::UshrIntLit8 { dst, src, .. } => {
            f(*src, true, false, false);
            f(*dst, false, true, false);
        }
        Insn::AddInt { dst, src1, src2 }
        | Insn::SubInt { dst, src1, src2 }
        | Insn::MulInt { dst, src1, src2 }
        | Insn::DivInt { dst, src1, src2 }
        | Insn::RemInt { dst, src1, src2 }
        | Insn::AndInt { dst, src1, src2 }
        | Insn::OrInt { dst, src1, src2 }
        | Insn::XorInt { dst, src1, src2 }
        | Insn::ShlInt { dst, src1, src2 }
        | Insn::ShrInt { dst, src1, src2 }
        | Insn::UshrInt { dst, src1, src2 }
        | Insn::AddLong { dst, src1, src2 }
        | Insn::SubLong { dst, src1, src2 }
        | Insn::MulLong { dst, src1, src2 }
        | Insn::DivLong { dst, src1, src2 }
        | Insn::RemLong { dst, src1, src2 }
        | Insn::AndLong { dst, src1, src2 }
        | Insn::OrLong { dst, src1, src2 }
        | Insn::XorLong { dst, src1, src2 }
        | Insn::ShlLong { dst, src1, src2 }
        | Insn::ShrLong { dst, src1, src2 }
        | Insn::UshrLong { dst, src1, src2 }
        | Insn::AddFloat { dst, src1, src2 }
        | Insn::SubFloat { dst, src1, src2 }
        | Insn::MulFloat { dst, src1, src2 }
        | Insn::DivFloat { dst, src1, src2 }
        | Insn::RemFloat { dst, src1, src2 }
        | Insn::AddDouble { dst, src1, src2 }
        | Insn::SubDouble { dst, src1, src2 }
        | Insn::MulDouble { dst, src1, src2 }
        | Insn::DivDouble { dst, src1, src2 }
        | Insn::RemDouble { dst, src1, src2 }
        | Insn::CmplFloat { dst, src1, src2 }
        | Insn::CmpgFloat { dst, src1, src2 }
        | Insn::CmplDouble { dst, src1, src2 }
        | Insn::CmpgDouble { dst, src1, src2 }
        | Insn::CmpLong { dst, src1, src2 } => {
            f(*src1, true, false, false);
            f(*src2, true, false, false);
            f(*dst, false, true, false);
        }
        Insn::Nop
        | Insn::ReturnVoid
        | Insn::Goto { .. }
        | Insn::Goto16 { .. }
        | Insn::Goto32 { .. }
        | Insn::PackedSwitchPayload { .. }
        | Insn::InvokeVirtualRange { .. }
        | Insn::InvokeDirectRange { .. }
        | Insn::InvokeStaticRange { .. }
        | Insn::InvokeInterfaceRange { .. } => {}
    }
}

fn visit_insn_regs_mut(
    insn: &mut Insn,
    is_ref_cmp: bool,
    f: &mut dyn FnMut(&mut u8, bool, bool, bool),
) {
    match insn {
        Insn::Move { dst, src } | Insn::MoveWide { dst, src } => {
            f(src, true, false, false);
            f(dst, false, true, false);
        }
        Insn::MoveObject { dst, src } => {
            f(src, true, false, true);
            f(dst, false, true, true);
        }
        Insn::MoveFrom16 { dst, src } | Insn::MoveWideFrom16 { dst, src } => {
            let mut s = *src as u8;
            f(&mut s, true, false, false);
            *src = s as u16;
            f(dst, false, true, false);
        }
        Insn::MoveObjectFrom16 { dst, src } => {
            let mut s = *src as u8;
            f(&mut s, true, false, true);
            *src = s as u16;
            f(dst, false, true, true);
        }
        Insn::MoveResult { dst } | Insn::MoveResultWide { dst } => f(dst, false, true, false),
        Insn::MoveResultObject { dst } | Insn::MoveException { dst } => f(dst, false, true, true),
        Insn::MonitorEnter { reg }
        | Insn::MonitorExit { reg }
        | Insn::Throw { reg }
        | Insn::ReturnObject { reg } => f(reg, true, false, true),
        Insn::Return { reg } | Insn::ReturnWide { reg } | Insn::PackedSwitch { reg, .. } => f(reg, true, false, false),
        Insn::Const4 { reg, .. }
        | Insn::Const16 { reg, .. }
        | Insn::Const { reg, .. }
        | Insn::ConstWide16 { reg, .. }
        | Insn::ConstWide32 { reg, .. }
        | Insn::ConstWide { reg, .. } => {
            f(reg, false, true, false)
        }
        Insn::ConstString { reg, .. }
        | Insn::ConstClass { reg, .. }
        | Insn::NewInstance { reg, .. } => f(reg, false, true, true),
        Insn::CheckCast { reg, .. } => f(reg, true, true, true),
        Insn::InstanceOf { dst, obj, .. } | Insn::ArrayLength { dst, array: obj } => {
            f(obj, true, false, true);
            f(dst, false, true, false);
        }
        Insn::NewArray { dst, size_reg, .. } => {
            f(size_reg, true, false, false);
            f(dst, false, true, true);
        }
        Insn::Aget { dst, array, index }
        | Insn::AgetWide { dst, array, index }
        | Insn::AgetBoolean { dst, array, index }
        | Insn::AgetByte { dst, array, index }
        | Insn::AgetChar { dst, array, index }
        | Insn::AgetShort { dst, array, index } => {
            f(array, true, false, true);
            f(index, true, false, false);
            f(dst, false, true, false);
        }
        Insn::AgetObject { dst, array, index } => {
            f(array, true, false, true);
            f(index, true, false, false);
            f(dst, false, true, true);
        }
        Insn::Aput { src, array, index }
        | Insn::AputWide { src, array, index }
        | Insn::AputBoolean { src, array, index }
        | Insn::AputByte { src, array, index }
        | Insn::AputChar { src, array, index }
        | Insn::AputShort { src, array, index } => {
            f(src, true, false, false);
            f(array, true, false, true);
            f(index, true, false, false);
        }
        Insn::AputObject { src, array, index } => {
            f(src, true, false, true);
            f(array, true, false, true);
            f(index, true, false, false);
        }
        Insn::IfEq { reg_a, reg_b, .. } | Insn::IfNe { reg_a, reg_b, .. } => {
            f(reg_a, true, false, is_ref_cmp);
            f(reg_b, true, false, is_ref_cmp);
        }
        Insn::IfLt { reg_a, reg_b, .. }
        | Insn::IfGe { reg_a, reg_b, .. }
        | Insn::IfGt { reg_a, reg_b, .. }
        | Insn::IfLe { reg_a, reg_b, .. } => {
            f(reg_a, true, false, false);
            f(reg_b, true, false, false);
        }
        Insn::IfEqz { reg, .. }
        | Insn::IfNez { reg, .. }
        | Insn::IfLtz { reg, .. }
        | Insn::IfGez { reg, .. }
        | Insn::IfGtz { reg, .. }
        | Insn::IfLez { reg, .. } => f(reg, true, false, false),
        Insn::Sget { reg, .. }
        | Insn::SgetWide { reg, .. }
        | Insn::SgetBoolean { reg, .. }
        | Insn::SgetByte { reg, .. }
        | Insn::SgetChar { reg, .. }
        | Insn::SgetShort { reg, .. } => f(reg, false, true, false),
        Insn::SgetObject { reg, .. } => f(reg, false, true, true),
        Insn::Sput { reg, .. }
        | Insn::SputWide { reg, .. }
        | Insn::SputBoolean { reg, .. }
        | Insn::SputByte { reg, .. }
        | Insn::SputChar { reg, .. }
        | Insn::SputShort { reg, .. } => f(reg, true, false, false),
        Insn::SputObject { reg, .. } => f(reg, true, false, true),
        Insn::Iget { dst, obj, .. }
        | Insn::IgetWide { dst, obj, .. }
        | Insn::IgetBoolean { dst, obj, .. }
        | Insn::IgetByte { dst, obj, .. }
        | Insn::IgetChar { dst, obj, .. }
        | Insn::IgetShort { dst, obj, .. } => {
            f(obj, true, false, true);
            f(dst, false, true, false);
        }
        Insn::IgetObject { dst, obj, .. } => {
            f(obj, true, false, true);
            f(dst, false, true, true);
        }
        Insn::Iput { src, obj, .. }
        | Insn::IputWide { src, obj, .. }
        | Insn::IputBoolean { src, obj, .. }
        | Insn::IputByte { src, obj, .. }
        | Insn::IputChar { src, obj, .. }
        | Insn::IputShort { src, obj, .. } => {
            f(src, true, false, false);
            f(obj, true, false, true);
        }
        Insn::IputObject { src, obj, .. } => {
            f(src, true, false, true);
            f(obj, true, false, true);
        }
        Insn::InvokeVirtual { params, args, .. }
        | Insn::InvokeSuper { params, args, .. }
        | Insn::InvokeDirect { params, args, .. }
        | Insn::InvokeInterface { params, args, .. } => {
            let is_refs = invoke_arg_is_ref(true, params);
            for (idx, r) in args.iter_mut().enumerate() {
                let is_r = is_refs.get(idx).copied().unwrap_or(true);
                f(r, true, false, is_r);
            }
        }
        Insn::InvokeStatic { params, args, .. } => {
            let is_refs = invoke_arg_is_ref(false, params);
            for (idx, r) in args.iter_mut().enumerate() {
                let is_r = is_refs.get(idx).copied().unwrap_or(true);
                f(r, true, false, is_r);
            }
        }
        Insn::NegInt { dst, src }
        | Insn::NegLong { dst, src }
        | Insn::NegFloat { dst, src }
        | Insn::NegDouble { dst, src }
        | Insn::IntToLong { dst, src }
        | Insn::IntToFloat { dst, src }
        | Insn::IntToDouble { dst, src }
        | Insn::LongToInt { dst, src }
        | Insn::LongToFloat { dst, src }
        | Insn::LongToDouble { dst, src }
        | Insn::FloatToInt { dst, src }
        | Insn::FloatToLong { dst, src }
        | Insn::FloatToDouble { dst, src }
        | Insn::DoubleToInt { dst, src }
        | Insn::DoubleToLong { dst, src }
        | Insn::DoubleToFloat { dst, src }
        | Insn::AddIntLit8 { dst, src, .. }
        | Insn::MulIntLit8 { dst, src, .. }
        | Insn::DivIntLit8 { dst, src, .. }
        | Insn::RemIntLit8 { dst, src, .. }
        | Insn::AndIntLit8 { dst, src, .. }
        | Insn::OrIntLit8 { dst, src, .. }
        | Insn::XorIntLit8 { dst, src, .. }
        | Insn::ShlIntLit8 { dst, src, .. }
        | Insn::ShrIntLit8 { dst, src, .. }
        | Insn::UshrIntLit8 { dst, src, .. } => {
            f(src, true, false, false);
            f(dst, false, true, false);
        }
        Insn::AddInt { dst, src1, src2 }
        | Insn::SubInt { dst, src1, src2 }
        | Insn::MulInt { dst, src1, src2 }
        | Insn::DivInt { dst, src1, src2 }
        | Insn::RemInt { dst, src1, src2 }
        | Insn::AndInt { dst, src1, src2 }
        | Insn::OrInt { dst, src1, src2 }
        | Insn::XorInt { dst, src1, src2 }
        | Insn::ShlInt { dst, src1, src2 }
        | Insn::ShrInt { dst, src1, src2 }
        | Insn::UshrInt { dst, src1, src2 }
        | Insn::AddLong { dst, src1, src2 }
        | Insn::SubLong { dst, src1, src2 }
        | Insn::MulLong { dst, src1, src2 }
        | Insn::DivLong { dst, src1, src2 }
        | Insn::RemLong { dst, src1, src2 }
        | Insn::AndLong { dst, src1, src2 }
        | Insn::OrLong { dst, src1, src2 }
        | Insn::XorLong { dst, src1, src2 }
        | Insn::ShlLong { dst, src1, src2 }
        | Insn::ShrLong { dst, src1, src2 }
        | Insn::UshrLong { dst, src1, src2 }
        | Insn::AddFloat { dst, src1, src2 }
        | Insn::SubFloat { dst, src1, src2 }
        | Insn::MulFloat { dst, src1, src2 }
        | Insn::DivFloat { dst, src1, src2 }
        | Insn::RemFloat { dst, src1, src2 }
        | Insn::AddDouble { dst, src1, src2 }
        | Insn::SubDouble { dst, src1, src2 }
        | Insn::MulDouble { dst, src1, src2 }
        | Insn::DivDouble { dst, src1, src2 }
        | Insn::RemDouble { dst, src1, src2 }
        | Insn::CmplFloat { dst, src1, src2 }
        | Insn::CmpgFloat { dst, src1, src2 }
        | Insn::CmplDouble { dst, src1, src2 }
        | Insn::CmpgDouble { dst, src1, src2 }
        | Insn::CmpLong { dst, src1, src2 } => {
            f(src1, true, false, false);
            f(src2, true, false, false);
            f(dst, false, true, false);
        }
        Insn::Nop
        | Insn::ReturnVoid
        | Insn::Goto { .. }
        | Insn::Goto16 { .. }
        | Insn::Goto32 { .. }
        | Insn::PackedSwitchPayload { .. }
        | Insn::InvokeVirtualRange { .. }
        | Insn::InvokeDirectRange { .. }
        | Insn::InvokeStaticRange { .. }
        | Insn::InvokeInterfaceRange { .. } => {}
    }
}

fn insn_uses_wide_reg(insn: &Insn) -> bool {
    match insn {
        Insn::MoveWide { .. }
        | Insn::MoveWideFrom16 { .. }
        | Insn::MoveResultWide { .. }
        | Insn::ReturnWide { .. }
        | Insn::ConstWide16 { .. }
        | Insn::ConstWide32 { .. }
        | Insn::ConstWide { .. }
        | Insn::AgetWide { .. }
        | Insn::AputWide { .. }
        | Insn::SgetWide { .. }
        | Insn::SputWide { .. }
        | Insn::IgetWide { .. }
        | Insn::IputWide { .. }
        | Insn::NegLong { .. }
        | Insn::NegDouble { .. }
        | Insn::IntToLong { .. }
        | Insn::IntToDouble { .. }
        | Insn::LongToInt { .. }
        | Insn::LongToFloat { .. }
        | Insn::LongToDouble { .. }
        | Insn::FloatToLong { .. }
        | Insn::FloatToDouble { .. }
        | Insn::DoubleToInt { .. }
        | Insn::DoubleToLong { .. }
        | Insn::DoubleToFloat { .. }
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
        | Insn::AddDouble { .. }
        | Insn::SubDouble { .. }
        | Insn::MulDouble { .. }
        | Insn::DivDouble { .. }
        | Insn::RemDouble { .. }
        | Insn::CmplDouble { .. }
        | Insn::CmpgDouble { .. }
        | Insn::CmpLong { .. } => true,
        Insn::InvokeVirtual { params, .. }
        | Insn::InvokeSuper { params, .. }
        | Insn::InvokeDirect { params, .. }
        | Insn::InvokeStatic { params, .. }
        | Insn::InvokeInterface { params, .. } => params.iter().any(|p| p == "J" || p == "D"),
        _ => false,
    }
}

/// Splits potentially nested/overlapping `TryCatch` spans into strictly disjoint,
/// ascending `try_item` segments required by ART's DEX verifier.
fn normalize_non_overlapping_tries(raw: Vec<TryCatch>) -> Vec<TryCatch> {
    if raw.len() <= 1 {
        return raw;
    }
    let mut bounds: Vec<u32> = Vec::with_capacity(raw.len() * 2);
    for t in &raw {
        if t.insn_count > 0 {
            bounds.push(t.start_addr);
            bounds.push(t.start_addr + t.insn_count as u32);
        }
    }
    bounds.sort_unstable();
    bounds.dedup();

    let mut result = Vec::new();
    for w in bounds.windows(2) {
        let seg_start = w[0];
        let seg_end = w[1];
        if seg_end <= seg_start {
            continue;
        }
        let mut active: Vec<&TryCatch> = raw
            .iter()
            .filter(|t| t.start_addr <= seg_start && t.start_addr + t.insn_count as u32 >= seg_end)
            .collect();
        if active.is_empty() {
            continue;
        }
        // Innermost spans (shortest insn_count) come first so inner handlers catch before outer ones.
        active.sort_by_key(|t| (t.insn_count, std::cmp::Reverse(t.start_addr)));

        let mut catches: Vec<CatchPair> = Vec::new();
        let mut catch_all_addr = None;
        for t in active {
            for c in &t.catches {
                if !catches.iter().any(|existing| existing.type_desc == c.type_desc) {
                    catches.push(c.clone());
                }
            }
            if t.catch_all_addr.is_some() {
                catch_all_addr = t.catch_all_addr;
                break;
            }
        }
        result.push(TryCatch {
            start_addr: seg_start,
            insn_count: (seg_end - seg_start) as u16,
            catches,
            catch_all_addr,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_code_asm_switch_and_try() {
        let mut asm = CodeAsm::new(2, 0, 0);
        let l_c0 = asm.new_label();
        let l_c1 = asm.new_label();
        let l_catch = asm.new_label();
        let try_start = asm.pc();
        asm.emit(Insn::Const4 { reg: 0, val: 1 });
        let try_end = asm.pc();
        asm.packed_switch(0, 0, vec![l_c0, l_c1]);
        asm.bind_label(l_c0);
        asm.emit(Insn::ReturnVoid);
        asm.bind_label(l_c1);
        asm.emit(Insn::ReturnVoid);
        asm.bind_label(l_catch);
        asm.emit(Insn::MoveException { dst: 1 });
        asm.emit(Insn::ReturnVoid);
        asm.add_try(try_start, try_end, vec![], Some(l_catch));

        let code = asm.finish();
        assert_eq!(code.tries.len(), 1);
        assert_eq!(code.tries[0].start_addr, 0);
        assert_eq!(code.tries[0].insn_count, 1);
        // Verify switch payload sits on even code-unit boundary
        let mut pc = 0u32;
        for insn in &code.instructions {
            if matches!(insn, Insn::PackedSwitchPayload { .. }) {
                assert_eq!(pc % 2, 0, "Payload must sit at even code-unit offset");
            }
            pc += insn.code_units() as u32;
        }
    }

    #[test]
    fn test_high_register_lowering_and_nested_tries() {
        let mut asm = CodeAsm::new(22, 1, 2);
        let outer_catch = asm.new_label();
        let inner_catch = asm.new_label();
        let outer_start = asm.pc();
        asm.emit(Insn::Const4 { reg: 20, val: 5 });
        let inner_start = asm.pc();
        asm.emit(Insn::AddInt {
            dst: 21,
            src1: 20,
            src2: 20,
        });
        let skip_lbl = asm.new_label();
        asm.branch_if_eq(20, 21, skip_lbl);
        asm.bind_label(skip_lbl);
        let inner_end = asm.pc();
        asm.emit(Insn::Return { reg: 21 });
        let outer_end = asm.pc();

        asm.bind_label(inner_catch);
        asm.emit(Insn::MoveException { dst: 18 });
        asm.emit(Insn::ReturnVoid);

        asm.bind_label(outer_catch);
        asm.emit(Insn::MoveException { dst: 19 });
        asm.emit(Insn::ReturnVoid);

        asm.add_try(
            outer_start,
            outer_end,
            vec![("Ljava/lang/Exception;".to_string(), outer_catch)],
            None,
        );
        asm.add_try(
            inner_start,
            inner_end,
            vec![("Ljava/lang/RuntimeException;".to_string(), inner_catch)],
            None,
        );

        let code = asm.finish();
        // High registers must trigger +5 scratch reservation
        assert!(code.registers_size >= 27);
        assert!(code.instructions.len() > 6);
        // Nested tries must split into 3 non-overlapping segments
        assert_eq!(code.tries.len(), 3);
        for pair in code.tries.windows(2) {
            assert!(pair[0].start_addr + pair[0].insn_count as u32 <= pair[1].start_addr);
        }
    }

    #[test]
    fn test_terminator_and_end_targeted_helpers() {
        let mut asm = CodeAsm::new(4, 0, 0);
        let lbl_end = asm.new_label();
        let lbl_else = asm.new_label();

        // Jump targeting lbl_end makes end targeted once bound at pc
        asm.branch_if_eqz(0, lbl_else);
        asm.emit(Insn::ReturnVoid);
        assert!(asm.ends_with_terminator());

        asm.bind_label(lbl_else);
        // lbl_else is targeted at current end -> ends_with_terminator must be false!
        assert!(asm.is_end_targeted());
        assert!(!asm.ends_with_terminator());

        asm.jump(lbl_end);
        asm.emit(Insn::ReturnVoid);
        asm.bind_label(lbl_end);
        assert!(asm.is_end_targeted());
        asm.emit(Insn::ReturnVoid);
        assert!(!asm.is_end_targeted());
        assert!(asm.ends_with_terminator());
    }

    #[test]
    fn test_peephole_and_register_compaction() {
        // 7 sequential locals + param p0=v7 + dead tail after Return + self/coalesced move
        let mut asm = CodeAsm::new(8, 1, 1);
        asm.enable_register_optimization();
        let lbl_dead_after = asm.new_label();

        asm.emit(Insn::Const4 { reg: 0, val: 1 });
        asm.emit(Insn::Move { dst: 1, src: 0 });
        asm.emit(Insn::AddInt { dst: 2, src1: 1, src2: 7 });
        asm.emit(Insn::Const4 { reg: 3, val: 2 });
        asm.emit(Insn::AddInt { dst: 4, src1: 2, src2: 3 });
        asm.emit(Insn::ConstString {
            reg: 5,
            string: "hi".to_string(),
        });
        asm.emit(Insn::ArrayLength { dst: 6, array: 5 });
        asm.emit(Insn::AddInt { dst: 6, src1: 4, src2: 6 });
        asm.emit(Insn::Return { reg: 6 });
        // Unreachable dead instructions must be pruned
        asm.emit(Insn::Const4 { reg: 6, val: 0 });
        asm.jump(lbl_dead_after);
        asm.bind_label(lbl_dead_after);

        let code = asm.finish();
        assert!(
            code.registers_size < 8,
            "Expected compacted registers < 8, got {}",
            code.registers_size
        );
        assert!(
            !code
                .instructions
                .iter()
                .any(|i| matches!(i, Insn::Move { dst, src } if dst == src) || matches!(i, Insn::Goto16 { .. })),
            "Self-moves and dead gotos must be removed: {:?}",
            code.instructions
        );
        assert!(
            code.instructions.len() <= 8,
            "Expected unreachable tail stripped and Move coalesced, got {} insns: {:?}",
            code.instructions.len(),
            code.instructions
        );
    }

    #[test]
    fn test_wide_register_safety_high_reg_lowering_and_goto_shortening() {
        // 1. Wide register pair safety during register compaction (Bench.nowUs regression)
        let mut wide_asm = CodeAsm::new(4, 0, 0);
        wide_asm.enable_register_optimization();
        wide_asm.emit(Insn::ConstWide16 { reg: 0, val: 1000 });
        wide_asm.emit(Insn::ReturnWide { reg: 0 });
        let wide_code = wide_asm.finish();
        assert!(
            wide_code.registers_size >= 2,
            "Wide register pair must retain at least 2 slots, got {}",
            wide_code.registers_size
        );

        // 2. High-register (>=16) LongToInt & reachable Goto16 -> Goto shortening
        let mut high_asm = CodeAsm::new(22, 0, 0);
        let lbl_else = high_asm.new_label();
        let lbl_done = high_asm.new_label();
        high_asm.emit(Insn::ConstWide16 { reg: 18, val: 42 });
        high_asm.emit(Insn::LongToInt { dst: 17, src: 18 });
        high_asm.branch_if_eqz(17, lbl_else);
        high_asm.emit(Insn::AddIntLit8 { dst: 17, src: 17, lit: 1 });
        high_asm.jump(lbl_done);
        high_asm.bind_label(lbl_else);
        high_asm.emit(Insn::Const4 { reg: 17, val: 0 });
        high_asm.bind_label(lbl_done);
        high_asm.emit(Insn::Return { reg: 17 });
        let high_code = high_asm.finish();
        assert!(
            high_code.instructions.iter().any(|i| matches!(i, Insn::MoveWideFrom16 { src, .. } if *src >= 16)),
            "High-reg LongToInt must spill wide source via MoveWideFrom16: {:?}",
            high_code.instructions
        );
        assert!(
            high_code.instructions.iter().any(|i| matches!(i, Insn::Goto { .. })),
            "Short Goto16 must be shortened to 1-unit Goto: {:?}",
            high_code.instructions
        );
    }
}
