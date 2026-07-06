// stagescan.rs - updated to support Roblox Player Beta + fallback pattern scanning
use goblin::pe::PE;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::path::PathBuf;
use std::sync::Mutex;
use std::fs;

static INSTRUCTIONS: Mutex<Vec<Instruction>> = Mutex::new(Vec::new());

/// Candidate strings to look for in .rdata/.data — include original and guessed beta names.
/// Add more candidates here when you find them in other builds.
const CANDIDATE_STRINGS: &[&[u8]] = &[
    b"VoiceChatEnableApiSecurityCheck",
    b"EnableInternalStudio",
    b"InternalStudioEnableFlag",
    b"InternalStudioFeature",
    b"StudioInternalFeature",
    b"FeatureFlagInternalStudio",
    b"VoiceChatEnable", // shorter fallback
];

fn find_string_addr(pe: &PE, input: &[u8]) -> Option<u64> {
    // look through .rdata/.data for any of the candidate strings
    for sect in &pe.sections {
        let name = sect.name().unwrap_or_default();
        if name == ".rdata" || name == ".data" {
            let start = sect.pointer_to_raw_data as usize;
            let size = sect.size_of_raw_data as usize;
            if start + size > input.len() {
                continue;
            }
            let slice = &input[start..start + size];
            for cand in CANDIDATE_STRINGS {
                if cand.len() == 0 || cand.len() > slice.len() {
                    continue;
                }
                if let Some(off) = slice.windows(cand.len()).position(|w| w == *cand) {
                    return Some((pe.image_base as u64) + (sect.virtual_address as u64 + off as u64));
                }
            }
        }
    }
    None
}

/// Is this mnemonic a conditional branch we care about?
fn is_conditional_jump(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Je
            | Mnemonic::Jne
            | Mnemonic::Ja
            | Mnemonic::Jae
            | Mnemonic::Jb
            | Mnemonic::Jbe
            | Mnemonic::Jg
            | Mnemonic::Jge
            | Mnemonic::Jl
            | Mnemonic::Jle
            | Mnemonic::Jo
            | Mnemonic::Jno
            | Mnemonic::Js
            | Mnemonic::Jns
            | Mnemonic::Jp
            | Mnemonic::Jnp
            | Mnemonic::Jcxz
            | Mnemonic::Jecxz
            | Mnemonic::Jrcxz
    )
}

/// Given an address of a string, find the conditional jump (J? / JE / JNE etc.) that gates the identifier.
/// This function tries the "string -> RIP memory reference -> call -> preceding conditional jump" approach.
fn find_patch_from_string(string_va: u64) -> Option<u64> {
    let instructions = INSTRUCTIONS.lock().unwrap();
    let mut identifier_fn: Option<u64> = None;

    for (i, insn) in instructions.iter().enumerate() {
        // look for RIP-relative memory operand that equals string_va
        for op in 0..insn.op_count() {
            if insn.op_kind(op) != OpKind::Memory {
                continue;
            }
            if insn.memory_base() == Register::RIP {
                if insn.memory_displacement64() == string_va && insn.mnemonic() != Mnemonic::Lea {
                    // we found a reference to the string. walk backwards to find the first call that loads the identifier
                    for back in (0..i).rev() {
                        let prev = &instructions[back];
                        if prev.mnemonic() == Mnemonic::Call {
                            // if the call is preceded by LEA that looks like it's just moving an address into a reg,
                            // skip that LEA and continue searching backwards for the real call (some compilers emit LEA+CALL pairs)
                            if back > 0 && instructions[back - 1].mnemonic() == Mnemonic::Lea {
                                // skip this call — continue searching earlier calls
                                continue;
                            } else {
                                identifier_fn = Some(prev.near_branch_target());
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(identifier_fn) = identifier_fn {
        // Now find a CALLs to that identifier and look for the conditional jump immediately before the call
        for (i, insn) in instructions.iter().enumerate() {
            if insn.mnemonic() == Mnemonic::Call && insn.near_branch_target() == identifier_fn {
                if i == 0 {
                    continue;
                }
                let prev = &instructions[i - 1];
                if is_conditional_jump(prev.mnemonic()) {
                    return Some(prev.ip());
                }
                // Some builds may emit a test/compare then a conditional; look a bit further back
                if i >= 2 {
                    let prev2 = &instructions[i - 2];
                    if is_conditional_jump(prev2.mnemonic()) {
                        return Some(prev2.ip());
                    }
                }
            }
        }
    }

    None
}

/// Fallback: search for a test/cmp + conditional jump near any call that looks like an "identifier" function.
/// This is a looser heuristic: find `call <something>` followed by a conditional jump earlier in same vicinity.
fn fallback_find_patch() -> Option<u64> {
    let instructions = INSTRUCTIONS.lock().unwrap();
    // We'll look for common patterns: call X ... test/compare ... j? ; Try scanning windows
    for window_start in 0..instructions.len().saturating_sub(4) {
        // find a CALL inside next ~20 instructions
        let slice = &instructions[window_start..(window_start + 20).min(instructions.len())];
        let mut found_call_idx: Option<usize> = None;
        for (j, ins) in slice.iter().enumerate() {
            if ins.mnemonic() == Mnemonic::Call {
                found_call_idx = Some(window_start + j);
                break;
            }
        }
        if let Some(call_idx) = found_call_idx {
            // look backwards up to 6 instructions to find a conditional jump
            for back in (call_idx.saturating_sub(6)..call_idx).rev() {
                let prev = &instructions[back];
                if is_conditional_jump(prev.mnemonic()) {
                    return Some(prev.ip());
                }
            }
        }
    }
    None
}

/// Convert an RVA in .text to raw file offset and length for the instruction at IP.
/// Returns (file_offset, length) to patch (length equals instruction length).
fn ip_to_file_offset(pe: &PE, _input: &[u8], ip: u64) -> Option<(usize, usize)> {
    // find .text section
    let text = pe
        .sections
        .iter()
        .find(|s| s.name().unwrap_or_default() == ".text")?;
    let raw_start = text.pointer_to_raw_data as usize;
    let raw_size = text.size_of_raw_data as usize;
    let text_start = (pe.image_base as u64) + text.virtual_address as u64;
    if ip < text_start || ip >= text_start + raw_size as u64 {
        return None;
    }
    let offset = raw_start + (ip - text_start) as usize;

    // find instruction length from our decoded instruction table
    let instrs = INSTRUCTIONS.lock().unwrap();
    let len = instrs.iter().find(|i| i.ip() == ip).map(|i| i.len()).unwrap_or(0);
    Some((offset, len))
}

pub fn start(mut input: Vec<u8>, output: &PathBuf) {
    let pe = match PE::parse(&input) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("PE parse error: {:?}", e);
            std::process::exit(1);
        }
    };

    // locate .text bytes and decode into INSTRUCTIONS (clear previous)
    let text = pe
        .sections
        .iter()
        .find(|s| s.name().unwrap_or_default() == ".text")
        .expect(".text missing");
    let raw_start = text.pointer_to_raw_data as usize;
    let raw_size = text.size_of_raw_data as usize;
    if raw_start + raw_size > input.len() {
        eprintln!("Error: .text section out of bounds");
        std::process::exit(1);
    }
    let text_start = (pe.image_base as u64) + text.virtual_address as u64;
    let text_bytes = &input[raw_start..raw_start + raw_size];

    // decode
    {
        let mut dec = Decoder::with_ip(64, text_bytes, text_start, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        let mut guard = INSTRUCTIONS.lock().unwrap();
        guard.clear();
        while dec.can_decode() {
            dec.decode_out(&mut instruction);
            guard.push(instruction);
        }
    }

    // Try the string-based approach first
    let patch_addr = if let Some(str_addr) = find_string_addr(&pe, &input) {
        // If a string found, attempt to locate the conditional jump to patch
        find_patch_from_string(str_addr).or_else(|| {
            // If that fails, attempt the fallback approach as well
            eprintln!("String found at {:#x} but tracing failed; trying fallback heuristics...", str_addr);
            fallback_find_patch()
        })
    } else {
        // No candidate string found — try fallback heuristics
        eprintln!("No candidate feature-flag string found in .rdata/.data — using fallback heuristics.");
        fallback_find_patch()
    };

    if let Some(patch_addr) = patch_addr {
        if let Some((offset, len)) = ip_to_file_offset(&pe, &input, patch_addr) {
            if len == 0 {
                eprintln!("Zero-length instruction at patch address {:#x}", patch_addr);
                std::process::exit(1);
            }
            // patch with NOPs (0x90)
            input[offset..offset + len].fill(0x90);
            if let Err(e) = fs::write(output, &input) {
                eprintln!("Failed to write patched file: {:?}", e);
                std::process::exit(1);
            }
            println!("Patched at IP {:#x} (file offset {:#x}, len {}).", patch_addr, offset, len);
        } else {
            eprintln!("Patch address {:#x} not inside .text or mapping failed.", patch_addr);
            std::process::exit(1);
        }
    } else {
        eprintln!("Error: Could not find the address to patch (have you already patched studio?). Please report to https://github.com/7ap/internal-studio-patcher/issues");
        std::process::exit(1);
    }
}
