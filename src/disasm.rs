use capstone::prelude::*;
use std::fmt::Write;

/// Decode a bounded snapshot of process memory. The caller chooses the ISA because
/// Android process metadata may not identify the executable's machine reliably.
pub fn disassemble(code: &[u8], base: u64, architecture: usize) -> Result<String, String> {
    if code.is_empty() || code.len() > 16 * 1024 {
        return Err("Disassembly input must be between 1 byte and 16 KiB.".into());
    }
    let cs = match architecture {
        0 => Capstone::new().arm64().mode(arch::arm64::ArchMode::Arm).build(),
        1 => Capstone::new().arm().mode(arch::arm::ArchMode::Arm).build(),
        2 => Capstone::new().arm().mode(arch::arm::ArchMode::Thumb).build(),
        3 => Capstone::new().x86().mode(arch::x86::ArchMode::Mode32).build(),
        4 => Capstone::new().x86().mode(arch::x86::ArchMode::Mode64).build(),
        _ => return Err("Unknown instruction set.".into()),
    }.map_err(|e| format!("Could not initialize disassembler: {e}"))?;
    let instructions = cs.disasm_all(code, base).map_err(|e| format!("Disassembly failed: {e}"))?;
    if instructions.is_empty() { return Ok("No instructions decoded. Check the selected instruction set and address alignment.".into()); }
    let mut output=String::from("Read-only disassembly of the current memory snapshot\n");
    let mut count=0usize;
    for insn in instructions.iter().take(128) {
        let bytes=insn.bytes().iter().map(|b|format!("{b:02X}")).collect::<Vec<_>>().join(" ");
        let _=writeln!(output,"{:016X}  {:<23} {:<9} {}",insn.address(),bytes,insn.mnemonic().unwrap_or(""),insn.op_str().unwrap_or(""));
        count+=1;
    }
    if instructions.len()>count {let _=writeln!(output,"… {} more instruction(s) omitted",instructions.len()-count);}
    output.push_str("\nDecoded bytes are a static interpretation; they do not execute or validate the code.");
    Ok(output)
}
