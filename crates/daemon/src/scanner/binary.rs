//! Static PE / ELF analysis: section entropy, entry point sanity and suspicious imports.

use goblin::elf::program_header::{PF_X, PT_LOAD};
use goblin::elf::section_header::{SHF_ALLOC, SHT_PROGBITS};
use goblin::Object;
use shared_ipc::Finding;

/// Sections smaller than this are too short for a meaningful entropy estimate.
const MIN_ENTROPY_BYTES: usize = 2048;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const PE_INJECTION_IMPORTS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtWriteVirtualMemory",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
];

const ELF_SUSPICIOUS_SYMBOLS: &[&str] =
    &["ptrace", "memfd_create", "process_vm_writev", "fexecve", "init_module", "finit_module"];

const ELF_SUSPICIOUS_STRINGS: &[&str] = &["LD_PRELOAD", "/etc/ld.so.preload", "/proc/self/exe", "/dev/shm/"];

const PACKER_SECTIONS: &[&str] = &[
    "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".MPRESS1", ".MPRESS2", ".petite", ".nsp0", ".nsp1", "PEC2",
    ".themida", ".vmp0", ".vmp1",
];

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn is_executable(data: &[u8]) -> bool {
    data.starts_with(b"MZ") || data.starts_with(b"\x7fELF")
}

pub fn analyze(data: &[u8], entropy_threshold: f64) -> Vec<Finding> {
    match Object::parse(data) {
        Ok(Object::PE(pe)) => analyze_pe(&pe, data, entropy_threshold),
        Ok(Object::Elf(elf)) => analyze_elf(&elf, data, entropy_threshold),
        Ok(_) => Vec::new(),
        Err(_) if is_executable(data) => {
            vec![Finding::AnomalousEntryPoint { detail: "malformed executable headers".into() }]
        }
        Err(_) => Vec::new(),
    }
}

fn slice(data: &[u8], offset: usize, size: usize) -> &[u8] {
    let start = offset.min(data.len());
    let end = offset.saturating_add(size).min(data.len());
    &data[start..end]
}

fn analyze_pe(pe: &goblin::pe::PE, data: &[u8], threshold: f64) -> Vec<Finding> {
    let mut out = Vec::new();

    let entry = pe.entry as usize;
    let mut entry_section = None;
    for section in &pe.sections {
        let name = section.name().unwrap_or("?").to_string();
        if PACKER_SECTIONS.iter().any(|p| name.eq_ignore_ascii_case(p)) {
            out.push(Finding::SuspiciousString { value: format!("packer section {name}") });
        }
        let raw = slice(data, section.pointer_to_raw_data as usize, section.size_of_raw_data as usize);
        if raw.len() >= MIN_ENTROPY_BYTES {
            let entropy = shannon_entropy(raw);
            if entropy > threshold {
                out.push(Finding::HighEntropy { section: name.clone(), entropy: round2(entropy) });
            }
        }
        let start = section.virtual_address as usize;
        let span = (section.virtual_size.max(section.size_of_raw_data)) as usize;
        if entry >= start && entry < start.saturating_add(span) {
            entry_section = Some((name, section.characteristics));
        }
    }

    if entry != 0 {
        match &entry_section {
            None => out.push(Finding::AnomalousEntryPoint {
                detail: format!("entry RVA {entry:#x} lies outside every section"),
            }),
            Some((name, ch)) if ch & IMAGE_SCN_MEM_EXECUTE == 0 => out
                .push(Finding::AnomalousEntryPoint { detail: format!("entry point in non-executable section {name}") }),
            Some((name, ch)) if ch & IMAGE_SCN_MEM_WRITE != 0 => out.push(Finding::AnomalousEntryPoint {
                detail: format!("entry point in writable+executable section {name}"),
            }),
            Some((name, _))
                if pe.sections.len() > 1
                    && pe.sections.last().and_then(|s| s.name().ok()) == Some(name.as_str())
                    && name != ".text" =>
            {
                out.push(Finding::AnomalousEntryPoint { detail: format!("entry point in last section {name}") })
            }
            _ => {}
        }
    }

    let mut seen = std::collections::HashSet::new();
    for import in &pe.imports {
        let name: &str = &import.name;
        if PE_INJECTION_IMPORTS.contains(&name) && seen.insert(name.to_string()) {
            out.push(Finding::SuspiciousImport { name: format!("{}!{}", import.dll, name) });
        }
    }
    out
}

fn analyze_elf(elf: &goblin::elf::Elf, data: &[u8], threshold: f64) -> Vec<Finding> {
    let mut out = Vec::new();

    let mut measured_sections = false;
    for sh in &elf.section_headers {
        // Only loaded sections matter: compressed DWARF and minidebuginfo are high-entropy by design.
        if sh.sh_type != SHT_PROGBITS || sh.sh_flags & u64::from(SHF_ALLOC) == 0 {
            continue;
        }
        let raw = slice(data, sh.sh_offset as usize, sh.sh_size as usize);
        if raw.len() < MIN_ENTROPY_BYTES {
            continue;
        }
        measured_sections = true;
        let entropy = shannon_entropy(raw);
        if entropy > threshold {
            let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("?").to_string();
            out.push(Finding::HighEntropy { section: name, entropy: round2(entropy) });
        }
    }
    // Packed ELF files usually strip section headers; fall back to loadable segments.
    if !measured_sections {
        for (i, ph) in elf.program_headers.iter().enumerate().filter(|(_, p)| p.p_type == PT_LOAD) {
            let raw = slice(data, ph.p_offset as usize, ph.p_filesz as usize);
            if raw.len() >= MIN_ENTROPY_BYTES {
                let entropy = shannon_entropy(raw);
                if entropy > threshold {
                    out.push(Finding::HighEntropy { section: format!("PT_LOAD[{i}]"), entropy: round2(entropy) });
                }
            }
        }
        if elf.section_headers.is_empty() && !elf.program_headers.is_empty() {
            out.push(Finding::AnomalousEntryPoint { detail: "section headers stripped".into() });
        }
    }

    if elf.entry != 0 {
        let in_exec = elf.program_headers.iter().any(|p| {
            p.p_type == PT_LOAD
                && p.p_flags & PF_X != 0
                && elf.entry >= p.p_vaddr
                && elf.entry < p.p_vaddr.saturating_add(p.p_memsz)
        });
        if !in_exec {
            out.push(Finding::AnomalousEntryPoint {
                detail: format!("entry {:#x} outside executable segments", elf.entry),
            });
        } else if let Some(text) =
            elf.section_headers.iter().find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(".text"))
        {
            let outside_text = elf.entry < text.sh_addr || elf.entry >= text.sh_addr.saturating_add(text.sh_size);
            if outside_text && text.sh_size > 0 {
                out.push(Finding::AnomalousEntryPoint { detail: format!("entry {:#x} outside .text", elf.entry) });
            }
        }
    }

    let mut seen = std::collections::HashSet::new();
    for sym in elf.dynsyms.iter() {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if sym.is_import() && ELF_SUSPICIOUS_SYMBOLS.contains(&name) && seen.insert(name) {
                out.push(Finding::SuspiciousImport { name: name.to_string() });
            }
        }
    }

    for needle in ELF_SUSPICIOUS_STRINGS {
        if memmem(data, needle.as_bytes()) {
            out.push(Finding::SuspiciousString { value: (*needle).to_string() });
        }
    }
    if memmem(data, b"UPX!") {
        out.push(Finding::SuspiciousString { value: "UPX packer marker".into() });
    }
    out
}

fn memmem(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[0u8; 4096]), 0.0);
        let uniform: Vec<u8> = (0..=255u8).cycle().take(256 * 64).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-9);
    }
}
