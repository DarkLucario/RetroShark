//! Graphics & Render Pipeline Inspector (Vulkan, OpenGL ES, DXVK/WineD3D, SPIR-V & GLSL shaders).

use std::fmt::Write;

pub fn inspect_graphics(maps: &str, bytes: &[u8], base: u64) -> String {
    let mut out = String::from("Graphics & Render Pipeline Inspector\n\nLoaded Graphics APIs:\n");
    let mut apis = Vec::new();
    for line in maps.lines() {
        let low = line.to_ascii_lowercase();
        for (needle, label) in [
            ("libvulkan", "Vulkan"),
            ("libglesv3", "OpenGL ES 3"),
            ("libglesv2", "OpenGL ES 2"),
            ("libegl", "EGL"),
            ("d3d11", "Direct3D 11 (DXVK/Wine)"),
            ("d3d9", "Direct3D 9 (WineD3D)"),
            ("dxgi", "DXGI"),
        ] {
            if low.contains(needle) && !apis.contains(&label) {
                apis.push(label);
                let _ = writeln!(out, "  • {label}");
            }
        }
    }
    if apis.is_empty() {
        out.push_str("  (No Vulkan / GLES / D3D libraries detected in maps)\n");
    }

    // Scan current snapshot for SPIR-V magic (0x07230203) and GLSL #version headers
    let mut spirv = 0usize;
    for off in (0..bytes.len().saturating_sub(3)).step_by(4) {
        if u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) == 0x0723_0203 {
            let _ = writeln!(out, "\nSPIR-V Shader Module @ 0x{:X}", base + off as u64);
            spirv += 1;
            if spirv >= 16 { break; }
        }
    }
    if let Some(pos) = bytes.windows(8).position(|w| w == b"#version") {
        let end = (pos + 64).min(bytes.len());
        let preview = String::from_utf8_lossy(&bytes[pos..end]);
        let _ = writeln!(out, "\nGLSL Shader @ 0x{:X}: {}", base + pos as u64, preview.lines().next().unwrap_or(""));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_vulkan_dxvk_and_spirv_shader() {
        let maps = "1000-2000 r-xp 0 00:00 0 /vendor/lib64/libvulkan.so\n3000-4000 r-xp 0 00:00 0 /data/dxvk/d3d11.dll\n";
        let mut buf = vec![0u8; 32];
        buf[8..12].copy_from_slice(&0x0723_0203u32.to_le_bytes());
        let report = inspect_graphics(maps, &buf, 0x5000);
        assert!(report.contains("Vulkan"));
        assert!(report.contains("Direct3D 11"));
        assert!(report.contains("SPIR-V Shader Module @ 0x5008"));
    }
}
