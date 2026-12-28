// SPDX-License-Identifier: MIT OR Apache-2.0

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-arg=-T{dir}/linker.ld");
    println!("cargo:rustc-link-arg=-zmax-page-size=0x1000");
    println!("cargo:rustc-link-arg=-static");
    println!("cargo:rustc-link-arg=-znorelro");

    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let path = std::path::Path::new(&out).join("isr_stubs.s");
    std::fs::write(&path, isr_stubs()).expect("write isr stubs");
}

fn isr_stubs() -> String {
    // CPU pushes an error code for these vectors. Every other stub pushes a zero.
    let has_error = [8, 10, 11, 12, 13, 14, 17, 21, 29, 30];
    let mut asm = String::from(
        "\
.section .text
.global isr_common
isr_common:
    cli
    push rax
    # Clear AC before any kernel handler runs. SMAP is CR4 bit 21.
    mov rax, cr4
    test rax, 0x200000
    jz .Lisr_no_smap
    clac
.Lisr_no_smap:
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    # rbx is callee-saved, so the frame survives exception_entry. rax does not.
    mov rbx, rsp
    # Call with rsp 16-byte aligned. An extra sub 8 would misalign the callee.
    and rsp, -16
    cld
    call exception_entry
    mov rsp, rbx
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    add rsp, 16
    iretq
",
    );
    for vector in 0..256 {
        asm.push_str(&format!(".global isr_{vector}\nisr_{vector}:\n"));
        if !has_error.contains(&vector) {
            asm.push_str("push 0\n");
        }
        asm.push_str(&format!("push {vector}\njmp isr_common\n"));
    }
    asm.push_str(".section .rodata\n.balign 8\n.global isr_addrs\nisr_addrs:\n");
    for vector in 0..256 {
        asm.push_str(&format!(".quad isr_{vector}\n"));
    }
    asm
}
