/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Higher-half kernel. Limine loads the image at or above this address. */
OUTPUT_ARCH(x86_64)
ENTRY(_start)

PHDRS
{
    requests PT_LOAD FLAGS(4);
    text     PT_LOAD FLAGS(5);
    rodata   PT_LOAD FLAGS(4);
    data     PT_LOAD FLAGS(6);
}

SECTIONS
{
    . = 0xffffffff80000000;

    .limine_requests : {
        kernel_req_start = .;
        KEEP(*(.limine_requests_start_marker))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end_marker))
        kernel_req_end = .;
    } :requests

    . = ALIGN(0x1000);

    .text : {
        kernel_text_start = .;
        *(.text .text.*)
        kernel_text_end = .;
    } :text

    . = ALIGN(0x1000);

    .rodata : {
        kernel_rodata_start = .;
        *(.rodata .rodata.*)
        kernel_rodata_end = .;
    } :rodata

    . = ALIGN(0x1000);

    .data : {
        kernel_data_start = .;
        *(.data .data.*)
        /* Keep .got here. An orphan .got shares .rodata's page, and Limine
           rejects LOAD segments with different permissions on one page. */
        *(.got .got.*)
        *(.got.plt)
        kernel_data_end = .;
    } :data

    .bss : {
        kernel_bss_start = .;
        *(COMMON)
        *(.bss .bss.*)
        kernel_bss_end = .;
        /* The kernel stack is 64 KiB. The page below it is a guard: this
           image owns the frame, and the kernel page tables leave it
           unmapped. IST stacks are one frame each, with the same kind of
           guard. Stacks grow down, so an overflow writes the guard. */
        . = ALIGN(0x1000);
        kernel_guard_kernel = .;
        . += 0x1000;
        kernel_stack_kernel = .;
        . += 0x10000;
        kernel_stack_top = .;
        kernel_guard_df = .;
        . += 0x1000;
        kernel_stack_df = .;
        . += 0x1000;
        kernel_guard_nmi = .;
        . += 0x1000;
        kernel_stack_nmi = .;
        . += 0x1000;
        kernel_guard_mc = .;
        . += 0x1000;
        kernel_stack_mc = .;
        . += 0x1000;
        kernel_stacks_end = .;
    } :data

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.comment)
        *(.note .note.*)
        *(.llvm_addrsig)
    }
}
