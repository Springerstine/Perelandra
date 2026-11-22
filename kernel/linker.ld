/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Higher-half kernel. Limine loads the image at or above this address. */
OUTPUT_ARCH(x86_64)
ENTRY(_start)

SECTIONS
{
    . = 0xffffffff80000000;

    .limine_requests : {
        KEEP(*(.limine_requests_start_marker))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end_marker))
    }

    . = ALIGN(0x1000);

    .text : {
        *(.text .text.*)
    }

    . = ALIGN(0x1000);

    .rodata : {
        *(.rodata .rodata.*)
    }

    . = ALIGN(0x1000);

    .data : {
        *(.data .data.*)
        /* Keep .got here. An orphan .got shares .rodata's page, and Limine
           rejects LOAD segments with different permissions on one page. */
        *(.got .got.*)
        *(.got.plt)
    }

    .bss : {
        *(COMMON)
        *(.bss .bss.*)
    }

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.comment)
        *(.note .note.*)
        *(.llvm_addrsig)
    }
}
