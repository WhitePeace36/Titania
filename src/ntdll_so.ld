SECTIONS
{
    .text.wp_ctl : ALIGN(4096) {
        PROVIDE_HIDDEN(__tt_wp_text_start = .);
        *(.text.wp_ctl)
        . = ALIGN(4096);
        PROVIDE_HIDDEN(__tt_wp_text_end = .);
    }
} INSERT AFTER .text;

SECTIONS
{
    .bss.wp_ctl (NOLOAD) : ALIGN(4096) {
        PROVIDE_HIDDEN(__tt_wp_bss_start = .);
        *(.bss.wp_ctl)
        . = ALIGN(4096);
        PROVIDE_HIDDEN(__tt_wp_bss_end = .);
    }
} INSERT AFTER .bss;
