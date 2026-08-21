cmake_minimum_required(VERSION 3.13)

include(pico_sdk_import.cmake)

project(pico_usb_serial_blink C CXX ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()

add_executable(pico_usb_serial_blink)

target_compile_definitions(pico_usb_serial_blink PRIVATE
    RC_COUNT=0
    HARDENING=0
    DOUBLE_HARDENING=0

    INLINE_REF_ROUNDKEY_SHARES_S=1
    INLINE_REF_ROUNDKEY_HVPERMS_S=1
    INLINE_SHIFT_ROWS_S=1
    INLINE_MAP_SBOX_S=1

    CALLER_INIT_RCP_COUNT=1
)

target_include_directories(pico_usb_serial_blink PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}
)

target_sources(pico_usb_serial_blink PRIVATE
    main.c
    aes.S
)

target_compile_definitions(pico_usb_serial_blink PRIVATE
    PICO_STDIO_DEFAULT_CRLF=0
)

target_link_libraries(pico_usb_serial_blink PRIVATE
    pico_stdlib
    pico_sha256
    pico_rand
    hardware_pio
)

pico_add_extra_outputs(pico_usb_serial_blink)

pico_enable_stdio_usb(pico_usb_serial_blink 0)
pico_enable_stdio_uart(pico_usb_serial_blink 1)
