idf_component_register(
    SRCS "pqcard_sb_guard.c"
    REQUIRES bootloader_support log hal soc efuse
)

if(CONFIG_SECURE_BOOT_V2_ENABLED)
    idf_component_set_property(${COMPONENT_NAME} WHOLE_ARCHIVE ON)
    target_link_libraries(
        ${COMPONENT_LIB}
        INTERFACE
        "-u" "__wrap_esp_secure_boot_v2_permanently_enable"
        "-Wl,--wrap=esp_secure_boot_v2_permanently_enable"
    )
endif()
