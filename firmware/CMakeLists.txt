# nRF54L15 DK — nRF Connect SDK / Zephyr project
#
# Build:
#   west build -b nrf54l15dk/nrf54l15/cpuapp -p always

cmake_minimum_required(VERSION 3.20.0)
find_package(ZEPHYR REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(pq_ble_gatt_skeleton)

set(MLKEM_NATIVE_DIR
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mlkem-native/mlkem
)

target_sources(app PRIVATE ${MLKEM_NATIVE_DIR}/mlkem_native.c)
if(CONFIG_PQ_PROFILE_V12_SECURITY OR CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
    target_sources(app PRIVATE src/v12_main.c src/pq_v12.c src/pq_v1_security.c)
    target_sources_ifdef(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH app PRIVATE
        src/pq_v13.c
        src/pq_v13_provision.c
    )
else()
    target_sources(app PRIVATE
        src/main.c
        src/mlkem_session.c
        src/mlkem_selftest.c
        src/pq_secure_channel.c
        src/pq_phase5.c
        src/pq_phase6.c
        src/pq_phase7.c
    )
endif()

# v1.0 profile (firmware/v1_smp_l4_mlkem.conf): BLE SMP Security Mode 1
# Level 4 gating, Numeric Comparison UI and the PQV1 control framing.
target_sources_ifdef(CONFIG_PQ_PROFILE_V10_SMP_L4_MLKEM app PRIVATE
    src/pq_v1_security.c
    src/pq_v1_frame.c
    src/pq_v1_cp2.c
    src/pq_v1_cp3.c
    src/pq_v1_cp4.c
)
target_sources_ifdef(CONFIG_PQ_PROFILE_V11_SMP_L4_MLKEM_RESUME app PRIVATE
    src/pq_v1_security.c
    src/pq_v1_cp2.c
)
target_sources_ifdef(CONFIG_PQ_RESUMPTION app PRIVATE
    src/pq_resume.c src/pq_resume_service.c
    src/pq_v1_frame.c src/pq_v1_cp3.c src/pq_v1_cp4.c
)

target_include_directories(app PRIVATE
    ${MLKEM_NATIVE_DIR}
)

# ML-KEM-768 portable-C integration. Runtime KeyGen supplies production
# randomness to the deterministic API; the randomized mlkem-native wrapper is
# intentionally omitted so the vendored source needs no platform RNG shim.
# Native arithmetic and FIPS-202 backends are intentionally not enabled.
target_compile_definitions(app PRIVATE
    MLK_CONFIG_PARAMETER_SET=768
    MLK_CONFIG_NO_RANDOMIZED_API
    MLK_CONFIG_NAMESPACE_PREFIX=pqble_mlkem
    MLK_CONFIG_INTERNAL_API_QUALIFIER=static
)
