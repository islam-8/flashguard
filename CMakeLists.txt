cmake_minimum_required(VERSION 3.16)
project(flashguard VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(FG_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(FG_COVERAGE "Build with gcov coverage instrumentation" OFF)
option(FG_WERROR "Treat compiler warnings as errors" ON)

# ---------------------------------------------------------------------------
# Warning / hardening flags shared by every target
# ---------------------------------------------------------------------------
add_library(fg_flags INTERFACE)
target_compile_options(fg_flags INTERFACE
  -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes
  -Wcast-align -Wpointer-arith -Wundef -Wformat=2 -Wno-unused-parameter
  -fno-common -ffunction-sections -fdata-sections)
if(FG_WERROR)
  target_compile_options(fg_flags INTERFACE -Werror)
endif()
if(FG_SANITIZE)
  target_compile_options(fg_flags INTERFACE -fsanitize=address,undefined
    -fno-sanitize-recover=undefined -fno-omit-frame-pointer -O1 -g)
  target_link_options(fg_flags INTERFACE -fsanitize=address,undefined)
endif()
if(FG_COVERAGE)
  target_compile_options(fg_flags INTERFACE --coverage -O0 -g)
  target_link_options(fg_flags INTERFACE --coverage)
endif()
target_include_directories(fg_flags INTERFACE ${CMAKE_SOURCE_DIR}/include)

# ---------------------------------------------------------------------------
# Crypto primitives (bootloader-safe: no private-key operations)
# ---------------------------------------------------------------------------
add_library(fg_crypto STATIC
  src/crypto/fg_sha256.c
  src/crypto/fg_sha512.c
  src/crypto/fg_crc32.c
  src/crypto/fg_cmac.c
  src/crypto/fg_ed25519.c)
target_link_libraries(fg_crypto PUBLIC fg_flags)

# ---------------------------------------------------------------------------
# Protocol stack and simulator (more targets are appended below)
# ---------------------------------------------------------------------------
add_library(fg_proto STATIC src/proto/fg_isotp.c src/proto/fg_uds.c)
target_link_libraries(fg_proto PUBLIC fg_flags)

# Bootloader core: boot control block, image verification, boot manager (more sources added below)
add_library(fg_boot STATIC
  src/boot/fg_meta.c
  src/boot/fg_image.c
  src/boot/fg_boot.c
  src/boot/fg_sa.c
  src/boot/fg_prog.c
  src/boot/fg_bl.c)
target_link_libraries(fg_boot PUBLIC fg_crypto fg_proto fg_flags)

# Host-only signing (never linked into the bootloader library)
add_library(fg_sign STATIC src/crypto/fg_ed25519_sign.c)
target_link_libraries(fg_sign PUBLIC fg_crypto)

# Host-side image builder and TEST-ONLY keys
add_library(fg_imgbuild STATIC tools/fg_imgbuild.c)
target_include_directories(fg_imgbuild PUBLIC ${CMAKE_SOURCE_DIR}/tools)
target_link_libraries(fg_imgbuild PUBLIC fg_sign fg_boot)

# Simulated MCU platform: flash, OTP, CAN, HAL glue and the safety oracle
add_library(fg_sim STATIC
  sim/sim_power.c sim/sim_flash.c sim/sim_otp.c sim/sim_can.c sim/sim_platform.c
  sim/sim_provision.c sim/sim_app.c sim/sim_ecu.c sim/sim_world.c
  sim/sim_flasher.c)
target_include_directories(fg_sim PUBLIC ${CMAKE_SOURCE_DIR}/sim)
target_link_libraries(fg_sim PUBLIC fg_boot fg_imgbuild fg_flags)

# Tools: signed-image builder / inspector and the real-time virtual ECU
add_executable(fg_imgtool tools/fg_imgtool.c)
target_link_libraries(fg_imgtool PRIVATE fg_imgbuild fg_sim)

add_executable(fg_ecu_sim tools/fg_ecu_sim.c)
target_link_libraries(fg_ecu_sim PRIVATE fg_sim)

add_executable(fg_crypto_cli tests/crosscheck/fg_crypto_cli.c)
target_link_libraries(fg_crypto_cli PRIVATE fg_sign)

enable_testing()

# ---------------------------------------------------------------------------
# Unit tests (one executable per suite, each registered with CTest)
# ---------------------------------------------------------------------------
function(fg_add_c_test name src)
  add_executable(${name} ${src})
  target_link_libraries(${name} PRIVATE ${ARGN})
  add_test(NAME ${name} COMMAND ${name})
endfunction()

fg_add_c_test(test_sim_flash tests/unit/test_sim_flash.c fg_sim)
fg_add_c_test(test_sim_can tests/unit/test_sim_can.c fg_sim)
fg_add_c_test(test_isotp_rx tests/unit/test_isotp_rx.c fg_proto fg_sim)
fg_add_c_test(test_isotp_tx tests/unit/test_isotp_tx.c fg_proto fg_sim)
fg_add_c_test(test_uds_core tests/unit/test_uds_core.c fg_proto)
fg_add_c_test(test_bcb_codec tests/unit/test_bcb_codec.c fg_boot)
fg_add_c_test(test_meta_log tests/unit/test_meta_log.c fg_sim)
fg_add_c_test(test_image tests/unit/test_image.c fg_sim)
fg_add_c_test(test_boot_manager tests/unit/test_boot_manager.c fg_sim)
fg_add_c_test(test_boot_cuts tests/unit/test_boot_cuts.c fg_sim)

# ---------------------------------------------------------------------------
# Integration tests: tester <-> virtual CAN <-> ECU (bootloader + application)
# ---------------------------------------------------------------------------
fg_add_c_test(test_flash_flow tests/integration/test_flash_flow.c fg_sim)
target_include_directories(test_flash_flow PRIVATE ${CMAKE_SOURCE_DIR}/tests/integration)
fg_add_c_test(test_bl_security tests/integration/test_bl_security.c fg_sim)
target_include_directories(test_bl_security PRIVATE ${CMAKE_SOURCE_DIR}/tests/integration)
fg_add_c_test(test_bl_update_rules tests/integration/test_bl_update_rules.c fg_sim)
target_include_directories(test_bl_update_rules PRIVATE ${CMAKE_SOURCE_DIR}/tests/integration)
fg_add_c_test(test_update_power_loss tests/integration/test_update_power_loss.c fg_sim)
target_include_directories(test_update_power_loss PRIVATE ${CMAKE_SOURCE_DIR}/tests/integration)

# ---------------------------------------------------------------------------
# Python suites: crypto and image cross-checks against OpenSSL, and the system tests that drive the
# real-time virtual ECU (fg_ecu_sim) with python-can, can-isotp and udsoncan.
# They are timing based (the ECU's timers run on the wall clock), so they never run in parallel with
# anything else, and the mutation check leaves them out (ctest -LE python).
# ---------------------------------------------------------------------------
option(FG_PYTHON_TESTS "Register the pytest suites with CTest when their dependencies are installed" ON)
if(FG_PYTHON_TESTS)
  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    execute_process(COMMAND ${Python3_EXECUTABLE} -c "import pytest"
                    RESULT_VARIABLE FG_PY_PYTEST OUTPUT_QUIET ERROR_QUIET)
    execute_process(COMMAND ${Python3_EXECUTABLE} -c "import pytest, can, isotp, udsoncan, cryptography"
                    RESULT_VARIABLE FG_PY_DEPS OUTPUT_QUIET ERROR_QUIET)
  endif()
  # target-code hygiene: needs nothing but pytest (and clang with the ARM/RISC-V backends to cross-build;
  # without it the cross checks are skipped, which CTest reports as "Skipped")
  if(Python3_FOUND AND FG_PY_PYTEST EQUAL 0)
    add_test(NAME pytest_hygiene
             COMMAND ${Python3_EXECUTABLE} -m pytest -q -p no:cacheprovider ${CMAKE_SOURCE_DIR}/tests/hygiene
             WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    set_tests_properties(pytest_hygiene PROPERTIES LABELS python TIMEOUT 600)
  endif()
  if(Python3_FOUND AND FG_PY_DEPS EQUAL 0)
    foreach(suite crosscheck system)
      add_test(NAME pytest_${suite}
               COMMAND ${Python3_EXECUTABLE} -m pytest -q -p no:cacheprovider ${CMAKE_SOURCE_DIR}/tests/${suite}
               WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
      set_tests_properties(pytest_${suite} PROPERTIES
        LABELS python RUN_SERIAL TRUE TIMEOUT 900
        ENVIRONMENT "FG_BUILD_DIR=${CMAKE_BINARY_DIR}")
    endforeach()
  else()
    message(STATUS "pytest suites not registered: need python3 with pytest, python-can, can-isotp, udsoncan, cryptography")
  endif()
endif()
