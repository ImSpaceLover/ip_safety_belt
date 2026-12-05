cmake_minimum_required(VERSION 3.20)
project(ip_safety_belt VERSION 2.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(IPSB_BUILD_TESTS "Build unit tests" ON)

if(MSVC)
  add_compile_options(/W4 /permissive- /utf-8 /EHsc)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
else()
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# ---------------------------------------------------------------------------
# Portable core: policy engine, DNS attribution, rules, trust, state.
# ---------------------------------------------------------------------------
add_library(ipsb_core STATIC
  src/core/ip_address.cpp
  src/core/domain.cpp
  src/core/dns_message.cpp
  src/core/dns_cache.cpp
  src/core/rules.cpp
  src/core/network.cpp
  src/core/policy.cpp
  src/core/public_ip.cpp
  src/core/event_log.cpp
  src/core/state_store.cpp
  src/core/tls_client_hello.cpp
  src/core/dns_client_events.cpp
  src/core/enforcement_plan.cpp
    src/core/proxy.cpp
)
target_include_directories(ipsb_core PUBLIC src)
target_compile_definitions(ipsb_core PUBLIC IPSB_VERSION="${PROJECT_VERSION}" IPSB_VERSION_W=L"${PROJECT_VERSION}")

# ---------------------------------------------------------------------------
# Windows phase 1: interface discovery, route monitoring, public IP, CLI.
# ---------------------------------------------------------------------------
if(WIN32)
  add_library(ipsb_platform_win STATIC
    src/platform/windows/win_util.cpp
    src/platform/windows/win_interfaces.cpp
    src/platform/windows/win_routes.cpp
    src/platform/windows/win_net_monitor.cpp
    src/platform/windows/win_public_ip.cpp
    src/platform/windows/win_resolver.cpp
    src/platform/windows/win_dns_etw.cpp
    src/platform/windows/win_wfp.cpp
    src/platform/windows/win_connections.cpp
    src/platform/windows/win_dns_forwarder.cpp
    src/platform/windows/win_nrpt.cpp
    src/platform/windows/win_proxy.cpp
  )
  target_link_libraries(ipsb_platform_win PUBLIC ipsb_core iphlpapi ws2_32 winhttp dnsapi fwpuclnt tdh advapi32 wtsapi32)
  target_compile_definitions(ipsb_platform_win PUBLIC _WIN32_WINNT=0x0A00 WINVER=0x0A00 UNICODE _UNICODE
                                                     WIN32_LEAN_AND_MEAN NOMINMAX)

  add_library(ipsb_app STATIC src/app/app.cpp)
  target_link_libraries(ipsb_app PUBLIC ipsb_platform_win)

  add_executable(ipsb-netdiag src/tools/netdiag.cpp)
  target_link_libraries(ipsb-netdiag PRIVATE ipsb_app)
  if(MINGW)
    target_link_options(ipsb-netdiag PRIVATE -static -municode)
  endif()
  install(TARGETS ipsb-netdiag RUNTIME DESTINATION bin)

  # ipsb.exe: Windows service + tray icon + settings window + installer.
  enable_language(RC)
  configure_file(src/gui/ipsb_version.h.in ${CMAKE_CURRENT_BINARY_DIR}/gen/ipsb_version.h @ONLY)
  add_executable(ipsb WIN32
    src/gui/main.cpp
    src/gui/service.cpp
    src/gui/installer.cpp
    src/gui/ui.cpp
    src/gui/i18n.cpp
    src/gui/ipsb.rc
  )
  target_include_directories(ipsb PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/gen src/gui)
  target_link_libraries(ipsb PRIVATE ipsb_app comctl32 shell32 ole32 uuid gdi32 user32 gdiplus dwmapi uxtheme)
  if(MINGW)
    target_link_options(ipsb PRIVATE -static -municode)
  endif()
  if(MSVC)
    target_link_options(ipsb PRIVATE /MANIFEST:NO)  # the .rc embeds ipsb.manifest
  endif()
  install(TARGETS ipsb RUNTIME DESTINATION bin)
endif()

if(IPSB_BUILD_TESTS)
  enable_testing()
  add_executable(ipsb_tests
    tests/test_main.cpp
    tests/test_ip_address.cpp
    tests/test_domain.cpp
    tests/test_dns.cpp
    tests/test_network.cpp
    tests/test_policy.cpp
    tests/test_public_ip.cpp
    tests/test_state.cpp
    tests/test_tls.cpp
    tests/test_dns_events.cpp
    tests/test_enforcement_plan.cpp
    tests/test_proxy.cpp
  )
  target_link_libraries(ipsb_tests PRIVATE ipsb_core)
  if(MINGW)
    target_link_options(ipsb_tests PRIVATE -static)
  endif()
  add_test(NAME ipsb_tests COMMAND ipsb_tests)
endif()
