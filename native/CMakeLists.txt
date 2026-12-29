cmake_minimum_required(VERSION 3.16)
project(WidevineHMOS LANGUAGES C CXX)

# Optional: allow standalone CMake builds outside DevEco Studio / Hvigor to locate
# HMS RemoteCommunicationKit headers (<RemoteCommunicationKit/rcp.h>) automatically
# when DEVECO_SDK_HOME or HMS_NATIVE_SYSROOT is provided.
if(DEFINED HMS_NATIVE_SYSROOT AND EXISTS "${HMS_NATIVE_SYSROOT}/usr/include")
    set(_WV_HMOS_HMS_INC "${HMS_NATIVE_SYSROOT}/usr/include")
elseif(DEFINED ENV{DEVECO_SDK_HOME} AND EXISTS "$ENV{DEVECO_SDK_HOME}/default/hms/native/sysroot/usr/include")
    set(_WV_HMOS_HMS_INC "$ENV{DEVECO_SDK_HOME}/default/hms/native/sysroot/usr/include")
elseif(DEFINED OHOS_SDK_NATIVE AND EXISTS "${OHOS_SDK_NATIVE}/../../hms/native/sysroot/usr/include")
    get_filename_component(_WV_HMOS_HMS_INC "${OHOS_SDK_NATIVE}/../../hms/native/sysroot/usr/include" ABSOLUTE)
endif()

# -----------------------------------------------------------------------------
# 1. libwvs.so: Minimal glibc-2.17 -> OHOS musl + libunwind + __udivti3 shim
#    Loaded with RTLD_GLOBAL before libwidevinecdm.so and referenced ahead of
#    libc.so in libwidevinecdm.so's patched DT_NEEDED list so GNU strerror_r
#    overrides OHOS musl's XSI strerror_r.
# -----------------------------------------------------------------------------
add_library(wvs SHARED wv_glibc_shim.c)
target_compile_options(wvs PRIVATE -O2 -Wall -fvisibility=default)
set_target_properties(wvs PROPERTIES
    LINK_FLAGS "-Wl,--export-dynamic-symbol=_Unwind_Backtrace -Wl,--export-dynamic-symbol=_Unwind_DeleteException -Wl,--export-dynamic-symbol=_Unwind_FindEnclosingFunction -Wl,--export-dynamic-symbol=_Unwind_GetDataRelBase -Wl,--export-dynamic-symbol=_Unwind_GetIP -Wl,--export-dynamic-symbol=_Unwind_GetLanguageSpecificData -Wl,--export-dynamic-symbol=_Unwind_GetRegionStart -Wl,--export-dynamic-symbol=_Unwind_GetTextRelBase -Wl,--export-dynamic-symbol=_Unwind_RaiseException -Wl,--export-dynamic-symbol=_Unwind_Resume -Wl,--export-dynamic-symbol=_Unwind_SetGR -Wl,--export-dynamic-symbol=_Unwind_SetIP -Wl,--export-dynamic-symbol=__udivti3"
)
target_link_libraries(wvs PRIVATE m dl unwind)

# -----------------------------------------------------------------------------
# 2. libwidevine_player.so: C++17 1080p Widevine CDM v10 playback kernel
#    (librcp_c HTTP Range + ISO-BMFF/CENC + Widevine CDM + GLES3 + OH_AudioCodec + OHAudio)
# -----------------------------------------------------------------------------
add_library(widevine_player SHARED widevine_player_napi.cpp)
target_compile_features(widevine_player PRIVATE cxx_std_17)
target_compile_options(widevine_player PRIVATE -O2 -Wall)
target_include_directories(widevine_player PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
if(DEFINED _WV_HMOS_HMS_INC)
    target_include_directories(widevine_player PRIVATE "${_WV_HMOS_HMS_INC}")
endif()
target_link_libraries(widevine_player PRIVATE
    ace_napi.z
    hilog_ndk.z
    native_window
    EGL
    GLESv3
    native_media_acodec
    native_media_codecbase
    native_media_core
    ohaudio
    dl
    m
    wvs
)
