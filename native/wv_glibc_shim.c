/*
 * Minimal glibc-2.17 compatibility shim (libwvs.so) for HarmonyOS NEXT
 * (aarch64-linux-ohos / OHOS musl) Widevine CDM loading.
 *
 * Supplies the 13 missing GLIBC_2.17 symbols required by Google Chrome
 * linux_arm64 libwidevinecdm.so (tested with 4.10.3112.0), overrides XSI
 * strerror_r with GNU char* strerror_r, and re-exports __udivti3 plus the
 * 8 _Unwind_* symbols via OHOS NDK libunwind.a / libclang_rt.builtins.a.
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <locale.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#define strerror_r __ohos_musl_xsi_strerror_r
#include <string.h>
#undef strerror_r
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>

#define WVS_EXPORT __attribute__((visibility("default")))

/* -------------------------------------------------------------------------
 * 1. glibc ctype tables (__ctype_b_loc / tolower / toupper)
 *    Bit layout matches glibc <ctype.h> for little-endian aarch64:
 *      _ISbit(bit) = (bit < 8 ? ((1 << bit) << 8) : ((1 << bit) >> 8))
 * ------------------------------------------------------------------------- */
enum {
    GLIBC_ISupper  = 0x0100,
    GLIBC_ISlower  = 0x0200,
    GLIBC_ISalpha  = 0x0400,
    GLIBC_ISdigit  = 0x0800,
    GLIBC_ISxdigit = 0x1000,
    GLIBC_ISspace  = 0x2000,
    GLIBC_ISprint  = 0x4000,
    GLIBC_ISgraph  = 0x8000,
    GLIBC_ISblank  = 0x0001,
    GLIBC_IScntrl  = 0x0002,
    GLIBC_ISpunct  = 0x0004,
    GLIBC_ISalnum  = 0x0008,
};

static unsigned short g_ctype_b_storage[384];
static int32_t g_ctype_tolower_storage[384];
static int32_t g_ctype_toupper_storage[384];

static const unsigned short *g_ctype_b_ptr = &g_ctype_b_storage[128];
static const int32_t *g_ctype_tolower_ptr = &g_ctype_tolower_storage[128];
static const int32_t *g_ctype_toupper_ptr = &g_ctype_toupper_storage[128];

WVS_EXPORT void *__libc_stack_end = NULL;

__attribute__((constructor))
static void wvs_init(void) {
    /* Initialize C/POSIX locale ctype tables for indices [-128 .. 255]. */
    for (int i = -128; i < 256; ++i) {
        int idx = i + 128;
        unsigned short mask = 0;
        int32_t lo = i;
        int32_t hi = i;

        if (i >= 0 && i <= 127) {
            if (i >= 'A' && i <= 'Z') {
                mask |= GLIBC_ISupper | GLIBC_ISalpha | GLIBC_ISalnum | GLIBC_ISgraph | GLIBC_ISprint;
                lo = i - 'A' + 'a';
            } else if (i >= 'a' && i <= 'z') {
                mask |= GLIBC_ISlower | GLIBC_ISalpha | GLIBC_ISalnum | GLIBC_ISgraph | GLIBC_ISprint;
                hi = i - 'a' + 'A';
            } else if (i >= '0' && i <= '9') {
                mask |= GLIBC_ISdigit | GLIBC_ISxdigit | GLIBC_ISalnum | GLIBC_ISgraph | GLIBC_ISprint;
            }
            if ((i >= 'A' && i <= 'F') || (i >= 'a' && i <= 'f')) {
                mask |= GLIBC_ISxdigit;
            }
            if (i == ' ' || i == '\t') {
                mask |= GLIBC_ISblank;
            }
            if (i == ' ' || (i >= '\t' && i <= '\r')) {
                mask |= GLIBC_ISspace;
            }
            if (i == ' ') {
                mask |= GLIBC_ISprint;
            }
            if (i < 0x20 || i == 0x7f) {
                mask |= GLIBC_IScntrl;
            }
            if ((i >= 0x21 && i <= 0x2f) || (i >= 0x3a && i <= 0x40) ||
                (i >= 0x5b && i <= 0x60) || (i >= 0x7b && i <= 0x7e)) {
                mask |= GLIBC_ISpunct | GLIBC_ISgraph | GLIBC_ISprint;
            }
        }
        g_ctype_b_storage[idx] = mask;
        g_ctype_tolower_storage[idx] = lo;
        g_ctype_toupper_storage[idx] = hi;
    }

    /* Populate __libc_stack_end using pthread_getattr_np if available. */
    pthread_attr_t attr;
    void *stack_addr = NULL;
    size_t stack_size = 0;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        if (pthread_attr_getstack(&attr, &stack_addr, &stack_size) == 0 && stack_addr != NULL) {
            __libc_stack_end = (char *)stack_addr + stack_size;
        }
        pthread_attr_destroy(&attr);
    }
    if (__libc_stack_end == NULL) {
        volatile char anchor = 0;
        uintptr_t p = (uintptr_t)&anchor;
        __libc_stack_end = (void *)((p + 4095UL) & ~4095UL);
    }
}

WVS_EXPORT const unsigned short **__ctype_b_loc(void) {
    return &g_ctype_b_ptr;
}

WVS_EXPORT const int32_t **__ctype_tolower_loc(void) {
    return &g_ctype_tolower_ptr;
}

WVS_EXPORT const int32_t **__ctype_toupper_loc(void) {
    return &g_ctype_toupper_ptr;
}

/* -------------------------------------------------------------------------
 * 2. glibc versioned stat wrappers (__xstat64 / __fxstat64)
 *    OHOS aarch64 struct stat is 128 bytes and matches Linux generic stat64.
 * ------------------------------------------------------------------------- */
WVS_EXPORT int __xstat64(int ver, const char *path, struct stat *buf) {
    (void)ver;
    return stat(path, buf);
}

WVS_EXPORT int __fxstat64(int ver, int fd, struct stat *buf) {
    (void)ver;
    return fstat(fd, buf);
}

/* -------------------------------------------------------------------------
 * 3. C99 sscanf aliases (__isoc99_sscanf / __isoc99_vsscanf)
 * ------------------------------------------------------------------------- */
WVS_EXPORT int __isoc99_vsscanf(const char *s, const char *fmt, va_list ap) {
    return vsscanf(s, fmt, ap);
}

WVS_EXPORT int __isoc99_sscanf(const char *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int ret = vsscanf(s, fmt, ap);
    va_end(ap);
    return ret;
}

/* -------------------------------------------------------------------------
 * 4. Remaining 6 GLIBC_2.17 symbols
 * ------------------------------------------------------------------------- */
WVS_EXPORT size_t __mbrlen(const char *s, size_t n, mbstate_t *ps) {
    return mbrlen(s, n, ps);
}

WVS_EXPORT int __register_atfork(void (*prepare)(void),
                                 void (*parent)(void),
                                 void (*child)(void),
                                 void *dso_handle) {
    (void)dso_handle;
    return pthread_atfork(prepare, parent, child);
}

WVS_EXPORT int pthread_getaffinity_np(pthread_t thread, size_t cpusetsize, cpu_set_t *cpuset) {
    (void)thread;
    if (sched_getaffinity(0, cpusetsize, cpuset) == 0) {
        return 0;
    }
    return errno ? errno : EPERM;
}

WVS_EXPORT long long strtoll_l(const char *nptr, char **endptr, int base, locale_t loc) {
    (void)loc;
    return strtoll(nptr, endptr, base);
}

WVS_EXPORT unsigned long long strtoull_l(const char *nptr, char **endptr, int base, locale_t loc) {
    (void)loc;
    return strtoull(nptr, endptr, base);
}

/* GNU-signature strerror_r (returns char*). libwidevinecdm.so dereferences the
 * return pointer directly (`ldrb w8, [x0]`), whereas musl's XSI strerror_r
 * returns int (0 on success -> NULL deref). Placed before libc.so in DT_NEEDED. */
WVS_EXPORT char *strerror_r(int errnum, char *buf, size_t buflen) {
    const char *msg = strerror(errnum);
    if (!msg) {
        msg = "Unknown error";
    }
    if (buf && buflen > 0) {
        snprintf(buf, buflen, "%s", msg);
        return buf;
    }
    return (char *)msg;
}

/* -------------------------------------------------------------------------
 * 5. Export __udivti3 (hidden in libclang_rt.builtins.a) and force-reference
 *    _Unwind_* from libunwind.a so libwvs.so exports all 9 GCC_3.0 symbols.
 * ------------------------------------------------------------------------- */
WVS_EXPORT unsigned __int128 __udivti3(unsigned __int128 n, unsigned __int128 d) {
    if (d == 0) {
        return 0;
    }
    unsigned __int128 q = 0;
    unsigned __int128 r = 0;
    for (int i = 127; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) {
            r -= d;
            q |= ((unsigned __int128)1 << i);
        }
    }
    return q;
}

extern void _Unwind_DeleteException(void *);
extern uintptr_t _Unwind_GetIP(void *);
extern uintptr_t _Unwind_GetLanguageSpecificData(void *);
extern uintptr_t _Unwind_GetRegionStart(void *);
extern int _Unwind_RaiseException(void *);
extern void _Unwind_Resume(void *);
extern void _Unwind_SetGR(void *, int, uintptr_t);
extern void _Unwind_SetIP(void *, uintptr_t);

__attribute__((used))
static const void *const g_keep_unwind_and_builtins[] = {
    (const void *)&_Unwind_DeleteException,
    (const void *)&_Unwind_GetIP,
    (const void *)&_Unwind_GetLanguageSpecificData,
    (const void *)&_Unwind_GetRegionStart,
    (const void *)&_Unwind_RaiseException,
    (const void *)&_Unwind_Resume,
    (const void *)&_Unwind_SetGR,
    (const void *)&_Unwind_SetIP,
};
