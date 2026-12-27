// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from vphone-cli's VPhoneGuestComponents/Shared/InjectionEnvironment.h (MIT License).
#pragma once

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int idroidLibraryReadable(uint32_t bit, const char *path) {
#ifndef IDROID_TEST_LIBRARY_DIR
    static uint32_t presentMask;
    uint32_t mask = __atomic_load_n(&presentMask, __ATOMIC_RELAXED);
    if (mask & bit)
        return 1;
    if (access(path, R_OK) == 0) {
        __atomic_fetch_or(&presentMask, bit, __ATOMIC_RELAXED);
        return 1;
    }
    return 0;
#else
    (void)bit;
    return access(path, R_OK) == 0;
#endif
}

#ifndef IDROID_SYSTEM_HOOK
#define IDROID_SYSTEM_HOOK "/usr/lib/SystemHook-idroid.dylib"
#endif

#ifndef IDROID_STATUS_BAR_DYLIB
#define IDROID_STATUS_BAR_DYLIB "/usr/libexec/idroid-status-bar.dylib"
#endif
#ifndef IDROID_CAMERA_ZOOM_DYLIB
#define IDROID_CAMERA_ZOOM_DYLIB "/usr/libexec/idroid-camera-zoom.dylib"
#endif
#ifndef IDROID_MAP_SNAPSHOT_DYLIB
#define IDROID_MAP_SNAPSHOT_DYLIB "/usr/libexec/idroid-map-snapshot.dylib"
#endif
#ifndef IDROID_AIRDROP_DYLIB
#define IDROID_AIRDROP_DYLIB "/usr/libexec/idroid-airdrop.dylib"
#endif
#ifndef IDROID_SENSORS_DYLIB
#define IDROID_SENSORS_DYLIB "/usr/libexec/idroid-sensors.dylib"
#endif

#define IDROID_INSERTED_LIBRARIES_MAX 6

static int idroidPathHasSuffix(const char *path, const char *suffix) {
    size_t length = path ? strlen(path) : 0;
    size_t want = strlen(suffix);
    return length >= want && strcmp(path + length - want, suffix) == 0;
}

typedef struct {
    const char *paths[IDROID_INSERTED_LIBRARIES_MAX];
    size_t count;
} IDroidInsertedLibraries;

static int idroidIsMotionClient(const char *path) {
    if (!path)
        return 0;
    return idroidPathHasSuffix(path, "/Compass.app/Compass") ||
           idroidPathHasSuffix(path, "/Measure.app/Measure");
}

static inline IDroidInsertedLibraries idroidInsertedLibrariesFor(const char *path) {
    IDroidInsertedLibraries result = {{0}, 0};
    if (!path)
        return result;
    const char *const candidates[] = {
        idroidPathHasSuffix(path, "/SpringBoard.app/SpringBoard") &&
                idroidLibraryReadable(1u << 0, IDROID_STATUS_BAR_DYLIB)
            ? IDROID_STATUS_BAR_DYLIB : NULL,
        idroidPathHasSuffix(path, "/Camera.app/Camera") &&
                idroidLibraryReadable(1u << 1, IDROID_CAMERA_ZOOM_DYLIB)
            ? IDROID_CAMERA_ZOOM_DYLIB : NULL,
        idroidPathHasSuffix(path, "/Maps.app/PlugIns/GeneralMapsWidget.appex/GeneralMapsWidget") &&
                idroidLibraryReadable(1u << 2, IDROID_MAP_SNAPSHOT_DYLIB)
            ? IDROID_MAP_SNAPSHOT_DYLIB : NULL,
        idroidPathHasSuffix(path, "/Sharing.framework/PlugIns/AirDrop.appex/AirDrop") &&
                idroidLibraryReadable(1u << 3, IDROID_AIRDROP_DYLIB)
            ? IDROID_AIRDROP_DYLIB : NULL,
        idroidIsMotionClient(path) &&
                idroidLibraryReadable(1u << 4, IDROID_SENSORS_DYLIB)
            ? IDROID_SENSORS_DYLIB : NULL,
    };
    for (size_t index = 0; index < sizeof(candidates) / sizeof(candidates[0]); index++) {
        if (candidates[index] && result.count < IDROID_INSERTED_LIBRARIES_MAX)
            result.paths[result.count++] = candidates[index];
    }
    return result;
}

typedef struct {
    char **values;
    char *hook;
    char *root;
} IDroidInjectionEnvironment;

static const char *idroidEnvValue(char *const env[], const char *name) {
    if (!env)
        return NULL;
    size_t length = strlen(name);
    for (size_t i = 0; env[i]; i++) {
        if (strncmp(env[i], name, length) == 0 && env[i][length] == '=')
            return env[i] + length + 1;
    }
    return NULL;
}

static int idroidEnvIsOne(char *const env[], const char *name) {
    const char *value = idroidEnvValue(env, name);
    return value && strcmp(value, "1") == 0;
}

static inline int idroidInjectionDisabled(char *const env[]) {
    return idroidEnvIsOne(env, "DISABLE_TWEAKS") ||
           idroidEnvIsOne(env, "_SafeMode") ||
           idroidEnvIsOne(env, "_MSSafeMode");
}

static int idroidListHasPath(const char *paths, const char *library) {
    if (!paths || !library)
        return 0;
    const size_t length = strlen(library);
    for (const char *start = paths; *start;) {
        const char *end = strchr(start, ':');
        size_t count = end ? (size_t)(end - start) : strlen(start);
        if (count == length && strncmp(start, library, count) == 0)
            return 1;
        if (!end)
            break;
        start = end + 1;
    }
    return 0;
}

static IDroidInjectionEnvironment idroidInsertHookLibraries(char *const env[], const char *root,
                                                            const char *const extras[], size_t extraCount) {
    IDroidInjectionEnvironment result = {0};
    size_t count = 0;
    size_t dyld = (size_t)-1;
    size_t jbRoot = (size_t)-1;
    if (env) {
        while (count < 4096 && env[count]) {
            if (strncmp(env[count], "DYLD_INSERT_LIBRARIES=", 22) == 0)
                dyld = count;
            if (strncmp(env[count], "IDROID_JB_ROOT=", 15) == 0)
                jbRoot = count;
            count++;
        }
        if (count == 4096)
            return result;
    }
    const char *existing = dyld == (size_t)-1 ? NULL : env[dyld] + 22;
    int addHook = !idroidListHasPath(existing, IDROID_SYSTEM_HOOK);
    const char *adding[IDROID_INSERTED_LIBRARIES_MAX];
    size_t addCount = 0;
    for (size_t index = 0; extras && index < extraCount && addCount < IDROID_INSERTED_LIBRARIES_MAX; index++) {
        const char *extra = extras[index];
        if (!extra || !*extra || strcmp(extra, IDROID_SYSTEM_HOOK) == 0 || idroidListHasPath(existing, extra))
            continue;
        int repeated = 0;
        for (size_t earlier = 0; earlier < addCount; earlier++)
            repeated = repeated || strcmp(adding[earlier], extra) == 0;
        if (!repeated)
            adding[addCount++] = extra;
    }
    int addExtra = addCount > 0;
    int addRoot = root && *root &&
                  (jbRoot == (size_t)-1 || strcmp(env[jbRoot] + 15, root) != 0);
    if (!addHook && !addExtra && !addRoot)
        return result;
    if (addHook || addExtra) {
        size_t size = strlen("DYLD_INSERT_LIBRARIES=") + 1;
        if (addHook)
            size += strlen(IDROID_SYSTEM_HOOK) + 1;
        for (size_t index = 0; index < addCount; index++)
            size += strlen(adding[index]) + 1;
        if (existing && *existing)
            size += strlen(existing) + 1;
        result.hook = malloc(size);
        if (!result.hook)
            return result;
        int written = snprintf(result.hook, size, "DYLD_INSERT_LIBRARIES=");
        int listed = 0;
        if (addHook) {
            written += snprintf(result.hook + written, size - (size_t)written, "%s", IDROID_SYSTEM_HOOK);
            listed = 1;
        }
        for (size_t index = 0; index < addCount; index++) {
            written += snprintf(result.hook + written, size - (size_t)written, "%s%s",
                                listed ? ":" : "", adding[index]);
            listed = 1;
        }
        if (existing && *existing)
            snprintf(result.hook + written, size - (size_t)written, ":%s", existing);
    }
    if (addRoot) {
        size_t size = strlen("IDROID_JB_ROOT=") + strlen(root) + 1;
        result.root = malloc(size);
        if (!result.root) {
            free(result.hook);
            return (IDroidInjectionEnvironment){0};
        }
        snprintf(result.root, size, "IDROID_JB_ROOT=%s", root);
    }
    const int addLibraries = addHook || addExtra;
    result.values = calloc(count + (addLibraries && dyld == (size_t)-1) +
                               (addRoot && jbRoot == (size_t)-1) + 1, sizeof(char *));
    if (!result.values) {
        free(result.hook);
        free(result.root);
        return (IDroidInjectionEnvironment){0};
    }
    for (size_t i = 0; i < count; i++)
        result.values[i] = addLibraries && i == dyld ? result.hook :
                           addRoot && i == jbRoot ? result.root : env[i];
    if (addLibraries && dyld == (size_t)-1)
        result.values[count++] = result.hook;
    if (addRoot && jbRoot == (size_t)-1)
        result.values[count] = result.root;
    return result;
}

static inline IDroidInjectionEnvironment idroidInsertHooksFor(char *const env[], const char *root,
                                                              const IDroidInsertedLibraries *libraries) {
    return idroidInsertHookLibraries(env, root, libraries ? libraries->paths : NULL,
                                     libraries ? libraries->count : 0);
}

static inline void idroidFreeEnvironment(IDroidInjectionEnvironment *environment) {
    free(environment->values);
    free(environment->hook);
    free(environment->root);
}
