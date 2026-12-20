#pragma once

#if defined(LSPLT_NO_LOG) || defined(LOG_DISABLED)

namespace lsplt::detail {
[[gnu::format(printf, 1, 2)]] static inline void DiscardLog(const char *, ...) noexcept {}
}  // namespace lsplt::detail

#define LSPLT_DISCARD_LOG(fmt, ...)                                                                \
    do {                                                                                           \
        if (false) {                                                                               \
            ::lsplt::detail::DiscardLog(fmt __VA_OPT__(, ) __VA_ARGS__);                           \
        }                                                                                          \
    } while (0)

#define LOGD(...) LSPLT_DISCARD_LOG(__VA_ARGS__)
#define LOGV(...) LSPLT_DISCARD_LOG(__VA_ARGS__)
#define LOGI(...) LSPLT_DISCARD_LOG(__VA_ARGS__)
#define LOGW(...) LSPLT_DISCARD_LOG(__VA_ARGS__)
#define LOGE(...) LSPLT_DISCARD_LOG(__VA_ARGS__)
#define LOGF(...) LSPLT_DISCARD_LOG(__VA_ARGS__)
#define PLOGE(...) LSPLT_DISCARD_LOG(__VA_ARGS__)

#else

#include <android/log.h>

#include <cerrno>
#include <cstring>

#ifndef LOG_TAG
#define LOG_TAG "LSPlt"
#endif

#ifndef NDEBUG
#define LOGD(fmt, ...)                                                                             \
    __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG,                                                \
                        "%s:%d#%s"                                                                 \
                        ": " fmt,                                                                  \
                        __FILE_NAME__, __LINE__, __PRETTY_FUNCTION__ __VA_OPT__(, ) __VA_ARGS__)
#define LOGV(...) __android_log_print(ANDROID_LOG_VERBOSE, LOG_TAG, __VA_ARGS__)
#else
namespace lsplt::detail {
[[gnu::format(printf, 1, 2)]] static inline void DiscardLog(const char *, ...) noexcept {}
}  // namespace lsplt::detail

#define LOGD(fmt, ...)                                                                             \
    do {                                                                                           \
        if (false) {                                                                               \
            ::lsplt::detail::DiscardLog(fmt __VA_OPT__(, ) __VA_ARGS__);                           \
        }                                                                                          \
    } while (0)
#define LOGV(fmt, ...)                                                                             \
    do {                                                                                           \
        if (false) {                                                                               \
            ::lsplt::detail::DiscardLog(fmt __VA_OPT__(, ) __VA_ARGS__);                           \
        }                                                                                          \
    } while (0)
#endif
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGF(...) __android_log_print(ANDROID_LOG_FATAL, LOG_TAG, __VA_ARGS__)
#define PLOGE(fmt, ...)                                                                            \
    LOGE(fmt " failed with %d: %s" __VA_OPT__(, ) __VA_ARGS__, errno, strerror(errno))
#endif
