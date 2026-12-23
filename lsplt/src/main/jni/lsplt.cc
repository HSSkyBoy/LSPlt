#include "include/lsplt.hpp"

#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "elf_util.hpp"
#include "logging.hpp"
#include "syscall.hpp"

namespace {

inline uintptr_t PageSize() noexcept {
    static std::atomic<uintptr_t> cached{0};
    uintptr_t ps = cached.load(std::memory_order_relaxed);
    if (ps != 0) return ps;
    const long raw = sysconf(_SC_PAGESIZE);
    ps = (raw > 0 && (static_cast<uintptr_t>(raw) & (static_cast<uintptr_t>(raw) - 1)) == 0)
             ? static_cast<uintptr_t>(raw)
             : 4096u;
    cached.store(ps, std::memory_order_relaxed);
    return ps;
}

inline char *PageStart(uintptr_t addr) noexcept {
    return reinterpret_cast<char *>(addr & ~(PageSize() - 1));
}

inline char *PageEnd(uintptr_t addr) noexcept {
    const uintptr_t ps = PageSize();
    return reinterpret_cast<char *>((addr & ~(ps - 1)) + ps);
}

inline void FlushCache(uintptr_t addr, size_t len) noexcept {
    if (len == 0) return;
    __builtin___clear_cache(PageStart(addr), PageEnd(addr + len - 1));
}

inline void WipeString(std::string &s) noexcept {
    if (s.empty()) return;
    volatile char *p = s.data();
    for (size_t i = 0; i < s.size(); ++i) {
        p[i] = '\0';
    }
    s.clear();
}

// Live permissions of the page holding `addr`, from /proc/self/maps, or -1 if unknown.
// Cached MapInfo perms go stale the moment another hook engine re-protects the page, and
// a CAS/exchange on a PROT_READ page faults even when it would not have written.
inline int CurrentPagePerms(uintptr_t addr) noexcept {
    auto *maps = fopen("/proc/self/maps", "re");
    if (!maps) return -1;
    char *line = nullptr;
    size_t cap = 0;
    int result = -1;
    while (getline(&line, &cap, maps) > 0) {
        uintptr_t start = 0, end = 0;
        char perm[5] = {};
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s", &start, &end, perm) != 3) continue;
        if (addr >= start && addr < end) {
            result = 0;
            if (perm[0] == 'r') result |= PROT_READ;
            if (perm[1] == 'w') result |= PROT_WRITE;
            if (perm[2] == 'x') result |= PROT_EXEC;
            break;
        }
    }
    free(line);
    fclose(maps);
    return result;
}

// Temporarily grants PROT_WRITE (without PROT_EXEC) to the single page holding `addr`
// and restores the page's live permissions on scope exit. The live permissions are read
// from /proc/self/maps at Acquire time: another engine may have re-protected the page
// since our MapInfo was scanned, in either direction, without touching the slot value,
// so neither foreign_modified nor the cached perms can decide whether this is needed.
// A foreign engine re-protecting the page between Acquire and the atomic write can still
// fault us; this closes the deterministic case, not that race.
class ScopedPageWrite {
public:
    ScopedPageWrite() = default;
    ~ScopedPageWrite() noexcept {
        if (active_) {
            sys_mprotect(page_, page_size_, restore_prot_);
        }
    }

    ScopedPageWrite(const ScopedPageWrite &) = delete;
    ScopedPageWrite &operator=(const ScopedPageWrite &) = delete;
    ScopedPageWrite(ScopedPageWrite &&) = delete;
    ScopedPageWrite &operator=(ScopedPageWrite &&) = delete;

    [[nodiscard]] bool Acquire(uintptr_t addr) noexcept {
        const int current = CurrentPagePerms(addr);
        if (current < 0) {
            LOGW("cannot read live perms for page %p", PageStart(addr));
            return false;
        }
        if (!(current & PROT_READ) || (current & PROT_EXEC)) {
            LOGW("refusing to patch page %p with live perms=%d", PageStart(addr), current);
            return false;
        }
        const int rw_prot = (current & ~PROT_EXEC) | PROT_READ | PROT_WRITE;
        if (rw_prot == current) return true;
        page_ = PageStart(addr);
        page_size_ = PageSize();
        restore_prot_ = current;
        if (sys_mprotect(page_, page_size_, rw_prot) != 0) {
            PLOGE("mprotect page %p", page_);
            return false;
        }
        active_ = true;
        return true;
    }

private:
    void *page_ = nullptr;
    size_t page_size_ = 0;
    int restore_prot_ = 0;
    bool active_ = false;
};

/*
 * =======================================================================================
 *                            High-Level Data Flow Diagram
 * =======================================================================================
 *
 * This diagram shows the journey from a user's hook request to the final state
 * managed by the global 'hook_info' object.
 *
 *
 *  +-----------------------------+
 *  | 1. User's Hook Requests     |
 *  | (std::vector<HookRequest>) |
 *  |                             |
 *  | [dev, inode, "read",  cb1]  |
 *  | [dev, inode, "write", cb2]  |
 *  +-------------+---------------+
 *                |
 *                |
 *                v
 *  +-------------+---------------+      +--------------------------------+
 *  | 2. CommitHook()             |      | /proc/self/maps                |
 *  |                             +<-----+ (Scanned to find loaded libs)  |
 *  |   - ScanHookInfo()          |      +--------------------------------+
 *  |   - Filter()                |
 *  |   - Merge()                 |
 *  |   - DoHook()                |
 *  +-------------+---------------+
 *                |
 *                |
 *                v
 *  +---------------------------------------------------------------------------------+
 *  | 3. Global State: 'hook_info' (HookInfos -> std::map<start_addr, HookInfo>)      |
 *  |                                                                                 |
 *  |  Key (start_addr)     Value (HookInfo Object)                                   |
 *  | +------------------+----------------------------------------------------------+ |
 *  | | 0x7f... (libc)   | HookInfo for libc (Contains active hook details)         | |
 *  | +------------------+----------------------------------------------------------+ |
 *  | | 0x7f... (ld.so)  | HookInfo for ld.so (No matching hooks, may be empty)     | |
 *  | +------------------+----------------------------------------------------------+ |
 *  | | ...              | ...                                                      | |
 *  | +------------------+----------------------------------------------------------+ |
 *  +---------------------------------------------------------------------------------+
 *
 */

struct HookRequest {
    dev_t dev;
    ino_t inode;
    std::pair<uintptr_t, uintptr_t> offset_range;
    std::string symbol;
    void *callback;
    void **backup;
};

/*
 * =======================================================================================
 *               Detailed `HookInfo` Structure Diagram (Focus on 'backup')
 * =======================================================================================
 *
 * This shows the contents of a single `HookInfo` object for a library (e.g., libc.so.6)
 * where one or more hooks are active. The 'backup' field is central to this state.
 *
 *
 *  HookInfo for libc.so.6 (Address: 0x7fABC000)
 * +--------------------------------------------------------------------+
 * |                                                                    |
 * |  //-- MapInfo fields --//                                          |
 * |  path:  "/usr/lib/libc.so.6"                                       |
 * |  inode: 12345                                                      |
 * |  ...                                                               |
 * |                                                                    |
 * |  //-- Hooking State --//                                           |
 * |                                                                    |
 * |  elf:  std::unique_ptr<Elf> (points to parsed ELF data)            |
 * |                                                                    |
 * |  backup: 0xBAADF00D ---------------------------------------------+ |
 * |       ^                                                            |
 * |       |---- (See full explanation of its roles below) -----------+ |
 * |                                                                    |
 * |  hooks: std::map<uintptr_t, HookSlot>                              |
 * |        (A record of every active hook in this library)             |
 * |        +-----------------------------+---------------------------+ |
 * |        | Key (Address of PLT entry)  | Value {orig, replacement} | |
 * |        +-----------------------------+---------------------------+ |
 * |        | 0x7fABC100 (plt for "read") | {real_read, my_read}      | |
 * |        +-----------------------------+---------------------------+ |
 * |        | 0x7fABC240 (plt for "write")| {real_write, my_write}    | |
 * |        +-----------------------------+---------------------------+ |
 * |                                                                    |
 * +--------------------------------------------------------------------+
 *
 *
 * =======================================================================================
 *                   The Three Critical Roles of the `backup` Field
 * =======================================================================================
 *
 * The `backup` field is more than just a pointer; it's a state machine that governs the
 * entire lifecycle of a hooked library.
 *
 * 1. IT ACTS AS A STATE FLAG:
 *    - If `backup == 0`, it means this library is NOT hooked. The memory at its original
 *      address is the pristine, read-only version from the file on disk.
 *    - If `backup != 0`, it means the library IS actively hooked. It tells us:
 *        a) A writable, private copy of the library now exists at the original address.
 *        b) The pristine, original, read-only memory has been moved to the address
 *           stored in the `backup` field.
 *
 * 2. IT IS THE SOURCE FOR THE FINAL RESTORATION:
 *    - This is its most important role. When the VERY LAST hook is removed from this
 *      library, the `hooks` map becomes empty.
 *    - This emptiness triggers a final `sys_mremap` call that MOVES the pristine memory
 *      segment from the `backup` address BACK to the library's original address.
 *    - This atomically and efficiently restores the library to its exact pre-hook state,
 *      destroying the writable copy and cleaning up all modifications.
 *
 * 3. IT IS THE SOURCE FOR THE INITIAL COPY:
 *    - When the first hook is applied, the kernel first moves the original memory to the
 *      `backup` address.
 *    - The code then immediately `memcpy`s the content FROM this `backup` location TO the
 *      newly created writable mapping at the original address. This populates our
 *      writable "sandbox" with the library's original code.
 *
 */

struct HookSlot {
    uintptr_t original = 0;
    uintptr_t replacement = 0;
    // Symbol this slot was hooked for. Restore matches on it: distinct symbols can share
    // one implementation pointer (IFUNC/weak aliases), so original alone is too wide a key.
    std::string symbol;
};

struct HookInfo : public lsplt::MapInfo {
    std::map<uintptr_t, HookSlot> hooks;
    uintptr_t backup = 0;
    std::shared_ptr<Elf> elf;
    bool self = false;
    bool foreign_modified = false;
    bool backup_prot_none = false;
    bool is_anon_cont = false;
    [[nodiscard]] bool Match(const HookRequest &info) const {
        return info.dev == dev && info.inode == inode && offset >= info.offset_range.first &&
               offset < info.offset_range.second;
    }
};

class HookInfos : public std::map<uintptr_t, HookInfo, std::greater<>> {
public:
    static auto CreateTargetsFromMemoryMaps(std::vector<lsplt::MapInfo> maps) {
        static ino_t kSelfInode = 0;
        static dev_t kSelfDev = 0;
        HookInfos info;
        if (kSelfInode == 0) {
            auto self = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
            for (auto &map : maps) {
                if (self >= map.start && self < map.end) {
                    kSelfInode = map.inode;
                    kSelfDev = map.dev;
                    LOGV("self inode = %lu", kSelfInode);
                    break;
                }
            }
        }
        // A writable library segment's tail (.data/.bss, and sometimes .got.plt) can be COW'd or
        // RELRO-split into a trailing ANONYMOUS mapping that /proc/maps no longer labels with the
        // library path. It still belongs to that library, and a GOT relocation can land in it, so we
        // absorb such an anonymous continuation under the preceding segment's identity to keep it
        // hookable. (Seen on an Android 10 x86_64 emulator: libbinder's RW segment past its first page
        // is anonymous, so the ioctl GOT sat in an anon page that was otherwise skipped and the hook
        // silently failed.) `cont_*` track the running continuation of the last writable file segment.
        uintptr_t cont_end = 0, cont_off = 0;
        dev_t cont_dev = 0;
        ino_t cont_inode = 0;
        std::string cont_path;
        for (auto &map : maps) {
            // we basically only care about r-?p entry
            // and for offset == 0 it's an ELF header
            // and for offset != 0 it's what we hook
            // both of them should not be xom
            const bool anon = map.path.empty() || map.path[0] == '[';
            if (anon && map.is_private && (map.perms & PROT_READ) && (map.perms & PROT_WRITE) &&
                cont_end != 0 && map.start == cont_end) {
                const bool self = cont_inode == kSelfInode && cont_dev == kSelfDev;
                HookInfo hi{{}, {}, 0, nullptr, self, false, false, true};
                hi.start = map.start;
                hi.end = map.end;
                hi.perms = map.perms;
                hi.is_private = true;
                hi.offset = cont_off;
                hi.dev = cont_dev;
                hi.inode = cont_inode;
                hi.path = cont_path;
                cont_off += map.end - map.start;
                cont_end = map.end;
                info.emplace(hi.start, std::move(hi));
                continue;
            }
            if (!map.is_private || !(map.perms & PROT_READ) || anon) {
                cont_end = 0;  // break the continuation chain
                continue;
            }
            auto start = map.start;
            const bool self = map.inode == kSelfInode && map.dev == kSelfDev;
            // Remember a writable file-backed segment so a following anon page can continue it.
            if (map.perms & PROT_WRITE) {
                cont_end = map.end;
                cont_off = map.offset + (map.end - map.start);
                cont_dev = map.dev;
                cont_inode = map.inode;
                cont_path = map.path;
            } else {
                cont_end = 0;
            }
            info.emplace(start, HookInfo{{std::move(map)}, {}, 0, nullptr, self, false, false, false});
        }
        return info;
    }

    // filter out ignored
    void Filter(const std::vector<HookRequest> &register_info) {
        for (auto iter = begin(); iter != end();) {
            const auto &info = iter->second;
            bool matched = false;
            for (const auto &reg : register_info) {
                if (info.Match(reg)) {
                    matched = true;
                    break;
                }
            }
            if (matched) {
                LOGV("match hook info %s:%lu %" PRIxPTR " %" PRIxPTR "-%" PRIxPTR,
                     iter->second.path.data(), iter->second.inode, iter->second.start,
                     iter->second.end, iter->second.offset);
                ++iter;
            } else {
                iter = erase(iter);
            }
        }
    }

    static bool IsAnonMap(const lsplt::MapInfo &m) {
        return m.path.empty() || m.path[0] == '[';
    }

    static bool LibraryStillMapped(const std::vector<lsplt::MapInfo> &maps, const HookInfo &stale) {
        for (const auto &m : maps) {
            if (!IsAnonMap(m) && m.is_private && m.dev == stale.dev && m.inode == stale.inode &&
                m.start != stale.backup) {
                return true;
            }
        }
        return false;
    }

    static bool ReplacedByDifferentFile(const std::vector<lsplt::MapInfo> &maps,
                                        const HookInfo &stale) {
        for (const auto &m : maps) {
            if (!IsAnonMap(m) && m.start != stale.backup && m.start < stale.end &&
                m.end > stale.start && (m.dev != stale.dev || m.inode != stale.inode)) {
                return true;
            }
        }
        return false;
    }

    void Merge(HookInfos &old, const std::vector<lsplt::MapInfo> &all_maps) {
        // merge with old map info
        if (old.empty()) return;
        for (auto &info : old) {
            const auto &stale = info.second;
            if (stale.backup) {
                erase(stale.backup);
            }
            auto drop_stale = [&](const char *new_path) {
                LOGW("mapping at %p changed identity (%s -> %s); dropping stale hook state",
                     reinterpret_cast<void *>(info.first), stale.path.c_str(), new_path);
                if (stale.backup) {
                    sys_munmap(reinterpret_cast<void *>(stale.backup), stale.end - stale.start);
                }
            };
            if (auto iter = find(info.first); iter != end()) {
                const auto &fresh = iter->second;
                const bool same_file = fresh.dev == stale.dev && fresh.inode == stale.inode &&
                                       fresh.offset == stale.offset;
                const bool same_len = (fresh.end - fresh.start) == (stale.end - stale.start);
                if (!fresh.is_anon_cont) {
                    if (same_file && (same_len || stale.backup == 0)) {
                        iter->second = std::move(info.second);
                    } else if (stale.backup || !stale.hooks.empty()) {
                        drop_stale(fresh.path.c_str());
                    }
                } else {
                    if (((stale.backup != 0 || stale.foreign_modified) &&
                         LibraryStillMapped(all_maps, stale)) ||
                        (same_file && same_len)) {
                        iter->second = std::move(info.second);
                    } else if (stale.backup || !stale.hooks.empty()) {
                        drop_stale(fresh.path.c_str());
                    }
                }
            } else if (stale.backup || !stale.hooks.empty()) {
                if (ReplacedByDifferentFile(all_maps, stale)) {
                    drop_stale("<replaced>");
                } else {
                    emplace(info.first, std::move(info.second));
                }
            }
        }
    }

    /**
     * =======================================================================================
     *                      Memory Remapping and Hooking Mechanism
     * =======================================================================================
     *
     * The following diagram illustrates the state of a process's address space before
     * and after hooking an PLT entry.
     *
     *
     * A) BEFORE HOOKING
     * -----------------
     * The library exists as a single, read-only, file-backed mapping.
     *
     *    Address Space
     *  +------------------+
     *  | ...              |
     *  +------------------+
     *  | 0x7f1000         | <-- Original R/O mapping of libc.so
     *  |  .text, .got.plt |
     *  |  [PLT for 'read']| --> Points to original 'read' implementation.
     *  +------------------+
     *  | ...              |
     *  +------------------+
     *
     *
     * B) AFTER HOOKING
     * ----------------
     * The memory layout is rearranged into two distinct segments.
     *
     *    Address Space
     *  +------------------+
     *  | ...              |
     *  +------------------+
     *  | 0x7f1000         | <-- (3) New R/W private anonymous mapping.
     *  |  .text, .got.plt |     This is a mutable copy of the original.
     *  |  [PLT for 'read']| --> OVERWRITTEN to point to our callback function.
     *  +------------------+
     *  | ...              |
     *  +------------------+
     *  | 0xBAADF00D       | <-- (1) Original mapping, moved here via mremap.
     *  |  (Backup Address)|     It remains an unmodified, R/O program image.
     *  |  [PLT for 'read']| --> Still points to original 'read'.
     *  +------------------+
     *  | ...              |
     *  +------------------+
     *
     *
     * Sequence of Operations (Referenced in Diagram B):
     * -------------------------------------------------
     * 1. MMAP & MEMCPY: A writable, private anonymous mapping is created at a scratch
     *    address and populated from the still-intact original segment at `0x7f1000`.
     *
     * 2. MREMAP x2: The original, file-backed segment is atomically moved to a new,
     *    kernel-selected address (`0xBAADF00D`) — recorded in `HookInfo.backup` — and the
     *    prepared copy is immediately mremap'd into the address it vacated. Nothing may be
     *    called between the two moves: while `0x7f1000` is a hole, any code in the process
     *    that reaches this library's GOT would fault (see PatchPLTEntry for the arm32 case
     *    where that is every __aeabi_mem* call).
     *
     * 3. OVERWRITE: With a writable copy now in place, the PLT entry for the target
     *    symbol ('read') is safely overwritten with the address of the user's callback.
     *
     * Restoration:
     * ------------
     * When the last hook is removed, this process is efficiently reversed. A single
     * `sys_mremap` call moves the unmodified backup segment from `0xBAADF00D` back to
     * `0x7f1000`, completely discarding the modified, anonymous copy and restoring the
     * process's memory to its original state.
     *
     */

    // True if some GOT slot in this region that we do not track no longer holds the value
    // in the pristine backup: another engine hooked it inside our copy, and mremap'ing the
    // backup over the region would silently remove that hook. Unresolved lazy-binding stubs
    // (PLT JUMP_SLOTs on non-BIND_NOW libraries whose backup value points into this library)
    // are skipped because the linker filling them in is not a foreign hook. Requires the
    // backup to be readable. Without a valid Elf we cannot enumerate slots and report false.
    static bool HasForeignGotSlots(HookInfo &info) {
        if (!info.elf || !info.elf->Valid() || info.backup == 0) return false;
        for (const auto &slot : info.elf->FindAllGotSlots()) {
            const uintptr_t addr = slot.addr;
            if (addr < info.start || info.end <= addr || info.end - addr < sizeof(uintptr_t)) {
                continue;
            }
            if ((addr & (alignof(uintptr_t) - 1)) != 0) continue;
            if (info.hooks.find(addr) != info.hooks.end()) continue;
            const uintptr_t pristine =
                *reinterpret_cast<uintptr_t *>(info.backup + (addr - info.start));
            if (pristine == 0) continue;
            if (slot.is_plt && !info.elf->bind_now() && pristine >= info.elf->base() &&
                pristine < info.elf->load_end()) {
                continue;
            }
            const uintptr_t current =
                __atomic_load_n(reinterpret_cast<uintptr_t *>(addr), __ATOMIC_ACQUIRE);
            if (current != pristine) {
                LOGW("untracked GOT slot %p modified externally (pristine=%p, observed=%p); "
                     "preserving foreign hook",
                     reinterpret_cast<void *>(addr), reinterpret_cast<void *>(pristine),
                     reinterpret_cast<void *>(current));
                return true;
            }
        }
        return false;
    }

    static bool FinalizeBackupIfEmpty(HookInfo &info) {
        if (!info.hooks.empty() || info.self || info.backup == 0) {
            return true;
        }
        const auto len = info.end - info.start;
        if (info.foreign_modified) {
            LOGV("dropping backup %p for foreign-modified region %p",
                 reinterpret_cast<void *>(info.backup), reinterpret_cast<void *>(info.start));
            if (sys_munmap(reinterpret_cast<void *>(info.backup), len) != 0) {
                return false;
            }
            info.backup = 0;
            info.backup_prot_none = false;
            return true;
        }
        auto rehide_backup = [&]() noexcept {
            if (sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_NONE) == 0) {
                info.backup_prot_none = true;
            }
        };
        // Make the backup readable for the foreign-slot scan; restored or re-hidden below.
        if (info.backup_prot_none) {
            if (sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_READ) != 0) {
                PLOGE("read backup %p", reinterpret_cast<void *>(info.backup));
                return false;
            }
            info.backup_prot_none = false;
        }
        if (HasForeignGotSlots(info)) {
            info.foreign_modified = true;
            LOGV("dropping backup %p for foreign-modified region %p",
                 reinterpret_cast<void *>(info.backup), reinterpret_cast<void *>(info.start));
            if (sys_munmap(reinterpret_cast<void *>(info.backup), len) != 0) {
                rehide_backup();
                return false;
            }
            info.backup = 0;
            info.backup_prot_none = false;
            return true;
        }
        LOGV("restore %p from %p", reinterpret_cast<void *>(info.start),
             reinterpret_cast<void *>(info.backup));
        if (info.perms != PROT_READ &&
            sys_mprotect(reinterpret_cast<void *>(info.backup), len, info.perms) != 0) {
            PLOGE("restore backup prot %p", reinterpret_cast<void *>(info.backup));
            rehide_backup();
            return false;
        }
        // Note that we have to always use sys_mremap here, see
        // https://cs.android.com/android/_/android/platform/bionic/+/4200e260d266fd0c176e71fbd720d0bab04b02db
        if (auto *new_addr =
                sys_mremap(reinterpret_cast<void *>(info.backup), len, len,
                           MREMAP_FIXED | MREMAP_MAYMOVE, reinterpret_cast<void *>(info.start));
            new_addr == MAP_FAILED || reinterpret_cast<uintptr_t>(new_addr) != info.start) {
            rehide_backup();
            return false;
        }
        info.backup = 0;
        info.backup_prot_none = false;
        return true;
    }

    bool PatchPLTEntry(uintptr_t addr, uintptr_t callback, uintptr_t *backup,
                       std::string_view symbol = {}, std::shared_ptr<Elf> elf = nullptr,
                       bool is_unhook = false) {
        LOGV("hooking %p", reinterpret_cast<void *>(addr));
        auto iter = lower_bound(addr);
        if (iter == end()) return false;
        // iter.first <= addr (map sorted with std::greater<>)
        auto &info = iter->second;
        // The Elf is parsed on the header segment; the GOT usually lives in another
        // segment's HookInfo, which needs it for the foreign-slot scan at finalize.
        if (elf && !info.elf) info.elf = std::move(elf);
        if (addr < info.start || info.end <= addr || info.end - addr < sizeof(uintptr_t)) {
            return false;
        }
        if ((addr & (alignof(uintptr_t) - 1)) != 0) {
            LOGW("unaligned PLT/GOT slot %p", reinterpret_cast<void *>(addr));
            return false;
        }
        // Never create RWX pages or touch unreadable mappings.
        if (!(info.perms & PROT_READ) || (info.perms & PROT_EXEC)) {
            LOGW("refusing to patch mapping %p with perms=%u",
                 reinterpret_cast<void *>(info.start), info.perms);
            return false;
        }
        const auto len = info.end - info.start;
        auto *the_addr = reinterpret_cast<uintptr_t *>(addr);
        auto hook_iter = info.hooks.find(addr);

        if (hook_iter != info.hooks.end() && hook_iter->second.original == callback) {
            // Read-only pre-check first: x86_64 lock cmpxchg and ARMv8.1+ LSE casal require
            // write permission even on mismatch, so a failing CAS on a page re-protected to
            // PROT_READ by a foreign hook engine would SIGSEGV.
            const uintptr_t expected_replacement = hook_iter->second.replacement;
            const uintptr_t observed = __atomic_load_n(the_addr, __ATOMIC_ACQUIRE);
            if (observed == callback) {
                // Slot already holds the original target; drop tracking without writing.
                if (backup != nullptr) *backup = observed;
                info.hooks.erase(hook_iter);
                return FinalizeBackupIfEmpty(info);
            }
            if (observed != expected_replacement) {
                // A third-party hook overwrote this slot after us; preserve it read-only and
                // never mremap our pristine backup over this mapping.
                LOGW("PLT/GOT slot %p modified externally (expected=%p, observed=%p); preserving "
                     "foreign hook",
                     reinterpret_cast<void *>(addr),
                     reinterpret_cast<void *>(expected_replacement),
                     reinterpret_cast<void *>(observed));
                if (backup != nullptr) *backup = observed;
                info.foreign_modified = true;
                info.hooks.erase(hook_iter);
                return FinalizeBackupIfEmpty(info);
            }

            if (info.self && !(info.perms & PROT_WRITE)) {
                const int new_prot = (info.perms & ~PROT_EXEC) | PROT_READ | PROT_WRITE;
                if (sys_mprotect(reinterpret_cast<void *>(info.start), len, new_prot) != 0) {
                    PLOGE("mprotect self %p", reinterpret_cast<void *>(info.start));
                    return false;
                }
                info.perms = static_cast<uint8_t>(new_prot);
            }
            {
                ScopedPageWrite page_write;
                if (!info.self && !page_write.Acquire(addr)) {
                    return false;
                }
                uintptr_t expected = expected_replacement;
                if (__atomic_compare_exchange_n(the_addr, &expected, callback, false,
                                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    if (backup != nullptr) *backup = expected;
                    FlushCache(addr, sizeof(uintptr_t));
                } else if (expected == callback) {
                    if (backup != nullptr) *backup = expected;
                } else {
                    LOGW("PLT/GOT slot %p modified externally (expected=%p, observed=%p); "
                         "preserving foreign hook",
                         reinterpret_cast<void *>(addr),
                         reinterpret_cast<void *>(expected_replacement),
                         reinterpret_cast<void *>(expected));
                    if (backup != nullptr) *backup = expected;
                    info.foreign_modified = true;
                }
            }
            info.hooks.erase(hook_iter);
            return FinalizeBackupIfEmpty(info);
        }

        if (hook_iter != info.hooks.end() && hook_iter->second.replacement == callback) {
            const uintptr_t observed = __atomic_load_n(the_addr, __ATOMIC_ACQUIRE);
            if (observed == callback) {
                if (backup != nullptr) *backup = hook_iter->second.original;
                if (!symbol.empty()) hook_iter->second.symbol = std::string{symbol};
                return true;
            }
            LOGW("PLT/GOT slot %p modified externally (expected=%p, observed=%p); preserving "
                 "foreign hook",
                 reinterpret_cast<void *>(addr), reinterpret_cast<void *>(callback),
                 reinterpret_cast<void *>(observed));
            info.foreign_modified = true;
            if (backup != nullptr) *backup = observed;
            return false;
        }

        if (hook_iter == info.hooks.end() &&
            __atomic_load_n(the_addr, __ATOMIC_ACQUIRE) == callback) {
            // The slot already holds `callback` but we do not track it.
            // On unhook, succeed without adopting if the slot already matches the backup (or no
            // backup exists); never silently mremap over a live callback.
            if (is_unhook) {
                if (info.backup == 0) {
                    return true;
                }
                bool rehide = false;
                if (info.backup_prot_none) {
                    if (sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_READ) != 0) {
                        PLOGE("read backup %p", reinterpret_cast<void *>(info.backup));
                        return false;
                    }
                    info.backup_prot_none = false;
                    rehide = true;
                }
                const uintptr_t pristine =
                    *reinterpret_cast<uintptr_t *>(info.backup + (addr - info.start));
                if (rehide &&
                    sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_NONE) == 0) {
                    info.backup_prot_none = true;
                }
                if (pristine == callback) {
                    return FinalizeBackupIfEmpty(info);
                }
                LOGW("PLT/GOT slot %p matches unhook target %p but backup holds %p; refusing to "
                     "finalize over live callback",
                     reinterpret_cast<void *>(addr), reinterpret_cast<void *>(callback),
                     reinterpret_cast<void *>(pristine));
                return false;
            }
            // On hook, a previous InvalidateBackup partially failed or another LSPlt instance
            // installed it. Adopt the slot instead of finalizing over the live callback.
            if (info.backup == 0) {
                LOGW("PLT/GOT slot %p already holds callback %p but is untracked and has no "
                     "backup to recover the original from",
                     reinterpret_cast<void *>(addr), reinterpret_cast<void *>(callback));
                return false;
            }
            bool rehide = false;
            if (info.backup_prot_none) {
                if (sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_READ) != 0) {
                    PLOGE("read backup %p", reinterpret_cast<void *>(info.backup));
                    return false;
                }
                info.backup_prot_none = false;
                rehide = true;
            }
            const uintptr_t original =
                *reinterpret_cast<uintptr_t *>(info.backup + (addr - info.start));
            if (rehide &&
                sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_NONE) == 0) {
                info.backup_prot_none = true;
            }
            if (original == callback) {
                LOGW("PLT/GOT slot %p backup also holds callback; cannot adopt",
                     reinterpret_cast<void *>(addr));
                return false;
            }
            info.hooks.emplace(addr, HookSlot{original, callback, std::string{symbol}});
            if (backup != nullptr) *backup = original;
            return true;
        }

        bool freshly_copied = false;
        if (!info.backup && !info.self && !info.foreign_modified) {
            // Reserve a slot for the pristine image; PROT_NONE until mremap fills it in.
            auto *backup_addr = sys_mmap(nullptr, len, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
            LOGD("backup %p to %p", reinterpret_cast<void *>(addr), backup_addr);
            if (backup_addr == MAP_FAILED) return false;

            // Build the writable copy at a scratch address *before* the original mapping is
            // disturbed. The window in which [info.start, info.end) is not backed by the correct
            // data must contain no calls at all: the region we are replacing holds this library's
            // .got/.got.plt, and on arm32 libandroid_runtime.so happens to export the process's
            // only __aeabi_memcpy/__aeabi_memmove/__aeabi_memset (bionic keeps its own hidden),
            // each of which is a bare `b <sym>@plt` through exactly that GOT. So while the region
            // is a hole, an innocuous memcpy or log call anywhere in the process is fatal.
            const int copy_prot = (info.perms & ~PROT_EXEC) | PROT_READ | PROT_WRITE;
            auto *copy_addr =
                sys_mmap(nullptr, len, copy_prot, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (copy_addr == MAP_FAILED) {
                sys_munmap(backup_addr, len);
                return false;
            }
            memcpy(copy_addr, reinterpret_cast<void *>(info.start), len);

            // Swap. Two raw syscalls back to back, nothing in between; MREMAP_DONTUNMAP is not
            // used because the kernel rejects it for the file-backed mapping we always start
            // from, and its fallback path is what opened the hole in the first place.
            if (auto *new_addr = sys_mremap(reinterpret_cast<void *>(info.start), len, len,
                                            MREMAP_FIXED | MREMAP_MAYMOVE, backup_addr);
                new_addr == MAP_FAILED || new_addr != backup_addr) {
                sys_munmap(copy_addr, len);
                sys_munmap(backup_addr, len);
                return false;
            }
            if (auto *new_addr = sys_mremap(copy_addr, len, len, MREMAP_FIXED | MREMAP_MAYMOVE,
                                            reinterpret_cast<void *>(info.start));
                new_addr == MAP_FAILED || reinterpret_cast<uintptr_t>(new_addr) != info.start) {
                // Put the original back, otherwise the whole process dies on its next call
                // through this library's PLT.
                sys_mremap(backup_addr, len, len, MREMAP_FIXED | MREMAP_MAYMOVE,
                           reinterpret_cast<void *>(info.start));
                sys_munmap(copy_addr, len);
                return false;
            }
            info.backup = reinterpret_cast<uintptr_t>(backup_addr);
            freshly_copied = true;
            // Hide the duplicate file-backed VMA as PROT_NONE (---p) until unhook restores it.
            if (sys_mprotect(backup_addr, len, PROT_NONE) == 0) {
                info.backup_prot_none = true;
            }
        }
        if (info.self) {
            // self hooking, no need backup since we are always dirty
            if (!(info.perms & PROT_WRITE)) {
                const int new_prot = (info.perms & ~PROT_EXEC) | PROT_READ | PROT_WRITE;
                if (sys_mprotect(reinterpret_cast<void *>(info.start), len, new_prot) != 0) {
                    PLOGE("mprotect self %p", reinterpret_cast<void *>(info.start));
                    return false;
                }
                info.perms = static_cast<uint8_t>(new_prot);
            }
        }
        uintptr_t prev = 0;
        {
            ScopedPageWrite page_write;
            if (!info.self && !freshly_copied && !page_write.Acquire(addr)) {
                return false;
            }
            // CAS, not exchange: exchanging first and noticing afterwards destroys a
            // foreign hook's value before foreign_modified is ever set. A tracked slot
            // may only move from our replacement; an untracked slot from the value we
            // just observed. Losing the CAS means someone else owns the slot now.
            uintptr_t expected = hook_iter != info.hooks.end()
                                     ? hook_iter->second.replacement
                                     : __atomic_load_n(the_addr, __ATOMIC_ACQUIRE);
            if (expected == callback) {
                // Appeared between the already-matching check and here; not ours to claim.
                LOGW("PLT/GOT slot %p already holds callback %p", reinterpret_cast<void *>(addr),
                     reinterpret_cast<void *>(callback));
                return false;
            } else if (__atomic_compare_exchange_n(the_addr, &expected, callback, false,
                                                   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                prev = expected;
                if (backup != nullptr) *backup = prev;
                FlushCache(addr, sizeof(uintptr_t));
            } else {
                LOGW("PLT/GOT slot %p modified externally (expected=%p, observed=%p); "
                     "preserving foreign hook",
                     reinterpret_cast<void *>(addr),
                     reinterpret_cast<void *>(hook_iter != info.hooks.end()
                                                  ? hook_iter->second.replacement
                                                  : uintptr_t{0}),
                     reinterpret_cast<void *>(expected));
                info.foreign_modified = true;
                if (backup != nullptr) *backup = expected;
                return false;
            }
        }
        if (hook_iter != info.hooks.end()) {
            hook_iter->second.replacement = callback;
            if (!symbol.empty()) hook_iter->second.symbol = std::string{symbol};
        } else {
            info.hooks.emplace(addr, HookSlot{prev, callback, std::string{symbol}});
        }
        return true;
    }

    /**
     * ------------------------------------------------------------------
     *                    Direct Hook Restoration Logic
     * ------------------------------------------------------------------
     * Restores previously applied hooks by scanning every matching VMA
     * and collecting all tracked slots whose saved `original` pointer
     * equals `reg.callback` and whose symbol equals `reg.symbol`,
     * before mutating `info.hooks`.
     */
    bool RestoreFunction(std::vector<HookRequest> &register_info) {
        LOGV("restoring %zu functions", register_info.size());
        bool all_restored = true;
        for (auto iter = register_info.begin(); iter != register_info.end();) {
            const auto &reg = *iter;
            const auto target_original = reinterpret_cast<uintptr_t>(reg.callback);
            bool any_matched = false;
            bool entry_ok = true;

            for (auto info_iter = rbegin(); info_iter != rend(); ++info_iter) {
                auto &info = info_iter->second;
                if (info.hooks.empty() || !info.Match(reg)) {
                    continue;
                }
                std::vector<std::pair<uintptr_t, uintptr_t>> matched_slots;
                for (const auto &[hooked_addr, slot] : info.hooks) {
                    // Symbol is part of the key: aliases sharing one implementation
                    // pointer must not restore each other's hooks.
                    if (slot.original == target_original && slot.symbol == reg.symbol) {
                        matched_slots.emplace_back(hooked_addr, slot.original);
                    }
                }
                for (const auto &[hooked_addr, original_addr] : matched_slots) {
                    any_matched = true;
                    LOGV("found matching hook for symbol [%s] at address %p.",
                         reg.symbol.c_str(), reinterpret_cast<void *>(hooked_addr));
                    const bool ok = PatchPLTEntry(hooked_addr, original_addr, nullptr, reg.symbol);
                    entry_ok = entry_ok && ok;
                }
            }

            if (!any_matched || !entry_ok) {
                if (!any_matched) {
                    LOGW("no matched hook found to restore function [%s]", reg.symbol.c_str());
                }
                all_restored = false;
                ++iter;
            } else {
                iter = register_info.erase(iter);
            }
        }
        if (!all_restored) {
            LOGV("fallback to address searching for %zu functions not restored",
                 register_info.size());
        }
        return all_restored;
    }

    bool ProcessRequest(std::vector<HookRequest> &register_info, bool is_unhook = false) {
        bool res = true;
        for (auto info_iter = rbegin(); info_iter != rend(); ++info_iter) {
            auto &info = info_iter->second;
            for (auto iter = register_info.begin(); iter != register_info.end();) {
                const auto &reg = *iter;
                if (info.offset != iter->offset_range.first || !info.Match(reg)) {
                    ++iter;
                    continue;
                }

                if (!info.elf) info.elf = std::make_shared<Elf>(info.start);
                if (info.elf && info.elf->Valid()) {
                    LOGV("finding symbol %s", iter->symbol.data());
                    auto possible_addr = info.elf->FindPltAddr(reg.symbol);
                    if (possible_addr.size() == 0) {
                        LOGW("symbol %s not found in PLT table", iter->symbol.data());
                        res = false;
                    } else {
                        LOGV("patching PLT entry for %s", iter->symbol.data());
                        for (auto addr : possible_addr) {
                            res = PatchPLTEntry(addr, reinterpret_cast<uintptr_t>(reg.callback),
                                                reinterpret_cast<uintptr_t *>(reg.backup),
                                                reg.symbol, info.elf, is_unhook) &&
                                  res;
                        }
                    }
                }
                iter = register_info.erase(iter);
            }
        }
        return res;
    }

    bool CleanupAllHooks() {
        bool res = true;
        for (auto &[_, info] : *this) {
            if (info.end <= info.start) continue;
            if (!info.backup) {
                // Self hooks (and foreign hooks whose backup is already gone) have no
                // backup to invalidate, but the callbacks are still live. Keep tracking
                // them: clearing hooks here would let ResetState succeed and permanently
                // forget live hooks that can then never be restored.
                continue;
            }
            const auto len = info.end - info.start;
            auto rehide_backup = [&]() noexcept {
                if (sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_NONE) == 0) {
                    info.backup_prot_none = true;
                }
            };
            if (info.foreign_modified) {
                // The copy holds foreign hooks too, so the pristine backup cannot be
                // mremap'ed back. Drop only the backup and keep tracking our slots,
                // which are still live in the copy and still restorable individually.
                if (sys_munmap(reinterpret_cast<void *>(info.backup), len) != 0) {
                    res = false;
                } else {
                    info.backup = 0;
                    info.backup_prot_none = false;
                }
                continue;
            }
            if (info.backup_prot_none) {
                if (sys_mprotect(reinterpret_cast<void *>(info.backup), len, PROT_READ) != 0) {
                    PLOGE("read backup %p", reinterpret_cast<void *>(info.backup));
                    res = false;
                    continue;
                }
                info.backup_prot_none = false;
            }
            if (HasForeignGotSlots(info)) {
                // An untracked GOT slot was hooked inside our copy; mremap'ing the
                // pristine backup back would silently remove that foreign hook.
                info.foreign_modified = true;
                if (sys_munmap(reinterpret_cast<void *>(info.backup), len) != 0) {
                    rehide_backup();
                    res = false;
                } else {
                    info.backup = 0;
                    info.backup_prot_none = false;
                }
                continue;
            }
            std::vector<std::pair<uintptr_t, uintptr_t>> active_slots;
            active_slots.reserve(info.hooks.size());
            for (const auto &[addr, slot] : info.hooks) {
                (void)slot;
                const auto current =
                    __atomic_load_n(reinterpret_cast<uintptr_t *>(addr), __ATOMIC_ACQUIRE);
                active_slots.emplace_back(addr, current);
            }
            if (info.perms != PROT_READ &&
                sys_mprotect(reinterpret_cast<void *>(info.backup), len, info.perms) != 0) {
                PLOGE("restore backup prot %p", reinterpret_cast<void *>(info.backup));
                rehide_backup();
                res = false;
                continue;
            }
            if (auto *new_addr =
                    sys_mremap(reinterpret_cast<void *>(info.backup), len, len,
                               MREMAP_FIXED | MREMAP_MAYMOVE, reinterpret_cast<void *>(info.start));
                new_addr == MAP_FAILED || reinterpret_cast<uintptr_t>(new_addr) != info.start) {
                rehide_backup();
                // Keep hooks tracked: the callbacks are still live in the copy.
                res = false;
                continue;
            }
            if (!active_slots.empty() && (info.perms & PROT_READ) && !(info.perms & PROT_EXEC)) {
                const int rw_prot = (info.perms & ~PROT_EXEC) | PROT_READ | PROT_WRITE;
                if (sys_mprotect(PageStart(info.start), len, rw_prot) == 0) {
                    for (const auto &[addr, current] : active_slots) {
                        __atomic_store_n(reinterpret_cast<uintptr_t *>(addr), current,
                                         __ATOMIC_RELEASE);
                        FlushCache(addr, sizeof(uintptr_t));
                    }
                    if (rw_prot != info.perms) {
                        sys_mprotect(PageStart(info.start), len, info.perms);
                    }
                } else {
                    res = false;
                }
            }
            info.hooks.clear();
            info.backup = 0;
            info.backup_prot_none = false;
        }
        return res;
    }
};

std::mutex g_hook_state_mutex;
std::vector<HookRequest> g_pending_hooks = {};
HookInfos g_global_hook_state;
}  // namespace

namespace lsplt::inline v2 {
[[maybe_unused]] std::vector<MapInfo> MapInfo::Scan(std::string_view pid) {
    constexpr static auto kPermLength = 5;
    constexpr static auto kMapEntry = 7;
    std::vector<MapInfo> info;
    auto path = "/proc/" + std::string{pid} + "/maps";
    auto maps = std::unique_ptr<FILE, decltype(&fclose)>{fopen(path.c_str(), "r"), &fclose};
    if (maps) {
        char *line = nullptr;
        size_t len = 0;
        ssize_t read;
        while ((read = getline(&line, &len, maps.get())) > 0) {
            line[read - 1] = '\0';
            uintptr_t start = 0;
            uintptr_t end = 0;
            uintptr_t off = 0;
            uint64_t inode_raw = 0;
            unsigned int dev_major = 0;
            unsigned int dev_minor = 0;
            std::array<char, kPermLength> perm{'\0'};
            int path_off;
            if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNxPTR " %x:%x %" SCNu64 " %n%*s",
                       &start, &end, perm.data(), &off, &dev_major, &dev_minor, &inode_raw,
                       &path_off) != kMapEntry) {
                continue;
            }
            while (path_off < read && isspace(line[path_off])) path_off++;
            auto &ref = info.emplace_back(start, end, 0, perm[3] == 'p', off,
                                          static_cast<dev_t>(makedev(dev_major, dev_minor)),
                                          static_cast<ino_t>(inode_raw), line + path_off);
            if (perm[0] == 'r') ref.perms |= PROT_READ;
            if (perm[1] == 'w') ref.perms |= PROT_WRITE;
            if (perm[2] == 'x') ref.perms |= PROT_EXEC;
        }
        free(line);
    }
    return info;
}

[[maybe_unused]] bool RegisterHook(dev_t dev, ino_t inode, std::string_view symbol, void *callback,
                                   void **backup) {
    if (dev == 0 || inode == 0 || symbol.empty() || !callback) return false;

    const std::unique_lock lock(g_hook_state_mutex);
    static_assert(std::numeric_limits<uintptr_t>::min() == 0);
    static_assert(std::numeric_limits<uintptr_t>::max() == -1);
    [[maybe_unused]] const auto &info = g_pending_hooks.emplace_back(
        dev, inode,
        std::pair{std::numeric_limits<uintptr_t>::min(), std::numeric_limits<uintptr_t>::max()},
        std::string{symbol}, callback, backup);

    LOGV("RegisterHook %lu %s", info.inode, info.symbol.data());
    return true;
}

[[maybe_unused]] bool RegisterHook(dev_t dev, ino_t inode, uintptr_t offset, size_t size,
                                   std::string_view symbol, void *callback, void **backup) {
    if (dev == 0 || inode == 0 || symbol.empty() || !callback) return false;

    const std::unique_lock lock(g_hook_state_mutex);
    static_assert(std::numeric_limits<uintptr_t>::min() == 0);
    static_assert(std::numeric_limits<uintptr_t>::max() == -1);
    [[maybe_unused]] const auto &info = g_pending_hooks.emplace_back(
        dev, inode, std::pair{offset, offset + size}, std::string{symbol}, callback, backup);

    LOGV("RegisterHook %lu %" PRIxPTR "-%" PRIxPTR " %s", info.inode, info.offset_range.first,
         info.offset_range.second, info.symbol.data());
    return true;
}

[[maybe_unused]] bool CommitHook(std::vector<lsplt::MapInfo> &maps, bool unhook) {
    const std::unique_lock lock(g_hook_state_mutex);
    if (g_pending_hooks.empty()) return true;

    auto new_hook_state = HookInfos::CreateTargetsFromMemoryMaps(maps);
    if (new_hook_state.empty()) return false;

    new_hook_state.Filter(g_pending_hooks);

    new_hook_state.Merge(g_global_hook_state, maps);
    // update to new map info
    g_global_hook_state = std::move(new_hook_state);

    if (unhook && g_global_hook_state.RestoreFunction(g_pending_hooks)) {
        return true;
    }
    return g_global_hook_state.ProcessRequest(g_pending_hooks, unhook);
}

[[maybe_unused]] bool CommitHook() {
    auto maps = MapInfo::Scan();
    return CommitHook(maps);
}

#ifndef LSPLT_NO_DESTRUCTOR
[[gnu::destructor]]
#endif
[[maybe_unused]] bool InvalidateBackup() {
    const std::unique_lock lock(g_hook_state_mutex);
    return g_global_hook_state.CleanupAllHooks();
}

[[maybe_unused]] bool ResetState() {
    const std::unique_lock lock(g_hook_state_mutex);
    for (const auto &[_, info] : g_global_hook_state) {
        if (!info.hooks.empty() || info.backup != 0) {
            return false;
        }
    }
    for (auto &[_, info] : g_global_hook_state) {
        WipeString(info.path);
    }
    g_global_hook_state.clear();
    for (auto &req : g_pending_hooks) {
        WipeString(req.symbol);
    }
    g_pending_hooks.clear();
    g_pending_hooks.shrink_to_fit();
    std::vector<HookRequest>{}.swap(g_pending_hooks);
    return true;
}
}  // namespace lsplt::inline v2
