#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>
#include <android/log.h>

#include <dobby.h>

#define LOG_TAG "StArray.ModManager.Dobby"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// ============================================================================
// C ABI exports for P/Invoke from C# (Mono)
// 命名规范: modmanager_dobby_xxx
// C# 通过 [DllImport("modmanager")] 直接调用
// ============================================================================
extern "C" {

/**
 * DobbyHook — 安装 inline hook。
 * @param address        目标函数地址
 * @param replace_func   替换函数地址
 * @param origin_func    [out] 保存原函数地址的指针
 * @return 0 成功，非 0 失败
 */
int modmanager_dobby_hook(void *address, void *replace_func, void **origin_func) {
    LOGI("DobbyHook at %p, replace=%p", address, replace_func);
    int ret = DobbyHook(address, (dobby_dummy_func_t)replace_func, (dobby_dummy_func_t *)origin_func);
    if (ret != 0) LOGE("DobbyHook failed at %p, ret=%d", address, ret);
    return ret;
}


// ============================================================================
// Chain-safe hook (arm64): móc "chồng" lên hàm đã bị lib khác inline-hook
// ----------------------------------------------------------------------------
// Dobby (và đa số inline hook) patch đầu hàm thành một trong các dạng:
//   A) ldr xN,#8 ; br xN ; .quad <detour>        (nhảy xa, 16 byte)
//   B) b <tramp>   với tramp = ldr xN,#8 ; br xN ; .quad <detour>
//   C) b <detour>                                 (nhảy gần, không có literal)
// Với A và B ta KHÔNG relocate lại lệnh đã bị patch (dễ hỏng, nhất là khi phần literal
// 8 byte bị coi là lệnh). Thay vào đó chỉ đổi 8 byte literal <detour> của bên kia thành
// detour của ta và coi detour cũ là "original" => chuỗi Unity -> ta -> bên kia -> hàm gốc.
// Dạng C hoặc không nhận ra: rơi về DobbyHook thường.
// ============================================================================
static inline bool is_ldr_lit8(uint32_t w, uint32_t *reg) {
    if ((w & 0xFFFFFFE0u) != 0x58000040u) return false; // LDR Xt, #8
    *reg = w & 31u;
    return true;
}

static inline bool is_br(uint32_t w, uint32_t reg) {
    return w == (0xD61F0000u | (reg << 5)); // BR Xn
}

static inline uint8_t *decode_b(uint8_t *pc, uint32_t w) {
    if ((w & 0xFC000000u) != 0x14000000u) return nullptr; // B imm26
    int32_t imm = (int32_t)(w & 0x03FFFFFFu);
    imm = (imm << 6) >> 6; // sign-extend 26 bit
    return pc + ((int64_t)imm << 2);
}

static uint64_t *find_jump_literal(uint8_t *fn, const char **form) {
    uint32_t *w = (uint32_t *)fn;
    uint32_t r;
    if (is_ldr_lit8(w[0], &r) && is_br(w[1], r)) {
        *form = "A(ldr/br in function)";
        return (uint64_t *)(fn + 8);
    }
    if (uint8_t *t = decode_b(fn, w[0])) {
        uint32_t *tw = (uint32_t *)t;
        if (is_ldr_lit8(tw[0], &r) && is_br(tw[1], r)) {
            *form = "B(b -> ldr/br trampoline)";
            return (uint64_t *)(t + 8);
        }
        *form = "C(b -> detour, no literal)";
        return nullptr;
    }
    *form = "unpatched/unknown";
    return nullptr;
}

/**
 * Hook an toàn khi hàm đã bị hook bởi lib khác.
 * @param mode [out] 1 = đã hoán literal (chain-safe), 0 = dùng DobbyHook thường
 * @return 0 thành công
 */
int modmanager_dobby_hook_chain(void *address, void *replace_func, void **origin_func, int *mode) {
    if (mode) *mode = 0;
    if (!address || !replace_func || !origin_func) return -1;

    uint32_t *w = (uint32_t *)address;
    LOGI("hook_chain %p prologue: %08x %08x %08x %08x", address, w[0], w[1], w[2], w[3]);

    const char *form = "";
    uint64_t *slot = find_jump_literal((uint8_t *)address, &form);
    LOGI("hook_chain %p prologue form = %s", address, form);

    if (slot) {
        const long page = sysconf(_SC_PAGESIZE);
        uintptr_t start = (uintptr_t)slot & ~(uintptr_t)(page - 1);
        uintptr_t end = ((uintptr_t)slot + sizeof(uint64_t) + page - 1) & ~(uintptr_t)(page - 1);

        if (mprotect((void *)start, end - start, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
            uint64_t old_detour = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
            if (old_detour != 0 && old_detour != (uint64_t)replace_func) {
                *origin_func = (void *)old_detour;
                __atomic_store_n(slot, (uint64_t)replace_func, __ATOMIC_RELEASE);
                __builtin___clear_cache((char *)start, (char *)end);
                mprotect((void *)start, end - start, PROT_READ | PROT_EXEC);
                if (mode) *mode = 1;
                LOGI("hook_chain %p: swapped jump literal 0x%llx -> %p (chain-safe)",
                     address, (unsigned long long)old_detour, replace_func);
                return 0;
            }
            mprotect((void *)start, end - start, PROT_READ | PROT_EXEC);
        } else {
            LOGE("hook_chain %p: mprotect failed, falling back to DobbyHook", address);
        }
    }

    int ret = DobbyHook(address, (dobby_dummy_func_t)replace_func, (dobby_dummy_func_t *)origin_func);
    if (ret != 0) LOGE("hook_chain: DobbyHook fallback failed at %p, ret=%d", address, ret);
    return ret;
}

/**
 * DobbyInstrument — 安装动态指令插桩。
 * @param address      目标函数地址
 * @param pre_handler  前置回调 (dobby_instrument_callback_t)
 * @return 0 成功
 */
int modmanager_dobby_instrument(void *address, void *pre_handler) {
    LOGI("DobbyInstrument at %p, handler=%p", address, pre_handler);
    return DobbyInstrument(address, (dobby_instrument_callback_t)pre_handler);
}

/**
 * DobbyDestroy — 移除 hook 并恢复原函数。
 * @param address  被 hook 的函数地址
 * @return 0 成功
 */
int modmanager_dobby_destroy(void *address) {
    LOGI("DobbyDestroy at %p", address);
    return DobbyDestroy(address);
}

/**
 * DobbySymbolResolver — 按 image 名称和 symbol 名称解析函数地址。
 * @param image_name   动态库名 (e.g., "libil2cpp.so")
 * @param symbol_name   符号名
 * @return 符号地址，失败返回 nullptr
 */
void *modmanager_dobby_symbol_resolver(const char *image_name, const char *symbol_name) {
    void *addr = DobbySymbolResolver(image_name, symbol_name);
    LOGI("DobbySymbolResolver(%s, %s) = %p", image_name, symbol_name, addr);
    return addr;
}

/**
 * DobbyCodePatch — 内存代码补丁。
 * @param address      目标地址
 * @param buffer       补丁数据
 * @param buffer_size  补丁数据大小
 * @return 0 成功
 */
int modmanager_dobby_code_patch(void *address, const uint8_t *buffer, uint32_t buffer_size) {
    LOGI("DobbyCodePatch at %p, size=%u", address, buffer_size);
    return DobbyCodePatch(address, (uint8_t *)buffer, buffer_size);
}

/**
 * DobbyGetVersion — 获取 Dobby 版本字符串。
 */
const char *modmanager_dobby_get_version(void) {
    return DobbyGetVersion();
}

/**
 * modmanager_log_write — write a line to Android logcat.
 * Called from C# via [DllImport("modmanager")].
 */
void modmanager_log_write(int prio, const char *tag, const char *msg) {
    __android_log_write(prio, tag ? tag : "ModManager", msg ? msg : "");
}

} // extern "C"
