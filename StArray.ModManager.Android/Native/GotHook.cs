using System.Globalization;
using System.Runtime.InteropServices;
using StArray.ModManager.Manager;

namespace StArray.ModManager.Android.Native;

/// <summary>
/// GOT/PLT hook: ghi đè slot import (vd. eglSwapBuffers) trong libunity.so thay vì
/// inline-patch chính hàm trong libEGL.so. Không đụng vào code của hàm gốc nên không
/// "chồng hook" với các lib khác (Mod_Menu...) đang inline-hook cùng hàm đó, và nếu ai đó
/// đã GOT-hook slot này trước thì ta lưu lại con trỏ cũ làm original => chuỗi vẫn đúng.
/// Đọc symbol qua PT_DYNAMIC nên hoạt động cả khi lib bị strip section header.
/// </summary>
public static unsafe class GotHook
{
    private const uint PT_LOAD = 1;
    private const uint PT_DYNAMIC = 2;

    private const long DT_PLTRELSZ = 2;
    private const long DT_STRTAB = 5;
    private const long DT_SYMTAB = 6;
    private const long DT_RELA = 7;
    private const long DT_RELASZ = 8;
    private const long DT_JMPREL = 23;

    private const uint R_AARCH64_ABS64 = 257;
    private const uint R_AARCH64_GLOB_DAT = 1025;
    private const uint R_AARCH64_JUMP_SLOT = 1026;

    private const int PROT_READ = 1;
    private const int PROT_WRITE = 2;
    private const int PROT_EXEC = 4;

    [DllImport("libc", EntryPoint = "mprotect")]
    private static extern int mprotect(nint addr, nuint len, int prot);

    /// <summary>
    /// Thay slot import <paramref name="symbol"/> của <paramref name="libName"/> bằng <paramref name="detour"/>.
    /// <paramref name="original"/> là giá trị slot trước khi ghi đè (hàm cần gọi tiếp).
    /// </summary>
    public static bool TryHook(string libName, string symbol, nint detour, out nint original)
    {
        original = nint.Zero;
        try
        {
            if (!TryFindModule(libName, out var baseAddr))
            {
                Logger.Warn(nameof(GotHook), $"{libName} not found in /proc/self/maps");
                return false;
            }

            var slots = FindSlots(baseAddr, symbol);
            if (slots.Count == 0)
            {
                Logger.Warn(nameof(GotHook), $"no import slot for {symbol} in {libName}");
                return false;
            }

            foreach (var slotAddr in slots)
            {
                var slot = (nint*)slotAddr;
                var current = *slot;
                if (current == nint.Zero || current == detour)
                    continue;

                if (!WriteSlot(slotAddr, detour))
                    return false;

                if (original == nint.Zero)
                    original = current;
            }

            if (original == nint.Zero)
                return false;

            Logger.Info(nameof(GotHook),
                $"{libName}!{symbol} slots={slots.Count} original=0x{original:X} detour=0x{detour:X}");
            return true;
        }
        catch (Exception ex)
        {
            Logger.Error(nameof(GotHook), $"TryHook failed: {ex}");
            return false;
        }
    }


    /// <summary>
    /// Unity hay không import eglSwapBuffers qua PLT mà tự dlsym/eglGetProcAddress rồi cất con trỏ
    /// vào bảng hàm trong .data/.bss. Hàm này quét vùng ghi được của <paramref name="libName"/>
    /// (và .bss liền sau nó) tìm đúng con trỏ <paramref name="target"/> rồi thay bằng
    /// <paramref name="detour"/>. Không patch code của hàm gốc => không chồng với inline hook khác.
    /// </summary>
    public static bool TryHookPointers(string libName, nint target, nint detour, out int count)
    {
        count = 0;
        try
        {
            foreach (var (start, end) in GetWritableRegions(libName))
            {
                for (var a = (start + 7) & ~7L; a + 8 <= end; a += 8)
                {
                    var p = (nint*)a;
                    if (*p != target) continue;
                    *p = detour;
                    count++;
                }
            }

            Logger.Info(nameof(GotHook), $"pointer scan {libName}: replaced {count} pointer(s) to 0x{target:X}");
            return count > 0;
        }
        catch (Exception ex)
        {
            Logger.Error(nameof(GotHook), $"TryHookPointers failed: {ex}");
            return false;
        }
    }

    private static List<(long Start, long End)> GetWritableRegions(string libName)
    {
        var result = new List<(long, long)>();
        var suffix = "/" + libName;
        var inLib = false;
        long lastEnd = 0;

        foreach (var line in File.ReadLines("/proc/self/maps"))
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            var dash = parts[0].IndexOf('-');
            if (dash < 0) continue;
            if (!long.TryParse(parts[0].AsSpan(0, dash), NumberStyles.HexNumber, null, out var start)) continue;
            if (!long.TryParse(parts[0].AsSpan(dash + 1), NumberStyles.HexNumber, null, out var end)) continue;

            var writable = parts[1].Length >= 2 && parts[1][0] == 'r' && parts[1][1] == 'w';
            var path = parts.Length >= 6 ? parts[5] : string.Empty;

            if (path.EndsWith(suffix, StringComparison.Ordinal))
            {
                inLib = true;
                lastEnd = end;
                if (writable) result.Add((start, end));
            }
            else if (inLib && start == lastEnd && writable &&
                     (path.Length == 0 || path.StartsWith("[anon:.bss", StringComparison.Ordinal)))
            {
                // .bss của lib: mapping ẩn danh liền kề ngay sau
                lastEnd = end;
                result.Add((start, end));
            }
            else
            {
                inLib = false;
            }
        }
        return result;
    }

    private static List<nint> FindSlots(nint baseAddr, string symbol)
    {
        var result = new List<nint>();
        var b = (byte*)baseAddr;

        if (*(uint*)b != 0x464C457F || b[4] != 2) // "\x7FELF", ELFCLASS64
            return result;

        var phoff = *(ulong*)(b + 0x20);
        var phentsize = *(ushort*)(b + 0x36);
        var phnum = *(ushort*)(b + 0x38);

        ulong dynVaddr = 0;
        var hasDyn = false;
        var minVaddr = ulong.MaxValue;

        for (var i = 0; i < phnum; i++)
        {
            var ph = b + phoff + (ulong)(i * phentsize);
            var type = *(uint*)ph;
            var vaddr = *(ulong*)(ph + 16);
            if (type == PT_LOAD && vaddr < minVaddr) minVaddr = vaddr;
            if (type == PT_DYNAMIC) { dynVaddr = vaddr; hasDyn = true; }
        }

        if (!hasDyn || minVaddr == ulong.MaxValue)
            return result;

        var bias = (long)baseAddr - (long)(minVaddr & ~0xFFFUL);

        // Bionic không sửa d_ptr, glibc thì có -> nếu giá trị đã là địa chỉ tuyệt đối thì giữ nguyên.
        nint Abs(ulong v) => v >= (ulong)baseAddr ? (nint)v : (nint)((long)v + bias);

        ulong strtab = 0, symtab = 0, jmprel = 0, pltrelsz = 0, rela = 0, relasz = 0;
        var dyn = (long*)(bias + (long)dynVaddr);
        for (var i = 0; i < 1024; i++)
        {
            var tag = dyn[i * 2];
            var val = (ulong)dyn[i * 2 + 1];
            if (tag == 0) break;
            switch (tag)
            {
                case DT_STRTAB: strtab = val; break;
                case DT_SYMTAB: symtab = val; break;
                case DT_JMPREL: jmprel = val; break;
                case DT_PLTRELSZ: pltrelsz = val; break;
                case DT_RELA: rela = val; break;
                case DT_RELASZ: relasz = val; break;
            }
        }

        if (strtab == 0 || symtab == 0)
            return result;

        var strBase = (byte*)Abs(strtab);
        var symBase = (byte*)Abs(symtab);

        void Scan(ulong table, ulong size)
        {
            if (table == 0 || size == 0) return;
            var p = (byte*)Abs(table);
            for (ulong off = 0; off + 24 <= size; off += 24)
            {
                var rOffset = *(ulong*)(p + off);
                var info = *(ulong*)(p + off + 8);
                var type = (uint)info;
                var symIdx = (uint)(info >> 32);
                if (symIdx == 0) continue;
                if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT && type != R_AARCH64_ABS64)
                    continue;

                var nameOff = *(uint*)(symBase + (ulong)symIdx * 24);
                var name = (byte*)(strBase + nameOff);
                if (name[0] != (byte)'e') continue; // lọc nhanh, tránh cấp phát string
                if (Marshal.PtrToStringAnsi((nint)name) != symbol) continue;

                result.Add((nint)(bias + (long)rOffset));
            }
        }

        Scan(jmprel, pltrelsz);
        Scan(rela, relasz);
        return result;
    }

    private static bool WriteSlot(nint slotAddr, nint value)
    {
        var pageSize = (nint)Environment.SystemPageSize; // 4K hoặc 16K tuỳ máy
        var page = slotAddr & ~(pageSize - 1);

        var originalProt = GetProt(slotAddr);
        if (originalProt < 0) originalProt = PROT_READ;

        if (mprotect(page, (nuint)pageSize, PROT_READ | PROT_WRITE) != 0)
        {
            Logger.Error(nameof(GotHook), $"mprotect RW failed for 0x{slotAddr:X}");
            return false;
        }

        *(nint*)slotAddr = value;

        // Trả đúng quyền cũ (có thể vẫn là RW nếu không có RELRO) để không làm hỏng linker.
        mprotect(page, (nuint)pageSize, originalProt);
        return true;
    }

    /// <summary>Quyền hiện tại của vùng nhớ chứa addr (đọc từ /proc/self/maps), -1 nếu không rõ.</summary>
    private static int GetProt(nint addr)
    {
        foreach (var line in File.ReadLines("/proc/self/maps"))
        {
            var dash = line.IndexOf('-');
            var sp = line.IndexOf(' ');
            if (dash < 0 || sp < 0) continue;
            if (!long.TryParse(line.AsSpan(0, dash), NumberStyles.HexNumber, null, out var start)) continue;
            if (!long.TryParse(line.AsSpan(dash + 1, sp - dash - 1), NumberStyles.HexNumber, null, out var end)) continue;
            if ((long)addr < start || (long)addr >= end) continue;

            var perms = line.AsSpan(sp + 1, 3);
            var prot = 0;
            if (perms[0] == 'r') prot |= PROT_READ;
            if (perms[1] == 'w') prot |= PROT_WRITE;
            if (perms[2] == 'x') prot |= PROT_EXEC;
            return prot;
        }
        return -1;
    }

    private static bool TryFindModule(string libName, out nint baseAddr)
    {
        baseAddr = nint.Zero;
        var suffix = "/" + libName;
        foreach (var line in File.ReadLines("/proc/self/maps"))
        {
            if (!line.EndsWith(suffix, StringComparison.Ordinal)) continue;

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 6) continue;
            // mapping đầu tiên (offset 0) là base của ELF
            if (!long.TryParse(parts[2], NumberStyles.HexNumber, null, out var fileOffset) || fileOffset != 0)
                continue;

            var dash = parts[0].IndexOf('-');
            if (dash < 0) continue;
            if (long.TryParse(parts[0].AsSpan(0, dash), NumberStyles.HexNumber, null, out var start))
            {
                baseAddr = (nint)start;
                return true;
            }
        }
        return false;
    }
}
