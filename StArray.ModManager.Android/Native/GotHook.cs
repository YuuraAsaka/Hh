using System.Globalization;
using System.Runtime.InteropServices;

namespace StArray.ModManager.Android.Native;

/// <summary>
/// GOT/PLT hook（arm64）：只改写“导入方”库（例如 libunity.so）里指向目标符号的指针，
/// 不修改 libEGL.so 的函数体，因此不会和别的模组对同一函数的 inline hook 互相覆盖，
/// 与安装先后顺序也无关。
/// </summary>
internal static unsafe class GotHook
{
    [DllImport("libc", EntryPoint = "mprotect")]
    private static extern int mprotect(IntPtr addr, UIntPtr len, int prot);

    private const int PROT_READ = 1;
    private const int PROT_WRITE = 2;

    private const uint PT_LOAD = 1;
    private const uint PT_DYNAMIC = 2;

    private const long DT_NULL = 0;
    private const long DT_PLTRELSZ = 2;
    private const long DT_STRTAB = 5;
    private const long DT_SYMTAB = 6;
    private const long DT_RELA = 7;
    private const long DT_RELASZ = 8;
    private const long DT_JMPREL = 23;

    private const uint R_AARCH64_ABS64 = 257;
    private const uint R_AARCH64_GLOB_DAT = 1025;
    private const uint R_AARCH64_JUMP_SLOT = 1026;

    /// <summary>
    /// 把 <paramref name="libName"/> 中所有指向 <paramref name="symbol"/> 的 GOT 槽改成 <paramref name="detour"/>。
    /// 成功时 <paramref name="original"/> 为改写前的目标地址（可直接调用）。
    /// </summary>
    public static bool TryHook(string libName, string symbol, IntPtr detour,
        out IntPtr original, out int patched, out string error)
    {
        original = IntPtr.Zero;
        patched = 0;
        error = "";
        try
        {
            ulong baseAddr = FindBase(libName);
            if (baseAddr == 0) { error = $"{libName} not mapped"; return false; }

            byte* ehdr = (byte*)baseAddr;
            if (ehdr[0] != 0x7F || ehdr[1] != (byte)'E' || ehdr[2] != (byte)'L' || ehdr[3] != (byte)'F')
            { error = "bad ELF magic"; return false; }

            ulong phoff = *(ulong*)(ehdr + 0x20);
            ushort phentsize = *(ushort*)(ehdr + 0x36);
            ushort phnum = *(ushort*)(ehdr + 0x38);

            long bias = 0;
            bool haveLoad = false;
            ulong dynVaddr = 0;
            for (int i = 0; i < phnum; i++)
            {
                byte* ph = ehdr + (long)phoff + (long)i * phentsize;
                uint type = *(uint*)ph;
                ulong offset = *(ulong*)(ph + 0x08);
                ulong vaddr = *(ulong*)(ph + 0x10);
                if (type == PT_LOAD && !haveLoad && offset == 0)
                {
                    bias = (long)baseAddr - (long)vaddr;
                    haveLoad = true;
                }
                else if (type == PT_DYNAMIC)
                {
                    dynVaddr = vaddr;
                }
            }
            if (!haveLoad || dynVaddr == 0) { error = "no PT_LOAD/PT_DYNAMIC"; return false; }

            ulong strtab = 0, symtab = 0, jmprel = 0, rela = 0, pltrelsz = 0, relasz = 0;
            for (long* dyn = (long*)(bias + (long)dynVaddr); dyn[0] != DT_NULL; dyn += 2)
            {
                ulong val = (ulong)dyn[1];
                switch (dyn[0])
                {
                    case DT_STRTAB: strtab = val; break;
                    case DT_SYMTAB: symtab = val; break;
                    case DT_JMPREL: jmprel = val; break;
                    case DT_PLTRELSZ: pltrelsz = val; break;
                    case DT_RELA: rela = val; break;
                    case DT_RELASZ: relasz = val; break;
                }
            }
            if (strtab == 0 || symtab == 0) { error = "no strtab/symtab"; return false; }

            // 部分 linker 会在内存中把 d_ptr 改成绝对地址，部分保持 vaddr：两种都兼容
            byte* Abs(ulong v) => (byte*)(v >= baseAddr ? v : (ulong)(bias + (long)v));

            byte* str = Abs(strtab);
            byte* sym = Abs(symtab);

            var slots = new List<IntPtr>();
            if (jmprel != 0 && pltrelsz != 0)
                CollectSlots(Abs(jmprel), pltrelsz, sym, str, symbol, bias, slots);
            if (rela != 0 && relasz != 0)
                CollectSlots(Abs(rela), relasz, sym, str, symbol, bias, slots);

            if (slots.Count == 0) { error = $"{symbol} not imported by {libName}"; return false; }

            nuint pageSize = (nuint)Environment.SystemPageSize;
            foreach (var slot in slots)
            {
                IntPtr page = (IntPtr)((nuint)slot & ~(pageSize - 1));
                if (mprotect(page, (UIntPtr)pageSize, PROT_READ | PROT_WRITE) != 0)
                { error = $"mprotect failed for slot 0x{slot:X}"; return false; }

                IntPtr cur = *(IntPtr*)slot;
                if (cur == detour) continue;               // 已经改过
                if (original == IntPtr.Zero) original = cur;
                *(IntPtr*)slot = detour;
                patched++;
            }
            if (original == IntPtr.Zero) { error = "original is null"; return false; }
            return true;
        }
        catch (Exception ex)
        {
            error = ex.ToString();
            return false;
        }
    }

    private static void CollectSlots(byte* table, ulong size, byte* symtab, byte* strtab,
        string symbol, long bias, List<IntPtr> slots)
    {
        for (ulong off = 0; off + 24 <= size; off += 24)
        {
            ulong rOffset = *(ulong*)(table + off);
            ulong rInfo = *(ulong*)(table + off + 8);
            uint type = (uint)(rInfo & 0xFFFFFFFF);
            uint symIdx = (uint)(rInfo >> 32);
            if (symIdx == 0) continue;
            if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT && type != R_AARCH64_ABS64) continue;

            uint nameOff = *(uint*)(symtab + (ulong)symIdx * 24);
            string? name = Marshal.PtrToStringUTF8((IntPtr)(strtab + nameOff));
            if (name == symbol)
                slots.Add((IntPtr)(bias + (long)rOffset));
        }
    }

    private static ulong FindBase(string lib)
    {
        ulong best = 0;
        foreach (var line in File.ReadLines("/proc/self/maps"))
        {
            if (!line.EndsWith("/" + lib, StringComparison.Ordinal)) continue;
            int dash = line.IndexOf('-');
            if (dash < 0) continue;
            if (ulong.TryParse(line.AsSpan(0, dash), NumberStyles.HexNumber, null, out var start)
                && (best == 0 || start < best))
                best = start;
        }
        return best;
    }
}
