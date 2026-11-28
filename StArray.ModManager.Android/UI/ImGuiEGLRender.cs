using System.Numerics;
using System.Runtime.InteropServices;
using ImGuiNET;
using OpenTK.Graphics.Egl;
using StArray.ModManager.Android.Native;
using StArray.ModManager.Hooks;
using StArray.ModManager.Manager;
using StArray.ModManager.Runtime;
using StArray.ModManager.UI;

namespace StArray.ModManager.Android.UI;

// ─── NativeHook 定义 ─────────────────────────────────
public static partial class EglHooks
{
    internal static Func<IntPtr, IntPtr, int>? OnEglSwapBuffers;

    [NativeHook("libEGL.so", "eglSwapBuffers", Convention = CallingConvention.Cdecl)]
    public static int HookEglSwapBuffers(IntPtr display, IntPtr surface)
    {
        if (OnEglSwapBuffers != null)
            return OnEglSwapBuffers(display, surface);
        return HookEglSwapBuffersOriginal(display, surface);
    }
}

/// <summary>ImGui EGL renderer / EGL 渲染器 — SwapBuffers hook, init, render pipeline</summary>
public sealed unsafe class ImGuiEGLRenderer : IImGuiRenderer
{
    private static ImGuiEGLRenderer? s_instance;

    /// <summary> 获取渲染器单例（Install 之后可用） </summary>
    public static ImGuiEGLRenderer Instance =>
        s_instance ?? throw new InvalidOperationException("Renderer not installed");

    /// <summary> 静态安装入口（供原生宿主调用） </summary>
    public static bool Install() => (s_instance = new ImGuiEGLRenderer()).InstallInstance();

    /// <summary> 静态 OnRender 事件（Install 之前订阅会缓存） </summary>
    private static Action? s_pendingOnRender;

    public static event Action OnRender
    {
        add
        {
            if (s_instance != null)
                s_instance._onRender += value;
            else
                s_pendingOnRender += value;
        }
        remove
        {
            if (s_instance != null)
                s_instance._onRender -= value;
            else
                s_pendingOnRender -= value;
        }
    }

    private bool _initialized;
    private Action _onRender = () => { };

    event Action IImGuiRenderer.OnRender
    {
        add => _onRender += value;
        remove => _onRender -= value;
    }

    /// <summary>渲染器是否已初始化</summary>
    public bool IsInitialized => _initialized;

    /// <summary> 实例安装（实现 IImGuiRenderer） </summary>
    bool IImGuiRenderer.Install() => InstallInstance();

    private bool InstallInstance()
    {
        HookHelper.Instance = new DobbyHook();

        // Ưu tiên GOT hook trên libunity.so: không patch code của eglSwapBuffers trong libEGL
        // nên không chồng lên inline hook của Mod_Menu (hay lib nào khác).
        // Chỉ khi GOT thất bại mới rơi về inline hook cũ.
        if (!TryInstallGotHook())
        {
            Logger.Warn(nameof(ImGuiEGLRenderer),
                "GOT hook unavailable, falling back to inline hook (installed AFTER Mod_Menu)");
            InstallInlineAfterOtherHooker();
        }



        // 回放 Install 之前缓存的静态事件订阅
        if (s_pendingOnRender != null)
        {
            _onRender += s_pendingOnRender;
            s_pendingOnRender = null;
        }
        return true;
    }

    // ─── GOT hook ───────────────────────────────────────
    private static delegate* unmanaged[Cdecl]<IntPtr, IntPtr, int> s_gotOriginal;

    [ThreadStatic] private static bool t_inSwapHook;

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    private static int GotEglSwapBuffers(IntPtr display, IntPtr surface) => OnSwapBuffers(display, surface);

    private static bool TryInstallGotHook()
    {
        var detour = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, IntPtr, int>)&GotEglSwapBuffers;

        // 1) Slot import trong PLT/GOT của libunity.so
        if (GotHook.TryHook("libunity.so", "eglSwapBuffers", detour, out var original))
        {
            s_gotOriginal = (delegate* unmanaged[Cdecl]<IntPtr, IntPtr, int>)original;
            return true;
        }

        // 2) Unity tự dlsym rồi cất con trỏ vào bảng hàm: quét .data/.bss của libunity.so.
        var target = HookHelper.GetFunction("libEGL.so", "eglSwapBuffers");
        if (target != IntPtr.Zero)
        {
            // Phải có original TRƯỚC khi thay con trỏ, vì detour có thể được gọi ngay lập tức.
            s_gotOriginal = (delegate* unmanaged[Cdecl]<IntPtr, IntPtr, int>)target;
            if (GotHook.TryHookPointers("libunity.so", target, detour, out _))
                return true;
            s_gotOriginal = null;
        }

        return false;
    }

    /// <summary>
    /// Chờ lib khác (Mod_Menu) inline-hook eglSwapBuffers xong rồi mới hook, để ModManager luôn
    /// nằm ngoài cùng và không bị hook đè lên giữa chừng. Phát hiện bằng cách so sánh 16 byte đầu
    /// của hàm với bản chụp lúc khởi động. Quá 90 giây không thấy ai hook thì vẫn tự cài.
    /// </summary>
    private static void InstallInlineAfterOtherHooker()
    {
        var target = HookHelper.GetFunction("libEGL.so", "eglSwapBuffers");
        if (target == IntPtr.Zero)
        {
            EglHooks.InstallHooks();
            EglHooks.OnEglSwapBuffers = OnSwapBuffers;
            return;
        }

        var snapshot = ReadPrologue(target);
        Task.Run(async () =>
        {
            try
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var otherHooked = false;
                while (sw.Elapsed < TimeSpan.FromSeconds(90))
                {
                    if (!ReadPrologue(target).AsSpan().SequenceEqual(snapshot))
                    {
                        otherHooked = true;
                        break;
                    }
                    await Task.Delay(100);
                }

                // Cho bên kia ghi xong trampoline/cache flush trước khi ta đọc lại prologue.
                if (otherHooked)
                    await Task.Delay(1500);

                Logger.Info(nameof(ImGuiEGLRenderer),
                    otherHooked
                        ? "other hook detected on eglSwapBuffers, installing ours on top"
                        : "no other hook detected within 90s, installing ours");

                // Ưu tiên hook chain-safe của libmodmanager.so (hoán literal của hook trước đó,
                // không relocate lệnh đã bị patch). Thiếu export / thất bại thì dùng Dobby thường.
                var detour = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, IntPtr, int>)&GotEglSwapBuffers;
                if (otherHooked && Dobby.TryHookChainSafe(target, detour, out var chainOrig, out var swapped))
                {
                    s_gotOriginal = (delegate* unmanaged[Cdecl]<IntPtr, IntPtr, int>)chainOrig;
                    Logger.Info(nameof(ImGuiEGLRenderer),
                        $"chain-safe hook installed (literal swapped={swapped}) original=0x{chainOrig:X}");
                    return;
                }

                EglHooks.InstallHooks();
                EglHooks.OnEglSwapBuffers = OnSwapBuffers;
            }
            catch (Exception ex)
            {
                Logger.Error(nameof(ImGuiEGLRenderer), $"delayed inline hook failed: {ex}");
            }
        });
    }

    private static byte[] ReadPrologue(IntPtr address)
    {
        var buf = new byte[16];
        Marshal.Copy(address, buf, 0, buf.Length);
        return buf;
    }

    private static int CallOriginal(IntPtr display, IntPtr surface)
        => s_gotOriginal != null
            ? s_gotOriginal(display, surface)
            : EglHooks.HookEglSwapBuffersOriginal(display, surface);

    public static int OnSwapBuffers(IntPtr display, IntPtr surface)
    {
        // Chặn đệ quy: nếu chuỗi hook (của lib khác) gọi ngược lại vào đây thì chỉ chuyển tiếp.
        if (t_inSwapHook)
            return CallOriginal(display, surface);

        t_inSwapHook = true;
        try
        {
            return OnSwapBuffersCore(display, surface);
        }
        finally
        {
            t_inSwapHook = false;
        }
    }

    private static int OnSwapBuffersCore(IntPtr display, IntPtr surface)
    {
        var self = s_instance!;
        try
        {
            // 检查 surface 是否仍然有效
            Egl.GetError(); // 清除之前的错误

            // 使用 EGL 查询 surface 尺寸
            if (!Egl.QuerySurface(display, surface, Egl.WIDTH, out var width) ||
                !Egl.QuerySurface(display, surface, Egl.HEIGHT, out var height))
            {
                return CallOriginal(display, surface);
            }

            if (width <= 0 || height <= 0)
            {
                return CallOriginal(display, surface);
            }

            if (!self._initialized)
            {
                self.InitImGui(display, surface);
            }

            // 使用官方 backend 的 NewFrame
            ImGuiImplOpenGL3.NewFrame();
            ImGuiImplAndroid.NewFrame();

            var io = ImGui.GetIO();
            io.DisplaySize = new Vector2(width, height);

            StArray.ModManager.Android.Native.AndroidJavaInputBridge.DispatchPendingImGuiEvents();
            ImGuiInputHandler.ApplyTouchScroll();
            ImGui.NewFrame();

            // 构建 UI
            self.BuildUI();
            ImGuiInputHandler.UpdateTouchScrollState();
            ImGuiInputHandler.UpdateIme();
            StArray.ModManager.Android.Native.AndroidJavaInputBridge.UpdateCaptureState();
            // 渲染
            ImGui.Render();
            ImGuiImplOpenGL3.RenderDrawData((IntPtr)ImGui.GetDrawData().NativePtr);

            // 渲染后检查 surface 是否已被废弃
            var err = Egl.GetError();
            if (err != ErrorCode.SUCCESS)
            {
                Logger.Warn(nameof(ImGuiEGLRenderer), $"EGL error after render: 0x{err:X}");
            }
        }
        catch (Exception ex)
        {
            Logger.Error(nameof(ImGuiEGLRenderer), $"OnSwapBuffers error: {ex}");
        }

        return CallOriginal(display, surface);
    }

    private void InitImGui(IntPtr display, IntPtr surface)
    {
        if (_initialized) return;
        // 从 EGL surface 获取 ANativeWindow
        if (!Egl.QuerySurface(display, surface, Egl.WIDTH, out var width) ||
            !Egl.QuerySurface(display, surface, Egl.HEIGHT, out var height))
        {
            Logger.Error(nameof(ImGuiEGLRenderer), "Failed to query EGL surface for initialization");
            return;
        }
        // 创建 ImGui 上下文 + 加载嵌入式字体 msyh + FA 图标（共享接口）
        ((IImGuiRenderer)this).InitImGui();
        ImGuiInputHandler.IsInitialized = true;
        var io = ImGui.GetIO();
        io.ConfigFlags |= ImGuiConfigFlags.NavEnableKeyboard;
        io.FontGlobalScale = 3.0f;

        // 设置样式
        var style = ImGui.GetStyle();
        style.ScaleAllSizes(2.0f);
        ImGui.StyleColorsClassic();

        // 初始化官方 backends
        var nativeWindow = AndroidUtils.GetUnityNativeWindow();
        if (nativeWindow != IntPtr.Zero)
        {
            ImGuiImplAndroid.Init(nativeWindow);
        }

        ImGuiImplOpenGL3.Init();
        ImGuiInputHandler.InstallInputHooks();
        _initialized = true;
    }

    private void BuildUI()
    {
        _onRender?.Invoke();
    }
}

/// <summary>
/// ImGuiEGLRender 静态外观 —— 为原生宿主提供与旧版 API 兼容的入口
/// 内部委托给 <see cref="ImGuiEGLRenderer"/> 单例
/// </summary>
public static class ImGuiEGLRender
{
    /// <summary>安装 EGL 渲染器</summary>
    public static bool Install() => ImGuiEGLRenderer.Install();

    /// <summary>每帧渲染事件</summary>
    public static event Action OnRender
    {
        add => ImGuiEGLRenderer.OnRender += value;
        remove => ImGuiEGLRenderer.OnRender -= value;
    }
}
