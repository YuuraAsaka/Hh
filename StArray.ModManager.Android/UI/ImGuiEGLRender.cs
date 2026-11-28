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
        EglHooks.InstallHooks();
        EglHooks.OnEglSwapBuffers = OnSwapBuffers;



        // 回放 Install 之前缓存的静态事件订阅
        if (s_pendingOnRender != null)
        {
            _onRender += s_pendingOnRender;
            s_pendingOnRender = null;
        }
        return true;
    }

    // ── 防护状态：只在 Unity 渲染线程 + 初始化时的 EGL context 上绘制 ──
    [ThreadStatic] private static bool t_inHook;   // 防重入（hook 链回调到自己）
    private IntPtr _ctx;                            // 初始化时的 EGL context
    private int _renderThread = -1;                 // 初始化时的托管线程 id
    private static int s_diagCount;                 // 诊断日志限流

    public static int OnSwapBuffers(IntPtr display, IntPtr surface)
    {
        var self = s_instance!;

        // 1) 重入保护：hook 链（例如另一个 mod 也 hook 了 eglSwapBuffers）回调到本函数时直接放行
        if (t_inHook)
            return EglHooks.HookEglSwapBuffersOriginal(display, surface);

        t_inHook = true;
        try
        {
            var ctx = Egl.GetCurrentContext();
            var tid = Environment.CurrentManagedThreadId;

            if (s_diagCount < 6)
            {
                s_diagCount++;
                Logger.Info(nameof(ImGuiEGLRenderer),
                    $"swap #{s_diagCount} tid={tid} ctx=0x{ctx:X} surface=0x{surface:X} init={self._initialized}");
            }

            // 2) 没有当前 context（例如 Chromium/WebView 的非 GL 线程）→ 不碰 GL
            if (ctx == IntPtr.Zero)
                return EglHooks.HookEglSwapBuffersOriginal(display, surface);

            // 3) 已初始化后：只允许同一线程绘制；其它线程（WebView 等）一律放行
            if (self._initialized && tid != self._renderThread)
                return EglHooks.HookEglSwapBuffersOriginal(display, surface);

            // 4) 同一线程但 context 变了（Unity 重建 GL context）→ 重建 backend 的 GL 资源
            if (self._initialized && ctx != self._ctx)
            {
                Logger.Warn(nameof(ImGuiEGLRenderer),
                    $"EGL context changed 0x{self._ctx:X} -> 0x{ctx:X}, recreating GL objects");
                ImGuiImplOpenGL3.Shutdown();
                ImGuiImplOpenGL3.Init();
                self._ctx = ctx;
            }

            Egl.GetError(); // 清除之前的错误

            if (!Egl.QuerySurface(display, surface, Egl.WIDTH, out var width) ||
                !Egl.QuerySurface(display, surface, Egl.HEIGHT, out var height) ||
                width <= 0 || height <= 0)
            {
                return EglHooks.HookEglSwapBuffersOriginal(display, surface);
            }

            if (!self._initialized)
            {
                self.InitImGui(display, surface);
                if (!self._initialized)
                    return EglHooks.HookEglSwapBuffersOriginal(display, surface);
                self._ctx = ctx;
                self._renderThread = tid;
            }

            ImGuiImplOpenGL3.NewFrame();
            ImGuiImplAndroid.NewFrame();

            var io = ImGui.GetIO();
            io.DisplaySize = new Vector2(width, height);

            StArray.ModManager.Android.Native.AndroidJavaInputBridge.DispatchPendingImGuiEvents();
            ImGuiInputHandler.ApplyTouchScroll();
            ImGui.NewFrame();

            self.BuildUI();
            ImGuiInputHandler.UpdateTouchScrollState();
            ImGuiInputHandler.UpdateIme();
            StArray.ModManager.Android.Native.AndroidJavaInputBridge.UpdateCaptureState();

            ImGui.Render();
            ImGuiImplOpenGL3.RenderDrawData((IntPtr)ImGui.GetDrawData().NativePtr);

            var err = Egl.GetError();
            if (err != ErrorCode.SUCCESS)
                Logger.Warn(nameof(ImGuiEGLRenderer), $"EGL error after render: 0x{err:X}");
        }
        catch (Exception ex)
        {
            Logger.Error(nameof(ImGuiEGLRenderer), $"OnSwapBuffers error: {ex}");
        }
        finally
        {
            t_inHook = false;
        }

        return EglHooks.HookEglSwapBuffersOriginal(display, surface);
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
