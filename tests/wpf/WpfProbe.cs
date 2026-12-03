// A real WPF program on Microsoft's .NET Framework 4.8 (tests/wpf_native.sh compiles it in the prefix with the
// framework's own csc.exe): a window from XAML on milcore (hardware path, or "software": RenderMode.SoftwareOnly),
// layout, text, a click and typing through SendInput, the clipboard through TextBox Copy/Paste, a modal dialog, the
// DPI WPF sees against the window's pixels, managed exceptions from hardware faults, and a clean shutdown.
// Prints "ok <check>" / "FAIL: <check>", then WPF OK.
// C# 5 (the framework's compiler): no string interpolation or expression-bodied members.
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

static class WpfProbe
{
    const string Xaml =
        "<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' Title='WPF probe' Width='420' Height='260'" +
        "        WindowStartupLocation='Manual' Left='0' Top='0' Background='White'>" +
        "  <Grid Margin='10'>" +
        "    <Grid.ColumnDefinitions><ColumnDefinition Width='*'/><ColumnDefinition Width='120'/></Grid.ColumnDefinitions>" +
        "    <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='40'/><RowDefinition Height='*'/></Grid.RowDefinitions>" +
        "    <TextBlock Name='Label' Grid.Row='0' Grid.Column='0' FontSize='20' Foreground='Black' Text='Hello WPF'/>" +
        "    <Button Name='Btn' Grid.Row='0' Grid.Column='1' Content='Press' Height='30'/>" +
        "    <TextBox Name='Src' Grid.Row='1' Grid.Column='0' Margin='0,4,4,4'/>" +
        "    <TextBox Name='Dst' Grid.Row='1' Grid.Column='1' Margin='0,4,0,4'/>" +
        "  </Grid>" +
        "</Window>";

    static int fails;
    static volatile string step = "start";
    static void Ck(bool ok, string what)
    {
        Console.WriteLine((ok ? "ok " : "FAIL: ") + what);
        if (!ok) fails++;
    }

    [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Explicit)] struct INPUTU { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public INPUTU u; }
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int left, top, right, bottom; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int x, y; }
    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr hwnd, out RECT r);
    [DllImport("user32.dll")] static extern bool ClientToScreen(IntPtr hwnd, ref POINT p);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr hwnd);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandle(string name);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern uint GetModuleFileName(IntPtr module, StringBuilder name, int size);
    [DllImport("kernel32.dll", EntryPoint = "NoSuchExportOfKernel32")] static extern void NoSuchExport();

    /* hardware exceptions in managed code and exceptions the runtime raises from native code (before any window) */
    [MethodImpl(MethodImplOptions.NoInlining)] static int Deref(int[] a) { return a[0]; }
    [MethodImpl(MethodImplOptions.NoInlining)] static int Div(int a, int b) { return a / b; }
    static void Exceptions()
    {
        string got = "none";
        try { Deref(null); } catch (NullReferenceException) { got = "NullReferenceException"; } catch (Exception e) { got = e.GetType().Name; }
        Ck(got == "NullReferenceException", "a null dereference is a NullReferenceException (" + got + ")");
        got = "none";
        try { Div(1, 0); } catch (DivideByZeroException) { got = "DivideByZeroException"; } catch (Exception e) { got = e.GetType().Name; }
        Ck(got == "DivideByZeroException", "an integer division by zero is a DivideByZeroException (" + got + ")");
        got = "none";
        try { NoSuchExport(); } catch (EntryPointNotFoundException) { got = "EntryPointNotFoundException"; } catch (Exception e) { got = e.GetType().Name; }
        Ck(got == "EntryPointNotFoundException", "a missing export is an EntryPointNotFoundException (" + got + ")");
        int n = 0;
        for (int i = 0; i < 200; i++) { try { Deref(null); } catch (NullReferenceException) { n++; } }
        Ck(n == 200, "200 null dereferences caught: " + n);
    }

    static void Mouse(uint flags)
    {
        INPUT[] i = new INPUT[1];
        i[0].type = 0; i[0].u.mi.dwFlags = flags;
        SendInput(1, i, Marshal.SizeOf(typeof(INPUT)));
    }
    static void Type(string s)
    {
        INPUT[] i = new INPUT[2 * s.Length];
        for (int k = 0; k < s.Length; k++) {
            i[2 * k].type = 1; i[2 * k].u.ki.wScan = s[k]; i[2 * k].u.ki.dwFlags = 4;              /* KEYEVENTF_UNICODE */
            i[2 * k + 1].type = 1; i[2 * k + 1].u.ki.wScan = s[k]; i[2 * k + 1].u.ki.dwFlags = 4 | 2; /* | KEYEVENTF_KEYUP */
        }
        SendInput((uint)i.Length, i, Marshal.SizeOf(typeof(INPUT)));
    }

    /* pump the dispatcher until cond holds or ms pass */
    static async Task<bool> Until(Func<bool> cond, int ms)
    {
        DateTime end = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond()) {
            if (DateTime.UtcNow > end) return false;
            await Task.Delay(20);
        }
        return true;
    }

    static Window win;
    static IntPtr hwnd;

    static async void Run(bool software)
    {
        try {
            await Steps(software);
        } catch (Exception e) {
            Ck(false, "exception in step " + step + ": " + e);
        }
        Application.Current.Shutdown(fails == 0 ? 0 : 1);
    }

    static async Task Steps(bool software)
    {
        TextBlock label = (TextBlock)win.FindName("Label");
        Button btn = (Button)win.FindName("Btn");
        TextBox src = (TextBox)win.FindName("Src"), dst = (TextBox)win.FindName("Dst");

        step = "window";
        HwndSource hs = (HwndSource)PresentationSource.FromVisual(win);
        Ck(hwnd != IntPtr.Zero && IsWindowVisible(hwnd) && win.IsVisible, "the window is visible");
        Ck(hs != null && hs.CompositionTarget != null, "the window has an HwndSource with a composition target");
        int tier = RenderCapability.Tier >> 16;
        IntPtr d3d9 = GetModuleHandle("d3d9.dll");
        StringBuilder d3d9path = new StringBuilder(260);
        if (d3d9 != IntPtr.Zero) GetModuleFileName(d3d9, d3d9path, 260);
        Console.WriteLine("render tier " + tier + ", d3d9 " + (d3d9 != IntPtr.Zero ? d3d9path.ToString() : "not loaded"));
        if (software) Ck(RenderOptions.ProcessRenderMode == RenderMode.SoftwareOnly, "software rendering for the process");
        else if (Environment.GetEnvironmentVariable("WPF_EXPECT_HW") == "1") Ck(tier == 2 && d3d9 != IntPtr.Zero, "hardware rendering (tier 2 on Direct3D 9)");

        step = "layout";
        /* the client area is 420x260 minus the frame; the Grid has a 10 px margin and a fixed 120 px second column */
        double gw = ((FrameworkElement)win.Content).ActualWidth;
        Point bp = btn.TranslatePoint(new Point(0, 0), win);
        Ck(btn.ActualWidth == 120 && btn.ActualHeight == 30, "button size " + btn.ActualWidth + "x" + btn.ActualHeight);
        Ck(Math.Abs(bp.X - (10 + gw - 120)) < 0.5, "button x " + bp.X + " (grid width " + gw + ")");
        Ck(Math.Abs(src.ActualWidth - (gw - 120 - 4)) < 0.5 && dst.ActualWidth == 120, "text boxes " + src.ActualWidth + ", " + dst.ActualWidth);
        Point sp = src.TranslatePoint(new Point(0, 0), win);
        Ck(Math.Abs(sp.Y - (10 + label.ActualHeight + 4)) < 0.5 || Math.Abs(sp.Y - (10 + 30 + 4)) < 0.5, "text box below the first row, y " + sp.Y);

        step = "text";
        Ck(label.ActualWidth > 40 && label.ActualHeight >= 20, "text size " + label.ActualWidth + "x" + label.ActualHeight);
        Typeface tf = new Typeface(label.FontFamily, label.FontStyle, label.FontWeight, label.FontStretch);
        GlyphTypeface gt;
        Ck(tf.TryGetGlyphTypeface(out gt) && gt.GlyphCount > 100, "glyph typeface of " + label.FontFamily.Source + (gt != null ? " (" + gt.FontUri + ")" : ""));
        double dpiX = VisualTreeHelper.GetDpi(win).PixelsPerDip;
        FormattedText wide = new FormattedText("WWWWWWWW", System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, 20, Brushes.Black, dpiX);
        FormattedText narrow = new FormattedText("iiiiiiii", System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, 20, Brushes.Black, dpiX);
        Ck(wide.Width > 2 * narrow.Width, "proportional metrics W " + wide.Width + " i " + narrow.Width);
        RenderTargetBitmap rtb = new RenderTargetBitmap((int)Math.Ceiling(label.ActualWidth), (int)Math.Ceiling(label.ActualHeight), 96, 96, PixelFormats.Pbgra32);
        rtb.Render(label);
        int[] px = new int[rtb.PixelWidth * rtb.PixelHeight];
        rtb.CopyPixels(px, rtb.PixelWidth * 4, 0);
        int ink = 0;
        foreach (int p in px) if (((p >> 24) & 0xff) > 0x80 && (p & 0xff) < 0x60) ink++;
        Ck(ink > 50 && ink < px.Length / 2, "the text renders glyphs (" + ink + " dark pixels of " + px.Length + ")");

        step = "dpi";
        /* WPF's DPI (system aware by default) against the window's real pixels */
        DpiScale ds = VisualTreeHelper.GetDpi(win);
        RECT rc; GetClientRect(hwnd, out rc);
        Ck(Math.Abs(ds.PixelsPerInchX - GetDpiForWindow(hwnd)) < 0.5, "WPF's DPI " + ds.PixelsPerInchX + " is the window's " + GetDpiForWindow(hwnd));
        Ck(Math.Abs(gw + 20 - (rc.right - rc.left) / ds.DpiScaleX) < 1.0, "client width " + (rc.right - rc.left) + " px is the layout's " + (gw + 20) + " DIPs");

        step = "click";
        win.Activate();
        await Until(delegate { return GetForegroundWindow() == hwnd && win.IsActive; }, 3000);
        Ck(GetForegroundWindow() == hwnd && win.IsActive, "the window is active");
        bool clicked = false;
        btn.Click += delegate { clicked = true; label.Text = "Clicked"; };
        Point c = btn.PointToScreen(new Point(btn.ActualWidth / 2, btn.ActualHeight / 2));
        Ck(SetCursorPos((int)c.X, (int)c.Y), "SetCursorPos to the button");
        await Until(delegate { return btn.IsMouseOver; }, 2000);
        Ck(btn.IsMouseOver, "the button sees the cursor");
        Mouse(2); await Task.Delay(30); Mouse(4);   /* MOUSEEVENTF_LEFTDOWN, LEFTUP */
        await Until(delegate { return clicked; }, 3000);
        Ck(clicked && label.Text == "Clicked", "a synthesised click on the button changes the text block");

        step = "keyboard";
        src.Focus(); Keyboard.Focus(src);
        await Until(delegate { return src.IsKeyboardFocused; }, 2000);
        Type("Hello clip");
        await Until(delegate { return src.Text == "Hello clip"; }, 3000);
        Ck(src.Text == "Hello clip", "typed text reaches the text box: '" + src.Text + "'");

        step = "clipboard";
        src.SelectAll(); src.Copy();
        Ck(Clipboard.ContainsText() && Clipboard.GetText() == "Hello clip", "TextBox.Copy puts the text on the clipboard");
        dst.Focus(); dst.Paste();
        Ck(dst.Text == "Hello clip", "TextBox.Paste: '" + dst.Text + "'");
        Clipboard.SetText("second é中");
        dst.Clear(); dst.Paste();
        Ck(dst.Text == "second é中", "Clipboard.SetText then Paste (non-ASCII): '" + dst.Text + "'");

        step = "dialog";
        bool ownerDisabled = false;
        Window dlg = new Window { Title = "Dialog", Width = 200, Height = 120, Owner = win, Content = new TextBlock { Text = "Modal" } };
        dlg.ContentRendered += delegate {
            ownerDisabled = !IsWindowEnabled(hwnd);
            DispatcherTimer t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
            t.Tick += delegate { t.Stop(); dlg.DialogResult = true; };
            t.Start();
        };
        bool? r = dlg.ShowDialog();
        Ck(r == true, "ShowDialog returns the dialog result");
        Ck(ownerDisabled, "the owner is disabled while the dialog runs");
        Ck(IsWindowEnabled(hwnd), "the owner is enabled again");

        step = "shutdown";
    }

    [STAThread]
    static int Main(string[] args)
    {
        bool software = args.Length > 0 && args[0] == "software";
        Exceptions();
        if (software) RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
        Thread dog = new Thread(delegate () {
            Thread.Sleep(120000);
            Console.WriteLine("FAIL: timeout in step " + step);
            Environment.Exit(3);
        });
        dog.IsBackground = true; dog.Start();
        Application app = new Application();
        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        win = (Window)XamlReader.Parse(Xaml);
        bool first = true;
        win.ContentRendered += delegate {
            if (!first) return;
            first = false;
            hwnd = new WindowInteropHelper(win).Handle;
            Run(software);
        };
        win.Show();
        int rc = app.Run();
        Console.WriteLine(rc == 0 && fails == 0 ? "WPF OK" : "WPF FAILED (" + fails + ")");
        return rc;
    }
}
