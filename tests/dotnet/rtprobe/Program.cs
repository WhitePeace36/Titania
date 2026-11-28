// Probes the parts of Windows that CoreCLR relies on: exception dispatch (software, hardware
// faults turned into NullReference/DivideByZero), P/Invoke failures, GC with suspended threads,
// thread pool and async. Prints one line per step so a crash shows where it happened.
using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

static class Probe
{
    [DllImport("kernel32.dll")] static extern ulong GetTickCount64();
    [DllImport("no_such_library_titania.dll")] static extern int Missing();
    [DllImport("kernel32.dll", EntryPoint = "NoSuchFunctionTitania")] static extern int MissingEntry();

    static int fails;
    static void Check(bool ok, string what) { Console.WriteLine((ok ? "ok   " : "FAIL ") + what); if (!ok) fails++; }

    [MethodImpl(MethodImplOptions.NoInlining)] static int Deref(int[]? a) => a![0];
    [MethodImpl(MethodImplOptions.NoInlining)] static int Div(int a, int b) => a / b;
    [MethodImpl(MethodImplOptions.NoInlining)] static void Thrower(int depth) { if (depth == 0) throw new InvalidOperationException("deep"); Thrower(depth - 1); }

    static int Main(string[] args)
    {
        Console.WriteLine("start: " + RuntimeInformation.FrameworkDescription);
        bool only(string s) => args.Length == 0 || Array.IndexOf(args, s) >= 0;
        bool caught;
        if (only("throw")) {
            caught = false;
            try { throw new InvalidOperationException("x"); } catch (InvalidOperationException) { caught = true; }
            Check(caught, "managed throw/catch");
            caught = false;
            try { Thrower(50); } catch (Exception e) { caught = e is InvalidOperationException && e.Message == "deep"; if (!caught) Console.WriteLine("  got " + e.GetType().FullName + ": " + e.Message); }
            Check(caught, "throw through 50 frames");
        }
        if (only("fault")) {
            caught = false;
            try { Deref(null); } catch (Exception e) { caught = e is NullReferenceException; if (!caught) Console.WriteLine("  got " + e.GetType().FullName + ": " + e.Message); }
            Check(caught, "null dereference -> NullReferenceException");
            caught = false;
            try { Div(1, 0); } catch (DivideByZeroException) { caught = true; }
            Check(caught, "integer divide by zero -> DivideByZeroException");
        }
        if (only("pinvoke")) {
            Check(GetTickCount64() > 0, "P/Invoke kernel32");
            caught = false;
            try { Missing(); } catch (DllNotFoundException) { caught = true; }
            Check(caught, "missing DLL -> DllNotFoundException");
            caught = false;
            try { MissingEntry(); } catch (EntryPointNotFoundException) { caught = true; }
            Check(caught, "missing entry point -> EntryPointNotFoundException");
        }
        if (only("gc")) {   // the GC suspends allocating threads and walks their stacks
            long total = 0; var stop = false; var threads = new List<Thread>();
            for (int t = 0; t < 4; t++) {
                var th = new Thread(() => {
                    long local = 0;
                    while (!Volatile.Read(ref stop)) {
                        var l = new List<string>();
                        for (int i = 0; i < 1000; i++) l.Add(i.ToString());
                        local += l.Count;
                        try { if (l.Count == 1000) throw new ApplicationException(); } catch (ApplicationException) { }
                    }
                    Interlocked.Add(ref total, local);
                });
                th.Start(); threads.Add(th);
            }
            for (int i = 0; i < 40; i++) { GC.Collect(); Thread.Sleep(25); }
            Volatile.Write(ref stop, true);
            foreach (var th in threads) th.Join();
            Check(total > 0, "GC.Collect x40 with 4 allocating threads");
        }
        if (only("tasks")) {
            var sum = 0;
            Parallel.For(0, 1000, i => Interlocked.Add(ref sum, i));
            Check(sum == 499500, "Parallel.For on the thread pool");
            var r = Task.Run(async () => { await Task.Delay(50); return 42; }).Result;
            Check(r == 42, "async/await with Task.Delay");
        }
        Console.WriteLine(fails == 0 ? "DOTNET OK" : $"DOTNET FAIL ({fails})");
        return fails;
    }
}
