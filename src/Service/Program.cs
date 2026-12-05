using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.ServiceProcess;
using System.Threading;
using VadMull.Core;

namespace VadMull.Service
{
    public class VadService : ServiceBase
    {
        Engine e; IpcServer ipc;
        public VadService() { ServiceName = App.ServiceName; CanStop = false; CanShutdown = true; CanPauseAndContinue = false; AutoLog = true; }
        protected override void OnStart(string[] args)
        {
            RequestAdditionalTime(30000); Harden.Process();
            e = new Engine(true); ipc = new IpcServer(e);
            e.StopRequested = () => { ExitCode = 0; Stop(); };
            ipc.Start(); new Thread(() => Diag.Try("Démarrage", e.Start)) { IsBackground = true }.Start();
        }
        protected override void OnStop() { Diag.Try("Arrêt", () => { ipc.Dispose(); e.Dispose(); }); }
        protected override void OnShutdown() { OnStop(); }
    }

    /// <summary>Contrôle d'accès documenté : seul SYSTEM peut arrêter le processus. Un administrateur peut toujours reprendre la main (mode sans échec, prise de possession).</summary>
    static class Harden
    {
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetKernelObjectSecurity(IntPtr h, int i, byte[] sd);
        public static void Process()
        {
            try { var sd = new RawSecurityDescriptor("D:(A;;0x1fffff;;;SY)(A;;0x121400;;;BA)(A;;0x1000;;;AU)"); var b = new byte[sd.BinaryLength]; sd.GetBinaryForm(b, 0); if (!SetKernelObjectSecurity(Native.GetCurrentProcess(), 4, b)) Diag.Write("Protection du processus refusée " + Marshal.GetLastWin32Error()); }
            catch (Exception x) { Diag.Error("Protection du processus", x); }
        }
    }

    static class Program
    {
        static int Main(string[] a)
        {
            AppDomain.CurrentDomain.UnhandledException += (s, x) => Diag.Write("ARRÊT IMPRÉVU : " + x.ExceptionObject);
            if (a.Contains("--console"))
            {
                // Mode développeur : mêmes fonctions, sans installation. Données dans VADMULL_DATA.
                Crypto.Scope = System.Security.Cryptography.DataProtectionScope.CurrentUser; Diag.Echo = Console.WriteLine;
                var quit = new ManualResetEvent(false); using (var e = new Engine(false)) { if (!a.Contains("--act")) e.Allowed = p => false; using (var ipc = new IpcServer(e))
                {
                    e.StopRequested = () => quit.Set(); Console.CancelKeyPress += (s, x) => { x.Cancel = true; quit.Set(); }; ipc.Start(); e.Start(); Console.WriteLine("Moteur prêt");
                    int sec = 0; foreach (var x in a) if (x.StartsWith("--seconds=")) sec = int.Parse(x.Substring(10)); if (sec > 0) quit.WaitOne(sec * 1000); else quit.WaitOne();
                } }
                return 0;
            }
            if (Environment.UserInteractive) { Console.WriteLine("VadMull : ce programme est le moteur, lancé par Windows. Ouvre VadMull.exe."); return 1; }
            ServiceBase.Run(new VadService()); return 0;
        }
    }
}
