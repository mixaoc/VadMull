using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace VadMull.Core
{
    // ==================================================================== événements Windows (ETW)
    public sealed unsafe class Etw : IDisposable
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int StartTrace(out long h, string n, IntPtr p);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int ControlTrace(long h, string n, IntPtr p, int c);
        [DllImport("advapi32.dll")] static extern int EnableTraceEx2(long h, ref Guid g, int code, byte level, ulong any, ulong all, int timeout, IntPtr p);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern long OpenTraceW(IntPtr l);
        [DllImport("advapi32.dll")] static extern int ProcessTrace(long[] h, int n, IntPtr a, IntPtr b);
        [DllImport("advapi32.dll")] static extern int CloseTrace(long h);
        delegate void RecordCb(byte* rec);
        static readonly string Session = "VadMullTrace" + App.Instance;
        public static Guid Proc = new Guid("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"), Net = new Guid("7dd42a49-5329-4832-8dfd-43d979153a88"), FileP = new Guid("edd08927-9cc4-4e65-b970-c2560fb5c289"), Dns = new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d"), AmsiP = new Guid("2a576b87-09a7-520e-c21a-4942f0271d67");
        long session, trace; RecordCb cb; Thread th; volatile bool stop; long count;
        public long Count { get { return Interlocked.Read(ref count); } }
        public bool Running { get; private set; }
        public Action<int, int, string> OnStart; public Action<int> OnStop; public Action<int, string> OnImage; public Action<int, string, char> OnFile; public Action<int, string> OnSensitive;
        public Action<int, bool, long, string, int> OnTraffic; public Action<int, string, int> OnConnect; public Action<int, string, int, string> OnDns; public Action<int, string, int> OnAccept; public Action<int, string, string, uint> OnAmsi; public Action<int, bool, long, string, int, int, bool> OnFlow; public Action<int, string> OnOpen; public volatile string[] Watch = new string[0];
        public HashSet<string> LocalIps = new HashSet<string>();

        static IntPtr Props() { int sz = 120 + 1024; IntPtr p = Marshal.AllocHGlobal(sz); for (int i = 0; i < sz; i++) Marshal.WriteByte(p, i, 0); Marshal.WriteInt32(p, 0, sz); Marshal.WriteInt32(p, 40, 1); Marshal.WriteInt32(p, 44, 0x20000); Marshal.WriteInt32(p, 48, 64); Marshal.WriteInt32(p, 52, 32); Marshal.WriteInt32(p, 56, 128); Marshal.WriteInt32(p, 64, 0x100 | 0x10); Marshal.WriteInt32(p, 68, 50); Marshal.WriteInt32(p, 116, 120); return p; }
        public void Start(bool sensitive)
        {
            IntPtr p = Props(); try { ControlTrace(0, Session, p, 1); } finally { Marshal.FreeHGlobal(p); }
            p = Props(); try { int r = StartTrace(out session, Session, p); if (r != 0) throw new System.ComponentModel.Win32Exception(r); } finally { Marshal.FreeHGlobal(p); }
            int e = EnableTraceEx2(session, ref Proc, 1, 5, 0x10 | 0x40, 0, 0, IntPtr.Zero); if (e != 0) throw new System.ComponentModel.Win32Exception(e);
            EnableTraceEx2(session, ref Net, 1, 5, 0x30, 0, 0, IntPtr.Zero); EnableTraceEx2(session, ref FileP, 1, 5, (ulong)(0x400 | 0x800 | 0x1000 | (sensitive ? 0x80 : 0)), 0, 0, IntPtr.Zero); EnableTraceEx2(session, ref Dns, 1, 5, 0, 0, 0, IntPtr.Zero); EnableTraceEx2(session, ref AmsiP, 1, 5, 0, 0, 0, IntPtr.Zero);
            cb = Record; IntPtr lf = Marshal.AllocHGlobal(448); for (int i = 0; i < 448; i++) Marshal.WriteByte(lf, i, 0); IntPtr nm = Marshal.StringToHGlobalUni(Session);
            Marshal.WriteIntPtr(lf, 8, nm); Marshal.WriteInt32(lf, 28, 0x100 | 0x10000000); Marshal.WriteIntPtr(lf, 424, Marshal.GetFunctionPointerForDelegate(cb));
            trace = OpenTraceW(lf); if (trace == -1) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            th = new Thread(() => { ProcessTrace(new[] { trace }, 1, IntPtr.Zero, IntPtr.Zero); Running = false; if (!stop) Diag.Write("Session ETW arrêtée de l'extérieur"); }) { IsBackground = true, Name = "ETW", Priority = ThreadPriority.AboveNormal }; Running = true; th.Start();
        }
        static string Str(byte* d, int len, int off) { if (off + 2 > len) return ""; int n = 0, max = (len - off) / 2; char* c = (char*)(d + off); while (n < max && c[n] != 0) n++; return new string(c, 0, n); }
        void Record(byte* r)
        {
            try
            {
                Interlocked.Increment(ref count); var g = *(Guid*)(r + 24); int id = *(ushort*)(r + 40), ver = r[42], len = *(ushort*)(r + 86), pid = *(int*)(r + 12); byte* d = *(byte**)(r + 96); if (d == null) return;
                if (g == Net) NetEvent(id, d, len);
                else if (g == FileP) FileEvent(id, ver, pid, d, len);
                else if (g == Proc)
                {
                    if (id == 1)
                    {
                        int p = *(int*)d, pp, o;
                        if (ver >= 3) { pp = *(int*)(d + 20); o = 48; if (o + 8 > len) return; o += 8 + 4 * d[o + 1]; } // SID de taille variable
                        else { pp = *(int*)(d + 12); o = ver == 0 ? 20 : 24; }
                        if (OnStart != null) OnStart(p, pp, Native.DosPath(Str(d, len, o)));
                    }
                    else if (id == 2) { if (OnStop != null) OnStop(*(int*)d); }
                    else if (id == 5 && len > 40) { if (OnImage != null) { int p = *(int*)(d + 16); OnImage(p, Str(d, len, 40)); } }
                }
                else if (g == AmsiP) { if (OnAmsi != null && id == 1101 && pid != Me) AmsiEvent(pid, d, len); }
                else if (g == Dns && id == 3008 && OnDns != null)
                {
                    var q = Str(d, len, 0); int o = (q.Length + 1) * 2; if (o + 16 > len) return; int st = *(int*)(d + o + 12); OnDns(pid, q, st, Str(d, len, o + 16));
                }
            }
            catch (Exception e) { Diag.Error("ETW", e); }
        }
        static readonly int Me = System.Diagnostics.Process.GetCurrentProcess().Id;
        // Scripts vus par Windows juste avant leur exécution, même s'ils n'existent dans aucun fichier.
        void AmsiEvent(int pid, byte* d, int len)
        {
            if (len < 20) return; uint res = *(uint*)(d + 9); int o = 13; var app = Str(d, len, o); o += (app.Length + 1) * 2; var name = Str(d, len, o); o += (name.Length + 1) * 2; if (o + 8 > len) return; int n = *(int*)(d + o); o += 8; n = Math.Min(n, len - o); if (n < 40) return; n = Math.Min(n, 60000);
            OnAmsi(pid, app, new string((char*)(d + o), 0, n / 2), res);
        }
        void NetEvent(int id, byte* d, int len)
        {
            bool v6 = id == 26 || id == 27 || id == 28 || id == 31 || id == 58 || id == 59; bool send = id == 10 || id == 26 || id == 42 || id == 58, recv = id == 11 || id == 27 || id == 43 || id == 59, conn = id == 12 || id == 28, acc = id == 15 || id == 31;
            if (!(send || recv || conn || acc)) return; int al = v6 ? 16 : 4; if (len < 12 + 2 * al) return; int pid = *(int*)d; long size = *(uint*)(d + 4);
            var a = Ip(d + 8, al); int port = (d[8 + 2 * al] << 8) | d[9 + 2 * al], lport = (d[10 + 2 * al] << 8) | d[11 + 2 * al]; if (LocalIps.Contains(a)) { a = Ip(d + 8 + al, al); int x = port; port = lport; lport = x; } if ((send || recv) && OnFlow != null) OnFlow(pid, send, size, a, port, lport, id >= 42);
            if (acc) { if (OnAccept != null && len >= 12 + 2 * al) { var rip = LocalIps.Contains(Ip(d + 8, al)) ? Ip(d + 8 + al, al) : Ip(d + 8, al); OnAccept(pid, rip, (d[10 + 2 * al] << 8) | d[11 + 2 * al]); } } else if (conn) { if (OnConnect != null) OnConnect(pid, a, port); } else if (OnTraffic != null) OnTraffic(pid, send, size, a, port);
        }
        readonly Dictionary<long, string> ip4 = new Dictionary<long, string>();
        string Ip(byte* d, int n)
        {
            if (n == 4) { string s; long k = *(uint*)d; if (!ip4.TryGetValue(k, out s)) { if (ip4.Count > 8192) ip4.Clear(); ip4[k] = s = new IPAddress(k).ToString(); } return s; }
            var b = new byte[16]; for (int i = 0; i < 16; i++) b[i] = d[i]; return new IPAddress(b).ToString();
        }
        void FileEvent(int id, int ver, int pid, byte* d, int len)
        {
            if (id == 12) { if (OnOpen != null && Watch.Length > 0) Opened(pid, d, len, ver == 0 ? 36 : 32); if (OnSensitive != null) Sensitive(pid, d, len, ver == 0 ? 36 : 32); return; }
            if (OnFile == null) return;
            if (id == 26 || id == 27) OnFile(pid, Str(d, len, ver == 0 ? 44 : 40), id == 26 ? 'D' : 'R');
            else if (id == 30) OnFile(pid, Str(d, len, ver == 0 ? 36 : 32), 'N');
        }
        static readonly string[] Suffix = { "\\login data", "\\cookies", "\\key4.db", "\\logins.json", "\\wallet.dat", "\\local state", "\\web data", "\\id_rsa", "\\id_ed25519", "\\key_datas", "\\local storage\\leveldb\\current" };
        // Comparaison directe dans la mémoire de l'événement : aucune allocation pour les milliers d'ouvertures sans intérêt.
        void Sensitive(int pid, byte* d, int len, int off)
        {
            if (off + 4 > len) return; char* c = (char*)(d + off); int max = (len - off) / 2, n = max; while (n > 0 && c[n - 1] == 0) n--; if (n < 12) return;
            foreach (var s in Suffix) { int l = s.Length; if (n < l) continue; int i = l - 1; while (i >= 0) { char x = c[n - l + i]; if (x >= 'A' && x <= 'Z') x = (char)(x + 32); if (x != s[i]) break; i--; } if (i < 0) { OnSensitive(pid, new string(c, 0, n)); return; } }
        }
        // Dossiers surveillés : on compare d'abord la dernière lettre du dossier, presque toutes les ouvertures s'arrêtent là.
        void Opened(int pid, byte* d, int len, int off)
        {
            int max = (len - off) / 2; char* c = (char*)(d + off); foreach (var w in Watch) { int l = w.Length; if (max <= l || c[l - 1] != '\\') continue; int i = l - 2; while (i >= 0) { char x = c[i]; if (x >= 'A' && x <= 'Z') x = (char)(x + 32); else if (x >= 192) x = char.ToLowerInvariant(x); if (x != w[i]) break; i--; } if (i < 0 && c[l] != 0) { OnOpen(pid, Str(d, len, off)); return; } }
        }
        public void Dispose() { stop = true; if (session != 0) { IntPtr p = Props(); try { ControlTrace(session, null, p, 1); } finally { Marshal.FreeHGlobal(p); } session = 0; } if (trace != 0 && trace != -1) CloseTrace(trace); Running = false; }
    }

    // ==================================================================== état d'un processus surveillé
    public class ProcState
    {
        public int Pid, Ppid, Score; public string Name = "", Path = "", Cmd = "", Parent = ""; public long Started; public FileReport Report; public bool Suspended, Alerted; public int AlertScore;
        public Dictionary<string, Finding> Facts = new Dictionary<string, Finding>(); public long Tx, Rx, Ptx, Prx; public int Children, Dropped; public Queue<KeyValuePair<long, string>> FileOps = new Queue<KeyValuePair<long, string>>(); public Dictionary<string, List<long>> Connects = new Dictionary<string, List<long>>(); public int NxDomains; public bool MemScanned; public HashSet<string> ScanIps = new HashSet<string>(); public long ScanAt;
        public bool Signed { get { return Report != null && (Report.Signature ?? "").StartsWith("Signature valide"); } }
        public bool Microsoft { get { return Report != null && Report.Microsoft; } }
    }

    public static class Lists
    {
        public static readonly Regex Games = new Regex(@"^(cs2|csgo|faceit.*|easyanticheat.*|beservice.*|vgc|vgtray|vgk|valorant.*|r5apex.*|fortnite.*|rocketleague|rainbowsix.*|eac.*|cod|cod.*hq|gta5.*|battlefield.*|overwatch.*|league.*of.*)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex Jit = new Regex(@"^(chrome|firefox|msedge|msedgewebview2|brave|opera|vivaldi|discord.*|steamwebhelper|claude|node|java|javaw|python\w*|powershell|pwsh|code|electron|spotify|slack|teams|ms-teams|telegram|session|devenv|rider.*|idea.*|explorer|search.*|startmenuexperiencehost|shellexperiencehost|widgets.*|nvcontainer|nvidia.*|dwm|msmpeng|obs.*|dotnet|msbuild|vbcscompiler|vadmull.*)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex Hosts = new Regex(@"^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|python\w*|node|java\w*|autohotkey\w*)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex Office = new Regex(@"^(winword|excel|powerpnt|outlook|onenote|acrord32|acrobat|mspub)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Dictionary<string, int> SystemNames = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { { "svchost", 1 }, { "lsass", 1 }, { "csrss", 1 }, { "smss", 1 }, { "winlogon", 1 }, { "wininit", 1 }, { "services", 1 }, { "dwm", 1 }, { "conhost", 1 }, { "taskhostw", 1 }, { "spoolsv", 1 }, { "dllhost", 2 }, { "rundll32", 2 }, { "runtimebroker", 1 }, { "sihost", 1 }, { "fontdrvhost", 1 }, { "ctfmon", 2 }, { "explorer", 3 }, { "audiodg", 1 }, { "taskmgr", 2 } };
        public static bool Masquerade(string name, string path)
        { if (path == null || path.IndexOf(":\\", StringComparison.Ordinal) != 1) return false; /* emplacement illisible : on ne conclut rien */
            int k; if (path == null || !SystemNames.TryGetValue(name, out k)) return false; var d = Path.GetDirectoryName(path); var w = Paths.Windows; Func<string, bool> eq = x => string.Equals(d, x, StringComparison.OrdinalIgnoreCase);
            return !(eq(w + "\\System32") || (k >= 2 && eq(w + "\\SysWOW64")) || (k == 3 && eq(w)) || d.IndexOf("\\WinSxS\\", StringComparison.OrdinalIgnoreCase) > 0);
        }
        public static readonly Tuple<string, Regex, string, int>[] Commands = {
            C("cmd.encode", @"powershell.{0,120}\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{60,}", "Commande PowerShell encodée", 25),
            C("cmd.telecharge", @"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b).{0,200}(\biex\b|invoke-expression)|(\biex\b|invoke-expression).{0,200}(downloadstring|\biwr\b|\birm\b|net\.webclient)", "Télécharge et exécute du code", 35),
            C("cmd.outil", @"(certutil.{0,80}-urlcache|bitsadmin.{0,60}/transfer|mshta(\.exe)?""?\s+""?https?:|regsvr32.{0,60}/i:http)", "Détourne un outil Windows pour télécharger", 35),
            C("ran.sauvegardes", @"(vssadmin(\.exe)?""?\s+delete\s+shadows|wmic.{0,40}shadowcopy.{0,20}delete|wbadmin(\.exe)?""?\s+delete|win32_shadowcopy.{0,80}delete)", "Supprime les sauvegardes Windows", 60),
            C("ran.reparation", @"bcdedit.{0,80}(recoveryenabled\s+no|ignoreallfailures)", "Désactive la réparation de Windows", 40),
            C("def.coupe", @"set-mppreference.{0,120}-disable\w+\s+(\$true|1)|sc(\.exe)?""?\s+(stop|delete|config)\s+(windefend|wscsvc|vadmull)", "Tente de couper une protection", 50),
            C("def.exclusion", @"add-mppreference.{0,60}-exclusion", "Ajoute une exclusion à l'antivirus Windows", 35),
            C("per.tache", @"schtasks.{0,40}/create.{0,400}(appdata|\\temp\\|\\public\\|powershell|mshta)", "Crée une tâche automatique suspecte", 25),
            C("per.cle", @"reg(\.exe)?""?\s+add.{0,120}\\(run|runonce|winlogon|image file execution options)\b", "S'ajoute au démarrage de Windows", 22),
            C("cred.lsass", @"(comsvcs\.dll.{0,30}minidump|procdump.{0,60}lsass|reg(\.exe)?""?\s+save\s+hklm\\(sam|security|system))", "Tente de voler les mots de passe Windows", 70),
            C("cmd.cache", @"(powershell|pwsh).{0,80}-w(indowstyle)?\s+h(idden)?\b.{0,200}(http|frombase64|-enc)", "PowerShell invisible qui télécharge", 25),
            C("log.efface", @"wevtutil(\.exe)?""?\s+(cl|clear-log)\s+(security|system)", "Efface les journaux Windows", 40) };
        static Tuple<string, Regex, string, int> C(string id, string re, string t, int s) { return Tuple.Create(id, new Regex(re, RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)), t, s); }
        /// <summary>Enchaînements : plusieurs gestes anodins qui, ensemble, forment une attaque.</summary>
        public static readonly Tuple<string, string[], string, int>[] Chains = {
            Tuple.Create("chaine.vol", new[] { "acces.secrets", "net.public" }, "Lit des mots de passe puis communique sur Internet", 30),
            Tuple.Create("chaine.implant", new[] { "per.", "net.public" }, "S'installe au démarrage puis communique", 18),
            Tuple.Create("chaine.injecte", new[] { "mem.", "net.public" }, "Code caché en mémoire qui communique", 25),
            Tuple.Create("chaine.depot", new[] { "drop.exe", "enfant.depose" }, "Dépose un programme puis le lance", 20),
            Tuple.Create("chaine.rancon", new[] { "ran.", "fichiers.masse" }, "Détruit les sauvegardes et modifie beaucoup de fichiers", 60),
            Tuple.Create("chaine.exfil", new[] { "dlp.", "net." }, "Prend beaucoup de tes fichiers puis communique", 30),
            Tuple.Create("chaine.priv", new[] { "priv.", "per." }, "Gagne des droits puis s'installe au démarrage", 35),
            Tuple.Create("chaine.defense", new[] { "def.", "drop.exe" }, "Coupe la protection puis dépose un programme", 30) };
    }

    // ==================================================================== réseau
    public class NetTotals { public long Tx, Rx, Ptx, Prx; }
    public class NetMon
    {
        readonly object L = new object(); readonly Dictionary<int, NetTotals> pid = new Dictionary<int, NetTotals>(); readonly Dictionary<string, NetTotals> dest = new Dictionary<string, NetTotals>(); readonly Dictionary<string, NetTotals> minute = new Dictionary<string, NetTotals>();
        public long TotalTx, TotalRx, Packets; readonly ConcurrentDictionary<string, string> names = new ConcurrentDictionary<string, string>();
        public Func<int, string> NameOf = p => "" + p;
        public void Add(int p, bool send, long size, string ip)
        {
            lock (L)
            {
                Packets++; if (send) TotalTx += size; else TotalRx += size; NetTotals t; if (!pid.TryGetValue(p, out t)) pid[p] = t = new NetTotals(); Inc(t, send, size);
                if (Native.IsPublic(ip)) { var k = p + "|" + ip; if (!dest.TryGetValue(k, out t)) { if (dest.Count > 6000) dest.Clear(); dest[k] = t = new NetTotals(); } Inc(t, send, size); }
                var n = NameOf(p) ?? "PID " + p; if (!minute.TryGetValue(n, out t)) minute[n] = t = new NetTotals(); Inc(t, send, size);
            }
        }
        static void Inc(NetTotals t, bool s, long z) { if (s) { t.Tx += z; t.Ptx++; } else { t.Rx += z; t.Prx++; } }
        public NetTotals Of(int p) { lock (L) { NetTotals t; return pid.TryGetValue(p, out t) ? new NetTotals { Tx = t.Tx, Rx = t.Rx, Ptx = t.Ptx, Prx = t.Prx } : new NetTotals(); } }
        public NetTotals To(int p, string ip) { lock (L) { NetTotals t; return dest.TryGetValue(p + "|" + ip, out t) ? new NetTotals { Tx = t.Tx, Rx = t.Rx, Ptx = t.Ptx, Prx = t.Prx } : new NetTotals(); } }
        public void Forget(int p) { lock (L) { pid.Remove(p); foreach (var k in dest.Keys.Where(x => x.StartsWith(p + "|")).ToList()) dest.Remove(k); } }
        public Dictionary<string, NetTotals> TakeMinute() { lock (L) { var r = new Dictionary<string, NetTotals>(minute); minute.Clear(); return r; } }
        public void Dns(string q, string res) { foreach (Match m in Regex.Matches(res, @"(?:::ffff:)?([0-9a-fA-F:\.]{3,45})")) { IPAddress a; if (IPAddress.TryParse(m.Groups[1].Value, out a)) { if (names.Count > 8000) names.Clear(); names[a.ToString()] = q; } } }
        public string Name(string ip) { string n; return ip != null && names.TryGetValue(ip, out n) ? n : ""; }
        public static bool LooksGenerated(string host)
        {
            var p = host.TrimEnd('.').Split('.'); if (p.Length < 2) return false; var s = p[p.Length - 2]; if (s.Length < 12) return false; int v = s.Count(c => "aeiouy".IndexOf(c) >= 0), dg = s.Count(char.IsDigit); double e = 0; foreach (var g in s.GroupBy(c => c)) { double f = (double)g.Count() / s.Length; e -= f * Math.Log(f, 2); }
            return e > 3.3 && ((double)v / s.Length < 0.25 || (double)dg / s.Length > 0.3);
        }
        /// <summary>Appels réguliers comme un métronome : un signe classique de backdoor.</summary>
        public static bool IsBeacon(List<long> t, out double period)
        {
            period = 0; if (t.Count < 8) return false; var d = new List<double>(); for (int i = 1; i < t.Count; i++) d.Add((t[i] - t[i - 1]) / 1000.0); double m = d.Average(); if (m < 5 || m > 3600) return false; double sd = Math.Sqrt(d.Average(x => (x - m) * (x - m))); period = m; return sd / m < 0.15;
        }
    }

    public static class Firewall
    {
        static dynamic Policy() { return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")); }
        static string RuleName(string path) { return "VadMull blocage : " + path.ToLowerInvariant(); }
        public static void Block(string path)
        {
            Unblock(path); foreach (int dir in new[] { 1, 2 }) { dynamic r = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule")); r.Name = RuleName(path); r.Description = "Programme isolé du réseau par VadMull"; r.ApplicationName = path; r.Action = 0; r.Direction = dir; r.Enabled = true; r.Profiles = 0x7FFFFFFF; r.Grouping = "VadMull"; Policy().Rules.Add(r); }
        }
        public static void BlockIp(string ip)
        {
            UnblockIp(ip); foreach (int dir in new[] { 1, 2 }) { dynamic r = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule")); r.Name = "VadMull adresse : " + ip; r.Description = "Adresse bloquée par VadMull"; r.RemoteAddresses = ip; r.Action = 0; r.Direction = dir; r.Enabled = true; r.Profiles = 0x7FFFFFFF; r.Grouping = "VadMull"; Policy().Rules.Add(r); }
        }
        public static void UnblockIp(string ip) { for (int i = 0; i < 4; i++) try { Policy().Rules.Remove("VadMull adresse : " + ip); } catch { } }
        public static bool Has(string path) { try { return Policy().Rules.Item(RuleName(path)) != null; } catch { return false; } }
        public static void Unblock(string path) { for (int i = 0; i < 4; i++) try { Policy().Rules.Remove(RuleName(path)); } catch { } }
    }

    // ==================================================================== registre : réveil uniquement quand une clé change
    public sealed class RegWatch : IDisposable
    {
        [DllImport("advapi32.dll")] static extern int RegNotifyChangeKeyValue(Microsoft.Win32.SafeHandles.SafeRegistryHandle h, bool sub, int f, Microsoft.Win32.SafeHandles.SafeWaitHandle e, bool async);
        readonly List<RegistryKey> keys = new List<RegistryKey>(); readonly List<AutoResetEvent> evs = new List<AutoResetEvent>(); readonly List<Tuple<string, bool>> names = new List<Tuple<string, bool>>(); readonly ManualResetEvent quit = new ManualResetEvent(false); readonly Action<string> cb; Thread th;
        public int Count { get { return keys.Count; } }
        public RegWatch(Action<string> onChange) { cb = onChange; }
        public void Add(RegistryKey root, string path, bool sub) { if (keys.Count >= 60) return; try { var k = root.OpenSubKey(path); if (k == null) return; keys.Add(k); evs.Add(new AutoResetEvent(false)); names.Add(Tuple.Create(root.Name + "\\" + path, sub)); } catch { } }
        void Arm(int i) { RegNotifyChangeKeyValue(keys[i].Handle, names[i].Item2, 1 | 4, evs[i].SafeWaitHandle, true); }
        // L'abonnement au registre appartient au thread qui le demande : il doit rester vivant.
        public void Start() { th = new Thread(() => { for (int i = 0; i < keys.Count; i++) Arm(i); var w = new WaitHandle[] { quit }.Concat(evs).ToArray(); while (true) { int i = WaitHandle.WaitAny(w); if (i == 0) return; Arm(i - 1); try { cb(names[i - 1].Item1); } catch (Exception e) { Diag.Error("RegWatch", e); } } }) { IsBackground = true, Name = "Registre" }; th.Start(); }
        public void Dispose() { quit.Set(); if (th != null) th.Join(1000); foreach (var k in keys) k.Dispose(); }
    }

    // ==================================================================== démarrages automatiques
    public static class Autoruns
    {
        public static IEnumerable<string> Users() { return Registry.Users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")); }
        public static Dictionary<string, string> Snapshot()
        {
            var r = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); const string cv = @"Software\Microsoft\Windows\CurrentVersion\";
            Action<RegistryKey, string, string> vals = (root, p, tag) => { try { using (var k = root.OpenSubKey(p)) if (k != null) foreach (var n in k.GetValueNames()) r[tag + "|" + n] = Convert.ToString(k.GetValue(n, "", RegistryValueOptions.DoNotExpandEnvironmentNames)); } catch { } };
            foreach (var n in new[] { "Run", "RunOnce", @"Policies\Explorer\Run" }) { vals(Registry.LocalMachine, cv + n, "Démarrage machine " + n); vals(Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\" + n, "Démarrage machine 32 " + n); foreach (var u in Users()) vals(Registry.Users, u + "\\" + cv + n, "Démarrage utilisateur " + n); }
            Action<string, string, string> one = (p, v, tag) => { try { using (var k = Registry.LocalMachine.OpenSubKey(p)) if (k != null) { var x = k.GetValue(v); if (x != null) r[tag] = x is string[] ? string.Join(", ", (string[])x) : Convert.ToString(x); } } catch { } };
            const string nt = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\"; one(nt + "Winlogon", "Shell", "Système|Winlogon Shell"); one(nt + "Winlogon", "Userinit", "Système|Winlogon Userinit"); one(nt + "Windows", "AppInit_DLLs", "Système|AppInit_DLLs"); one(@"SYSTEM\CurrentControlSet\Control\Lsa", "Authentication Packages", "Système|LSA Authentification"); one(@"SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages", "Système|LSA Notification"); one(@"SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages", "Système|LSA Sécurité"); one(@"SYSTEM\CurrentControlSet\Control\Session Manager", "BootExecute", "Système|BootExecute");
            one(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}", "UpperFilters", "Système|Filtre clavier"); one(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}", "UpperFilters", "Système|Filtre souris");
            try { using (var k = Registry.LocalMachine.OpenSubKey(nt + "Image File Execution Options")) foreach (var n in k.GetSubKeyNames()) using (var s = k.OpenSubKey(n)) { var x = s.GetValue("Debugger"); if (x != null) r["Système|Détournement de " + n] = Convert.ToString(x); } } catch { }
            try { using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services")) foreach (var n in k.GetSubKeyNames()) using (var s = k.OpenSubKey(n)) { if (s == null) continue; var img = s.GetValue("ImagePath"); int st = Convert.ToInt32(s.GetValue("Start", 4)); int ty = Convert.ToInt32(s.GetValue("Type", 0)); if (img == null || st > 3) continue; string dll = null; using (var p = s.OpenSubKey("Parameters")) if (p != null) dll = Convert.ToString(p.GetValue("ServiceDll", "")); r[(ty <= 2 ? "Pilote|" : "Service|") + n] = string.IsNullOrEmpty(dll) ? Convert.ToString(img) : dll; } } catch { }
            var dirs = new List<string> { Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) }; foreach (var u in UserDirs()) dirs.Add(Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
            foreach (var d in dirs) try { foreach (var f in Directory.GetFiles(d)) if (!f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) r["Dossier Démarrage|" + f] = f; } catch { }
            try { foreach (var f in Walk.Files(Path.Combine(Paths.Windows, @"System32\Tasks"), 6, () => false)) { try { var x = File.ReadAllText(f); var m = Regex.Match(x, @"<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?", RegexOptions.Singleline); if (m.Success) r["Tâche planifiée|" + f.Substring(Paths.Windows.Length + 15)] = WebUtility.HtmlDecode((m.Groups[1].Value + " " + m.Groups[2].Value).Trim()); } catch { } } } catch { }
            foreach (var c in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" }) try { using (var q = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM " + c)) foreach (ManagementObject o in q.Get()) r["WMI|" + o["Name"]] = Convert.ToString(c[0] == 'C' ? o["CommandLineTemplate"] ?? o["ExecutablePath"] : o["ScriptText"] ?? o["ScriptFileName"]); } catch { }
            return r;
        }
        public static IEnumerable<string> UserDirs()
        {
            var l = new List<string>(); try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")) foreach (var s in k.GetSubKeyNames()) if (s.StartsWith("S-1-5-21-")) using (var x = k.OpenSubKey(s)) { var p = Convert.ToString(x.GetValue("ProfileImagePath", "")); if (Directory.Exists(p)) l.Add(p); } } catch { }
            if (l.Count == 0) l.Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)); return l;
        }
        public static string Target(string cmd)
        {
            if (string.IsNullOrWhiteSpace(cmd) || cmd.IndexOfAny(new[] { '\n', '\0' }) >= 0) return null; var c = Environment.ExpandEnvironmentVariables(cmd.Trim()); if (c.StartsWith(@"\??\")) c = c.Substring(4); if (c.StartsWith(@"\SystemRoot", StringComparison.OrdinalIgnoreCase)) c = Paths.Windows + c.Substring(11); if (c.StartsWith("system32\\", StringComparison.OrdinalIgnoreCase)) c = Paths.Windows + "\\" + c;
            var m = Regex.Match(c, @"^""([^""]+)"""); string e = m.Success ? m.Groups[1].Value : null; if (e == null) { m = Regex.Match(c, @"^(.+?\.(exe|dll|sys|bat|cmd|vbs|js|ps1|com|scr|lnk|ahk))(\s|,|$)", RegexOptions.IgnoreCase); e = m.Success ? m.Groups[1].Value : c.Split(' ')[0]; }
            if (e.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return null; if (!Path.IsPathRooted(e)) foreach (var d in new[] { Paths.Windows + "\\System32\\", Paths.Windows + "\\" }) { if (File.Exists(d + e)) { e = d + e; break; } if (File.Exists(d + e + ".exe")) { e = d + e + ".exe"; break; } }
            if (Regex.IsMatch(e, @"\\(rundll32|regsvr32)\.exe$", RegexOptions.IgnoreCase)) { m = Regex.Match(c, @"([a-z]:\\[^"",]+\.(dll|ocx|cpl))", RegexOptions.IgnoreCase); if (m.Success) e = m.Groups[1].Value; }
            try { return File.Exists(e) ? Path.GetFullPath(e) : null; } catch { return null; }
        }
    }

    // ==================================================================== webcam et micro
    public class DeviceUse { public string Kind, App; public long Start, Stop; public bool Active { get { return Start > 0 && Stop == 0; } } }
    public static class Devices
    {
        const string Base = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\";
        static long Ft(object o) { try { long v = Convert.ToInt64(o ?? 0L); return v <= 0 ? 0 : (long)(DateTime.FromFileTimeUtc(v) - Util.Epoch).TotalMilliseconds; } catch { return 0; } }
        /// <summary>Historique officiel de Windows. Windows ne signale pas les accès faits par un pilote.</summary>
        public static List<DeviceUse> Read()
        {
            var r = new List<DeviceUse>();
            Action<RegistryKey, string, string> dir = (root, p, kind) => { try { using (var k = root.OpenSubKey(p)) if (k != null) foreach (var n in k.GetSubKeyNames()) { if (n == "NonPackaged") continue; using (var s = k.OpenSubKey(n)) { long a = Ft(s.GetValue("LastUsedTimeStart")); if (a > 0) r.Add(new DeviceUse { Kind = kind, App = n.Replace('#', '\\'), Start = a, Stop = Ft(s.GetValue("LastUsedTimeStop")) }); } } } catch { } };
            foreach (var k in new[] { "webcam", "microphone" }) { var t = k == "webcam" ? "Webcam" : "Microphone"; foreach (var u in Autoruns.Users()) { dir(Registry.Users, u + "\\" + Base + k, t); dir(Registry.Users, u + "\\" + Base + k + "\\NonPackaged", t); } dir(Registry.LocalMachine, Base + k, t); dir(Registry.LocalMachine, Base + k + "\\NonPackaged", t); }
            return r.OrderByDescending(x => x.Start).ToList();
        }
    }
}
