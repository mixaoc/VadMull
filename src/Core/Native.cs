using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace VadMull.Core
{
    public class ProcEntry { public int Pid, Ppid, Threads, Handles; public string Name; public long WsPrivate, WsTotal, Commit, CpuTime, Created, ReadBytes, WriteBytes; public List<int> Tids = new List<int>(); }
    public class ConnEntry { public string Proto, Local, Remote, State; public int LPort, RPort, Pid; }
    public class MemScan { public bool Opened, Hollow; public int PePrivate, Orphans, Rwx; public List<string> Details = new List<string>(); }

    public static class Native
    {
        [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int c, IntPtr b, int l, out int r);
        [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int c, IntPtr b, int l, out int r);
        [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr h, int c, out IntPtr v, int l, IntPtr r);
        [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
        [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint a, bool i, int p);
        [DllImport("kernel32.dll")] static extern IntPtr OpenThread(uint a, bool i, int t);
        [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint c);
        [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint c);
        [DllImport("kernel32.dll")] static extern bool IsProcessCritical(IntPtr h, out bool c);
        [DllImport("kernel32.dll", EntryPoint = "VirtualQueryEx")] static extern IntPtr VirtualQueryEx64(IntPtr h, IntPtr a, out MBI m, IntPtr l);
        [DllImport("kernel32.dll", EntryPoint = "VirtualQueryEx")] static extern IntPtr VirtualQueryEx32(IntPtr h, IntPtr a, out MBI32 m, IntPtr l);
        [StructLayout(LayoutKind.Sequential)] struct MBI32 { public IntPtr Base, AllocBase; public uint AllocProt; public IntPtr Size; public uint State, Prot, Type; }
        /// <summary>En 32 bits la structure n'a pas de bourrage : on lit la forme 32 bits puis on la recopie.</summary>
        static IntPtr VirtualQueryEx(IntPtr h, IntPtr a, out MBI m, IntPtr l) { if (IntPtr.Size == 8) return VirtualQueryEx64(h, a, out m, l); MBI32 s; var r = VirtualQueryEx32(h, a, out s, (IntPtr)Marshal.SizeOf(typeof(MBI32))); m = new MBI { Base = s.Base, AllocBase = s.AllocBase, AllocProt = s.AllocProt, Size = s.Size, State = s.State, Prot = s.Prot, Type = s.Type }; return r; }
        [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, IntPtr l, out IntPtr r);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int f, StringBuilder s, ref int l);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern int QueryDosDevice(string d, StringBuilder s, int l);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFile(string n, uint a, uint s, IntPtr sec, uint c, uint f, IntPtr t);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool DeviceIoControl(IntPtr h, uint c, IntPtr i, int il, byte[] o, int ol, out int r, IntPtr ov);
        [DllImport("kernel32.dll")] public static extern bool SetPriorityClass(IntPtr h, uint c);
        [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentThread();
        [DllImport("kernel32.dll")] public static extern bool SetThreadPriority(IntPtr h, int p);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetNamedPipeClientProcessId(IntPtr h, out uint pid);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetNamedPipeServerProcessId(IntPtr h, out uint pid);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool MoveFileEx(string a, string b, int f);
        [DllImport("sfc.dll", CharSet = CharSet.Unicode)] static extern bool SfcIsFileProtected(IntPtr h, string p);
        [DllImport("iphlpapi.dll")] static extern int GetExtendedTcpTable(IntPtr t, ref int s, bool o, int af, int c, int r);
        [DllImport("iphlpapi.dll")] static extern int GetExtendedUdpTable(IntPtr t, ref int s, bool o, int af, int c, int r);
        [StructLayout(LayoutKind.Sequential)] struct MBI { public IntPtr Base, AllocBase; public uint AllocProt, pad1; public IntPtr Size; public uint State, Prot, Type, pad2; }

        // ---------------------------------------------------------------- processus
        static IntPtr Query(int cls, out int len)
        {
            int size = 1 << 20, need;
            for (int i = 0; i < 12; i++)
            {
                IntPtr b = Marshal.AllocHGlobal(size); int st = NtQuerySystemInformation(cls, b, size, out need);
                if (st == 0) { len = size; return b; }
                Marshal.FreeHGlobal(b); if (st != unchecked((int)0xC0000004)) break;
                size = Math.Max(size * 2, need + 65536);
            }
            len = 0; return IntPtr.Zero;
        }
        public static List<ProcEntry> Processes(bool tids = false)
        {
            var r = new List<ProcEntry>(); int len; IntPtr b = Query(5, out len); if (b == IntPtr.Zero) return r;
            try
            {
                IntPtr e = b; bool x64 = IntPtr.Size == 8;
                while (true)
                {
                    var p = new ProcEntry();
                    p.Threads = Marshal.ReadInt32(e, 4); p.WsPrivate = Marshal.ReadInt64(e, 8);
                    p.CpuTime = Marshal.ReadInt64(e, 0x28) + Marshal.ReadInt64(e, 0x30);
                    int l = (ushort)Marshal.ReadInt16(e, 0x38); IntPtr np = Marshal.ReadIntPtr(e, x64 ? 0x40 : 0x3C);
                    p.Name = (np == IntPtr.Zero || l <= 0) ? "Idle" : Marshal.PtrToStringUni(np, l / 2);
                    p.Created = Marshal.ReadInt64(e, 0x20);
                    if (x64) { p.Pid = (int)Marshal.ReadInt64(e, 0x50); p.Ppid = (int)Marshal.ReadInt64(e, 0x58); p.Handles = Marshal.ReadInt32(e, 0x60); p.Commit = Marshal.ReadInt64(e, 0xC8); p.WsTotal = Marshal.ReadInt64(e, 0x90); p.ReadBytes = Marshal.ReadInt64(e, 0xE8); p.WriteBytes = Marshal.ReadInt64(e, 0xF0); }
                    else { p.Pid = Marshal.ReadInt32(e, 0x44); p.Ppid = Marshal.ReadInt32(e, 0x48); p.Handles = Marshal.ReadInt32(e, 0x4C); p.Commit = (uint)Marshal.ReadInt32(e, 0x84); p.WsTotal = (uint)Marshal.ReadInt32(e, 0x68); p.ReadBytes = Marshal.ReadInt64(e, 0xA0); p.WriteBytes = Marshal.ReadInt64(e, 0xA8); }
                    // SYSTEM_PROCESS_INFORMATION : 0x100 octets en 64 bits, 0xB8 en 32 bits ; SYSTEM_THREAD_INFORMATION : 0x50 / 0x40
                    if (tids) for (int i = 0; i < p.Threads; i++) p.Tids.Add(x64 ? (int)Marshal.ReadInt64(e, 0x100 + i * 0x50 + 0x30) : Marshal.ReadInt32(e, 0xB8 + i * 0x40 + 0x24));
                    r.Add(p);
                    int n = Marshal.ReadInt32(e, 0); if (n == 0) break; e = IntPtr.Add(e, n);
                }
            }
            finally { Marshal.FreeHGlobal(b); }
            return r;
        }
        public static string ImagePath(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return null;
            try { var sb = new StringBuilder(2048); int l = 2048; return QueryFullProcessImageName(h, 0, sb, ref l) ? sb.ToString() : null; } finally { CloseHandle(h); }
        }
        public static string CommandLine(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return "";
            IntPtr b = IntPtr.Zero;
            try
            {
                int r; NtQueryInformationProcess(h, 60, IntPtr.Zero, 0, out r); if (r <= 0) return "";
                b = Marshal.AllocHGlobal(r); if (NtQueryInformationProcess(h, 60, b, r, out r) != 0) return "";
                int l = (ushort)Marshal.ReadInt16(b, 0); IntPtr p = Marshal.ReadIntPtr(b, IntPtr.Size); return l == 0 ? "" : Marshal.PtrToStringUni(p, l / 2);
            }
            finally { if (b != IntPtr.Zero) Marshal.FreeHGlobal(b); CloseHandle(h); }
        }
        public static bool IsCritical(int pid)
        {
            if (pid <= 4) return true; IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return true;
            try { bool c; return !IsProcessCritical(h, out c) || c; } finally { CloseHandle(h); }
        }
        public static bool Suspend(int pid) { return WithProc(pid, 0x0800, h => NtSuspendProcess(h) == 0); }
        public static bool Resume(int pid) { return WithProc(pid, 0x0800, h => NtResumeProcess(h) == 0); }
        public static bool Kill(int pid) { return !IsCritical(pid) && WithProc(pid, 0x0001, h => TerminateProcess(h, 0xDEAD)); }
        static bool WithProc(int pid, uint access, Func<IntPtr, bool> f)
        {
            IntPtr h = OpenProcess(access, false, pid); if (h == IntPtr.Zero) return false; try { return f(h); } finally { CloseHandle(h); }
        }
        public static bool Alive(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return false; try { uint c; return GetExitCodeProcess(h, out c) && c == 259; } finally { CloseHandle(h); }
        }
        /// <summary>PID vivants mais absents de la liste officielle : signe possible de rootkit.</summary>
        public static List<int> HiddenPids(int max = 131072)
        {
            var before = new HashSet<int>(); foreach (var p in Processes()) before.Add(p.Pid);
            var cand = new List<int>();
            for (int pid = 4; pid <= max; pid += 4) if (!before.Contains(pid) && Alive(pid)) cand.Add(pid);
            var after = new HashSet<int>(); foreach (var p in Processes()) after.Add(p.Pid);
            return cand.FindAll(p => !after.Contains(p) && Alive(p));
        }

        // ---------------------------------------------------------------- mémoire d'un processus
        static bool IsPe(IntPtr h, IntPtr a)
        {
            var b = new byte[4096]; IntPtr rd;
            if (!ReadProcessMemory(h, a, b, (IntPtr)b.Length, out rd) || (long)rd < 512 || b[0] != 0x4D || b[1] != 0x5A) return false;
            int o = BitConverter.ToInt32(b, 0x3C); return o > 0 && o < 4000 && b[o] == 0x50 && b[o + 1] == 0x45 && b[o + 2] == 0 && b[o + 3] == 0;
        }
        public static MemScan ScanMemory(int pid)
        {
            var r = new MemScan(); IntPtr h = OpenProcess(0x0410, false, pid); if (h == IntPtr.Zero) return r; r.Opened = true;
            try
            {
                long a = 0; MBI m; IntPtr ms = (IntPtr)Marshal.SizeOf(typeof(MBI)); int n = 0;
                while (n++ < 500000 && VirtualQueryEx(h, (IntPtr)a, out m, ms) != IntPtr.Zero)
                {
                    long sz = (long)m.Size; if (sz <= 0) break;
                    if (m.State == 0x1000 && m.Type == 0x20000 && (m.Prot & 0xF0) != 0)
                    {
                        if ((m.Prot & 0xC0) != 0) r.Rwx++;
                        if (IsPe(h, m.Base) || (m.AllocBase != m.Base && IsPe(h, m.AllocBase))) { r.PePrivate++; if (r.Details.Count < 8) r.Details.Add("Programme chargé en mémoire sans fichier à 0x" + ((long)m.Base).ToString("X") + " (" + sz / 1024 + " Ko)"); }
                    }
                    long next = (long)m.Base + sz; if (next <= a) break; a = next;
                }
                foreach (var p in Processes(true)) if (p.Pid == pid) foreach (int t in p.Tids)
                        {
                            IntPtr th = OpenThread(0x40, false, t); if (th == IntPtr.Zero) continue;
                            try
                            {
                                IntPtr st; if (NtQueryInformationThread(th, 9, out st, IntPtr.Size, IntPtr.Zero) == 0 && st != IntPtr.Zero && VirtualQueryEx(h, st, out m, ms) != IntPtr.Zero && m.State == 0x1000 && m.Type == 0x20000 && (m.Prot & 0xF0) != 0)
                                { r.Orphans++; if (r.Details.Count < 8) r.Details.Add("Thread " + t + " démarré hors de tout fichier"); }
                            }
                            finally { CloseHandle(th); }
                        }
                IntPtr pb = Marshal.AllocHGlobal(48);
                try
                {
                    int rl; if (NtQueryInformationProcess(h, 0, pb, 48, out rl) == 0)
                    {
                        IntPtr peb = Marshal.ReadIntPtr(pb, IntPtr.Size); var ib = new byte[8]; IntPtr rd; bool w = IntPtr.Size == 8;
                        if (peb != IntPtr.Zero && ReadProcessMemory(h, IntPtr.Add(peb, w ? 0x10 : 0x08), ib, (IntPtr)IntPtr.Size, out rd))
                            if (VirtualQueryEx(h, w ? (IntPtr)BitConverter.ToInt64(ib, 0) : (IntPtr)BitConverter.ToInt32(ib, 0), out m, ms) != IntPtr.Zero && m.State == 0x1000 && m.Type != 0x1000000) r.Hollow = true;
                    }
                }
                finally { Marshal.FreeHGlobal(pb); }
            }
            finally { CloseHandle(h); }
            return r;
        }

        /// <summary>Zones de code privées (hors fichiers) d'un programme, pour y chercher des motifs connus. Rien n'est gardé.</summary>
        public static List<Tuple<long, byte[]>> ExecRegions(int pid, int max)
        {
            var r = new List<Tuple<long, byte[]>>(); IntPtr h = OpenProcess(0x0410, false, pid); if (h == IntPtr.Zero) return r; int total = 0;
            try { long a = 0; MBI m; IntPtr ms = (IntPtr)Marshal.SizeOf(typeof(MBI)); int n = 0; while (n++ < 500000 && total < max && VirtualQueryEx(h, (IntPtr)a, out m, ms) != IntPtr.Zero) { long sz = (long)m.Size; if (sz <= 0) break; if (m.State == 0x1000 && m.Type == 0x20000 && (m.Prot & 0xF0) != 0 && (m.Prot & 0x101) == 0) { var b = new byte[(int)Math.Min(sz, Math.Min(4 << 20, max - total))]; IntPtr rd; if (ReadProcessMemory(h, m.Base, b, (IntPtr)b.Length, out rd) && (long)rd == b.Length) { r.Add(Tuple.Create((long)m.Base, b)); total += b.Length; } } long next = (long)m.Base + sz; if (next <= a) break; a = next; } }
            finally { CloseHandle(h); } return r;
        }
        /// <summary>Marque que Windows pose sur un fichier téléchargé : d'où il vient.</summary>
        public static string Zone(string path)
        {
            IntPtr h = CreateFile(path + ":Zone.Identifier", 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero); if (h == (IntPtr)(-1)) return null; try { var b = new byte[4096]; int n; return ReadFile(h, b, b.Length, out n, IntPtr.Zero) ? Encoding.UTF8.GetString(b, 0, n) : null; } finally { CloseHandle(h); }
        }

        // ---------------------------------------------------------------- fichiers
        static Dictionary<string, string> devices; static DateTime devicesAt;
        public static string DosPath(string nt)
        {
            if (string.IsNullOrEmpty(nt)) return nt;
            if (nt.StartsWith(@"\\?\")) return nt.Substring(4);
            if (nt.StartsWith(@"\??\")) return nt.Substring(4);
            if (nt.StartsWith(@"\SystemRoot", StringComparison.OrdinalIgnoreCase)) return Paths.Windows + nt.Substring(11);
            if (!nt.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return nt;
            var dv = devices;
            if (dv == null || (DateTime.UtcNow - devicesAt).TotalMinutes > 1)
            {
                dv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var d in DriveInfo.GetDrives()) { var sb = new StringBuilder(512); var l = d.Name.Substring(0, 2); if (QueryDosDevice(l, sb, 512) > 0) dv[sb.ToString()] = l; }
                devices = dv; devicesAt = DateTime.UtcNow;
            }
            foreach (var kv in dv) if (nt.Length > kv.Key.Length && nt[kv.Key.Length] == '\\' && nt.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)) return kv.Value + nt.Substring(kv.Key.Length);
            return nt;
        }
        /// <summary>Numéro de modification NTFS : change à chaque écriture, même si la date du fichier est falsifiée.</summary>
        public static bool FileUsn(string path, out string key)
        {
            key = null;
            IntPtr h = CreateFile(path, 0x80000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero); if (h == (IntPtr)(-1)) return false;
            try
            {
                var o = new byte[1024]; int r;
                if (!DeviceIoControl(h, 0x000900EB, IntPtr.Zero, 0, o, o.Length, out r, IntPtr.Zero) || r < 40) return false;
                if (BitConverter.ToInt16(o, 4) != 2) return false;
                long fid = BitConverter.ToInt64(o, 8), usn = BitConverter.ToInt64(o, 24); if (usn == 0) return false;
                key = fid.ToString("x") + ":" + usn.ToString("x"); return true;
            }
            finally { CloseHandle(h); }
        }
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadFile(IntPtr h, byte[] b, int n, out int r, IntPtr ov);
        /// <summary>Copie un fichier d'un volume sans lettre (partition de démarrage).</summary>
        public static bool CopyRaw(string src, string dst)
        {
            IntPtr h = CreateFile(src, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero); if (h == (IntPtr)(-1)) return false;
            try { using (var o = File.Create(dst)) { var b = new byte[65536]; int r; long t = 0; while (ReadFile(h, b, b.Length, out r, IntPtr.Zero) && r > 0 && t < 32 << 20) { o.Write(b, 0, r); t += r; } return t > 0; } } finally { CloseHandle(h); }
        }
        public static bool IsProtectedSystemFile(string path) { try { return SfcIsFileProtected(IntPtr.Zero, path); } catch { return false; } }

        // ---------------------------------------------------------------- réseau
        static readonly string[] States = { "", "Fermée", "Écoute", "Envoi SYN", "Reçu SYN", "Établie", "Fin 1", "Fin 2", "Attente fermeture", "Fermeture", "Dernier ACK", "Temporisée", "Suppression" };
        static int Port(int v) { return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF); }
        public static List<ConnEntry> Connections()
        {
            var r = new List<ConnEntry>();
            foreach (int af in new[] { 2, 23 })
            {
                bool v6 = af == 23;
                Table((IntPtr t, ref int s) => GetExtendedTcpTable(t, ref s, false, af, 5, 0), v6 ? 56 : 24, e =>
                {
                    var c = new ConnEntry { Proto = v6 ? "TCP6" : "TCP" }; int st;
                    if (v6) { c.Local = Ip6(e, 0); c.LPort = Port(Marshal.ReadInt32(e, 20)); c.Remote = Ip6(e, 24); c.RPort = Port(Marshal.ReadInt32(e, 44)); st = Marshal.ReadInt32(e, 48); c.Pid = Marshal.ReadInt32(e, 52); }
                    else { st = Marshal.ReadInt32(e, 0); c.Local = Ip4(e, 4); c.LPort = Port(Marshal.ReadInt32(e, 8)); c.Remote = Ip4(e, 12); c.RPort = Port(Marshal.ReadInt32(e, 16)); c.Pid = Marshal.ReadInt32(e, 20); }
                    c.State = st >= 0 && st < States.Length ? States[st] : "" + st; r.Add(c);
                });
                Table((IntPtr t, ref int s) => GetExtendedUdpTable(t, ref s, false, af, 1, 0), v6 ? 28 : 12, e =>
                {
                    var c = new ConnEntry { Proto = v6 ? "UDP6" : "UDP", State = "Ouvert", Remote = "" };
                    if (v6) { c.Local = Ip6(e, 0); c.LPort = Port(Marshal.ReadInt32(e, 20)); c.Pid = Marshal.ReadInt32(e, 24); }
                    else { c.Local = Ip4(e, 0); c.LPort = Port(Marshal.ReadInt32(e, 4)); c.Pid = Marshal.ReadInt32(e, 8); }
                    r.Add(c);
                });
            }
            return r;
        }
        delegate int TableFn(IntPtr t, ref int s);
        static void Table(TableFn f, int row, Action<IntPtr> each)
        {
            int size = 0; f(IntPtr.Zero, ref size);
            for (int k = 0; k < 4; k++)
            {
                size += 8192; IntPtr b = Marshal.AllocHGlobal(size);
                try { int rc = f(b, ref size); if (rc == 122) continue; if (rc != 0) return; int n = Marshal.ReadInt32(b); for (int i = 0; i < n; i++) each(IntPtr.Add(b, 4 + i * row)); return; }
                finally { Marshal.FreeHGlobal(b); }
            }
        }
        static string Ip4(IntPtr e, int o) { var b = new byte[4]; Marshal.Copy(IntPtr.Add(e, o), b, 0, 4); return new IPAddress(b).ToString(); }
        static string Ip6(IntPtr e, int o) { var b = new byte[16]; Marshal.Copy(IntPtr.Add(e, o), b, 0, 16); return new IPAddress(b).ToString(); }
        public static bool IsPublic(string ip)
        {
            IPAddress a; if (string.IsNullOrEmpty(ip) || !IPAddress.TryParse(ip, out a)) return false;
            if (IPAddress.IsLoopback(a)) return false;
            if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
            var b = a.GetAddressBytes();
            if (b.Length == 4) return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
            return (b[0] & 0xE0) == 0x20;
        }
    }

    // -------------------------------------------------------------------- signatures Authenticode
    public class SigInfo { public string Status = "Non signé"; public string Publisher = "", Catalog = ""; public bool Valid, Microsoft, Tampered; }

    public static class Authenticode
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct FileInfoW { public int cb; public string path; public IntPtr h; public IntPtr known; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct CatInfoW { public int cb; public int ver; public string cat; public string tag; public string file; public IntPtr h; public IntPtr hash; public int cbHash; public IntPtr ctx; public IntPtr admin; }
        [StructLayout(LayoutKind.Sequential)] struct TrustData { public int cb; public IntPtr a, b; public int ui, revoke, choice; public IntPtr info; public int state; public IntPtr hState; public IntPtr url; public int flags, uiCtx; public IntPtr sigSettings; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct CatalogInfo { public int cb; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string file; }
        [DllImport("wintrust.dll")] static extern int WinVerifyTrust(IntPtr w, ref Guid g, ref TrustData d);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern bool CryptCATAdminAcquireContext2(out IntPtr a, IntPtr g, string alg, IntPtr p, int f);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr a, IntPtr f, ref int c, byte[] h, int fl);
        [DllImport("wintrust.dll")] static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr a, byte[] h, int c, int f, ref IntPtr p);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern bool CryptCATCatalogInfoFromContext(IntPtr c, ref CatalogInfo i, int f);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr a, IntPtr c, int f);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseContext(IntPtr a, int f);
        static Guid Verify2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        static int Run(int choice, IntPtr info)
        {
            var d = new TrustData { cb = Marshal.SizeOf(typeof(TrustData)), ui = 2, revoke = 0, choice = choice, info = info, state = 1, flags = 0x1000 | 0x10 }; // sans accès réseau
            int r = WinVerifyTrust((IntPtr)(-1), ref Verify2, ref d); d.state = 2; WinVerifyTrust((IntPtr)(-1), ref Verify2, ref d); return r;
        }
        static string Cn(X509Certificate2 c) { return c.GetNameInfo(X509NameType.SimpleName, false); }
        static bool IsMs(X509Certificate2 c) { return c.Subject.IndexOf("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase) >= 0 || c.Subject.IndexOf("O=Microsoft Windows", StringComparison.OrdinalIgnoreCase) >= 0; }

        public static SigInfo Check(string path)
        {
            var s = new SigInfo();
            IntPtr p = IntPtr.Zero;
            try
            {
                var fi = new FileInfoW { cb = Marshal.SizeOf(typeof(FileInfoW)), path = path };
                p = Marshal.AllocHGlobal(fi.cb); Marshal.StructureToPtr(fi, p, false);
                int r = Run(1, p);
                if (r == 0) { s.Valid = true; s.Status = "Signature valide"; Fill(s, path); return s; }
                if (r == unchecked((int)0x80096010)) { s.Tampered = true; s.Status = "Fichier modifié après signature"; Fill(s, path); s.Microsoft = false; return s; }
                if (r == unchecked((int)0x800B0109) || r == unchecked((int)0x800B010A)) { s.Status = "Éditeur non reconnu"; Fill(s, path); s.Microsoft = false; return s; }
                if (r == unchecked((int)0x800B0101)) { s.Status = "Certificat expiré"; Fill(s, path); s.Microsoft = false; return s; }
                if (r == unchecked((int)0x800B010C)) { s.Status = "Certificat révoqué"; Fill(s, path); s.Microsoft = false; return s; }
                Catalog(path, s);
            }
            catch (Exception e) { s.Status = "Illisible"; Diag.Error("Signature " + path, e); }
            finally { if (p != IntPtr.Zero) { Marshal.DestroyStructure(p, typeof(FileInfoW)); Marshal.FreeHGlobal(p); } }
            return s;
        }
        static void Fill(SigInfo s, string path)
        {
            try { using (var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(path))) { s.Publisher = Cn(c); s.Microsoft = s.Valid && IsMs(c); } } catch { }
        }
        /// <summary>Certificat complet d'un fichier : propriétaire, autorité, dates, numéro, empreinte et chaîne (sans Internet).</summary>
        public static Dictionary<string, object> Details(string path)
        {
            var r = new Dictionary<string, object>(); var s = Check(path); r["status"] = s.Status; r["catalog"] = s.Catalog; try
            {
                using (var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(s.Catalog != "" ? s.Catalog : path))) { r["subject"] = c.Subject; r["issuer"] = c.Issuer; r["serial"] = c.SerialNumber; r["thumb"] = c.Thumbprint; r["from"] = c.NotBefore.ToString("dd/MM/yyyy"); r["to"] = c.NotAfter.ToString("dd/MM/yyyy"); r["expired"] = c.NotAfter < DateTime.Now; r["algo"] = c.SignatureAlgorithm.FriendlyName; using (var ch = new X509Chain()) { ch.ChainPolicy.RevocationMode = X509RevocationMode.Offline; ch.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreEndRevocationUnknown | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown | X509VerificationFlags.IgnoreRootRevocationUnknown; ch.Build(c); var l = new List<string>(); foreach (var e in ch.ChainElements) l.Add(Cn(e.Certificate)); r["chain"] = string.Join(" < ", l); bool rev = false; foreach (var e in ch.ChainStatus) if (e.Status == X509ChainStatusFlags.Revoked) rev = true; r["revoked"] = rev || s.Status == "Certificat révoqué"; } }
            }
            catch { }
            return r;
        }
        static void Catalog(string path, SigInfo s)
        {
            foreach (var alg in new[] { "SHA256", "SHA1" })
            {
                IntPtr adm; if (!CryptCATAdminAcquireContext2(out adm, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
                try
                {
                    using (var f = Crypto.Open(path))
                    {
                        int n = 0; IntPtr fh = f.SafeFileHandle.DangerousGetHandle(); CryptCATAdminCalcHashFromFileHandle2(adm, fh, ref n, null, 0); if (n <= 0) continue;
                        var hash = new byte[n]; if (!CryptCATAdminCalcHashFromFileHandle2(adm, fh, ref n, hash, 0)) continue;
                        IntPtr prev = IntPtr.Zero, cat = CryptCATAdminEnumCatalogFromHash(adm, hash, n, 0, ref prev); if (cat == IntPtr.Zero) continue;
                        IntPtr hp = IntPtr.Zero, ip = IntPtr.Zero;
                        try
                        {
                            var ci = new CatalogInfo { cb = Marshal.SizeOf(typeof(CatalogInfo)) }; if (!CryptCATCatalogInfoFromContext(cat, ref ci, 0)) continue;
                            hp = Marshal.AllocHGlobal(n); Marshal.Copy(hash, 0, hp, n);
                            var ct = new CatInfoW { cb = Marshal.SizeOf(typeof(CatInfoW)), cat = ci.file, tag = Crypto.Hex(hash).ToUpperInvariant(), file = path, h = fh, hash = hp, cbHash = n, admin = adm };
                            ip = Marshal.AllocHGlobal(ct.cb); Marshal.StructureToPtr(ct, ip, false);
                            if (Run(2, ip) == 0)
                            {
                                s.Valid = true; s.Status = "Signature valide (catalogue)";
                                s.Catalog = ci.file; Fill(s, ci.file); return;
                            }
                        }
                        finally { if (hp != IntPtr.Zero) Marshal.FreeHGlobal(hp); if (ip != IntPtr.Zero) { Marshal.DestroyStructure(ip, typeof(CatInfoW)); Marshal.FreeHGlobal(ip); } CryptCATAdminReleaseCatalogContext(adm, cat, 0); }
                    }
                }
                finally { CryptCATAdminReleaseContext(adm, 0); }
            }
        }
    }

    // -------------------------------------------------------------------- AMSI : second avis du moteur antivirus déjà installé
    public sealed class Amsi : IDisposable
    {
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiInitialize(string app, out IntPtr ctx);
        [DllImport("amsi.dll")] static extern void AmsiUninitialize(IntPtr ctx);
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiScanBuffer(IntPtr ctx, byte[] b, uint l, string name, IntPtr session, out int result);
        IntPtr ctx; readonly object gate = new object();
        public bool Ready { get { return ctx != IntPtr.Zero; } }
        public Amsi() { try { if (AmsiInitialize("VadMull", out ctx) != 0) ctx = IntPtr.Zero; } catch (Exception e) { Diag.Error("AMSI", e); } }
        /// <returns>-1 indisponible, sinon résultat AMSI (32768 et plus = menace)</returns>
        public int Scan(byte[] data, int len, string name)
        {
            if (!Ready || len <= 0) return -1; int res;
            lock (gate) return AmsiScanBuffer(ctx, data, (uint)len, name, IntPtr.Zero, out res) == 0 ? res : -1;
        }
        public void Dispose() { if (ctx != IntPtr.Zero) { AmsiUninitialize(ctx); ctx = IntPtr.Zero; } }
    }
}
