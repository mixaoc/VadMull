using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VadMull.Core
{
    /// <summary>Assistant local : il lit les données réelles et répond. Il n'a aucune commande, donc il ne peut rien changer.</summary>
    public static class Assistant
    {
        static bool Has(string q, string re) { return Regex.IsMatch(q, re, RegexOptions.IgnoreCase); }
        static string Mo(long b) { return b > 1L << 30 ? (b / 1073741824.0).ToString("0.0") + " Go" : (b >> 20) + " Mo"; }
        public static object Answer(Engine e, string q)
        {
            q = Util.Short((q ?? "").Trim(), 400); if (q == "") throw new Exception("Pose une question"); var l = new List<string>(); string page = "accueil"; var db = e.Store.Db; var st = new Obj(e.Status());
            var ip = Regex.Match(q, @"\b\d{1,3}(\.\d{1,3}){3}\b|\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,7}\b", RegexOptions.IgnoreCase); var file = Regex.Match(q, @"[a-z]:\\[^""<>|]+\.\w{2,4}", RegexOptions.IgnoreCase); var name = Regex.Match(q, @"\b([\w.-]+)\.exe\b", RegexOptions.IgnoreCase);
            if (ip.Success) { page = "globe"; var i = e.Geo.Of(ip.Value); e.Geo.Refresh(i, e.Settings.B("ipPing"), false); l.Add("Adresse " + i.Ip + (i.Cc == "" ? " : pays inconnu" : " : pays " + i.Cc) + (i.Located ? ", vers " + i.Lat.ToString("0.0") + " / " + i.Lon.ToString("0.0") : "")); if (i.Org != "") l.Add("Fournisseur : " + i.Org); if (i.Ping >= 0) l.Add("Ping : " + i.Ping + " ms"); foreach (var r in db.Query("SELECT name,count(*) AS n,max(t) AS t FROM events WHERE kind='réseau' AND text LIKE ? GROUP BY name ORDER BY n DESC LIMIT 6", ip.Value + ":%")) l.Add(r["name"] + " l'a contactée " + r["n"] + " fois, dernière fois " + Util.FromMs(Convert.ToInt64(r["t"])).ToString("dd/MM HH:mm")); if (db.Long("SELECT count(*) FROM ips WHERE ip=?", i.Ip) > 0) l.Add("Elle est dans ta liste d'adresses dangereuses."); }
            else if (file.Success || name.Success)
            {
                page = "programmes"; var paths = file.Success ? new List<string> { file.Value } : new Obj(new Dictionary<string, object> { { "x", db.Query("SELECT path FROM reputation WHERE name LIKE ? ORDER BY last DESC LIMIT 3", name.Groups[1].Value) } }).A("x").Select(x => x.S("path")).ToList(); if (paths.Count == 0) l.Add("Je n'ai jamais vu ce programme sur ce PC."); foreach (var p in paths.Where(File.Exists)) { var r = e.Scanner.Scan(p); l.Add(p); l.Add(Util.LevelName(r.Verdict) + ", risque " + r.Score + " sur 100. " + r.Signature + (string.IsNullOrEmpty(r.Publisher) ? "" : " : " + r.Publisher)); foreach (var f in r.Findings.Take(5)) l.Add(f.Text); var rep = db.One("SELECT first,n FROM reputation WHERE sha=?", r.Sha256 ?? ""); if (rep != null) l.Add("Vu pour la première fois le " + Util.FromMs(rep.L("first")).ToString("dd/MM/yyyy") + ", lancé " + rep.L("n") + " fois."); }
            }
            else if (Has(q, "m[ée]moire|\\bram\\b|memory|ddr")) { page = "materiel"; l.Add("Programmes qui gardent le plus de mémoire :"); foreach (var p in Native.Processes().Where(p => p.Pid > 4).GroupBy(p => p.Name).Select(g => new { n = g.Key, m = g.Sum(x => x.WsPrivate), c = g.Sum(x => x.Commit) }).OrderByDescending(x => x.c).Take(6)) l.Add(p.n + " : " + Mo(p.m) + " utilisés, " + Mo(p.c) + " réservés"); }
            else if (Has(q, "lent|ralenti|slow|processeur|cpu|gpu|carte graphique|vram|fps")) { page = "materiel"; var h = new Obj(Json.Dict(Json.To(e.Hardware()))); l.Add("Processeur : " + h.D("cpuUse").ToString("0") + " %, dont VadMull " + st.D("cpu").ToString("0.0") + " %"); l.Add("Mémoire : " + Mo(h.L("ram")) + " sur " + Mo(h.L("ramTotal"))); var g = h.O("gpu"); if (g.B("ok")) l.Add(g.S("name") + " : " + g.I("gpu") + " %, " + Mo(g.L("vram")) + " de mémoire vidéo, " + g.I("temp") + " °C"); l.Add(h.B("gaming") ? "Mode jeu actif : VadMull travaille moins, la protection reste." : "Mode jeu inactif."); }
            else if (Has(q, "r[ée]seau|internet|paquet|connexion|envoie|network|serveur|pays|adresse")) { page = "globe"; l.Add("Ce qui a le plus échangé depuis 24 h :"); foreach (var r in db.Query("SELECT proc,sum(tx) AS tx,sum(rx) AS rx FROM nethist WHERE t>? GROUP BY proc ORDER BY sum(tx)+sum(rx) DESC LIMIT 6", Util.Now - 86400000)) l.Add(r["proc"] + " : envoyé " + Mo(Convert.ToInt64(r["tx"])) + ", reçu " + Mo(Convert.ToInt64(r["rx"]))); if (st.L("riskConns") > 0) l.Add(st.L("riskConns") + " connexion(s) à risque en ce moment."); else l.Add("Aucune connexion à risque en ce moment."); }
            else if (Has(q, "backdoor|virus|malware|menace|danger|infect|pirat|hack|alerte|threat|espion")) { page = "alertes"; l.Add(st.L("alerts") + " menace(s) à traiter, " + st.L("suspects") + " comportement(s) suspect(s), " + st.L("quarantine") + " fichier(s) en quarantaine."); foreach (var a in db.Query("SELECT t,level,title,action FROM alerts ORDER BY level DESC,id DESC LIMIT 5")) l.Add(Util.FromMs(Convert.ToInt64(a["t"])).ToString("dd/MM HH:mm") + "  " + a["title"] + " → " + a["action"]); long n = db.Long("SELECT count(*) FROM audit WHERE level>=2"); l.Add(db.Long("SELECT count(*) FROM audit") == 0 ? "Le contrôle du PC n'a pas encore été lancé." : "Dernier contrôle du PC : " + n + " point(s) à regarder."); l.Add("Aucun antivirus ne peut garantir qu'un PC est propre à 100 %."); }
            else if (Has(q, "incident|attaque")) { page = "incidents"; foreach (var r in db.Query("SELECT last,title,score,state,n FROM incidents ORDER BY last DESC LIMIT 6")) l.Add(Util.FromMs(Convert.ToInt64(r["last"])).ToString("dd/MM HH:mm") + "  " + r["title"] + ", risque " + r["score"] + ", " + r["state"]); if (l.Count == 0) l.Add("Aucun incident enregistré."); }
            else if (Has(q, "d[ée]marr|startup|service|t[âa]che|registre")) { page = "programmes"; l.Add(db.Long("SELECT count(*) FROM persistence") + " éléments démarrent tout seuls. Les derniers changés :"); foreach (var r in db.Query("SELECT k,v,t FROM persistence ORDER BY t DESC LIMIT 6")) l.Add(Convert.ToString(r["k"]).Replace("|", " / ") + " = " + Util.Short(Convert.ToString(r["v"]), 110)); }
            else if (Has(q, "webcam|micro|cam[ée]ra")) { page = "acces"; foreach (var d in Devices.Read().Take(6)) l.Add(d.Kind + " : " + d.App + ", " + Util.FromMs(d.Start).ToString("dd/MM HH:mm") + (d.Active ? " (en cours)" : "")); if (l.Count == 0) l.Add("Aucun accès enregistré par Windows."); }
            else if (Has(q, "extension|navigateur|chrome|firefox|faille|vuln[ée]r|s[ée]curis")) { page = "controle"; foreach (var r in db.Query("SELECT module,title,detail FROM audit WHERE level>0 AND (?='' OR module LIKE ?) ORDER BY level DESC LIMIT 8", Has(q, "extension|navigateur|chrome|firefox") ? "x" : "", "%avigateur%")) l.Add(r["module"] + " : " + r["title"]); if (l.Count == 0) l.Add("Lance d'abord le contrôle du PC."); }
            else if (Has(q, "version|r[èe]gle|jour|update")) { page = "ia"; l.Add("VadMull " + App.Version + ", règles " + st.S("rulesVersion") + " (" + st.L("rules") + " règles, " + st.L("hashes") + " empreintes)."); }
            else
            {
                var w = Regex.Matches(q, @"[\w.-]{4,}").Cast<Match>().Select(m => m.Value).OrderByDescending(x => x.Length).FirstOrDefault(); var hits = w == null ? new List<Dictionary<string, object>>() : db.Query("SELECT t,kind,name,text FROM events WHERE name LIKE ? OR text LIKE ? ORDER BY id DESC LIMIT 6", "%" + w + "%", "%" + w + "%"); foreach (var r in hits) l.Add(Util.FromMs(Convert.ToInt64(r["t"])).ToString("dd/MM HH:mm") + "  " + r["kind"] + "  " + r["name"] + "  " + Util.Short(Convert.ToString(r["text"]), 110)); page = "incidents"; if (l.Count == 0) { l.Add("Je n'ai rien trouvé là-dessus."); l.Add("Tu peux demander : la mémoire, le réseau, les menaces, les démarrages, la webcam, les extensions, une adresse IP ou le nom d'un .exe."); }
            }
            string more = ""; if (e.Settings.B("llm") || e.Brain != null && e.Brain.ServerUp) try { more = Explain.Llm(e.Settings, "Question: " + q + "\n" + string.Join("\n", l)); } catch (Exception x) { more = "Modèle local indisponible : " + x.Message; }
            return new { lines = l.ToArray(), page, more };
        }
    }

    /// <summary>Bac à sable Windows (AppContainer) : pas de réseau, pas d'accès à tes fichiers, mémoire et durée limitées, tout est fermé à la fin.</summary>
    public sealed class Sandbox
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SI { public int cb; public string r, desk, title; public int x, y, xs, ys, xc, yc, fill, flags; public short show, cr2; public IntPtr r2, i, o, e; public IntPtr attr; }
        [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr p, t; public int pid, tid; }
        [StructLayout(LayoutKind.Sequential)] struct SC { public IntPtr sid, caps; public int n, r; }
        [StructLayout(LayoutKind.Sequential)] struct Basic { public long pt, jt; public int flags; public IntPtr min, max; public int procs; public IntPtr aff; public int prio, sched; }
        [StructLayout(LayoutKind.Sequential)] struct Ext { public Basic b; public ulong a1, a2, a3, a4, a5, a6; public IntPtr pmem, jmem, ppeak, jpeak; }
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)] static extern int CreateAppContainerProfile(string n, string d, string e, IntPtr c, int k, out IntPtr sid);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)] static extern int DeleteAppContainerProfile(string n);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)] static extern int GetAppContainerFolderPath(string sid, out IntPtr p);
        [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr s);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr sz);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr l, int f, IntPtr a, IntPtr v, IntPtr sz, IntPtr p, IntPtr r);
        [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr l);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr a, IntPtr b, bool inh, int flags, IntPtr env, string dir, ref SI si, out PI pi);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr a, string n);
        [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr j, int c, ref Ext i, int l);
        [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr j, int c, ref int i, int l);
        [DllImport("kernel32.dll")] static extern bool QueryInformationJobObject(IntPtr j, int c, [Out] byte[] i, int l, out int r);
        [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
        [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr j, uint c);
        [DllImport("kernel32.dll")] static extern int ResumeThread(IntPtr t);
        [DllImport("kernel32.dll")] static extern int WaitForSingleObject(IntPtr h, int ms);
        [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint c);
        [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint c);

        public int Pid; public string State = ""; public List<string> Files = new List<string>(); public uint Exit; public int Peak; public long PeakMem; volatile bool stop; public void Stop() { stop = true; }
        /// <summary>Lance une copie du fichier. Bloque jusqu'à la fin, 8 à 300 secondes.</summary>
        public void Run(string file, int seconds)
        {
            if (!File.Exists(file) || !file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) throw new Exception("Choisis un programme .exe"); if (new FileInfo(file).Length > 1L << 30) throw new Exception("Fichier trop gros"); using (var id = WindowsIdentity.GetCurrent()) if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)) throw new Exception("Bac à sable refusé en administrateur");
            string prof = "VadMull.Sandbox." + Guid.NewGuid().ToString("N").Substring(0, 12); IntPtr sid, lst = IntPtr.Zero, caps = IntPtr.Zero, job = IntPtr.Zero; int hr = CreateAppContainerProfile(prof, "VadMull", "Bac à sable VadMull", IntPtr.Zero, 0, out sid); if (hr != 0) throw new Exception("Windows refuse le bac à sable (0x" + hr.ToString("X8") + ")"); PI pi = new PI(); string dir = null;
            try
            {
                var ssid = new SecurityIdentifier(sid).Value; IntPtr fp; if (GetAppContainerFolderPath(ssid, out fp) != 0) throw new Exception("Dossier du bac à sable introuvable"); dir = Marshal.PtrToStringUni(fp); Marshal.FreeCoTaskMem(fp); var root = Path.Combine(dir, "AC"); if (!Directory.Exists(root)) root = dir; var work = Path.Combine(root, "run"); Directory.CreateDirectory(work); var copy = Path.Combine(work, Path.GetFileName(file)); File.Copy(file, copy, true);
                var before = new HashSet<string>(Walk.Files(dir, 12, () => false), StringComparer.OrdinalIgnoreCase); job = CreateJobObjectW(IntPtr.Zero, null); var ex = new Ext(); ex.b.flags = 0x2000 | 0x400 | 0x8 | 0x200; ex.b.procs = 12; ex.jmem = (IntPtr)(1L << 30); if (!SetInformationJobObject(job, 9, ref ex, Marshal.SizeOf(typeof(Ext)))) throw new Exception("Limites refusées"); int ui = 0xFF; SetInformationJobObject(job, 4, ref ui, 4);
                IntPtr sz = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref sz); lst = Marshal.AllocHGlobal(sz); if (!InitializeProcThreadAttributeList(lst, 1, 0, ref sz)) throw new Exception("Attributs refusés"); var sc = new SC { sid = sid }; caps = Marshal.AllocHGlobal(Marshal.SizeOf(sc)); Marshal.StructureToPtr(sc, caps, false); if (!UpdateProcThreadAttribute(lst, 0, (IntPtr)0x20009, caps, (IntPtr)Marshal.SizeOf(sc), IntPtr.Zero, IntPtr.Zero)) throw new Exception("Isolation refusée");
                // Lancé en pause, enfermé, puis seulement réveillé.
                var si = new SI { cb = Marshal.SizeOf(typeof(SI)), attr = lst }; if (!CreateProcessW(copy, new StringBuilder("\"" + copy + "\""), IntPtr.Zero, IntPtr.Zero, false, 0x00080000 | 0x4 | 0x08000000, IntPtr.Zero, work, ref si, out pi)) throw new Exception("Ce programme ne peut pas démarrer dans le bac à sable (erreur " + Marshal.GetLastWin32Error() + ")"); Pid = pi.pid; if (!AssignProcessToJobObject(job, pi.p)) { TerminateProcess(pi.p, 1); throw new Exception("Enfermement impossible : programme non lancé"); }
                ResumeThread(pi.t); State = "en cours"; var end = Util.Now + Math.Max(8, Math.Min(300, seconds)) * 1000L; bool done = false; var acc = new byte[48]; while (Util.Now < end && !stop) { WaitForSingleObject(pi.p, 250); int r; if (QueryInformationJobObject(job, 1, acc, 48, out r)) { Peak = Math.Max(Peak, BitConverter.ToInt32(acc, 36)); if (BitConverter.ToInt32(acc, 40) == 0) { done = true; break; } } }
                GetExitCodeProcess(pi.p, out Exit); State = done ? "terminé seul" : "arrêté par VadMull"; TerminateJobObject(job, 1); Thread.Sleep(300); Files = Walk.Files(dir, 12, () => false).Where(f => !before.Contains(f)).Select(f => f.Substring(dir.Length)).Take(200).ToList();
            }
            finally
            {
                if (job != IntPtr.Zero) { TerminateJobObject(job, 1); Native.CloseHandle(job); } if (pi.p != IntPtr.Zero) { WaitForSingleObject(pi.p, 2000); Native.CloseHandle(pi.p); Native.CloseHandle(pi.t); } if (lst != IntPtr.Zero) { DeleteProcThreadAttributeList(lst); Marshal.FreeHGlobal(lst); } if (caps != IntPtr.Zero) Marshal.FreeHGlobal(caps); FreeSid(sid); DeleteAppContainerProfile(prof);
            }
        }
    }
}
