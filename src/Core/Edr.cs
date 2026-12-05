using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace VadMull.Core
{
    /// <summary>Carte graphique NVIDIA par sa bibliothèque officielle (nvml.dll, installée avec le pilote).</summary>
    public static class Nvml
    {
        [StructLayout(LayoutKind.Sequential)] struct Util2 { public uint gpu, mem; }
        [StructLayout(LayoutKind.Sequential)] struct Mem { public ulong total, free, used; }
        [DllImport("nvml.dll")] static extern int nvmlInit_v2();
        [DllImport("nvml.dll")] static extern int nvmlDeviceGetHandleByIndex_v2(uint i, out IntPtr d);
        [DllImport("nvml.dll")] static extern int nvmlDeviceGetUtilizationRates(IntPtr d, out Util2 u);
        [DllImport("nvml.dll")] static extern int nvmlDeviceGetMemoryInfo(IntPtr d, out Mem m);
        [DllImport("nvml.dll")] static extern int nvmlDeviceGetTemperature(IntPtr d, int s, out uint t);
        [DllImport("nvml.dll")] static extern int nvmlDeviceGetPowerUsage(IntPtr d, out uint mw);
        [DllImport("nvml.dll", CharSet = CharSet.Ansi)] static extern int nvmlDeviceGetName(IntPtr d, StringBuilder s, uint n);
        static int state; static IntPtr dev; static string name = "";
        public static Dictionary<string, object> Read()
        {
            var r = new Dictionary<string, object> { { "ok", false } }; try { if (state == 0) { state = nvmlInit_v2() == 0 && nvmlDeviceGetHandleByIndex_v2(0, out dev) == 0 ? 1 : 2; if (state == 1) { var sb = new StringBuilder(96); nvmlDeviceGetName(dev, sb, 96); name = sb.ToString(); } } if (state != 1) return r; Util2 u; Mem m; uint t, w; r["ok"] = true; r["name"] = name; if (nvmlDeviceGetUtilizationRates(dev, out u) == 0) r["gpu"] = u.gpu; if (nvmlDeviceGetMemoryInfo(dev, out m) == 0) { r["vram"] = (long)m.used; r["vramTotal"] = (long)m.total; } if (nvmlDeviceGetTemperature(dev, 0, out t) == 0) r["temp"] = t; if (nvmlDeviceGetPowerUsage(dev, out w) == 0) r["watt"] = w / 1000; } catch { state = 2; r["ok"] = false; }
            return r;
        }
    }

    public sealed partial class Engine
    {
        // ================================================================ historique (EDR) : écrit par paquets, jamais un par un
        struct Ev { public long T; public string Kind, Name, Path, Sha, Text; public int Pid, Ppid; }
        readonly ConcurrentQueue<Ev> evQ = new ConcurrentQueue<Ev>(); readonly ConcurrentDictionary<string, long> evSeen = new ConcurrentDictionary<string, long>(); public Geo Geo;
        void EdrTables()
        {
            foreach (var s in new[] { "CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, kind TEXT, pid INTEGER, ppid INTEGER, name TEXT, path TEXT, sha TEXT, text TEXT)", "CREATE INDEX IF NOT EXISTS ix_events ON events(t)", "CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, last INTEGER, key TEXT, title TEXT, score INTEGER, level INTEGER, n INTEGER, state TEXT)", "CREATE TABLE IF NOT EXISTS incident_steps(id INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER, t INTEGER, kind TEXT, text TEXT)", "CREATE TABLE IF NOT EXISTS reputation(sha TEXT PRIMARY KEY, name TEXT, path TEXT, publisher TEXT, first INTEGER, last INTEGER, n INTEGER)", "CREATE TABLE IF NOT EXISTS publishers(name TEXT PRIMARY KEY, t INTEGER)", "CREATE TABLE IF NOT EXISTS ipinfo(ip TEXT PRIMARY KEY, org TEXT, net TEXT, abuse TEXT, t INTEGER)", "CREATE TABLE IF NOT EXISTS ipblock(ip TEXT PRIMARY KEY, t INTEGER, why TEXT)", "CREATE TABLE IF NOT EXISTS domains(name TEXT PRIMARY KEY, t INTEGER)", "CREATE TABLE IF NOT EXISTS audit(module TEXT, level INTEGER, title TEXT, detail TEXT, path TEXT, t INTEGER, isnew INTEGER)" }) Store.Db.Exec(s);
            LoadTrust(); Geo = new Geo(Store); SenseTables(); AppTables(); PostureTables(); IntelTables(); SupplyTables(); DlpTables(); CorrTables();
        }
        void LoadTrust() { Scanner.TrustedPublishers = new HashSet<string>(Store.Db.Query("SELECT name FROM publishers").Select(r => Convert.ToString(r["name"])), StringComparer.OrdinalIgnoreCase); badDomains = new HashSet<string>(Store.Db.Query("SELECT name FROM domains").Select(r => Convert.ToString(r["name"])), StringComparer.OrdinalIgnoreCase); }
        HashSet<string> badDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Rec(string kind, ProcState s, string text, string once = null)
        {
            if (evQ.Count > 5000) return; if (once != null) { long t; var k = kind + "|" + once; if (evSeen.TryGetValue(k, out t) && Util.Now - t < 600000) return; if (evSeen.Count > 20000) evSeen.Clear(); evSeen[k] = Util.Now; } if (Brain != null && kind != "indice") Brain.Feed("vadmull", kind, s == null ? 0 : s.Pid, s == null ? "" : s.Name, s == null ? "" : s.Path, s == null || s.Report == null ? "" : s.Report.Sha256 ?? "", "", text, 0, ""); evQ.Enqueue(new Ev { T = Util.Now, Kind = kind, Pid = s == null ? 0 : s.Pid, Ppid = s == null ? 0 : s.Ppid, Name = s == null ? "" : s.Name, Path = s == null ? "" : s.Path, Sha = s == null || s.Report == null ? "" : s.Report.Sha256 ?? "", Text = Util.Short(text, 900) });
        }
        void FlushEvents() { if (evQ.IsEmpty) return; Store.Db.Tx(() => { Ev e; int n = 0; while (n++ < 2000 && evQ.TryDequeue(out e)) Store.Db.Exec("INSERT INTO events(t,kind,pid,ppid,name,path,sha,text) VALUES(?,?,?,?,?,?,?,?)", e.T, e.Kind, e.Pid, e.Ppid, e.Name, e.Path, e.Sha, e.Text); }); }
        void Seen(ProcState s) { var r = s.Report; if (r == null || string.IsNullOrEmpty(r.Sha256)) return; Store.Db.Exec("INSERT INTO reputation VALUES(?,?,?,?,?,?,1) ON CONFLICT(sha) DO UPDATE SET last=excluded.last,n=n+1,path=excluded.path", r.Sha256, s.Name, s.Path, r.Publisher ?? "", Util.Now, Util.Now); }
        /// <summary>Recherche dans l'historique (chasse aux menaces). Texte libre, type et période.</summary>
        public object Hunt(string q, string kind, int hours)
        {
            FlushEvents(); var like = "%" + (q ?? "").Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%"; return Store.Db.Query("SELECT id,t,kind,pid,ppid,name,path,sha,text FROM events WHERE t>? AND (?='' OR kind=?) AND (?='' OR name LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR text LIKE ? ESCAPE '\\' OR sha LIKE ? ESCAPE '\\') ORDER BY id DESC LIMIT 600", Util.Now - Math.Max(1, Math.Min(24 * 60, hours)) * 3600000L, kind ?? "", kind ?? "", q ?? "", like, like, like, like);
        }
        // ---------------------------------------------------------------- incidents : alertes de la même famille de programmes réunies
        ProcState RootOf(ProcState s) { var r = s; for (int i = 0; i < 12; i++) { ProcState p; if (!procs.TryGetValue(r.Ppid, out p) || p.Microsoft && !Lists.Hosts.IsMatch(p.Name) || p.Name.Equals("explorer", StringComparison.OrdinalIgnoreCase) || p.Started == 0 || p.Started > r.Started && r.Started != 0) break; r = p; } return r; }
        void Incident(Verdict v, string cat, string title, ProcState s, string path, int score, Finding[] f, string action)
        {
            if (v < Verdict.Suspicious) return; var root = s == null ? null : RootOf(s); var key = (root != null ? root.Path : path != "" ? path : cat + title).ToLowerInvariant(); var old = Store.Db.One("SELECT id,score,level FROM incidents WHERE key=? AND last>? AND state<>'fermé' ORDER BY id DESC LIMIT 1", key, Util.Now - 1800000); long id; if (old == null) { id = Store.Db.Insert("INSERT INTO incidents(t,last,key,title,score,level,n,state) VALUES(?,?,?,?,?,?,1,'ouvert')", Util.Now, Util.Now, key, root == null ? title : root.Name + " : " + title, score, (int)v); Store.Db.Exec("UPDATE incidents SET path=? WHERE id=?", root != null ? root.Path : path, id); if (s != null) foreach (var e in Store.Db.Query("SELECT t,kind,text FROM events WHERE pid=? AND t>? ORDER BY id DESC LIMIT 15", s.Pid, Util.Now - 600000)) Store.Db.Exec("INSERT INTO incident_steps(incident,t,kind,text) VALUES(?,?,?,?)", id, e["t"], e["kind"], e["text"]); }
            else { id = old.L("id"); int sum = Math.Min(100, Math.Max(old.I("score"), score) + 5); Store.Db.Exec("UPDATE incidents SET last=?,score=?,level=max(level,?),n=n+1 WHERE id=?", Util.Now, sum, (int)v, id); }
            Store.Db.Exec("INSERT INTO incident_steps(incident,t,kind,text) VALUES(?,?,?,?)", id, Util.Now, cat, title + "  →  " + action + (f.Length == 0 ? "" : "  (" + string.Join(" ; ", f.Take(4).Select(x => x.Text)) + ")"));
        }
        public object IncidentDetail(long id) { return new { i = Store.Db.Query("SELECT * FROM incidents WHERE id=?", id).FirstOrDefault(), steps = Store.Db.Query("SELECT t,kind,text FROM incident_steps WHERE incident=? ORDER BY t,id LIMIT 300", id) }; }

        // ================================================================ modules, détournements, superpositions
        public List<ProcState> AuditTargets() { return procs.Values.Where(s => s.Path.Length > 3 && !NoTouchMem(s)).ToList(); }
        bool NoTouchMem(ProcState s) { return s.Pid <= 4 || s.Pid == System.Diagnostics.Process.GetCurrentProcess().Id || Lists.Games.IsMatch(s.Name) || s.Path.IndexOf("\\steamapps\\common\\", StringComparison.OrdinalIgnoreCase) >= 0 || s.Name.StartsWith("steam", StringComparison.OrdinalIgnoreCase) || Util.In(s.Path, Paths.Install) || s.Name.Equals("MsMpEng", StringComparison.OrdinalIgnoreCase); }
        public List<ModuleInfo> ModulesOf(int pid, bool onlyOdd)
        {
            ProcState s; if (!procs.TryGetValue(pid, out s)) { if (onlyOdd) return new List<ModuleInfo>(); throw new Exception("Programme fermé"); } if (NoTouchMem(s)) { if (onlyOdd) return new List<ModuleInfo>(); throw new Exception("VadMull ne lit pas la mémoire des jeux ni des programmes protégés"); }
            var l = Audit.Modules(pid); var home = ""; try { home = Path.GetDirectoryName(s.Path); } catch { } foreach (var m in l) { if (onlyOdd && (Util.In(m.Path, Paths.Windows) || m.Path.IndexOf("\\Program Files", StringComparison.OrdinalIgnoreCase) >= 0) || !File.Exists(m.Path)) continue; var r = Scanner.Scan(m.Path); m.Signature = r.Signature ?? ""; m.Publisher = r.Publisher ?? ""; m.Score = r.Score; if (m.Path.Equals(s.Path, StringComparison.OrdinalIgnoreCase)) continue; bool ok = m.Signature.StartsWith("Signature valide"); if (r.Verdict >= Verdict.Suspicious) m.Note = "DLL suspecte chargée"; else if (!ok && s.Signed && Audit.UserWritable(m.Path) && !Util.In(m.Path, home)) m.Note = "DLL non signée venue d'un autre dossier (injection possible)"; }
            return onlyOdd ? l.Where(m => m.Note != "").ToList() : l;
        }
        public int CheckedPid(int pid) { ProcState s; if (!procs.TryGetValue(pid, out s)) throw new Exception("Programme fermé"); if (NoTouchMem(s)) throw new Exception("VadMull ne lit pas la mémoire des jeux ni des programmes protégés"); return pid; }
        public object Perf() { return new { cpu = cpuNow, mem = System.Diagnostics.Process.GetCurrentProcess().WorkingSet64, events = etw == null ? 0 : etw.Count, stored = Store.Db.Long("SELECT count(*) FROM events"), queue = fileQ.Count, workers = Workers(), gaming = Gaming, cached = Scanner.Cached, scanned = Scanner.Scanned }; }
        class Over { public string Title; public int Pid, Cover; public bool Click, Hidden; public long T; }
        readonly ConcurrentDictionary<int, Over> overlays = new ConcurrentDictionary<int, Over>(); long sessionAt, idleMs; int fgPid; bool fullscreen;
        /// <summary>L'interface, elle, voit le bureau : elle signale le plein écran, l'inactivité et les fenêtres posées par-dessus tout. Ce sont des indices, jamais des preuves.</summary>
        public void SessionReport(Obj a)
        {
            sessionAt = Util.Now; idleMs = a.L("idle"); fgPid = a.I("fg"); fullscreen = a.B("full"); foreach (var o in a.A("over").Take(40)) { int pid = o.I("pid"); bool first = !overlays.ContainsKey(pid); overlays[pid] = new Over { Pid = pid, Title = o.S("title"), Cover = o.I("cover"), Click = o.B("click"), Hidden = o.B("hidden"), T = Util.Now }; if (!first) continue; ProcState s; if (procs.TryGetValue(pid, out s)) { Rec("superposition", s, "Fenêtre posée par-dessus l'écran (" + o.I("cover") + " %)"); if (s.Report == null && File.Exists(s.Path)) s.Report = Scanner.Scan(s.Path); if (!s.Signed && !Lists.Games.IsMatch(s.Name)) Fact(s, "overlay", "Pose une fenêtre invisible par-dessus l'écran" + (o.B("hidden") ? ", cachée aux captures" : ""), o.B("hidden") ? 22 : 12); } }
            foreach (var k in overlays.Where(x => Util.Now - x.Value.T > 30000).Select(x => x.Key).ToList()) { Over x; overlays.TryRemove(k, out x); }
        }
        public List<Tuple<string, string, int, string>> Overlays() { return overlays.Values.Select(o => { ProcState s; procs.TryGetValue(o.Pid, out s); bool ok = s != null && s.Signed; return Tuple.Create((s == null ? "PID " + o.Pid : s.Name) + " couvre " + o.Cover + " % de l'écran", (ok ? s.Report.Publisher : "Non signé") + (o.Click ? ", laisse passer les clics" : "") + (o.Hidden ? ", cachée aux captures" : ""), ok ? 0 : o.Hidden ? 2 : 1, s == null ? "" : s.Path); }).ToList(); }

        // ================================================================ mode jeu et priorités
        static readonly System.Text.RegularExpressions.Regex NotGame = new System.Text.RegularExpressions.Regex("^(wallpaper\\d*|webwallpaper\\d*|ui32|steamwebhelper|soundpad.*)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase); bool gaming; long gamingAt;
        public bool Gaming
        {
            get { if (Util.Now - gamingAt < 3000) return gaming; gamingAt = Util.Now; var m = Settings.S("gaming"); bool g; if (m == "on") g = true; else if (m == "off") g = false; else if (Util.Now - sessionAt < 20000) { ProcState s; bool game = procs.TryGetValue(fgPid, out s) && !NotGame.IsMatch(s.Name) && (Lists.Games.IsMatch(s.Name) || s.Path.IndexOf("\\steamapps\\common\\", StringComparison.OrdinalIgnoreCase) >= 0); g = game || fullscreen && s != null && !Lists.Jit.IsMatch(s.Name) && !NotGame.IsMatch(s.Name) && !Util.In(s.Path, Paths.Windows); } else g = procs.Values.Any(s => s.Name.Equals("cs2", StringComparison.OrdinalIgnoreCase) || Lists.Games.IsMatch(s.Name) && s.Path.IndexOf("\\steamapps\\", StringComparison.OrdinalIgnoreCase) >= 0); if (g != gaming) Rec("mode jeu", null, g ? "Mode jeu : travaux non urgents réduits, protections actives" : "Fin du mode jeu"); return gaming = g; }
        }
        /// <summary>Nombre de fils d'analyse : d'après le processeur, la limite choisie, la mémoire libre et le jeu en cours.</summary>
        public int Workers() { if (Gaming) return 1; int n = Math.Max(1, Settings.I("cpuLimit") * Environment.ProcessorCount / 100); long tot, free; Ram(out tot, out free); if (free < 2L << 30) return 1; n = (int)Math.Min(n, Math.Max(1, free / (4L * Scanner.MaxMb << 20))); if (sysCpu > 80) n = Math.Max(1, n / 2); return Math.Min(n, Math.Max(1, Environment.ProcessorCount - 2)); }
        [StructLayout(LayoutKind.Sequential)] struct MemEx { public int len, load; public ulong total, avail, tp, ap, tv, av, ae; }
        [DllImport("kernel32.dll")] static extern bool GlobalMemoryStatusEx(ref MemEx m);
        static void Ram(out long total, out long free) { var m = new MemEx { len = Marshal.SizeOf(typeof(MemEx)) }; GlobalMemoryStatusEx(ref m); total = (long)m.total; free = (long)m.avail; }
        readonly Queue<double[]> hwHist = new Queue<double[]>(); long hwWanted; string cpuName;
        void HwTick() { if (Util.Now - hwWanted > 15000) return; var g = Nvml.Read(); long t, f; Ram(out t, out f); var o = new Obj(g); lock (hwHist) { hwHist.Enqueue(new[] { Math.Round(sysCpu, 1), Math.Round(100.0 * (t - f) / Math.Max(1, t), 1), o.D("gpu"), o.L("vramTotal") == 0 ? 0 : Math.Round(100.0 * o.L("vram") / o.L("vramTotal"), 1) }); while (hwHist.Count > 120) hwHist.Dequeue(); } }
        public object Hardware()
        {
            hwWanted = Util.Now; if (cpuName == null) { cpuName = ""; Diag.Try("CPU", () => { using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0")) cpuName = Convert.ToString(k.GetValue("ProcessorNameString")).Trim(); }); } long t, f; Ram(out t, out f); double[][] h; lock (hwHist) h = hwHist.ToArray();
            return new { cpu = cpuName, threads = Environment.ProcessorCount, cpuUse = sysCpu, ram = t - f, ramTotal = t, gpu = Nvml.Read(), hist = h, gaming = Gaming, workers = Workers(), cached = Scanner.Cached, scanned = Scanner.Scanned, queue = fileQ.Count, top = Native.Processes().Where(p => p.Pid > 4).OrderByDescending(p => p.Commit).Take(12).Select(p => new { name = p.Name, pid = p.Pid, mem = p.WsPrivate, commit = p.Commit }).ToArray() };
        }

        // ================================================================ globe
        public object Globe()
        {
            lastConns = Native.Connections(); bool ping = Settings.B("ipPing"), name = Settings.B("ipName"), who = Settings.B("ipAuto"); return new { ready = Geo.Ready, file = Geo.File, epoch = Geo.Epoch, problem = Geo.Problem, ips = lastConns.Where(c => c.Pid > 0 && Native.IsPublic(c.Remote)).GroupBy(c => c.Remote).Take(400).Select(g => { var i = Geo.Of(g.Key); Geo.Refresh(i, ping, name, who); long tx = 0, rx = 0; foreach (var p in g.Select(x => x.Pid).Distinct()) { var t = Net.To(p, g.Key); tx += t.Tx; rx += t.Rx; } ProcState s; var names = g.Select(x => procs.TryGetValue(x.Pid, out s) ? s.Name : "PID " + x.Pid).Distinct().ToArray(); int sc = g.Max(x => Score(x.Pid)); return new { ip = g.Key, cc = i.Cc, lat = i.Lat, lon = i.Lon, loc = i.Located, tz = i.Tz, host = Net.Name(g.Key), ptr = i.Host, org = i.Org, net = i.Net, abuse = i.Abuse, ping = i.Ping, tx, rx, n = g.Count(), ports = string.Join(", ", g.Select(x => x.RPort).Distinct().Take(6)), procs = string.Join(", ", names), path = procs.TryGetValue(g.First().Pid, out s) ? s.Path : "", risk = badIps.Contains(g.Key) ? "Adresse dangereuse" : sc >= 45 ? "Programme suspect" : "" }; }).OrderByDescending(x => x.risk).ThenByDescending(x => x.rx + x.tx).ToArray() };
        }
        public void BlockIp(string ip, bool block, string why)
        {
            System.Net.IPAddress a; if (!System.Net.IPAddress.TryParse(ip, out a) || !Native.IsPublic(ip)) throw new Exception("Adresse invalide ou locale"); ip = a.ToString(); if (block) { Firewall.BlockIp(ip); Store.Db.Exec("INSERT OR REPLACE INTO ipblock VALUES(?,?,?)", ip, Util.Now, why); } else { Firewall.UnblockIp(ip); Store.Db.Exec("DELETE FROM ipblock WHERE ip=?", ip); } Log.Write("Réseau", "attention", (block ? "Adresse bloquée : " : "Adresse débloquée : ") + ip + " " + why);
        }

        // ================================================================ attaques sans fichier, hameçonnage, pilotes, claviers USB
        readonly BlockingCollection<Tuple<int, string, string, uint>> scriptQ = new BlockingCollection<Tuple<int, string, string, uint>>(512);
        void OnAmsi(int pid, string app, string content, uint result) { if (pid != System.Diagnostics.Process.GetCurrentProcess().Id && content.Length > 20) scriptQ.TryAdd(Tuple.Create(pid, app, content, result)); }
        void ScriptLoop()
        {
            foreach (var q in scriptQ.GetConsumingEnumerable()) { if (stop) return; Diag.Try("Script en mémoire", () => { ProcState s; if (!procs.TryGetValue(q.Item1, out s) || !On("fileless") || Excluded(s.Path)) return; var b = Encoding.UTF8.GetBytes(q.Item3); var f = Scanner.Rules.Match(b, b.Length, "script"); int sc = f.Sum(x => x.Score); foreach (var c in Lists.Commands) try { if (c.Item2.IsMatch(q.Item3)) { sc += c.Item4; f.Add(new Finding(c.Item1, "script", c.Item3, c.Item4)); } } catch { } Rec("script", s, q.Item2 + " : " + q.Item3.Substring(0, Math.Min(400, q.Item3.Length)), q.Item3.Length + q.Item3.Substring(0, Math.Min(80, q.Item3.Length))); if (f.Any(x => x.Confirms)) Fact(s, "script.confirme", "Code exécuté en mémoire reconnu : " + f.First(x => x.Confirms).Text, 90, "script"); else if (sc >= 35) Fact(s, "script.memoire", "Code suspect exécuté sans fichier : " + string.Join(" ; ", f.Take(3).Select(x => x.Text)), Math.Min(60, sc), "script"); if (q.Item4 >= 32768) Fact(s, "script.amsi", "Windows juge ce code en mémoire malveillant", 70, "amsi"); }); }
        }
        void CheckDomain(int pid, string q)
        {
            if (!On("phishing")) return; ProcState s; procs.TryGetValue(pid, out s); Rec("dns", s, q, pid + q); var h = q.TrimEnd('.').ToLowerInvariant(); if (dnsSeen.Count > 20000) dnsSeen.Clear(); if (!dnsSeen.TryAdd(h, 1)) return; string why = null; for (var d = h; d.Contains("."); d = d.Substring(d.IndexOf('.') + 1)) if (badDomains.Contains(d)) { why = "Site de ta liste de blocage"; break; } if (why == null) why = Phish.Check(h); if (why == null) return; ThreadPool.QueueUserWorkItem(_ => Diag.Try("Hameçonnage", () => Raise(Verdict.Suspicious, "Hameçonnage", "Site douteux : " + h, null, null, new[] { new Finding("hameconnage", "réseau", why + (s == null ? "" : "  (" + s.Name + ")"), 45) }, "Signalé. Ne tape pas de mot de passe sur ce site")));
        }
        readonly ConcurrentDictionary<string, byte> dnsSeen = new ConcurrentDictionary<string, byte>(); HashSet<string> knownDrivers; HashSet<string> knownKeys;
        void DriverTick()
        {
            if (!On("drivers")) return; var l = Audit.LoadedDrivers(); if (knownDrivers == null) { knownDrivers = new HashSet<string>(l, StringComparer.OrdinalIgnoreCase); return; } foreach (var p in l) if (knownDrivers.Add(p)) { Rec("pilote", null, "Pilote chargé : " + p); if (!File.Exists(p)) continue; var r = Scanner.Scan(p); bool risky = Audit.RiskyDrivers.Contains(Path.GetFileName(p)), ok = (r.Signature ?? "").StartsWith("Signature valide"); if (r.Verdict >= Verdict.Suspicious) Handle(r, null); else if (!ok || risky) Raise(Verdict.Suspicious, "Pilote", "Nouveau pilote " + (risky ? "connu pour être détourné : " : "non signé : ") + Path.GetFileName(p), null, r, new[] { new Finding(risky ? "pilote.risque" : "pilote.nonsigne", "pilote", risky ? "Ce nom de pilote sert souvent à entrer dans le noyau" : "Pilote sans signature valide", 50) }, "Signalé"); }
        }
        ManagementEventWatcher hid;
        static Dictionary<string, string> Keyboards() { var r = new Dictionary<string, string>(); using (var q = new ManagementObjectSearcher("SELECT DeviceID,Description FROM Win32_Keyboard")) foreach (ManagementObject o in q.Get()) r[Convert.ToString(o["DeviceID"])] = Convert.ToString(o["Description"]); return r; }
        void StartHid() { try { knownKeys = new HashSet<string>(Keyboards().Keys); hid = new ManagementEventWatcher("SELECT * FROM Win32_DeviceChangeEvent WHERE EventType=2"); hid.EventArrived += (a, b) => Diag.Try("Clavier USB", () => { if (!On("usb")) return; Thread.Sleep(1500); foreach (var k in Keyboards()) if (knownKeys.Add(k.Key)) { Log.Write("Périphérique", "attention", "Nouveau clavier branché : " + k.Value + " " + k.Key); Rec("usb", null, "Nouveau clavier : " + k.Key); var x = Alerted; if (x != null) x(new Dictionary<string, object> { { "id", 0 }, { "title", "Nouveau clavier branché" }, { "level", 0 } }); } }); hid.Start(); } catch (Exception e) { Diag.Error("Clavier USB", e); } }
        readonly ConcurrentDictionary<string, List<long>> inbound = new ConcurrentDictionary<string, List<long>>();
        /// <summary>Une même adresse qui se connecte à toute vitesse à ce PC : essai de mots de passe ou balayage.</summary>
        void OnAccept(int pid, string ip, int port) { if (!Settings.B("network")) return; FlowOf(pid, ip, port, "TCP", true).N++; var l = inbound.GetOrAdd(ip, _ => new List<long>()); bool hit; lock (l) { l.Add(Util.Now); l.RemoveAll(t => Util.Now - t > 60000); hit = l.Count == 60; } if (inbound.Count > 3000) inbound.Clear(); if (hit) ThreadPool.QueueUserWorkItem(_ => Diag.Try("Attaque réseau", () => Raise(Verdict.Suspicious, "Réseau", "Beaucoup de connexions entrantes depuis " + ip, null, null, new[] { new Finding("net.entrant", "réseau", "60 connexions en une minute vers le port " + port, 50) }, "Signalé"))); }

        // ================================================================ contrôle complet du PC
        void DeepScan(Func<bool> halt)
        {
            var old = new HashSet<string>(Store.Db.Query("SELECT module,title,detail FROM audit").Select(r => r["module"] + "|" + r["title"] + "|" + r["detail"])); bool first = old.Count == 0; var res = new List<AuditItem>(); foreach (var m in Audit.All) { if (halt()) return; Job.Current = m; try { var l = Audit.Run(m, this, halt); res.AddRange(l); Job.Files += l.Count; Job.Threats += l.Count(x => x.Level == 3); Job.Suspicious += l.Count(x => x.Level == 2); } catch (Exception e) { Diag.Error("Contrôle " + m, e); res.Add(new AuditItem { Module = m, Title = "Contrôle impossible", Detail = e.Message, Level = 0 }); } }
            if (halt()) return; Store.Db.Tx(() => { Store.Db.Exec("DELETE FROM audit"); foreach (var i in res) Store.Db.Exec("INSERT INTO audit VALUES(?,?,?,?,?,?,?)", i.Module, i.Level, i.Title, i.Detail, i.Path, Util.Now, !first && !old.Contains(i.Module + "|" + i.Title + "|" + i.Detail) ? 1 : 0); });
            foreach (var i in res.Where(x => x.Level == 3)) Raise(Verdict.Suspicious, "Contrôle", i.Module + " : " + i.Title, null, i.Path != "" && File.Exists(i.Path) ? Scanner.Scan(i.Path) : null, new[] { new Finding("controle", "contrôle", i.Title + " " + i.Detail, 50) }, "Signalé");
        }
        // ================================================================ fiche d'un fichier
        public object FileCard(string path)
        {
            if (!File.Exists(path)) throw new Exception("Fichier introuvable"); var r = Scanner.Scan(path, false); var c = Authenticode.Details(path); var rep = Store.Db.One("SELECT * FROM reputation WHERE sha=?", r.Sha256 ?? ""); var kn = Store.Db.One("SELECT kind,name FROM hashes WHERE sha=?", r.Sha256 ?? ""); var fi = new FileInfo(path); var v = System.Diagnostics.FileVersionInfo.GetVersionInfo(path); return new { r.Path, r.Sha256, r.Size, r.Kind, r.Publisher, r.Signature, r.Score, r.Error, level = (int)r.Verdict, r.Findings, cert = c, product = v.ProductName, version = v.FileVersion, company = v.CompanyName, created = (long)(fi.CreationTimeUtc - Util.Epoch).TotalMilliseconds, modified = (long)(fi.LastWriteTimeUtc - Util.Epoch).TotalMilliseconds, first = rep == null ? 0 : rep.L("first"), runs = rep == null ? 0 : rep.L("n"), known = kn == null ? "" : kn.S("kind"), trusted = r.Publisher != null && Scanner.TrustedPublishers.Contains(r.Publisher) };
        }
        public void TrustPublisher(string p, bool on) { p = (p ?? "").Trim(); if (p.Length < 2) throw new Exception("Éditeur inconnu"); if (on) Store.Db.Exec("INSERT OR REPLACE INTO publishers VALUES(?,?)", p, Util.Now); else Store.Db.Exec("DELETE FROM publishers WHERE name=?", p); LoadTrust(); Bump(); Log.Write("Décision", "attention", (on ? "Éditeur autorisé : " : "Éditeur retiré : ") + p); }
        public void AllowHash(string sha, string name) { if (!System.Text.RegularExpressions.Regex.IsMatch(sha ?? "", "^[0-9a-f]{64}$")) throw new Exception("Empreinte invalide"); Store.Db.Exec("INSERT OR REPLACE INTO hashes VALUES(?,?,?,?,?)", sha, "good", name, "liste blanche", Util.Now); Bump(); Log.Write("Décision", "attention", "Fichier autorisé : " + name + " " + sha); }
        public int ImportDomains(string text) { int n = 0; Store.Db.Tx(() => { foreach (var l in text.Split('\n')) { var m = System.Text.RegularExpressions.Regex.Match(l.Trim(), @"^(?:(?:0\.0\.0\.0|127\.0\.0\.1)\s+)?([a-z0-9][a-z0-9.-]+\.[a-z]{2,})$", System.Text.RegularExpressions.RegexOptions.IgnoreCase); if (m.Success) n += Store.Db.Exec("INSERT OR IGNORE INTO domains VALUES(?,?)", m.Groups[1].Value.ToLowerInvariant(), Util.Now); } }); LoadTrust(); return n; }
        public string Report() { var sb = new StringBuilder("VadMull - rapport du " + DateTime.Now.ToString("dd/MM/yyyy HH:mm") + "\r\n\r\n"); Action<string, string> line = (a, b) => sb.Append(a).Append(" : ").Append(b).Append("\r\n"); long w = Util.Now - 30L * 86400000; line("Alertes (30 jours)", "" + Store.Db.Long("SELECT count(*) FROM alerts WHERE t>?", w)); line("Menaces", "" + Store.Db.Long("SELECT count(*) FROM alerts WHERE t>? AND level>=3", w)); line("En quarantaine", "" + Store.Db.Long("SELECT count(*) FROM quarantine")); line("Analyses", "" + Store.Db.Long("SELECT count(*) FROM scans WHERE t>?", w)); line("Incidents", "" + Store.Db.Long("SELECT count(*) FROM incidents WHERE t>?", w)); sb.Append("\r\nContrôle du PC\r\n"); foreach (var a in Store.Db.Query("SELECT module,level,title,detail FROM audit WHERE level>0 ORDER BY level DESC,module")) sb.Append(new[] { "info", "conseil", "suspect", "dangereux" }[Convert.ToInt32(a["level"])]).Append(" | ").Append(a["module"]).Append(" | ").Append(a["title"]).Append(" | ").Append(a["detail"]).Append("\r\n"); sb.Append("\r\nAlertes\r\n"); foreach (var a in Store.Db.Query("SELECT t,level,title,path,action,state FROM alerts WHERE t>? ORDER BY id DESC LIMIT 200", w)) sb.Append(Util.FromMs(Convert.ToInt64(a["t"])).ToString("dd/MM HH:mm")).Append(" | ").Append(Util.LevelName((Verdict)Convert.ToInt32(a["level"]))).Append(" | ").Append(a["title"]).Append(" | ").Append(a["path"]).Append(" | ").Append(a["action"]).Append(" | ").Append(a["state"]).Append("\r\n"); return sb.ToString(); }
        void EdrCare() { Store.Db.Exec("DELETE FROM events WHERE t<?", Util.Now - Settings.I("eventDays") * 86400000L); Store.Db.Exec("DELETE FROM events WHERE id<(SELECT max(id) FROM events)-300000"); Store.Db.Exec("DELETE FROM incidents WHERE last<?", Util.Now - 180L * 86400000); Store.Db.Exec("DELETE FROM incident_steps WHERE incident NOT IN(SELECT id FROM incidents)"); Store.Db.Exec("DELETE FROM ipinfo WHERE t<?", Util.Now - 30L * 86400000); Store.Db.Exec("DELETE FROM netconns WHERE last<?", Util.Now - 180L * 86400000); Store.Db.Exec("DELETE FROM sites WHERE last<?", Util.Now - 90L * 86400000); Store.Db.Exec("DELETE FROM signals WHERE t<?", Util.Now - 60L * 86400000); Store.Db.Exec("DELETE FROM dlpevents WHERE t<?", Util.Now - 90L * 86400000); Store.Db.Exec("DELETE FROM habit WHERE n=1 AND t<?", Util.Now - 60L * 86400000); if (Settings.B("idleScan") && Util.Now - sessionAt < 20000 && idleMs > 600000 && !Gaming && !Job.Running && Util.Now - Store.GetL("idle.t") > 86400000) { Store.Set("idle.t", Util.Now); StartScan("rapide", null); } }
    }
}
