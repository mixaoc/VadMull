using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace VadMull.Core
{
    /// <summary>
    /// Moteurs externes officiels, installés par tools\Install-Engines.ps1 dans un dossier réservé à SYSTEM et aux administrateurs.
    /// Chaque programme est vérifié (empreinte SHA-256 notée à l'installation) avant chaque lancement.
    /// Un moteur absent est montré absent : rien n'est simulé.
    /// </summary>
    public static class Ext
    {
        static string root; static long rootAt;
        public static string Root { get { if (root == null || Util.Now - rootAt > 60000) { root = FindRoot(); rootAt = Util.Now; } return root; } }
        static string FindRoot()
        {
            {
                var e = Environment.GetEnvironmentVariable("VADMULL_ENGINES"); if (!string.IsNullOrEmpty(e)) return e;
                try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\VadMull")) { var v = k == null ? null : k.GetValue("EnginesDir") as string; if (!string.IsNullOrEmpty(v)) return v; } } catch { }
                return Directory.Exists(@"D:\VadMull\Engines") ? @"D:\VadMull\Engines" : Path.Combine(Paths.Data, "Engines");
            }
        }
        public static string Models { get { var m = Of("ollama").S("models"); return m != "" ? m : Path.Combine(Path.GetDirectoryName(Root.TrimEnd('\\')) ?? Root, "Models"); } }
        public static string Work { get { var d = Path.Combine(Paths.Data, "Work"); Directory.CreateDirectory(d); return d; } }
        static Dictionary<string, object> man = new Dictionary<string, object>(); static DateTime manT; static readonly object gate = new object();
        public static Obj Man { get { Reload(); lock (gate) return new Obj(man); } }
        static long reloadAt; public static void Reload(bool force = false)
        {
            if (!force && Util.Now - reloadAt < 30000) return; reloadAt = Util.Now; var f = Path.Combine(Root, "engines.json");
            try { if (!File.Exists(f)) { lock (gate) { man = new Dictionary<string, object>(); manT = DateTime.MinValue; } return; } var t = File.GetLastWriteTimeUtc(f); if (t != manT) { var d = Json.Dict(File.ReadAllText(f, Encoding.UTF8)); lock (gate) { man = d; manT = t; } verified.Clear(); } }
            catch (Exception e) { Diag.Error("Moteurs (liste)", e); }
        }
        public static Obj Of(string id) { return Man.O(id); }
        public static bool Has(string id) { return Man.Has(id); }
        public static string Dir(string id) { return Of(id).S("dir"); }
        static readonly ConcurrentDictionary<string, string> verified = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        /// <summary>Chemin d'un programme du moteur, seulement si son empreinte est celle notée à l'installation.</summary>
        public static string Exe(string id, string rel)
        {
            var o = Of(id); if (!o.Has("dir")) throw new Exception("Moteur non installé : " + id);
            var p = Path.GetFullPath(Path.Combine(o.S("dir"), rel)); var want = o.O("files").S(rel);
            if (want == "") throw new Exception("Fichier non déclaré à l'installation : " + rel);
            var fi = new FileInfo(p); if (!fi.Exists) throw new Exception("Fichier absent : " + p);
            var st = fi.Length + ":" + fi.LastWriteTimeUtc.Ticks; string ok; if (verified.TryGetValue(p, out ok) && ok == st) return p;
            long z; var h = Crypto.Sha256File(p, out z); if (!h.Equals(want, StringComparison.OrdinalIgnoreCase)) throw new Exception("Empreinte changée depuis l'installation : " + rel + ". Programme refusé.");
            verified[p] = st; return p;
        }
        public class Res { public int Code = -1; public string Out = "", Err = ""; public bool TimedOut; public long Ms; }
        /// <summary>Lance un outil sans fenêtre, entrée fermée, priorité basse, avec une limite de temps. Toute l'arborescence est tuée en cas de dépassement.</summary>
        public static Res Run(string exe, string args, int timeoutMs, string cwd = null, IDictionary<string, string> env = null, bool idle = false, int maxOut = 64 << 20)
        {
            var r = new Res(); var sw = Stopwatch.StartNew(); var o = new StringBuilder(); var e = new StringBuilder();
            var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8, WorkingDirectory = cwd ?? Work };
            if (env != null) foreach (var kv in env) psi.EnvironmentVariables[kv.Key] = kv.Value;
            using (var p = new Process { StartInfo = psi })
            {
                p.OutputDataReceived += (s, a) => { if (a.Data != null) lock (o) if (o.Length < maxOut) o.Append(a.Data).Append('\n'); };
                p.ErrorDataReceived += (s, a) => { if (a.Data != null) lock (e) if (e.Length < 1 << 20) e.Append(a.Data).Append('\n'); };
                p.Start(); try { p.StandardInput.Close(); } catch { } try { p.PriorityClass = idle ? ProcessPriorityClass.Idle : ProcessPriorityClass.BelowNormal; } catch { }
                p.BeginOutputReadLine(); p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs)) { r.TimedOut = true; KillTree(p.Id); p.WaitForExit(5000); } else p.WaitForExit();
                try { r.Code = p.ExitCode; } catch { }
            }
            lock (o) r.Out = o.ToString(); lock (e) r.Err = e.ToString(); r.Ms = sw.ElapsedMilliseconds; return r;
        }
        public static void KillTree(int pid) { try { using (var k = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "taskkill.exe"), "/PID " + pid + " /T /F") { CreateNoWindow = true, UseShellExecute = false })) k.WaitForExit(5000); } catch { } }
        /// <summary>Programme qui écoute sur un port local : sert à vérifier qu'un faux serveur n'a pas pris la place du vrai.</summary>
        public static string Listener(int port) { foreach (var c in Native.Connections()) if (c.Proto == "TCP" && c.LPort == port && c.RPort == 0 && c.Pid > 0) return Native.ImagePath(c.Pid) ?? ""; return null; }
        public static string Service(string name) { try { using (var s = new ServiceController(name)) return s.Status.ToString(); } catch { return null; } }
        public static bool StartService(string name) { try { using (var s = new ServiceController(name)) { if (s.Status != ServiceControllerStatus.Running) { s.Start(); s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30)); } return true; } } catch (Exception e) { Diag.Error("Service " + name, e); return false; } }
    }

    /// <summary>Client du service ClamAV (clamd), sur 127.0.0.1 seulement. Le fichier est envoyé en flux : clamd voit exactement les octets lus par VadMull.</summary>
    public static class Clam
    {
        public const int Port = 3310; static long checkedAt; static bool genuine;
        static string Talk(string cmd, byte[] data, int len, int timeout)
        {
            if (!Genuine()) throw new IOException("clamd absent ou remplacé");
            using (var c = new TcpClient()) {
                var ar = c.BeginConnect(IPAddress.Loopback, Port, null, null); if (!ar.AsyncWaitHandle.WaitOne(1500)) throw new IOException("clamd ne répond pas"); c.EndConnect(ar); c.ReceiveTimeout = c.SendTimeout = timeout;
                var s = c.GetStream(); var b = Encoding.ASCII.GetBytes("z" + cmd + "\0"); s.Write(b, 0, b.Length);
                if (data != null) { int o = 0; while (o < len) { int n = Math.Min(1 << 20, len - o); var h = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(n)); s.Write(h, 0, 4); s.Write(data, o, n); o += n; } s.Write(new byte[4], 0, 4); }
                var ms = new MemoryStream(); var buf = new byte[4096]; int k; while ((k = s.Read(buf, 0, buf.Length)) > 0) { ms.Write(buf, 0, k); if (buf[k - 1] == 0) break; }
                return Encoding.UTF8.GetString(ms.ToArray()).TrimEnd('\0', '\n');
            }
        }
        /// <summary>Le port 3310 doit appartenir au clamd.exe installé par VadMull.</summary>
        public static bool Genuine()
        {
            if (Util.Now - checkedAt < 30000) return genuine; checkedAt = Util.Now;
            try { var want = Ext.Exe("clamav", "clamd.exe"); var l = Ext.Listener(Port); genuine = l != null && l.Equals(want, StringComparison.OrdinalIgnoreCase); } catch { genuine = false; }
            return genuine;
        }
        public static bool Up { get { try { return Talk("PING", null, 0, 2000) == "PONG"; } catch { return false; } } }
        public static string Version() { try { return Talk("VERSION", null, 0, 3000); } catch { return null; } }
        /// <summary>null : rien trouvé. Sinon le nom de la signature.</summary>
        public static string Scan(byte[] b, int len, int timeout = 15000)
        {
            var r = Talk("INSTREAM", b, len, timeout);
            if (r.EndsWith(" FOUND")) { var i = r.IndexOf(": "); return (i < 0 ? r : r.Substring(i + 2)).Replace(" FOUND", "").Trim(); }
            if (r.EndsWith("OK")) return null; throw new IOException("ClamAV : " + r);
        }
        public static void Reset() { checkedAt = 0; }
    }

    public sealed partial class Engine
    {
        public Brain Brain;
        public ProcState Proc(int pid) { ProcState s; return pid > 0 && procs.TryGetValue(pid, out s) ? s : null; }
        public List<ProcState> ProcsByPath(string path) { return string.IsNullOrEmpty(path) ? new List<ProcState>() : procs.Values.Where(p => p.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).ToList(); }
        /// <summary>Tactique MITRE ATT&CK approximative d'un indice, pour la corrélation.</summary>
        static string Tactic(string id)
        {
            id = id ?? ""; if (Regex.IsMatch(id, "persist|demarr|run|tache|service|wmi|startup")) return "TA0003"; if (Regex.IsMatch(id, "inject|hollow|thread|tamper|amsi|etw|defender|cache|masq")) return "TA0005"; if (Regex.IsMatch(id, "lsass|cred|mot|password|navig")) return "TA0006";
            if (Regex.IsMatch(id, "net\\.|c2|beacon|dns|tor")) return "TA0011"; if (Regex.IsMatch(id, "envoi|exfil|dlp|upload")) return "TA0010"; if (Regex.IsMatch(id, "masse|rancon|chiffr|shadow")) return "TA0040"; if (Regex.IsMatch(id, "script|powershell|macro|lolbin|enfant")) return "TA0002"; if (Regex.IsMatch(id, "uac|admin|priv|driver|pilote")) return "TA0004"; return "";
        }
        // ================================================================ moteurs externes : état
        /// <summary>Mode de performance : règle la fréquence et la force des moteurs en arrière-plan. La protection en temps réel (VadMull, ClamAV, Fibratus, Sysmon) reste la même dans tous les modes.</summary>
        public class PerfPlan { public string Mode, Name; public int OsqMin, HayaMin, YaraThreads, LlmLevel, LlmThreads; public bool Deep; }
        public PerfPlan PerfMode { get { var m = Settings.S("perf"); switch (m) {
            case "eco": return new PerfPlan { Mode = m, Name = "Économie", OsqMin = 60, HayaMin = 120, YaraThreads = 1, LlmLevel = 3, LlmThreads = 3 };
            case "performance": return new PerfPlan { Mode = m, Name = "Performance", OsqMin = 10, HayaMin = 15, YaraThreads = 4, LlmLevel = 2, LlmThreads = 8 };
            case "approfondi": return new PerfPlan { Mode = m, Name = "Analyse approfondie", OsqMin = 10, HayaMin = 15, YaraThreads = 6, LlmLevel = 1, LlmThreads = 8, Deep = true };
            default: return new PerfPlan { Mode = "equilibre", Name = "Équilibré", OsqMin = 20, HayaMin = 30, YaraThreads = 2, LlmLevel = 2, LlmThreads = 6 }; } } }        public class Tool { public string Id, Name, Role, License, Source, Version = "", State = "absent", Detail = "", Update = ""; public bool Ok, OnDemand; public long Installed, LastRun, Hits, Runs, Errors, Events; }
        static readonly string[][] Catalog = {
            new[] { "clamav", "ClamAV", "Antivirus à signatures, mis à jour plusieurs fois par jour", "GPL-2.0", "github.com/Cisco-Talos/clamav" },
            new[] { "yara", "YARA", "Règles de détection : Yara-Rules et signature-base", "BSD-3-Clause, règles GPL-2.0 et DRL-1.1", "github.com/VirusTotal/yara" },
            new[] { "prxsd", "PRX-SD", "Second avis : empreintes et heuristique. Consultatif seulement (fausses alertes connues)", "Apache-2.0", "github.com/openprx/prx-sd" },
            new[] { "fibratus", "Fibratus", "Détection de comportements dans le noyau (ETW), règles MITRE ATT&CK, en mode alerte", "Apache-2.0", "github.com/rabbitstack/fibratus" },
            new[] { "sysmon", "Sysmon", "Journal détaillé : processus, réseau, DNS, registre, injections (configuration sysmon-modular)", "Licence Sysinternals (Microsoft)", "learn.microsoft.com/sysinternals/downloads/sysmon" },
            new[] { "hayabusa", "Hayabusa + Sigma", "Règles Sigma appliquées aux journaux Windows", "AGPL-3.0, règles DRL-1.1", "github.com/Yamato-Security/hayabusa" },
            new[] { "osquery", "osquery", "Inventaire du système en SQL : démarrages, tâches, WMI, certificats, pilotes", "Apache-2.0 / GPL-2.0", "github.com/osquery/osquery" },
            new[] { "velociraptor", "Velociraptor", "Collecte d'enquête à la demande (VQL)", "AGPL-3.0", "github.com/Velocidex/velociraptor" },
            new[] { "capa", "capa", "Ce qu'un programme sait faire, relié à MITRE ATT&CK", "Apache-2.0", "github.com/mandiant/capa" },
            new[] { "volatility", "Volatility 3 + WinPmem", "Analyse de toute la mémoire vive, à la demande", "VSL-1.0 / Apache-2.0", "github.com/volatilityfoundation/volatility3" },
            new[] { "ollama", "Ollama", "Moteur de l'IA locale (llama.cpp, CUDA)", "MIT", "github.com/ollama/ollama" },
            new[] { "wazuh", "Wazuh", "Non installé : demande un serveur Wazuh sous Linux. L'agent seul ne fait rien sur un PC isolé", "GPL-2.0", "github.com/wazuh/wazuh" },
            new[] { "cape", "CAPEv2", "Non installé : demande un hôte Linux avec KVM et une machine virtuelle Windows. Windows 11 Famille n'a ni Hyper-V ni Bac à sable", "GPL-3.0", "github.com/kevoreilly/CAPEv2" } };
        readonly ConcurrentDictionary<string, Tool> tools = new ConcurrentDictionary<string, Tool>();
        Tool T(string id) { return tools.GetOrAdd(id, k => { var c = Catalog.First(x => x[0] == k); return new Tool { Id = k, Name = c[1], Role = c[2], License = c[3], Source = c[4] }; }); }
        void XLog(string tool, string level, string text) { Diag.Try("Journal moteurs", () => Store.Db.Exec("INSERT INTO ext_log(t,tool,level,text) VALUES(?,?,?,?)", Util.Now, tool, level, Util.Short(text, 2000))); if (level != "info") Diag.Write(tool + " : " + text); }
        void ExtTables()
        {
            foreach (var s in new[] { "CREATE TABLE IF NOT EXISTS ext_log(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, tool TEXT, level TEXT, text TEXT)", "CREATE INDEX IF NOT EXISTS ix_ext_log ON ext_log(tool,id)",
                "CREATE TABLE IF NOT EXISTS ext_scan(sha TEXT, tool TEXT, t INTEGER, ver TEXT, level INTEGER, name TEXT, detail TEXT, path TEXT, PRIMARY KEY(sha,tool))",
                "CREATE TABLE IF NOT EXISTS sig_hits(k TEXT PRIMARY KEY, t INTEGER, tool TEXT, level TEXT, title TEXT, detail TEXT)", "CREATE INDEX IF NOT EXISTS ix_sig_hits ON sig_hits(t)",
                "CREATE TABLE IF NOT EXISTS osq_snap(q TEXT, k TEXT, row TEXT, first INTEGER, last INTEGER, PRIMARY KEY(q,k))",
                "CREATE TABLE IF NOT EXISTS inv(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, ref INTEGER, tool TEXT, what TEXT, ms INTEGER, ok INTEGER, summary TEXT, data TEXT)" }) Store.Db.Exec(s);
        }
        public bool ExtOn(string id) { Tool t; return tools.TryGetValue(id, out t) && t.Ok; }

        void StartEngines()
        {
            Diag.Try("Moteurs", () => { ExtTables(); foreach (var c in Catalog) T(c[0]); ToolsTick(); });
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; } catch { }   // GitHub refuse les anciens TLS
            Scanner.External = ExtFindings; Scanner.OnScanned = r => { if (r != null && r.Sha256 != null && !r.Trusted && !r.Microsoft && (r.Kind == "pe" || r.Kind == "script" || r.Kind == "ole" || r.Kind == "archive" || r.Kind == "lnk")) ExtEnqueue(r.Path, r.Sha256, r.Signature); };
            Run("Moteurs : état", () => { while (!stop) { Thread.Sleep(60000); Diag.Try("Moteurs", ToolsTick); } }, 1);
            Run("Moteurs : fichiers", ExtLoop, 1);
            Run("Moteurs : journaux", () => { Thread.Sleep(90000); long osqAt = 0, hayaAt = Util.Now - 20 * 60000L; while (!stop) { var pp = PerfMode; Diag.Try("osquery", () => { if (Util.Now - osqAt >= pp.OsqMin * 60000L) { osqAt = Util.Now; OsqTick(); } }); Diag.Try("Hayabusa", () => { if (Util.Now - hayaAt >= pp.HayaMin * 60000L) { hayaAt = Util.Now; HayaTick(); } }); Diag.Try("Mises à jour des moteurs", UpdateTick); Diag.Try("Flux de renseignement", FeedTick); for (int i = 0; i < 60 && !stop; i++) Thread.Sleep(1000); } }, 1);
            Diag.Try("Sysmon", StartSysmon); Diag.Try("Fibratus", StartFibratus);
        }

        long toolsAt;
        void ToolsTick()
        {
            toolsAt = Util.Now; Ext.Reload(true); var m = Ext.Man; Diag.Try("Sysmon", StartSysmon); Diag.Try("Fibratus", StartFibratus);   // moteurs installés après le démarrage du service
            foreach (var c in Catalog)
            {
                var t = T(c[0]); var o = m.O(c[0]); t.Version = o.S("version"); t.Installed = o.L("installed");
                if (c[0] == "wazuh" || c[0] == "cape") { t.State = "non installé"; t.Ok = false; t.Detail = c[2]; continue; }
                if (!m.Has(c[0])) { t.State = "absent"; t.Ok = false; t.Detail = "Pas installé. Relance VadMull-Setup.exe (dossier de VadMull) et coche « Moteurs d'analyse »."; continue; }
                try { ToolState(t, o); } catch (Exception e) { t.State = "erreur"; t.Ok = false; t.Detail = e.Message; }
                Mod("ext." + t.Id, t.Ok || t.OnDemand, t.Name + " : " + t.Detail);
            }
        }
        void ToolState(Tool t, Obj o)
        {
            switch (t.Id)
            {
                case "clamav":
                    Ext.Exe("clamav", "clamd.exe"); var sv = Ext.Service("ClamD"); Clam.Reset(); var v = Clam.Version();
                    if (v == null && sv != "Running" && sv != null && !Paused) { Ext.StartService("ClamD"); XLog("clamav", "attention", "Service ClamD relancé (état : " + sv + ")"); }
                    var fs = Ext.Service("FreshClam"); if (fs != null && fs != "Running") Ext.StartService("FreshClam");
                    t.Ok = v != null; t.State = t.Ok ? "actif" : "arrêté"; t.Detail = v != null ? "Base " + string.Join(" du ", v.Split('/').Skip(1)) + (fs == null ? "" : " · mises à jour : " + (fs == "Running" ? "automatiques" : fs)) : "clamd ne répond pas (" + (sv ?? "service absent") + "). Il met une minute à charger ses signatures au démarrage."; break;
                case "yara":
                    Ext.Exe("yara", "yara64.exe"); var rf = Path.Combine(Ext.Dir("yara"), "rules.yarc"); var vf = Path.Combine(Ext.Dir("yara"), "rules.json"); var rv = File.Exists(vf) ? new Obj(Json.Dict(File.ReadAllText(vf))) : new Obj(null);
                    t.Ok = File.Exists(rf); t.State = t.Ok ? "actif" : "erreur"; t.Detail = t.Ok ? rv.I("files") + " fichiers de règles · " + Kit2.Date(rv.L("t")) + " · " + noisy().Count + " règles écartées (fausses alertes sur des fichiers sains)" : "Règles compilées absentes"; break;
                case "prxsd": Ext.Exe("prxsd", "sd.exe"); t.Ok = true; t.State = "actif"; t.Detail = "Avis consultatif, jamais suffisant seul"; break;
                case "fibratus": var f = Ext.Service("Fibratus"); if (f != null && f != "Running" && !Paused) { Ext.StartService("Fibratus"); XLog("fibratus", "attention", "Service Fibratus relancé (état : " + f + ")"); } t.Ok = Ext.Service("Fibratus") == "Running"; t.State = t.Ok ? "actif" : f == null ? "absent" : "arrêté"; t.Detail = (t.Ok ? "Règles chargées, alertes lues dans le journal Windows" : "Service " + (f ?? "absent")) + (fibWatch == null ? " · lecture des alertes impossible" : ""); break;
                case "sysmon": var sn = o.S("service") != "" ? o.S("service") : "Sysmon64"; var s = Ext.Service(sn); t.Ok = s == "Running"; t.State = t.Ok ? "actif" : s == null ? "absent" : "arrêté"; t.Detail = t.Ok ? (o.B("builtin") ? "Sysmon intégré à Windows" : "Sysmon Sysinternals") + " · configuration sysmon-modular · " + Kit2.Num(t.Events) + " événements lus" + (sysWatch == null ? " · lecture impossible" : "") : "Service " + (s ?? "absent"); if (!t.Ok && s != null && !Paused) { Ext.StartService(sn); Raise(Verdict.Suspicious, "Intégrité", "Sysmon était arrêté", null, null, new[] { new Finding("sysmon.stop", "intégrité", "Le service Sysmon n'était pas en marche (" + s + "). VadMull l'a relancé.", 40) }, "Relancé"); } break;
                case "hayabusa": Ext.Exe("hayabusa", "hayabusa.exe"); t.Ok = true; t.State = "actif"; t.Detail = (Directory.Exists(Path.Combine(Ext.Dir("hayabusa"), "rules")) ? Directory.GetFiles(Path.Combine(Ext.Dir("hayabusa"), "rules"), "*.yml", SearchOption.AllDirectories).Length + " règles Sigma et Hayabusa" : "Règles absentes") + " · dernier passage : " + Kit2.When(t.LastRun) + " · toutes les 30 minutes"; break;
                case "osquery": Ext.Exe("osquery", "osqueryi.exe"); t.Ok = true; t.State = "actif"; t.Detail = "Inventaire toutes les 20 minutes · dernier : " + Kit2.When(t.LastRun); break;
                case "velociraptor": Ext.Exe("velociraptor", "velociraptor.exe"); t.Ok = true; t.OnDemand = true; t.State = "prêt"; t.Detail = "À la demande et pendant les enquêtes de l'IA"; break;
                case "capa": Ext.Exe("capa", "capa.exe"); t.Ok = true; t.OnDemand = true; t.State = "prêt"; t.Detail = "Lancé sur les programmes suspects"; break;
                case "volatility": Ext.Exe("volatility", "vol.exe"); Ext.Exe("volatility", "winpmem.exe"); t.Ok = true; t.OnDemand = true; t.State = memJob != null && memJob.Running ? "en cours" : "prêt"; t.Detail = "Analyse complète de la mémoire, seulement sur ta demande"; break;
                case "ollama": Ext.Exe("ollama", "ollama.exe"); t.Ok = Brain != null && Brain.ServerUp; t.State = t.Ok ? "actif" : "arrêté"; t.Detail = Brain == null ? "IA non démarrée" : Brain.ServerText; break;
            }
        }
        HashSet<string> noisyCache; long noisyAt; HashSet<string> noisy() { if (noisyCache != null && Util.Now - noisyAt < 300000) return noisyCache; var f = Path.Combine(Ext.Dir("yara"), "noisy.txt"); noisyCache = new HashSet<string>(File.Exists(f) ? File.ReadAllLines(f).Select(x => x.Trim()).Where(x => x != "") : new string[0], StringComparer.OrdinalIgnoreCase); noisyAt = Util.Now; return noisyCache; }

        // ================================================================ ClamAV pendant l'analyse (synchrone)
        IEnumerable<Finding> ExtFindings(byte[] buf, int len, string path, FileReport r, bool validSig)
        {
            if (!ExtOn("clamav") || len <= 0 || len > 100 << 20) yield break; string name = null; bool ok = false;
            try { name = Clam.Scan(buf, len); ok = true; Interlocked.Increment(ref T("clamav").Runs); } catch (Exception e) { Interlocked.Increment(ref T("clamav").Errors); if (T("clamav").Errors % 50 == 1) XLog("clamav", "attention", "Analyse impossible : " + e.Message); }
            if (!ok) yield break; var sha = r.Sha256 ?? "";
            if (sha != "") Diag.Try("ClamAV (résultat)", () => Store.Db.Exec("INSERT OR REPLACE INTO ext_scan VALUES(?,?,?,?,?,?,?,?)", sha, "clamav", Util.Now, Clam.Version() ?? "", name == null ? 0 : 1, name ?? "", "", path));
            if (name == null) yield break; Interlocked.Increment(ref T("clamav").Hits); XLog("clamav", "alerte", name + " : " + path);
            if (Brain != null) Brain.Feed("clamav", "détection", 0, "", path, sha, name, "ClamAV : " + name, name.StartsWith("PUA.") ? 15 : 60, "");
            if (name.StartsWith("PUA.", StringComparison.OrdinalIgnoreCase)) yield return new Finding("clamav.pua", "clamav", "ClamAV : programme potentiellement indésirable (" + name + ")", 25);
            else if (name.StartsWith("Heuristics.", StringComparison.OrdinalIgnoreCase) || validSig) yield return new Finding("clamav.heur", "clamav", "ClamAV : " + name + (validSig ? " (fichier signé : à confirmer)" : ""), 40);
            else yield return new Finding("clamav", "clamav", "ClamAV reconnaît une menace connue : " + name, 100, true);
        }

        // ================================================================ YARA, PRX-SD, capa (en tâche de fond)
        readonly ConcurrentDictionary<string, string[]> extQ = new ConcurrentDictionary<string, string[]>(StringComparer.OrdinalIgnoreCase); readonly AutoResetEvent extEv = new AutoResetEvent(false);
        string YaraVer { get { try { var vf = Path.Combine(Ext.Dir("yara"), "rules.json"); return File.Exists(vf) ? new Obj(Json.Dict(File.ReadAllText(vf))).S("version") : ""; } catch { return ""; } } }
        public void ExtEnqueue(string path, string sha, string sig, bool force = false)
        {
            if (extQ.Count > 5000 || string.IsNullOrEmpty(path) || Util.In(path, Ext.Root)) return;
            if (!force) { var o = Store.Db.One("SELECT ver FROM ext_scan WHERE sha=? AND tool='yara'", sha ?? ""); if (o != null && o.S("ver") == YaraVer) return; }
            extQ[path] = new[] { sha ?? "", sig ?? "", force ? "1" : "" }; extEv.Set();
        }
        void ExtLoop()
        {
            Thread.Sleep(20000); Native.SetThreadPriority(Native.GetCurrentThread(), -1);
            while (!stop)
            {
                extEv.WaitOne(5000); if (extQ.IsEmpty) continue; bool g = Gaming && extQ.Count < 2000;
                // Pendant un jeu, seuls les programmes qui viennent d'arriver passent (un téléchargement n'attend pas la fin de la partie).
                var batch = (g ? extQ.Keys.Where(k => IsPe(k) && Arrival(k)).Take(5) : extQ.Keys.Take(60)).ToList(); if (batch.Count == 0) { Thread.Sleep(5000); continue; } var info = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase); foreach (var p in batch) { string[] v; if (extQ.TryRemove(p, out v)) info[p] = v; }
                Diag.Try("YARA", () => YaraBatch(info)); Diag.Try("PRX-SD", () => { foreach (var kv in info.Take(10)) if (!kv.Value[1].StartsWith("Signature valide") || kv.Value[2] == "1") PrxOne(kv.Key, kv.Value[0]); });
                if (ExtOn("capa")) Diag.Try("capa", () => { foreach (var kv in info.Where(x => !x.Value[1].StartsWith("Signature valide") && IsPe(x.Key) && (PerfMode.Deep && !g || Arrival(x.Key))).Take(3)) { var res = Capa(kv.Key, kv.Value[0]); if (res != null) ArrivalCheck(kv.Key, kv.Value[0], kv.Value[1], res); } });
                Thread.Sleep(1000);
            }
        }
        static readonly Regex YaraLine = new Regex(@"^(?<ns>[^:\s]+):(?<rule>\S+) \[(?<meta>.*?)\] (?<path>.+)$");
        public List<Dictionary<string, object>> YaraBatch(Dictionary<string, string[]> files)
        {
            var hits = new List<Dictionary<string, object>>(); if (!ExtOn("yara") || files.Count == 0) return hits;
            var exe = Ext.Exe("yara", "yara64.exe"); var rules = Path.Combine(Ext.Dir("yara"), "rules.yarc"); var list = Path.Combine(Ext.Work, "yara-" + Guid.NewGuid().ToString("N") + ".txt");
            File.WriteAllText(list, string.Join("\n", files.Keys.Where(File.Exists)) + "\n", new UnicodeEncoding(false, false));
            try
            {
                var r = Ext.Run(exe, "-C \"" + rules + "\" -w -e -m -p " + PerfMode.YaraThreads + " -a 30 --scan-list \"" + list + "\"", 600000); var t = T("yara"); Interlocked.Add(ref t.Runs, files.Count); t.LastRun = Util.Now; var ver = YaraVer; var nz = noisy();
                if (r.TimedOut) XLog("yara", "attention", "Analyse trop longue, arrêtée (" + files.Count + " fichiers)");
                var byFile = new Dictionary<string, List<Tuple<string, int, string>>>(StringComparer.OrdinalIgnoreCase);
                foreach (var line in r.Out.Split('\n')) { var m = YaraLine.Match(line.Trim()); if (!m.Success || nz.Contains(m.Groups["rule"].Value)) continue; var meta = m.Groups["meta"].Value; var sc = Regex.Match(meta, @"\bscore=""?(\d+)"); var desc = Regex.Match(meta, @"description=""([^""]*)"""); List<Tuple<string, int, string>> l; if (!byFile.TryGetValue(m.Groups["path"].Value, out l)) byFile[m.Groups["path"].Value] = l = new List<Tuple<string, int, string>>(); l.Add(Tuple.Create(m.Groups["rule"].Value, sc.Success ? int.Parse(sc.Groups[1].Value) : 60, desc.Success ? desc.Groups[1].Value : "")); }
                foreach (var kv in files)
                {
                    List<Tuple<string, int, string>> l; byFile.TryGetValue(kv.Key, out l); var sha = kv.Value[0]; if (sha == "") continue;
                    Store.Db.Exec("INSERT OR REPLACE INTO ext_scan VALUES(?,?,?,?,?,?,?,?)", sha, "yara", Util.Now, ver, l == null ? 0 : 1, l == null ? "" : string.Join(", ", l.Select(x => x.Item1)), l == null ? "" : Json.To(l.Select(x => new { rule = x.Item1, score = x.Item2, text = x.Item3 })), kv.Key);
                    if (l != null) { hits.Add(new Dictionary<string, object> { { "path", kv.Key }, { "rules", l.Select(x => x.Item1).ToArray() } }); ExtHit("yara", kv.Key, sha, kv.Value[1], l.Select(x => new Finding("yara." + x.Item1, "yara", "Règle YARA « " + x.Item1 + " »" + (x.Item3 != "" ? " : " + x.Item3 : ""), x.Item2 >= 80 ? 45 : x.Item2 >= 60 ? 30 : 20)).ToList()); }
                }
            }
            finally { try { File.Delete(list); } catch { } }
            return hits;
        }
        public Dictionary<string, object> PrxOne(string path, string sha)
        {
            if (!ExtOn("prxsd") || !File.Exists(path)) return null; var t = T("prxsd"); var d = Path.Combine(Ext.Dir("prxsd"), "data");
            var r = Ext.Run(Ext.Exe("prxsd", "sd.exe"), "--data-dir \"" + d + "\" scan \"" + path + "\" --json -t 1", 60000); Interlocked.Increment(ref t.Runs); t.LastRun = Util.Now;
            var jm = Regex.Match(r.Out, @"(?m)^\[\s*(\{|\])"); var j = jm.Success ? jm.Index : -1; if (j < 0) { Interlocked.Increment(ref t.Errors); if (r.TimedOut || r.Code != 0) XLog("prxsd", "attention", "Pas de résultat (" + (r.TimedOut ? "trop long" : "code " + r.Code) + ") : " + path); return null; }
            var a = Json.From<object[]>(r.Out.Substring(j)); if (a.Length == 0) return null; var o = new Obj(a[0]); var lvl = o.S("threat_level"); var type = o.S("detection_type");
            int w = lvl != "Malicious" && lvl != "Suspicious" ? 0 : type.IndexOf("Hash", StringComparison.OrdinalIgnoreCase) >= 0 ? 50 : type == "YaraRule" ? 0 : 5;   // ses règles YARA (compresseurs, chaînes banales) touchent le Bloc-notes : YARA tourne déjà à part, avec des règles filtrées
            if (!string.IsNullOrEmpty(sha)) Store.Db.Exec("INSERT OR REPLACE INTO ext_scan VALUES(?,?,?,?,?,?,?,?)", sha, "prxsd", Util.Now, T("prxsd").Version, w > 0 ? 1 : 0, w > 0 ? o.S("threat_name") : "", Json.To(o.Strings("details").Take(12)), path);
            if (w > 0) { Interlocked.Increment(ref t.Hits); if (Brain != null) Brain.Feed("prxsd", "avis", 0, "", path, sha, o.S("threat_name"), "PRX-SD : " + lvl + " (" + type + ") " + o.S("threat_name"), w / 2, ""); if (w >= 50) ExtHit("prxsd", path, sha, "", new List<Finding> { new Finding("prxsd.hash", "prxsd", "PRX-SD : empreinte connue (" + o.S("threat_name") + ")", 40) }); }
            return new Dictionary<string, object> { { "level", lvl }, { "type", type }, { "name", o.S("threat_name") }, { "weight", w }, { "details", o.Strings("details").Take(12).ToArray() } };
        }
        /// <summary>Un moteur à règles a trouvé quelque chose : indice sur le programme ouvert, sinon alerte « suspect ». Jamais de quarantaine sur ce seul avis.</summary>
        void ExtHit(string tool, string path, string sha, string sig, List<Finding> f)
        {
            Interlocked.Increment(ref T(tool).Hits); XLog(tool, "alerte", string.Join(", ", f.Select(x => x.Id)) + " : " + path);
            if (Brain != null) foreach (var x in f) Brain.Feed(tool, "détection", 0, "", path, sha, x.Id, x.Text, x.Score, "");
            var live = procs.Values.Where(p => p.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).ToList();
            foreach (var p in live) foreach (var x in f) Fact(p, x.Id, x.Text, x.Score, tool);
            if (live.Count == 0 && f.Sum(x => x.Score) >= 40 && !(sig ?? "").StartsWith("Signature valide"))
            { var r = new FileReport { Path = path, Sha256 = sha, Signature = sig, Kind = "pe", Score = Math.Min(79, f.Sum(x => x.Score)), Verdict = Verdict.Suspicious, Findings = f }; Raise(Verdict.Suspicious, "Fichier", (tool == "capa" ? "Nouveau programme suspect : " : "Règle de détection : ") + Path.GetFileName(path), null, r, f.ToArray(), tool == "capa" ? "Signalé, rien n'est supprimé : à toi de choisir" : "Signalé, rien n'est bloqué : une règle seule ne suffit pas"); }
            if (Brain != null && f.Sum(x => x.Score) >= 30) Brain.Investigate(path, sha, tool);
        }
        static bool IsPe(string p) { var e = Path.GetExtension(p ?? "").ToLowerInvariant(); return e == ".exe" || e == ".dll" || e == ".scr" || e == ".sys" || e == ".cpl" || e == ".ocx" || e == ".com"; }
        /// <summary>Programme non signé qui vient d'arriver : ce que capa y lit (évasion, injection, espionnage) s'ajoute à ce que VadMull a vu (code caché). Plusieurs indices ensemble font « suspect » : tu choisis, rien n'est supprimé.</summary>
        public List<Finding> ArrivalCheck(string path, string sha, string sig, Dictionary<string, object> capa)
        {
            var f = new List<Finding>(); if ((sig ?? "").StartsWith("Signature valide")) return f; var att = (capa["attack"] as string[]) ?? new string[0]; Func<string[], string> tech = ids => string.Join(", ", att.Where(a => ids.Any(a.StartsWith)).Select(a => a.Split(' ')[0]).Distinct().Take(4));
            var ev = tech(new[] { "T1497", "T1622" }); var inj = tech(new[] { "T1055", "T1574" }); var spy = tech(new[] { "T1003", "T1555", "T1056", "T1113", "T1115", "T1539" }); var hide = tech(new[] { "T1562", "T1070", "T1112" });
            if (ev != "") f.Add(new Finding("capa.evasion", "capa", "capa : cherche à repérer une machine virtuelle, un bac à sable ou un débogueur pour se cacher (" + ev + ")", 25));
            if (inj != "") f.Add(new Finding("capa.injection", "capa", "capa : sait injecter du code dans un autre programme (" + inj + ")", 25));
            if (spy != "") f.Add(new Finding("capa.espion", "capa", "capa : sait lire des frappes, l'écran, le presse-papiers ou des mots de passe (" + spy + ")", 30));
            if (hide != "") f.Add(new Finding("capa.defense", "capa", "capa : sait couper des protections ou effacer des traces (" + hide + ")", 20));
            if (f.Count == 0) return f;
            FileReport rep = null; try { var c = Store.Db.One("SELECT report FROM cache WHERE path=?", path.ToLowerInvariant()); if (c != null) rep = Json.From<FileReport>(c.S("report")); } catch { }
            bool packed = rep != null && rep.Findings != null && rep.Findings.Any(x => x.Id == "pe.chiffre" || x.Id == "pe.packer") || Store.Db.Long("SELECT count(*) FROM ext_scan WHERE sha=? AND tool='prxsd' AND name LIKE '%pack%'", sha ?? "") > 0;
            if (packed) f.Add(new Finding("arrivee.cache", "capa", "Code compressé ou chiffré et aucune signature : son vrai contenu est caché", 15));
            f.Add(new Finding("arrivee.nouveau", "capa", Native.Zone(path) != null ? "Venu d'Internet récemment, non signé" : "Arrivé récemment, non signé", 5));
            int sum = f.Sum(x => x.Score); XLog("capa", sum >= 45 ? "alerte" : "info", "Nouveau programme " + Path.GetFileName(path) + " : " + sum + " points (" + string.Join(", ", f.Select(x => x.Id)) + ")");
            if (sum >= 45) ExtHit("capa", path, sha, sig, f); return f;
        }
        /// <summary>Programme arrivé dont l'empreinte a déjà été lue par capa (copie, nouveau téléchargement du même fichier) : on réutilise ce résultat au lieu de relancer capa.</summary>
        void ArrivalCached(string path, FileReport r)
        {
            var c = Store.Db.One("SELECT detail FROM ext_scan WHERE sha=? AND tool='capa'", r.Sha256 ?? ""); if (c == null) { ExtEnqueue(path, r.Sha256, r.Signature, true); return; }
            var o = new Obj(Json.Dict(c.S("detail"))); ArrivalCheck(path, r.Sha256, r.Signature, new Dictionary<string, object> { { "attack", o.Strings("attack").ToArray() } });
        }
        public Dictionary<string, object> Capa(string path, string sha)
        {
            if (!ExtOn("capa") || !File.Exists(path)) return null; var t = T("capa"); var sw = Stopwatch.StartNew();
            var r = Ext.Run(Ext.Exe("capa", "capa.exe"), "-j \"" + path + "\"", 300000, null, null, true); Interlocked.Increment(ref t.Runs); t.LastRun = Util.Now;
            var j = r.Out.IndexOf('{'); if (j < 0) { Interlocked.Increment(ref t.Errors); XLog("capa", "attention", (r.TimedOut ? "Trop long" : "Pas de résultat") + " : " + path + " " + Util.Short(r.Err.Trim(), 300)); return null; }
            var o = new Obj(Json.Dict(r.Out.Substring(j))); var rules = o.O("rules"); var caps = new List<object>(); var att = new HashSet<string>();
            foreach (var k in rules.Keys) { var meta = rules.O(k).O("meta"); var ns = meta.S("namespace"); if (ns.StartsWith("internal") || meta.B("lib")) continue; var a = meta.A("attack").Select(x => x.S("id") + " " + x.S("technique")).ToList(); foreach (var x in a) att.Add(x); caps.Add(new { name = k, ns, attack = a }); }
            var res = new Dictionary<string, object> { { "path", path }, { "caps", caps }, { "attack", att.ToArray() }, { "ms", sw.ElapsedMilliseconds } };
            if (!string.IsNullOrEmpty(sha)) Store.Db.Exec("INSERT OR REPLACE INTO ext_scan VALUES(?,?,?,?,?,?,?,?)", sha, "capa", Util.Now, t.Version, 0, caps.Count + " capacités", Json.To(res), path);
            if (Brain != null) Brain.Feed("capa", "capacités", 0, "", path, sha, string.Join(", ", att.Take(8)), "capa : " + caps.Count + " capacités, ATT&CK " + string.Join(", ", att.Take(8)), 0, "");
            return res;
        }

        // ================================================================ Sysmon et Fibratus : journaux Windows lus en direct
        EventLogWatcher sysWatch, fibWatch; static readonly Regex XmlData = new Regex(@"<Data Name='(\w+)'>([^<]*)</Data>");
        static Dictionary<string, string> Fields(EventRecord e) { var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); try { foreach (Match m in XmlData.Matches(e.ToXml())) d[m.Groups[1].Value] = WebUtility.HtmlDecode(m.Groups[2].Value); } catch { } return d; }
        void StartSysmon()
        {
            if (!ExtHas("sysmon")) return; if (sysWatch != null) return;
            var w = new EventLogWatcher(new EventLogQuery("Microsoft-Windows-Sysmon/Operational", PathType.LogName)); w.EventRecordWritten += (s, a) => { if (a.EventRecord != null) Diag.Try("Sysmon (événement)", () => { using (a.EventRecord) OnSysmon(a.EventRecord); }); }; try { w.Enabled = true; } catch { w.Dispose(); throw; } sysWatch = w; XLog("sysmon", "info", "Lecture du journal Sysmon en direct");
        }
        static bool ExtHas(string id) { return Ext.Has(id); }
        static readonly Regex WinSys = new Regex(@"^[a-z]:\\windows\\(system32|syswow64|winsxs|servicing|microsoft\.net)\\", RegexOptions.IgnoreCase);
        void OnSysmon(EventRecord e)
        {
            var t = T("sysmon"); Interlocked.Increment(ref t.Events); if (Brain == null) return; var f = Fields(e); Func<string, string> g = k => { string v; return f.TryGetValue(k, out v) ? v : ""; };
            int pid; int.TryParse(g("ProcessId"), out pid); var img = g("Image"); var proc = Path.GetFileName(img); var sha = Regex.Match(g("Hashes"), "SHA256=([0-9A-Fa-f]{64})").Groups[1].Value.ToLowerInvariant(); var b = Brain;
            switch (e.Id)
            {
                case 1: b.Feed("sysmon", "processus", pid, proc, img, sha, g("ParentImage"), "Lancé par " + Path.GetFileName(g("ParentImage")) + " : " + Util.Short(g("CommandLine"), 600) + " (" + g("IntegrityLevel") + ", " + g("User") + ")", 0, ""); break;
                case 3: b.Feed("sysmon", "réseau", pid, proc, img, "", g("DestinationIp") + ":" + g("DestinationPort"), "Connexion vers " + (g("DestinationHostname") != "" ? g("DestinationHostname") + " " : "") + g("DestinationIp") + ":" + g("DestinationPort"), 0, ""); break;
                case 6: { bool signed = g("Signed").Equals("true", StringComparison.OrdinalIgnoreCase) && g("SignatureStatus") == "Valid"; b.Feed("sysmon", "pilote", 0, "", g("ImageLoaded"), "", g("Signature"), "Pilote chargé : " + g("ImageLoaded") + " (" + (signed ? g("Signature") : "non signé ou signature invalide") + ")", signed ? 0 : 35, signed ? "" : "TA0004"); if (!signed) Raise(Verdict.Suspicious, "Pilote", "Pilote non signé chargé : " + Path.GetFileName(g("ImageLoaded")), null, null, new[] { new Finding("sysmon.driver", "sysmon", "Sysmon : pilote sans signature valide chargé dans le noyau (" + g("SignatureStatus") + ")", 45) }, "Signalé"); break; }
                case 7: b.Feed("sysmon", "module", pid, proc, img, "", g("ImageLoaded"), "Charge " + g("ImageLoaded") + (g("Signed") == "true" ? "" : " (non signé)"), 0, ""); break;
                case 8: { var src = g("SourceImage"); bool sys = WinSys.IsMatch(src); b.Feed("sysmon", "injection", 0, Path.GetFileName(src), src, "", g("TargetImage"), "Crée un fil d'exécution dans " + Path.GetFileName(g("TargetImage")), sys ? 5 : 30, "TA0005"); FactOn(src, "sysmon.thread", "Sysmon : crée un fil d'exécution dans un autre programme (" + Path.GetFileName(g("TargetImage")) + ")", sys ? 0 : 25); break; }
                case 10: { var src = g("SourceImage"); bool lsass = g("TargetImage").EndsWith("\\lsass.exe", StringComparison.OrdinalIgnoreCase); bool sys = WinSys.IsMatch(src) || Util.In(src, Paths.Install) || Util.In(src, Ext.Root); if (lsass && !sys) { b.Feed("sysmon", "accès mémoire", 0, Path.GetFileName(src), src, "", "lsass.exe", "Ouvre la mémoire de lsass.exe (mots de passe) avec les droits " + g("GrantedAccess"), 35, "TA0006"); FactOn(src, "sysmon.lsass", "Sysmon : ouvre la mémoire de lsass.exe, qui garde les mots de passe (" + g("GrantedAccess") + ")", 35); } break; }
                case 11: b.Feed("sysmon", "fichier", pid, proc, img, "", g("TargetFilename"), "Crée " + g("TargetFilename"), 0, ""); break;
                case 12: case 13: case 14: b.Feed("sysmon", "registre", pid, proc, img, "", g("TargetObject"), (e.Id == 13 ? "Écrit " : e.Id == 14 ? "Renomme " : "Crée/supprime ") + g("TargetObject") + (g("Details") != "" ? " = " + Util.Short(g("Details"), 200) : ""), 0, ""); break;
                case 15: b.Feed("sysmon", "téléchargement", pid, proc, img, "", g("TargetFilename"), "Fichier venu d'Internet : " + g("TargetFilename") + " " + Util.Short(Regex.Match(g("Contents"), @"HostUrl=(\S+)").Groups[1].Value, 200), 0, ""); break;
                case 17: case 18: b.Feed("sysmon", "canal", pid, proc, img, "", g("PipeName"), "Canal nommé " + g("PipeName"), 0, ""); break;
                case 19: case 20: case 21: b.Feed("sysmon", "wmi", 0, "", "", "", g("Name"), "Abonnement WMI " + g("EventType") + " : " + g("Name") + " " + Util.Short(g("Destination") + g("Query"), 400), 30, "TA0003"); Raise(Verdict.Suspicious, "Démarrage", "Abonnement WMI permanent créé ou modifié", null, null, new[] { new Finding("sysmon.wmi", "sysmon", "Sysmon : abonnement WMI permanent (" + g("Name") + "). C'est une façon rare et discrète de se relancer tout seul.", 45) }, "Signalé"); break;
                case 22: b.Feed("sysmon", "dns", pid, proc, img, "", g("QueryName"), "Demande DNS " + g("QueryName") + " → " + Util.Short(g("QueryResults"), 160), 0, ""); break;
                case 23: case 26: b.Feed("sysmon", "suppression", pid, proc, img, "", g("TargetFilename"), "Supprime " + g("TargetFilename"), 0, ""); break;
                case 25: { bool sys = WinSys.IsMatch(img); b.Feed("sysmon", "falsification", pid, proc, img, "", g("Type"), "Image du programme modifiée en mémoire (" + g("Type") + ")", sys ? 5 : 35, "TA0005"); if (!sys) FactOn(img, "sysmon.tamper", "Sysmon : l'image du programme a été remplacée en mémoire (" + g("Type") + ")", 35); break; }
                case 29: b.Feed("sysmon", "exécutable créé", pid, proc, img, sha, g("TargetFilename"), "Écrit un programme : " + g("TargetFilename"), 0, ""); if (File.Exists(g("TargetFilename"))) { Enqueue(g("TargetFilename")); ExtEnqueue(g("TargetFilename"), sha, ""); } break;
                case 4: case 16: if (e.Id == 16) Raise(Verdict.Suspicious, "Intégrité", "La configuration de Sysmon a changé", null, null, new[] { new Finding("sysmon.config", "intégrité", "Sysmon signale un changement de configuration. Si ce n'est pas une mise à jour de VadMull, quelqu'un a pu affaiblir la surveillance.", 40) }, "Signalé"); b.Feed("sysmon", "état", 0, "", "", "", "", "Sysmon : " + (e.Id == 16 ? "configuration changée" : "état " + g("State")), e.Id == 16 ? 30 : 0, ""); break;
            }
        }
        void FactOn(string path, string id, string text, int w) { if (w <= 0 || string.IsNullOrEmpty(path)) return; foreach (var p in procs.Values.Where(x => x.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).ToList()) Fact(p, id, text, w, "sysmon"); }
        void StartFibratus()
        {
            if (!ExtHas("fibratus") || fibWatch != null) return;
            var w = new EventLogWatcher(new EventLogQuery("Application", PathType.LogName, "*[System[Provider[@Name='Fibratus']]]")); w.EventRecordWritten += (s, a) => { if (a.EventRecord != null) Diag.Try("Fibratus (alerte)", () => { using (a.EventRecord) OnFibratus(a.EventRecord); }); }; try { w.Enabled = true; } catch { w.Dispose(); throw; } fibWatch = w; XLog("fibratus", "info", "Lecture des alertes Fibratus en direct");
        }
        static readonly HashSet<string> ExtSources = new HashSet<string> { "fibratus", "yara", "prxsd", "clamav", "sigma", "capa", "osquery", "volatility", "velociraptor", "corrélation" };
        long fibIgnored; static readonly int SelfPid = Process.GetCurrentProcess().Id; readonly ConcurrentDictionary<string, long> fibSeen = new ConcurrentDictionary<string, long>();
        /// <summary>Une même alerte Fibratus (règle + programme) n'est montrée qu'une fois par heure ; l'IA reçoit quand même chaque événement.</summary>
        readonly ConcurrentDictionary<string, ConcurrentDictionary<string, long>> fibExes = new ConcurrentDictionary<string, ConcurrentDictionary<string, long>>();
        /// <summary>Une règle qui se déclenche sur 5 programmes différents en 24 heures est bruyante sur ce PC : elle reste un indice faible pour l'IA, sans alerte.</summary>
        bool FibNoisy(string title, string img)
        {
            if (string.IsNullOrEmpty(img)) return false; var now = Util.Now; if (Store.GetL("fib.noisy." + title) > now - 7L * 86400000) return true;   // déjà reconnue bruyante (gardé 7 jours, même après un redémarrage)
            var d = fibExes.GetOrAdd(title, k => { var c = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase); try { foreach (var r in Store.Db.Query("SELECT path, max(t) AS t FROM ai_ev WHERE src='fibratus' AND target=? AND t>? AND path<>'' GROUP BY path", k, now - 86400000L)) c[Convert.ToString(r["path"])] = Convert.ToInt64(r["t"]); } catch { } return c; }); bool was = d.Count >= 5; d[img] = now;
            foreach (var kv in d) if (now - kv.Value > 86400000L) { long x; d.TryRemove(kv.Key, out x); }
            bool noisy = d.Count >= 5; if (noisy && !was) { Store.Set("fib.noisy." + title, now); XLog("fibratus", "attention", "Règle bruyante sur ce PC (" + d.Count + " programmes en 24 h) : « " + title + " ». Gardée comme indice faible pour l'IA, sans alerte."); if (Brain != null) Brain.Downgrade("fibratus", title, 5); } return noisy;
        }
        bool FibOnce(string k) { long last; var now = Util.Now; if (fibSeen.TryGetValue(k, out last) && now - last < 3600000) return false; fibSeen[k] = now; if (fibSeen.Count > 5000) fibSeen.Clear(); return true; }
        void OnFibratus(EventRecord e)
        {
            string msg; try { msg = e.FormatDescription() ?? ""; } catch { msg = ""; } if (msg == "") msg = string.Join(" ", e.Properties.Select(p => Convert.ToString(p.Value))); var t = T("fibratus"); Interlocked.Increment(ref t.Events);
            string title = msg.Split('\n')[0].Trim(), sev = "medium", tactic = "", img = ""; int pid = 0;
            var j = msg.IndexOf('{'); if (j >= 0) try { var o = new Obj(Json.Dict(msg.Substring(j))); title = o.S("title", title); sev = o.S("severity", sev); tactic = o.O("labels").S("tactic.id"); var ev = o.A("events").FirstOrDefault(); if (ev != null) { var ps = ev.Has("proc") ? ev.O("proc") : ev.O("ps"); pid = ps.I("pid") > 0 ? ps.I("pid") : ev.I("pid"); if (ps.I("ppid") == SelfPid) { Interlocked.Increment(ref fibIgnored); return; } img = ps.S("exe"); if (img == "") img = ps.S("exe_path"); var pr = ev.O("params"); if (title.IndexOf("disk device", StringComparison.OrdinalIgnoreCase) >= 0 && pr.S("type") == "Directory") { Interlocked.Increment(ref fibIgnored); return; } } } catch { }   // Fibratus 3 : processus sous « proc ». Ouvrir le dossier racine « C: » n'est pas un accès brut au disque (fausse alerte vue ici des centaines de fois par heure)
            if (img == "") { var m = Regex.Match(msg, @"(?:exe|Exe|image)\s*[:=]\s*([A-Za-z]:\\[^\r\n,]+?\.exe)"); if (m.Success) img = m.Groups[1].Value.Trim(); }
            if (pid == 0) int.TryParse(Regex.Match(msg, @"\bpid\s*[:=]\s*(\d+)", RegexOptions.IgnoreCase).Groups[1].Value, out pid);
            if (Util.In(img, Paths.Install) || Util.In(img, Ext.Root)) return;
            int w = sev == "critical" ? 50 : sev == "high" ? 35 : sev == "medium" ? 20 : 8; bool noisy = FibNoisy(title, img); if (noisy) w = Math.Min(w, 5); Interlocked.Increment(ref t.Hits); if (!noisy) XLog("fibratus", "alerte", title + (img != "" ? " : " + img : ""));
            if (Brain != null) Brain.Feed("fibratus", "règle", pid, Path.GetFileName(img), img, "", title, "Fibratus : " + title, w, tactic);
            ProcState s; if (pid > 0 && procs.TryGetValue(pid, out s)) Fact(s, "fibratus." + Regex.Replace(title.ToLowerInvariant(), @"[^a-z0-9]+", "-"), "Fibratus : " + title, w, "fibratus");
            else if (!noisy && FibOnce(title + "|" + img)) Raise(w >= 35 ? Verdict.Suspicious : Verdict.Unknown, "Comportement", "Fibratus : " + title, null, img == "" ? null : new FileReport { Path = img }, new[] { new Finding("fibratus", "fibratus", "Règle Fibratus « " + title + " » (" + sev + (tactic != "" ? ", " + tactic : "") + ")" + (img != "" ? " : " + img : ""), w) }, "Signalé");
        }

        // ================================================================ Hayabusa (règles Sigma) et osquery
        void HayaTick()
        {
            if (!ExtOn("hayabusa") || Gaming) return; var t = T("hayabusa"); var dir = Ext.Dir("hayabusa"); var outp = Path.Combine(Ext.Work, "hayabusa.jsonl"); try { File.Delete(outp); } catch { }
            var since = t.LastRun == 0 ? "2h" : Math.Max(5, Math.Min(1440, (Util.Now - t.LastRun) / 60000 + 5)) + "m";
            var r = Ext.Run(Ext.Exe("hayabusa", "hayabusa.exe"), "dfir-timeline -l -w -q -N -K -C -U -O -b -Q -m medium --threads 2 --time-offset " + since + " -t jsonl -o \"" + outp + "\" -r \"" + Path.Combine(dir, "rules") + "\" -c \"" + Path.Combine(dir, "rules", "config") + "\"", 1200000, dir, null, true);
            Interlocked.Increment(ref t.Runs); t.LastRun = Util.Now; if (r.TimedOut || !File.Exists(outp)) { Interlocked.Increment(ref t.Errors); XLog("hayabusa", "attention", "Passage raté (" + (r.TimedOut ? "trop long" : "code " + r.Code) + ") " + Util.Short(r.Err.Trim(), 300)); return; }
            int n = 0, fresh = 0; foreach (var line in File.ReadLines(outp))
            {
                if (!line.StartsWith("{")) continue; n++; Obj o; try { o = new Obj(Json.Dict(line)); } catch { continue; }
                var title = o.S("RuleTitle"); var lvl = o.S("Level").ToLowerInvariant(); var key = title + "|" + o.S("Channel") + "|" + o.S("RecordID"); var det = o.Raw("Details"); var dt = det is string ? (string)det : Json.To(det);
                if (dt.IndexOf("VadMull", StringComparison.OrdinalIgnoreCase) >= 0 || dt.IndexOf(Ext.Root, StringComparison.OrdinalIgnoreCase) >= 0) continue;
                if (Store.Db.One("SELECT k FROM sig_hits WHERE k=?", key) != null) continue; fresh++;
                Store.Db.Exec("INSERT INTO sig_hits VALUES(?,?,?,?,?,?)", key, Util.Now, "hayabusa", lvl, title, Util.Short(dt, 4000)); Interlocked.Increment(ref t.Hits);
                int w = lvl.StartsWith("crit") ? 45 : lvl == "high" ? 30 : lvl.StartsWith("med") ? 12 : 4; var img = Regex.Match(dt, @"[A-Za-z]:\\[^""\s|]+?\.exe", RegexOptions.IgnoreCase).Value; if (title.IndexOf("(Sysmon Alert)", StringComparison.OrdinalIgnoreCase) >= 0) w = Math.Min(w, 4);   // règle générique de Hayabusa : reprend seulement l'étiquette de sysmon-modular, bien trop fréquente
                if (Brain != null) Brain.Feed("sigma", "règle", 0, Path.GetFileName(img), img, "", title, "Sigma (" + lvl + ") : " + title + " · " + Util.Short(dt, 300), w, "");
                if (w >= 30 && !(WinSys.IsMatch(img.Replace(@"\\", @"\")) && w < 45)) Raise(Verdict.Suspicious, "Journaux Windows", "Règle Sigma : " + title, null, img == "" ? null : new FileReport { Path = img }, new[] { new Finding("sigma", "sigma", "Hayabusa (" + lvl + ") : " + title + " · " + Util.Short(dt, 500), w) }, "Signalé");
            }
            Store.Db.Exec("DELETE FROM sig_hits WHERE t<?", Util.Now - 90L * 86400000); XLog("hayabusa", "info", n + " détections lues, " + fresh + " nouvelles, en " + r.Ms / 1000 + " s");
        }
        static readonly string[][] OsqQueries = {
            new[] { "startup", "SELECT name,path,args,source,username FROM startup_items", "Démarrage automatique", "10", "TA0003" },
            new[] { "tasks", "SELECT name,action,path,enabled,hidden FROM scheduled_tasks WHERE enabled=1", "Tâche planifiée", "10", "TA0003" },
            new[] { "services", "SELECT name,display_name,path,module_path,start_type,user_account FROM services WHERE start_type IN ('AUTO_START','SYSTEM_START','BOOT_START')", "Service automatique", "12", "TA0003" },
            new[] { "wmi", "SELECT name,command_line_template AS cmd,executable_path AS path,'cli' AS kind FROM wmi_cli_event_consumers UNION ALL SELECT name,script_text,script_file_name,'script' FROM wmi_script_event_consumers", "Consommateur WMI permanent", "40", "TA0003" },
            new[] { "rootca", "SELECT common_name,sha1,store_location,issuer FROM certificates WHERE store='Root'", "Certificat racine de confiance", "35", "TA0005" },
            new[] { "drivers", "SELECT image,description,provider,signed,service FROM drivers WHERE image<>''", "Pilote", "8", "TA0004" },
            new[] { "shims", "SELECT executable,path,description,sdb_id FROM appcompat_shims", "Correctif de compatibilité (shim)", "30", "TA0003" },
            new[] { "listen", "SELECT DISTINCT p.path,l.port,l.protocol,l.address FROM listening_ports l JOIN processes p USING(pid) WHERE l.address NOT IN ('127.0.0.1','::1')", "Programme ouvert aux connexions entrantes", "6", "TA0011" },
            new[] { "programs", "SELECT name,version,publisher FROM programs", "Programme installé", "0", "" } };
        void OsqTick()
        {
            if (!ExtOn("osquery")) return; var t = T("osquery"); var exe = Ext.Exe("osquery", "osqueryi.exe"); int fresh = 0;
            foreach (var q in OsqQueries)
            {
                var r = Ext.Run(exe, "--json --disable_events \"" + q[1].Replace("\"", "\\\"") + "\"", 120000, null, null, true); Interlocked.Increment(ref t.Runs); var j = r.Out.IndexOf('[');
                if (j < 0) { Interlocked.Increment(ref t.Errors); XLog("osquery", "attention", q[0] + " : " + Util.Short((r.Err + r.Out).Trim(), 300)); continue; }
                var rows = Json.From<object[]>(r.Out.Substring(j)).Select(x => new Obj(x)).ToList(); bool first = Store.Db.Long("SELECT count(*) FROM osq_snap WHERE q=?", q[0]) == 0; int w = int.Parse(q[3]);
                Store.Db.Tx(() =>
                {
                    foreach (var o in rows)
                    {
                        var row = Json.To(o.Keys.ToDictionary(k => k, k => o.S(k))); var k2 = Crypto.Sha256(Encoding.UTF8.GetBytes(row)); var old = Store.Db.One("SELECT first FROM osq_snap WHERE q=? AND k=?", q[0], k2);
                        if (old != null) { Store.Db.Exec("UPDATE osq_snap SET last=? WHERE q=? AND k=?", Util.Now, q[0], k2); continue; }
                        Store.Db.Exec("INSERT INTO osq_snap VALUES(?,?,?,?,?)", q[0], k2, row, Util.Now, Util.Now); if (first) continue; fresh++;
                        var path = o.S("path") != "" ? o.S("path") : o.S("image") != "" ? o.S("image") : o.S("executable"); var name = o.S("name") != "" ? o.S("name") : o.S("common_name") != "" ? o.S("common_name") : Path.GetFileName(path);
                        int ww = q[0] == "drivers" && o.S("signed") == "0" ? 30 : w; if (Brain != null) Brain.Feed("osquery", q[2].ToLowerInvariant(), 0, Path.GetFileName(path), path, "", name, "osquery : nouveau — " + q[2] + " : " + name + (path != "" ? " (" + path + ")" : ""), ww, q[4]);
                        if (ww >= 30) Raise(Verdict.Suspicious, "Démarrage", "Nouveau : " + q[2].ToLowerInvariant() + " « " + name + " »", null, path == "" ? null : new FileReport { Path = path }, new[] { new Finding("osquery." + q[0], "osquery", "osquery a vu apparaître : " + q[2] + " « " + name + " » " + Util.Short(row, 400), ww) }, "Signalé");
                    }
                });
                Store.Db.Exec("DELETE FROM osq_snap WHERE q=? AND last<?", q[0], Util.Now - 7L * 86400000);
            }
            t.LastRun = Util.Now; if (fresh > 0) XLog("osquery", "info", fresh + " nouveautés dans l'inventaire");
        }

        // ================================================================ Velociraptor (enquête à la demande)
        public static readonly string[][] VeloArtifacts = {
            new[] { "Windows.Forensics.Prefetch", "Programmes lancés (Prefetch)" }, new[] { "Windows.System.TaskScheduler", "Tâches planifiées, avec leurs commandes" },
            new[] { "Windows.Persistence.PermanentWMIEvents", "Abonnements WMI permanents" }, new[] { "Windows.Detection.Amcache", "Programmes déjà exécutés (Amcache)" },
            new[] { "Windows.Sys.StartupItems", "Démarrages automatiques" }, new[] { "Windows.Network.NetstatEnriched", "Connexions avec leurs programmes" },
            new[] { "Windows.System.Services", "Services et leurs fichiers" }, new[] { "Windows.Forensics.Lnk", "Raccourcis récents" } };
        public object Velo(string artifact, string filter, long refId = 0)
        {
            if (!VeloArtifacts.Any(a => a[0] == artifact)) throw new Exception("Collecte inconnue"); if (!ExtOn("velociraptor")) throw new Exception("Velociraptor n'est pas installé");
            var t = T("velociraptor"); var vql = "SELECT * FROM Artifact." + artifact + "()"; var r = Ext.Run(Ext.Exe("velociraptor", "velociraptor.exe"), "query --format jsonl \"" + vql + "\"", 600000, null, null, true); Interlocked.Increment(ref t.Runs); t.LastRun = Util.Now;
            var rows = new List<Dictionary<string, object>>(); foreach (var l in r.Out.Split('\n')) { if (!l.StartsWith("{")) continue; try { var d = Json.Dict(l); if (filter == "" || l.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0) rows.Add(d); } catch { } }
            bool ok = !r.TimedOut && (rows.Count > 0 || r.Code == 0); if (!ok) { Interlocked.Increment(ref t.Errors); XLog("velociraptor", "attention", artifact + " : " + Util.Short(r.Err.Trim(), 400)); }
            var sum = rows.Count + " lignes" + (filter != "" ? " contenant « " + filter + " »" : "") + " · " + r.Ms / 1000 + " s"; var data = Json.To(rows.Take(400));
            var id = Store.Db.Insert("INSERT INTO inv(t,ref,tool,what,ms,ok,summary,data) VALUES(?,?,?,?,?,?,?,?)", Util.Now, refId, "velociraptor", artifact + (filter != "" ? " · " + filter : ""), r.Ms, ok ? 1 : 0, ok ? sum : "Échec : " + Util.Short(r.Err.Trim(), 300), data.Length > 2000000 ? Json.To(rows.Take(60)) : data);
            if (Brain != null && ok) Brain.Feed("velociraptor", "enquête", 0, "", "", "", artifact, "Velociraptor " + artifact + " : " + sum, 0, "");
            return new { id, ok, summary = sum, rows = rows.Take(400) };
        }

        // ================================================================ Volatility : toute la mémoire, seulement sur demande
        public class MemJob { public volatile bool Running; public string State = "", Image = ""; public long Started, Ended, Id; public List<string> Steps = new List<string>(); }
        MemJob memJob;
        public object MemFull(bool keep)
        {
            if (!ExtOn("volatility")) throw new Exception("Volatility n'est pas installé"); if (memJob != null && memJob.Running) throw new Exception("Une analyse est déjà en cours");
            var dir = Path.Combine(Path.GetDirectoryName(Ext.Root.TrimEnd('\\')), "Memory"); Directory.CreateDirectory(dir); long ram, rfree; Ram(out ram, out rfree);
            var free = new DriveInfo(Path.GetPathRoot(dir)).AvailableFreeSpace; if (free < (long)ram + (8L << 30)) throw new Exception("Pas assez de place sur " + Path.GetPathRoot(dir) + " : il faut " + Kit2.Size((long)ram + (8L << 30)) + ", libre " + Kit2.Size(free));
            var j = memJob = new MemJob { Running = true, Started = Util.Now, State = "Copie de la mémoire vive…", Image = Path.Combine(dir, "memoire-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".raw") }; Log.Write("Enquête", "info", "Analyse complète de la mémoire lancée");
            new Thread(() =>
            {
                try
                {
                    var pm = Ext.Run(Ext.Exe("volatility", "winpmem.exe"), "acquire \"" + j.Image + "\"", 3600000, dir); j.Steps.Add("WinPmem : " + (pm.Code == 0 ? "mémoire copiée (" + Kit2.Size(File.Exists(j.Image) ? new FileInfo(j.Image).Length : 0) + ", " + pm.Ms / 1000 + " s)" : "échec " + Util.Short((pm.Err + pm.Out).Trim(), 300)));
                    if (!File.Exists(j.Image) || new FileInfo(j.Image).Length < 1 << 30) throw new Exception("Copie de la mémoire ratée");
                    var res = new Dictionary<string, object>(); var cache = Path.Combine(Ext.Dir("volatility"), "cache"); Directory.CreateDirectory(cache);
                    foreach (var plug in new[] { "windows.pslist", "windows.malfind", "windows.netscan", "windows.cmdline", "windows.psxview" })
                    {
                        j.State = "Volatility : " + plug + "…"; var r = Ext.Run(Ext.Exe("volatility", "vol.exe"), "-q -r json --cache-path \"" + cache + "\" -f \"" + j.Image + "\" " + plug, 2400000, Ext.Dir("volatility"), null, true);
                        object rows = null; var k = r.Out.IndexOf('['); if (k >= 0) try { rows = Json.From<object[]>(r.Out.Substring(k)); } catch { }
                        var n = rows is object[] ? ((object[])rows).Length : 0; j.Steps.Add(plug + " : " + (rows != null ? n + " lignes" : "échec " + Util.Short(r.Err.Trim(), 300)) + " (" + r.Ms / 1000 + " s)"); res[plug] = rows;
                        if (plug == "windows.malfind" && n > 0 && Brain != null) Brain.Feed("volatility", "mémoire", 0, "", "", "", "malfind", "Volatility : " + n + " zones de mémoire exécutables suspectes (malfind)", 20, "TA0005");
                    }
                    j.Id = Store.Db.Insert("INSERT INTO inv(t,ref,tool,what,ms,ok,summary,data) VALUES(?,?,?,?,?,?,?,?)", Util.Now, 0, "volatility", "Mémoire complète", Util.Now - j.Started, 1, string.Join(" · ", j.Steps), Util.Short(Json.To(res), 8000000)); j.State = "Terminé";
                }
                catch (Exception e) { j.State = "Échec : " + e.Message; XLog("volatility", "attention", e.Message); }
                finally { if (!keep) try { if (File.Exists(j.Image)) File.Delete(j.Image); j.Steps.Add("Copie de la mémoire effacée"); } catch { } j.Ended = Util.Now; j.Running = false; }
            }) { IsBackground = true, Name = "Volatility", Priority = ThreadPriority.BelowNormal }.Start();
            return MemStatus();
        }
        public object MemStatus() { var j = memJob; return j == null ? (object)new { running = false, state = "" } : new { running = j.Running, state = j.State, steps = j.Steps.ToArray(), started = j.Started, ended = j.Ended, id = j.Id }; }

        // ================================================================ mises à jour
        long updAt;
        void UpdateTick()
        {
            if (Util.Now - updAt < 6 * 3600000L || Gaming) return; updAt = Util.Now;
            if (ExtOn("prxsd")) { var r = Ext.Run(Ext.Exe("prxsd", "sd.exe"), "--data-dir \"" + Path.Combine(Ext.Dir("prxsd"), "data") + "\" update", 600000); XLog("prxsd", r.Code == 0 ? "info" : "attention", "Mise à jour des signatures : " + (r.Code == 0 ? "faite" : "ratée " + Util.Short((r.Err + r.Out).Trim(), 300))); }
            if (ExtOn("hayabusa") && Util.Now - Store.GetL("haya.upd") > 7 * 86400000L) { var d = Ext.Dir("hayabusa"); var r = Ext.Run(Ext.Exe("hayabusa", "hayabusa.exe"), "update-rules -q -r \"" + Path.Combine(d, "rules") + "\"", 600000, d); XLog("hayabusa", r.Code == 0 ? "info" : "attention", "Mise à jour des règles Sigma : " + (r.Code == 0 ? "faite" : "ratée " + Util.Short((r.Err + r.Out).Trim(), 300))); if (r.Code == 0) Store.Set("haya.upd", Util.Now); }
            if (Util.Now - Store.GetL("ext.rel") > 7 * 86400000L) { Diag.Try("Versions des moteurs", CheckReleases); Store.Set("ext.rel", Util.Now); }
            if (ExtOn("clamav") && Ext.Service("FreshClam") == null) { var d = Ext.Dir("clamav"); var r = Ext.Run(Ext.Exe("clamav", "freshclam.exe"), "--config-file=\"" + Path.Combine(d, "freshclam.conf") + "\"", 900000, d); XLog("clamav", r.Code <= 1 ? "info" : "attention", "freshclam : code " + r.Code); }
        }
        static readonly Dictionary<string, string> Repos = new Dictionary<string, string> { { "clamav", "Cisco-Talos/clamav" }, { "yara", "VirusTotal/yara" }, { "prxsd", "openprx/prx-sd" }, { "fibratus", "rabbitstack/fibratus" }, { "osquery", "osquery/osquery" }, { "velociraptor", "Velocidex/velociraptor" }, { "capa", "mandiant/capa" }, { "volatility", "volatilityfoundation/volatility3" }, { "hayabusa", "Yamato-Security/hayabusa" }, { "ollama", "ollama/ollama" } };
        /// <summary>Compare la version installée à la dernière publiée sur GitHub. Le remplacement des programmes passe par l'installateur, qui vérifie les empreintes.</summary>
        void CheckReleases()
        {
            foreach (var kv in Repos)
            {
                if (!ExtHas(kv.Key)) continue; try
                {
                    var q = (HttpWebRequest)WebRequest.Create("https://api.github.com/repos/" + kv.Value + "/releases/latest"); q.UserAgent = "VadMull"; q.Accept = "application/vnd.github+json"; q.Timeout = 20000;
                    string body; using (var s = q.GetResponse()) using (var rd = new StreamReader(s.GetResponseStream())) body = rd.ReadToEnd(); var tag = new Obj(Json.Dict(body)).S("tag_name"); var t = T(kv.Key);
                    var mine = t.Version.Trim().TrimStart('v'); var theirs = Regex.Replace(tag, @"^[^\d]*", ""); t.Update = theirs != "" && mine != "" && theirs != mine ? "Version " + theirs + " publiée (installée : " + mine + ")" : ""; if (t.Update != "") XLog(kv.Key, "info", t.Update);
                }
                catch (Exception e) { Diag.Error("Version " + kv.Key, e); }
            }
        }
        static readonly Dictionary<string, string> RepairStep = new Dictionary<string, string> { { "clamav", "ClamAV" }, { "yara", "YARA" }, { "prxsd", "PRX-SD" }, { "fibratus", "Fibratus" }, { "osquery", "osquery" }, { "velociraptor", "Velociraptor" }, { "capa", "capa" }, { "volatility", "Volatility" }, { "hayabusa", "Hayabusa" }, { "ollama", "Ollama" }, { "sysmon", "Sysmon" } };
        int repairing;
        /// <summary>Réinstalle un moteur depuis les fichiers vérifiés (dossier Staging à côté des moteurs), avec l'installateur livré et signé avec VadMull. Le service le lance : l'interface reste sans droits administrateur.</summary>
        public string EngineRepair(string id)
        {
            string step; if (!RepairStep.TryGetValue(id ?? "", out step)) throw new Exception("Moteur inconnu"); var dir = AppDomain.CurrentDomain.BaseDirectory; var ps1 = Path.Combine(dir, "Install-Engines.ps1"); if (!File.Exists(ps1)) throw new Exception("Installateur des moteurs absent : répare VadMull");
            var bad = Signing.CheckInstall(dir); if (bad.Count > 0) throw new Exception("Intégrité de VadMull : " + string.Join(", ", bad)); var root = Ext.Root ?? @"D:\VadMull\Engines"; var top = Path.GetDirectoryName(root.TrimEnd('\\')); var stg = Path.Combine(top, "Staging"); if (!Directory.Exists(stg)) throw new Exception("Fichiers vérifiés introuvables (" + stg + ")");
            if (Interlocked.CompareExchange(ref repairing, 1, 0) != 0) throw new Exception("Une réparation est déjà en cours");
            var args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + ps1 + "\" -Seulement \"" + step + "\" -Root \"" + root + "\" -Staging \"" + stg + "\" -Models \"" + Path.Combine(top, "Models") + "\"" + (id == "sysmon" ? " -AccepteSysmonEula" : "");
            XLog(id, "attention", "Réparation lancée depuis l'interface"); new Thread(() => { try { var r = Ext.Run(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), args, 1800000, dir); var lines = (r.Out + "\n" + r.Err).Split('\n').Select(x => x.Trim()).Where(x => x != "").ToList(); bool ok = r.Code == 0 && !lines.Any(x => x.Contains("ÉCHEC")); XLog(id, ok ? "info" : "alerte", (ok ? "Réparation réussie" : "Réparation ratée (code " + r.Code + ")") + " : " + Util.Short(string.Join(" | ", lines.Skip(Math.Max(0, lines.Count - 6))), 900)); Diag.Try("Moteurs", ToolsTick); } catch (Exception x) { XLog(id, "alerte", "Réparation ratée : " + x.Message); } finally { repairing = 0; } }) { IsBackground = true, Name = "Réparation " + id }.Start();
            return "Réparation de " + step + " lancée. Suis-la dans le journal du moteur.";
        }
        public string EngineUpdate(string id)
        {
            switch (id)
            {
                case "clamav": { var d = Ext.Dir("clamav"); var r = Ext.Run(Ext.Exe("clamav", "freshclam.exe"), "--config-file=\"" + Path.Combine(d, "freshclam.conf") + "\" --stdout", 900000, d); var m = r.Code <= 1 ? "Signatures à jour" : "freshclam : " + Util.Short(r.Out.Trim().Split('\n').LastOrDefault() ?? "", 200); XLog("clamav", "info", m); return m; }
                case "yara": return YaraUpdate();
                case "hayabusa": { updAt = 0; Store.Set("haya.upd", 0); UpdateTick(); return "Règles Sigma : voir le journal du moteur"; }
                case "prxsd": { updAt = 0; UpdateTick(); return "Signatures PRX-SD : voir le journal du moteur"; }
                default: CheckReleases(); var t = T(id); return t.Update != "" ? t.Update : "Déjà la dernière version publiée";
            }
        }

        // ================================================================ règles YARA : mise à jour contrôlée
        static readonly string[][] YaraSources = { new[] { "Yara-Rules/rules", "" }, new[] { "Neo23x0/signature-base", "yara/" } };
        const string YaraSkip = @"inverse|anomal|cloaking|thor_|generic_|_index\.yar$|/index\.yar|deprecated|mobile|/utils/|packers|antidebug|capabilit|crypto|yara_mixed|expl_|vuln_drivers|gen_susp|configured_|keyword";
        static string Head(string repo)
        {
            var q = (HttpWebRequest)WebRequest.Create("https://github.com/" + repo + ".git/info/refs?service=git-upload-pack"); q.UserAgent = "git/2.45"; q.Timeout = 20000; string t; using (var s = q.GetResponse()) using (var r = new StreamReader(s.GetResponseStream(), Encoding.ASCII)) t = r.ReadToEnd();
            var m = Regex.Match(t, "([0-9a-f]{40}) HEAD"); if (!m.Success) m = Regex.Match(t, "([0-9a-f]{40}) refs/heads/(master|main)"); if (!m.Success) throw new Exception("Version introuvable : " + repo); return m.Groups[1].Value;
        }
        /// <summary>Télécharge les règles officielles (archive tenue en mémoire, seuls les .yar sont écrits), compile, retire les règles qui touchent des fichiers Windows sains, puis remplace d'un coup. L'ancienne version est gardée.</summary>
        public string YaraUpdate()
        {
            if (!ExtOn("yara")) throw new Exception("YARA n'est pas installé"); var dir = Ext.Dir("yara"); var heads = YaraSources.Select(s => Head(s[0])).ToArray(); var ver = string.Join("+", heads.Select(h => h.Substring(0, 10)));
            if (ver == YaraVer) return "Règles déjà à jour (" + ver + ")"; var work = Path.Combine(dir, "next"); if (Directory.Exists(work)) Directory.Delete(work, true); Directory.CreateDirectory(work); int n = 0; var orig = new Dictionary<string, string>();
            for (int i = 0; i < YaraSources.Length; i++)
            {
                var q = (HttpWebRequest)WebRequest.Create("https://codeload.github.com/" + YaraSources[i][0] + "/zip/" + heads[i]); q.UserAgent = "VadMull"; q.Timeout = 120000; var ms = new MemoryStream(); using (var s = q.GetResponse()) s.GetResponseStream().CopyTo(ms);
                using (var z = new System.IO.Compression.ZipArchive(ms)) foreach (var e in z.Entries)
                {
                    var rel = e.FullName.Substring(e.FullName.IndexOf('/') + 1); if (!rel.StartsWith(YaraSources[i][1]) || !(rel.EndsWith(".yar") || rel.EndsWith(".yara")) || Regex.IsMatch("/" + rel, YaraSkip, RegexOptions.IgnoreCase)) continue;
                    n++; using (var src = e.Open()) using (var dst = File.Create(Path.Combine(work, n + ".yar"))) src.CopyTo(dst); orig["" + n] = YaraSources[i][0] + "/" + rel;
                }
            }
            var keep = Enumerable.Range(1, n).Select(x => "" + x).ToList(); var outp = Path.Combine(work, "rules.yarc"); var yc = Ext.Exe("yara", "yarac64.exe"); Ext.Res r = null;
            for (int round = 0; round < 60; round++)
            {
                r = Ext.Run(yc, "-d filename= -d filepath= -d extension= -d filetype= -d owner= -w " + string.Join(" ", keep.Select(k => "n" + k + ":" + k + ".yar")) + " rules.yarc", 600000, work); if (r.Code == 0) break;
                var bad = Regex.Matches(r.Err + r.Out, @"(?:^|in |\s)(\d+)\.yar\(\d+\)").Cast<Match>().Select(m => m.Groups[1].Value).Distinct().ToList(); if (bad.Count == 0) throw new Exception("Compilation impossible : " + Util.Short(r.Err, 300)); keep.RemoveAll(bad.Contains);
            }
            if (r == null || r.Code != 0 || !File.Exists(outp)) throw new Exception("Compilation impossible");
            // Essai sur des fichiers Windows sains : toute règle qui les touche est écartée.
            var sample = Directory.GetFiles(Path.Combine(Paths.Windows, "System32"), "*.dll").Concat(Directory.GetFiles(Path.Combine(Paths.Windows, "System32"), "*.exe")).Where((x, i) => i % 3 == 0).Take(1500).ToList(); var list = Path.Combine(work, "sain.txt"); File.WriteAllText(list, string.Join("\n", sample) + "\n", new UnicodeEncoding(false, false));
            var fp = Ext.Run(Ext.Exe("yara", "yara64.exe"), "-C rules.yarc -w -e -p 4 -a 20 --scan-list sain.txt", 900000, work); var nz = new HashSet<string>(noisy(), StringComparer.OrdinalIgnoreCase); foreach (var l in fp.Out.Split('\n')) { var mm = Regex.Match(l.Trim(), @"^[^:\s]+:(\S+) "); if (mm.Success) nz.Add(mm.Groups[1].Value); }
            File.Copy(Path.Combine(dir, "rules.yarc"), Path.Combine(dir, "rules.prev.yarc"), true); File.Copy(outp, Path.Combine(dir, "rules.yarc"), true); File.WriteAllLines(Path.Combine(dir, "noisy.txt"), nz.OrderBy(x => x));
            File.WriteAllText(Path.Combine(dir, "rules.json"), Json.To(new { version = ver, t = Util.Now, files = keep.Count, sources = YaraSources.Select((s, i) => s[0] + "@" + heads[i]).ToArray() })); noisyCache = null; Directory.Delete(work, true);
            var m2 = "Règles YARA mises à jour : " + keep.Count + " fichiers, " + nz.Count + " règles écartées"; XLog("yara", "info", m2); Log.Write("Moteurs", "info", m2);
            // Les nouvelles règles repassent sur les programmes vus ces 7 derniers jours.
            foreach (var o in Store.Db.Query("SELECT sha,path FROM ext_scan WHERE tool='yara' AND t>?", Util.Now - 7L * 86400000).Select(x => new Obj(x))) if (File.Exists(o.S("path"))) ExtEnqueue(o.S("path"), o.S("sha"), "", true);
            if (Brain != null) Brain.Feed("yara", "mise à jour", 0, "", "", "", ver, m2, 0, ""); return m2;
        }

        // ================================================================ analyse d'un fichier par tous les moteurs, essais
        public object ScanAll(string path)
        {
            if (!File.Exists(path)) throw new Exception("Fichier introuvable"); var r = Scanner.Scan(path, false); var res = new Dictionary<string, object> { { "vadmull", new { verdict = Util.LevelName(r.Verdict), score = r.Score, findings = r.Findings.Select(f => f.Source + " : " + f.Text).ToArray() } } };
            if (toolsAt == 0) ToolsTick();
            if (!ExtOn("clamav")) res["clamav"] = "non disponible"; else { var fi = new FileInfo(path); if (fi.Length > 100 << 20) res["clamav"] = "trop gros (plus de 100 Mo)"; else try { var b = File.ReadAllBytes(path); var n = Clam.Scan(b, b.Length, 60000); res["clamav"] = n == null ? "rien trouvé" : n; Interlocked.Increment(ref T("clamav").Runs); } catch (Exception x) { res["clamav"] = "erreur : " + x.Message; } }
            if (ExtOn("yara")) { var h = YaraBatch(new Dictionary<string, string[]> { { path, new[] { r.Sha256 ?? "", r.Signature ?? "", "1" } } }); res["yara"] = h.Count == 0 ? "aucune règle" : string.Join(", ", (string[])h[0]["rules"]); }
            if (ExtOn("prxsd")) res["prxsd"] = (object)PrxOne(path, r.Sha256) ?? "pas de résultat"; if (ExtOn("capa") && r.Kind == "pe") { var cp = Capa(path, r.Sha256); res["capa"] = (object)cp ?? "pas de résultat"; if (cp != null && r.Verdict < Verdict.Probable) { var f = ArrivalCheck(path, r.Sha256, r.Signature, cp); int sum = f.Sum(x => x.Score); if (sum >= 45) res["bilan"] = new { verdict = "Suspect", score = Math.Max(r.Score, Math.Min(79, sum)), findings = f.Select(x => x.Text).ToArray() }; } }
            if (!res.ContainsKey("bilan")) res["bilan"] = new { verdict = Util.LevelName(r.Verdict), score = r.Score, findings = new string[0] };
            return res;
        }
        public List<object> EngineTests()
        {
            var l = new List<object>(); Action<string, Func<string>> t = (n, f) => { var sw = Stopwatch.StartNew(); try { var d = f(); l.Add(new { group = "Moteurs", name = n, ok = true, detail = d, ms = sw.ElapsedMilliseconds }); } catch (Exception e) { l.Add(new { group = "Moteurs", name = n, ok = false, detail = e.Message, ms = sw.ElapsedMilliseconds }); } };
            var eicar = Convert.FromBase64String(new string("=oCSrgEJhUETJZULUNVRU1yUVJVSWlEVOFULEJVQE5UQUNVLSF0QJVEJ9dTKDN0Np4FUoQTNYpFUcRzWQFEQlAVIPVDW".Reverse().ToArray()));
            if (ExtHas("clamav")) t("ClamAV reconnaît le fichier d'essai EICAR (en mémoire)", () => { var n = Clam.Scan(eicar, eicar.Length); if (n == null) throw new Exception("EICAR non reconnu"); return n; });
            if (ExtHas("yara")) t("YARA compile et applique une règle d'essai", () => { var w = Path.Combine(Ext.Work, "essai-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(w); try { File.WriteAllText(Path.Combine(w, "t.yar"), "rule vadmull_essai { strings: $a = \"VADMULL-ESSAI-YARA-7d1f\" condition: $a }"); File.WriteAllText(Path.Combine(w, "f.txt"), "x VADMULL-ESSAI-YARA-7d1f x"); var r = Ext.Run(Ext.Exe("yara", "yara64.exe"), "t.yar f.txt", 30000, w); if (!r.Out.Contains("vadmull_essai")) throw new Exception("Règle non appliquée : " + r.Err); var c = Ext.Run(Ext.Exe("yara", "yara64.exe"), "-C \"" + Path.Combine(Ext.Dir("yara"), "rules.yarc") + "\" -w f.txt", 60000, w); if (c.Code != 0) throw new Exception("Règles compilées illisibles : " + c.Err); return "Règle d'essai trouvée, règles compilées lisibles"; } finally { try { Directory.Delete(w, true); } catch { } } });
            if (ExtHas("osquery")) t("osquery répond", () => { var r = Ext.Run(Ext.Exe("osquery", "osqueryi.exe"), "--json \"SELECT version FROM osquery_info\"", 60000); if (!r.Out.Contains("version")) throw new Exception(r.Err); return Util.Short(r.Out.Trim(), 80); });
            if (ExtHas("sysmon")) t("Sysmon tourne et écrit son journal", () => { var sn = Ext.Of("sysmon").S("service"); if (Ext.Service(sn != "" ? sn : "Sysmon64") != "Running") throw new Exception("Service arrêté"); return Kit2.Num(T("sysmon").Events) + " événements lus depuis le démarrage"; });
            if (ExtHas("fibratus")) t("Fibratus tourne", () => { if (Ext.Service("Fibratus") != "Running") throw new Exception("Service arrêté"); return "Service en marche"; });
            if (ExtHas("hayabusa")) t("Hayabusa se lance", () => { var r = Ext.Run(Ext.Exe("hayabusa", "hayabusa.exe"), "help", 60000, Ext.Dir("hayabusa")); if (!r.Out.Contains("Hayabusa")) throw new Exception(r.Err); return r.Out.Split('\n')[0].Trim(); });
            if (ExtHas("capa")) t("capa se lance", () => { var r = Ext.Run(Ext.Exe("capa", "capa.exe"), "--version", 120000); if (r.Code != 0) throw new Exception(r.Err); return (r.Out + r.Err).Trim(); });
            if (ExtHas("velociraptor")) t("Velociraptor exécute une requête", () => { var r = Ext.Run(Ext.Exe("velociraptor", "velociraptor.exe"), "query --format jsonl \"SELECT OS FROM info()\"", 120000); if (!r.Out.Contains("windows")) throw new Exception(Util.Short(r.Err, 200)); return Util.Short(r.Out.Trim(), 80); });
            if (ExtHas("volatility")) t("Volatility se lance", () => { var r = Ext.Run(Ext.Exe("volatility", "vol.exe"), "-h", 120000, Ext.Dir("volatility")); if (!(r.Out + r.Err).Contains("Volatility")) throw new Exception(Util.Short(r.Err, 200)); return "Prêt"; });
            if (ExtHas("ollama") && Brain != null) t("L'IA locale répond (modèle vérifié)", () => Brain.SelfTest());
            return l;
        }
        public object EnginesInfo()
        {
            return Catalog.Select(c => { var t = T(c[0]); return new { id = t.Id, name = t.Name, role = t.Role, license = t.License, source = t.Source, version = t.Version, state = t.State, ok = t.Ok, demand = t.OnDemand, detail = t.Detail, update = t.Update, installed = t.Installed, last = t.LastRun, hits = t.Hits, runs = t.Runs, errors = t.Errors, events = t.Events }; }).ToList();
        }
    }

    /// <summary>Petits formats partagés par le moteur (l'interface a les siens).</summary>
    public static class Kit2
    {
        public static string Size(long b) { string[] u = { "o", "Ko", "Mo", "Go", "To" }; double d = b; int i = 0; while (d >= 1024 && i < 4) { d /= 1024; i++; } return (i == 0 ? d.ToString("0") : d.ToString("0.0")) + " " + u[i]; }
        public static string Num(long n) { return n.ToString("#,0", new System.Globalization.CultureInfo("fr-FR")); }
        public static string Date(long ms) { return ms <= 0 ? "date inconnue" : Util.FromMs(ms).ToString("dd/MM/yyyy HH:mm"); }
        public static string When(long ms) { if (ms <= 0) return "jamais"; var s = DateTime.Now - Util.FromMs(ms); return s.TotalMinutes < 1 ? "à l'instant" : s.TotalHours < 1 ? "il y a " + (int)s.TotalMinutes + " min" : s.TotalDays < 1 ? "il y a " + (int)s.TotalHours + " h" : Date(ms); }
    }
}
