using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace VadMull.Core
{
    /// <summary>Canal local entre le moteur et l'interface. Seul le programme d'interface installé peut parler au moteur.</summary>
    public sealed class IpcServer : IDisposable
    {
        readonly Engine e; readonly string pipe; volatile bool stop; public bool CheckClient = true; readonly int max = 8;
        public IpcServer(Engine engine, string name = null) { e = engine; pipe = name ?? App.Pipe; }
        public void Start() { for (int i = 0; i < max; i++) new Thread(Loop) { IsBackground = true, Name = "IPC" }.Start(); }
        NamedPipeServerStream Create()
        {
            var s = new PipeSecurity(); Action<WellKnownSidType, PipeAccessRights, AccessControlType> r = (w, a, t) => s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(w, null), a, t)); r(WellKnownSidType.NetworkSid, PipeAccessRights.FullControl, AccessControlType.Deny); r(WellKnownSidType.LocalSystemSid, PipeAccessRights.FullControl, AccessControlType.Allow); r(WellKnownSidType.BuiltinAdministratorsSid, PipeAccessRights.ReadWrite, AccessControlType.Allow); r(WellKnownSidType.InteractiveSid, PipeAccessRights.ReadWrite, AccessControlType.Allow); s.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
            return new NamedPipeServerStream(pipe, PipeDirection.InOut, max, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 65536, 65536, s);
        }
        void Loop()
        {
            while (!stop) try { using (var p = Create()) { p.WaitForConnection(); Serve(p); } } catch (IOException) { Thread.Sleep(20); } catch (Exception x) { if (!stop) { Diag.Error("IPC", x); Thread.Sleep(500); } }
        }
        void Serve(NamedPipeServerStream p)
        {
            uint pid; if (!Native.GetNamedPipeClientProcessId(p.SafePipeHandle.DangerousGetHandle(), out pid)) return; if (CheckClient) { var path = Native.ImagePath((int)pid); if (path == null || !path.Equals(Path.Combine(Paths.Install, "VadMull.exe"), StringComparison.OrdinalIgnoreCase)) { Diag.Write("Client refusé : " + path); return; } }
            bool admin = false, known = false; while (p.IsConnected && !stop)
            {
                var q = Wire.Read(p, 48 << 20); if (q == null) return; if (!known) { known = true; try { p.RunAsClient(() => { using (var id = WindowsIdentity.GetCurrent(true) ?? WindowsIdentity.GetCurrent()) admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator) || id.IsSystem; }); } catch { } } object res; try { var o = new Obj(Json.Dict(q)); res = new Dictionary<string, object> { { "ok", true }, { "r", Call(o.S("cmd"), o.O("a"), o.S("token"), (int)pid, admin) } }; } catch (Exception x) { res = new Dictionary<string, object> { { "ok", false }, { "error", x.Message } }; }
                Wire.Write(p, Json.To(res));
            }
        }
        void Need(string token, int pid) { if (!e.Auth.Enrolled) throw new Exception("Configure d'abord la double authentification (page Sécurité)"); if (!e.Auth.Valid(token, pid)) throw new Exception("AUTH"); }
        public object Call(string cmd, Obj a, string token, int pid, bool admin)
        {
            var db = e.Store.Db; switch (cmd)
            {
                // --- lecture
                case "status": return e.Status();
                // --- moteurs externes et IA centrale
                case "engines": return e.EnginesInfo();
                case "engine.log": return db.Query("SELECT id,t,level,text FROM ext_log WHERE tool=? ORDER BY id DESC LIMIT 300", a.S("id"));
                case "engine.update": return e.EngineUpdate(a.S("id"));
                    case "engine.repair": Need(token, pid); return e.EngineRepair(a.S("id"));
                case "engine.tests": return e.EngineTests();
                case "engine.scan": return e.ScanAll(a.S("path"));
                case "sighits": return db.Query("SELECT * FROM sig_hits ORDER BY t DESC LIMIT 500");
                case "velo.list": return Engine.VeloArtifacts.Select(x => new { id = x[0], name = x[1] }).ToList();
                case "velo": return e.Velo(a.S("artifact"), a.S("filter"));
                case "mem.full": Need(token, pid); return e.MemFull(a.B("keep"));
                case "mem.status": return e.MemStatus();
                case "inv.list": return db.Query("SELECT id,t,ref,tool,what,ms,ok,summary FROM inv ORDER BY id DESC LIMIT 300");
                case "inv": return db.Query("SELECT * FROM inv WHERE id=?", a.L("id")).FirstOrDefault();
                case "brain": return e.Brain.Info();
                case "ai.cases": return e.Brain.Cases(a.I("level"));
                case "ai.case": return e.Brain.Case(a.L("id"));
                case "ai.analyze": db.Exec("UPDATE ai_case SET llm_t=0,changed=?,state='ouvert' WHERE id=?", Util.Now, a.L("id")); return "Analyse demandée : elle commence dans moins d'une minute.";
                case "ai.runs": return e.Brain.Runs();
                case "ai.learning": return e.Brain.Learning();
                case "ai.feedback": return e.Brain.Feedback(a.L("id"), a.S("label"), a.S("note"));
                case "ai.learn": Need(token, pid); e.Brain.Learn(a.L("id"), a.B("on")); return true;
                case "ai.investigate": { var c = db.One("SELECT path,sha FROM ai_case WHERE id=?", a.L("id")); if (c == null) throw new Exception("Introuvable"); e.Brain.Investigate(c.S("path"), c.S("sha"), "demandée", a.L("id")); return "Enquête lancée (YARA, ClamAV, capa, Velociraptor) : résultats dans le dossier."; }
                case "processes": return e.Processes();
                case "connections": return e.Connections();
                case "alerts": return db.Query("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", Math.Min(500, a.I("n", 200)));
                case "alert": return db.Query("SELECT * FROM alerts WHERE id=?", a.L("id")).FirstOrDefault();
                case "alerts.since": return db.Query("SELECT id,t,level,title,category,action,path,score,reasons,state FROM alerts WHERE id>? ORDER BY id LIMIT 20", a.L("id"));
                case "quarantine": return e.Quarantine.List();
                case "log": return a.S("cat") == "" ? db.Query("SELECT id,t,category,level,text,data FROM log ORDER BY id DESC LIMIT 400") : db.Query("SELECT id,t,category,level,text,data FROM log WHERE category=? ORDER BY id DESC LIMIT 400", a.S("cat"));
                case "log.verify": { string pb; bool ok = e.Log.Verify(out pb); return new { ok, problem = pb, n = db.Long("SELECT count(*) FROM log") }; }
                case "settings": return e.Settings.All;
                case "devices": return new { live = Devices.Read().Take(80).ToArray(), log = db.Query("SELECT * FROM devices WHERE kind LIKE 'Fichier%' ORDER BY id DESC LIMIT 100") };
                case "nethist": return db.Query("SELECT proc, sum(tx) AS tx, sum(rx) AS rx, sum(ptx) AS ptx, sum(prx) AS prx FROM nethist WHERE t>? GROUP BY proc ORDER BY sum(tx)+sum(rx) DESC LIMIT 60", Util.Now - a.L("hours", 24) * 3600000);
                case "nettime": return db.Query("SELECT t, sum(tx) AS tx, sum(rx) AS rx FROM nethist WHERE t>? GROUP BY t ORDER BY t", Util.Now - a.L("hours", 24) * 3600000);
                case "autoruns": return db.Query("SELECT * FROM persistence ORDER BY t DESC, k LIMIT 800");
                case "scans": return db.Query("SELECT * FROM scans ORDER BY id DESC LIMIT 60");
                case "exclusions": return db.Query("SELECT * FROM exclusions ORDER BY path");
                case "netblock": return db.Query("SELECT * FROM netblock ORDER BY path");
                case "ai": return new { models = db.Query("SELECT id,t,name,info,active FROM models ORDER BY id DESC LIMIT 20"), proposals = db.Query("SELECT id,t,text,state FROM proposals ORDER BY id DESC LIMIT 60"), rulesets = db.Query("SELECT id,t,version,origin,state FROM rulesets ORDER BY id DESC LIMIT 20"), decisions = db.Long("SELECT count(*) FROM decisions"), lineage = db.Long("SELECT count(*) FROM lineage"), good = db.Query("SELECT sha,name,t FROM hashes WHERE kind='good' ORDER BY t DESC LIMIT 100"), rules = e.Scanner.Rules.Rules.Select(r => new { r.Id, r.Name, r.Category, r.Score }).ToArray() };
                case "wsc": return Wsc.Products();
                // --- actions qui renforcent la protection
                case "scan": e.StartScan(a.S("kind"), a.S("path")); return true;
                case "scan.stop": e.Job.Cancel = true; return true;
                case "scan.file": return e.Scanner.Scan(a.S("path"), false);
                case "decide": { var w = a.S("what"); if (w == "autoriser" || w == "faux") Need(token, pid); e.Decide(a.L("id"), w); return true; }
                case "isolate": if (!a.B("block")) Need(token, pid); e.Isolate(a.S("path"), a.B("block")); return true;
                case "explain": { var x = db.One("SELECT title,path,reasons,action FROM alerts WHERE id=?", a.L("id")); if (x == null) throw new Exception("Introuvable"); return Explain.Llm(e.Settings, x.S("title") + "\n" + x.S("path") + "\n" + x.S("reasons") + "\n" + x.S("action")); }
                case "set": { var k = a.S("k"); var v = a.Raw("v"); if (!Settings.Free.Contains(k) && Settings.NeedsAuth(k, v)) Need(token, pid); e.Settings.Set(k, v); e.SettingChanged(); e.Log.Write("Réglage", "info", k + " = " + v); return true; }
                // --- authentification
                case "auth.begin": if (!admin) throw new Exception("Droits administrateur nécessaires"); if (e.Auth.Enrolled) Need(token, pid); return e.Auth.Begin();
                case "auth.confirm": if (!admin) throw new Exception("Droits administrateur nécessaires"); if (e.Auth.Enrolled) Need(token, pid); e.Auth.Confirm(a.S("password"), a.S("code"), a.S("recovery")); e.Log.Write("Accès", "info", "Double authentification configurée"); return true;
                case "auth.login": try { var t = e.Auth.Login(a.S("password"), a.S("code"), pid); e.Log.Write("Accès", "info", "Accès administrateur ouvert"); return t; } catch { e.Log.Write("Accès", "attention", "Échec d'authentification"); throw; }
                case "auth.challenge": return e.Auth.Challenge();
                case "auth.recover": try { var t = e.Auth.Recover(a.S("sig"), pid); e.Log.Write("Accès", "attention", "Accès ouvert avec la clé de récupération"); return t; } catch { e.Log.Write("Accès", "attention", "Échec de récupération"); throw; }
                case "auth.logout": e.Auth.Logout(token); return true;
                // --- actions sensibles : double authentification obligatoire
                case "quarantine.restore": { Need(token, pid); var q = db.One("SELECT sha,path FROM quarantine WHERE id=?", a.S("id")); if (q == null) throw new Exception("Introuvable"); db.Exec("INSERT OR REPLACE INTO hashes VALUES(?,?,?,?,?)", q.S("sha"), "good", Path.GetFileName(q.S("path")), "restauration", Util.Now); string r; try { r = e.Quarantine.Restore(a.S("id")); } catch { db.Exec("DELETE FROM hashes WHERE sha=? AND name=? AND source='restauration'", q.S("sha"), Path.GetFileName(q.S("path"))); throw; } e.Log.Write("Quarantaine", "attention", "Restauré : " + r); return r; }
                case "quarantine.delete": Need(token, pid); e.Quarantine.Delete(a.S("id")); e.Log.Write("Quarantaine", "info", "Supprimé définitivement"); return true;
                case "maintenance": { Need(token, pid); int m = Math.Max(0, Math.Min(240, a.I("minutes"))); e.MaintenanceUntil = m == 0 ? 0 : Util.Now + m * 60000L; e.Log.Write("Protection", "attention", m == 0 ? "Mode maintenance arrêté" : "Mode maintenance pour " + m + " min"); return true; }
                case "exclusion.add": { Need(token, pid); var p = a.S("path").TrimEnd('\\'); if (!Path.IsPathRooted(p) || p.Length < 4) throw new Exception("Chemin trop large ou invalide"); if (Util.In(Paths.Windows, p) || p.Equals(Paths.Windows, StringComparison.OrdinalIgnoreCase)) throw new Exception("Windows ne peut pas être exclu"); db.Exec("INSERT OR REPLACE INTO exclusions VALUES(?,?)", p, Util.Now); e.ClearExclusions(); e.Log.Write("Réglage", "attention", "Exclusion ajoutée : " + p); return true; }
                case "exclusion.remove": db.Exec("DELETE FROM exclusions WHERE path=?", a.S("path")); e.ClearExclusions(); e.Log.Write("Réglage", "info", "Exclusion retirée : " + a.S("path")); return true;
                case "untrust": db.Exec("DELETE FROM hashes WHERE sha=? AND kind='good'", a.S("sha")); e.Store.Set("hash.version", e.Store.GetL("hash.version") + 1); return true;
                case "proposal": Need(token, pid); e.Proposal(a.L("id"), a.B("accept")); return true;
                case "rollback": Need(token, pid); e.Rollback(a.S("what")); return true;
                case "train": new Thread(() => Diag.Try("IA", e.TrainForest)) { IsBackground = true }.Start(); return true;
                case "update": return e.ApplyUpdate(Convert.FromBase64String(a.S("data")));
                case "import.hashes": Need(token, pid); return e.ImportHashes(a.S("text"));
                case "import.ips": Need(token, pid); return e.ImportIps(a.S("text"));
                case "log.export": { Need(token, pid); e.Log.Write("Journal", "info", "Journal exporté"); var sb = new StringBuilder("﻿id;date;categorie;niveau;texte;details;sceau\r\n"); Func<string, string> c = s => { s = (s ?? "").Replace("\"", "\"\""); if (s.Length > 0 && "=+-@".IndexOf(s[0]) >= 0) s = "'" + s; return "\"" + s + "\""; }; foreach (var r in db.Query("SELECT * FROM log ORDER BY id")) { var o = new Obj(r); sb.Append(o.L("id")).Append(';').Append(Util.FromMs(o.L("t")).ToString("yyyy-MM-dd HH:mm:ss")).Append(';').Append(c(o.S("category"))).Append(';').Append(c(o.S("level"))).Append(';').Append(c(o.S("text"))).Append(';').Append(c(o.S("data"))).Append(';').Append(o.S("mac")).Append("\r\n"); } return sb.ToString(); }
                case "admin.stop": if (e.Auth.Enrolled) Need(token, pid); else if (!admin) throw new Exception("Droits administrateur nécessaires"); e.Log.Write("Protection", "attention", "Arrêt du moteur demandé par l'administrateur"); if (e.StopRequested != null) ThreadPool.QueueUserWorkItem(_ => { Thread.Sleep(400); e.StopRequested(); }); return true;
                // --- version 2 : lecture
                case "globe": return e.Globe();
                case "globe.dots": return e.Geo.Dots().Select(x => new[] { x[0], x[1] }).ToArray();
                case "ip.cc": { var r = new Dictionary<string, object>(); foreach (var x in a.Strings("ips").Distinct().Take(400)) r[x] = Native.IsPublic(x) ? e.Geo.Of(x).Cc : ""; return r; }
                case "ip.whois": return e.Geo.Whois(a.S("ip"));
                    case "net.rep": return e.NetRep(a.S("v"));
                case "ip.ping": { var i = e.Geo.Of(a.S("ip")); i.PingAt = 0; e.Geo.Refresh(i, true, false); return true; }
                case "ipblocks": return db.Query("SELECT * FROM ipblock ORDER BY t DESC");
                case "hardware": return e.Hardware();
                case "session": e.SessionReport(a); return true;
                case "hunt": return e.Hunt(a.S("q"), a.S("kind"), a.I("hours", 24));
                case "incidents": return db.Query("SELECT * FROM incidents ORDER BY last DESC LIMIT 200");
                case "incident": return e.IncidentDetail(a.L("id"));
                case "incident.state": db.Exec("UPDATE incidents SET state=? WHERE id=?", a.B("closed") ? "fermé" : "ouvert", a.L("id")); e.Log.Write("Décision", "info", "Incident " + a.L("id") + (a.B("closed") ? " fermé" : " rouvert")); return true;
                case "audit": return db.Query("SELECT * FROM audit ORDER BY level DESC, isnew DESC, module, title LIMIT 2000");
                case "modules": return e.ModulesOf(a.I("pid"), false);
                case "hooks": return Audit.Hooks(e.CheckedPid(a.I("pid")));
                case "file.card": return e.FileCard(a.S("path"));
                    case "file.quarantine": return e.QuarantineFile(a.S("path"));
                case "publishers": return db.Query("SELECT * FROM publishers ORDER BY name");
                case "decisions": return db.Query("SELECT d.t AS t,d.label AS label,d.sha AS sha,a.title AS title,a.path AS path FROM decisions d LEFT JOIN alerts a ON a.id=d.alert ORDER BY d.id DESC LIMIT 200");
                case "reputation": return db.Query("SELECT * FROM reputation ORDER BY first DESC LIMIT 300");
                case "report": return e.Report();
                case "ask": return Assistant.Answer(e, a.S("q"));
                case "perf": return e.Perf();
                case "ip.block": if (!a.B("block")) Need(token, pid); e.BlockIp(a.S("ip"), a.B("block"), a.S("why")); return true;
                // --- version 3 : lecture
                case "flows": return e.Flows(a.S("cat"));
                case "flowcats": return e.FlowCats();
                case "flowhist": return e.FlowHistory(a.S("q"), a.I("days", 7), a.S("cat"));
                case "sites": return e.Sites(a.S("q"));
                case "radio": return e.Radio();
                case "habit": return e.HabitInfo(a.S("path"));
                case "apps": return e.Apps();
                case "app.card": return e.AppCard(a.S("id"), a.S("path"), a.I("pid"));
                case "proctree": return e.ProcTree();
                case "live": return e.Live(a.L("since"));
                case "logs": return e.LogsOf(a.S("q"), a.S("kind"), a.I("pid"), a.I("level"), a.I("hours", 24));
                case "posture": return e.PostureNow(a.B("force"));
                case "driverlist": return new { drivers = Drivers.Read(), devices = Drivers.Devices() };
                case "exposed": return e.Exposed();
                case "ram": return e.RamInfo();
                case "ram.clean": return e.RamClean(a.S("parts").Split(','), "demandé");
                case "mem.report": return e.MemReport(a.I("pid"));
                case "dlp": return e.DlpInfo();
                case "intel": return e.IntelInfo(a.S("q"));
                case "supply": return e.SupplyInfo();
                case "sbom": return e.Sbom(a.S("format"));
                case "sbom.read": return e.SbomRead(a.S("text"));
                case "manifest.save": return e.ManifestSave(a.S("dir").TrimEnd('\\'));
                case "manifest.check": return e.ManifestCheck(a.S("dir").TrimEnd('\\'));
                case "correlate": return e.Correlate(false);
                case "dossier": return e.DossierView(a.L("incident"), a.L("alert"));
                case "dossier.export": return e.DossierExport(a.L("incident"), a.L("alert"), a.S("format"));
                case "evidence.check": return e.EvidenceCheck(a.S("sha"));
                case "incident.set": e.IncidentSet(a.L("id"), a.S("state"), a.S("cls"), a.S("note")); return true;
                case "respond": if (a.S("action") == "reprise") Need(token, pid); return e.Respond(a.L("id"), a.S("action"));
                case "backups": return e.BackupInfo();
                case "backup.make": return e.BackupMake("demandée");
                case "backup.check": return e.BackupCheck(a.S("name"));
                case "diagnose": return e.Diagnose();
                case "repair": return e.Repair(a.S("id"));
                case "tests": return e.SecurityTests();
                case "perf.detail": return e.PerfDetail();
                case "dlp.folder": if (!a.B("add")) Need(token, pid); e.DlpFolder(a.S("path"), a.B("add")); return true;
                case "dlp.rule": if (a.B("remove")) Need(token, pid); e.DlpRuleSet(a); return true;
                // --- version 3 : double authentification obligatoire
                case "dlp.allow": if (a.B("add")) Need(token, pid); e.DlpAllowSet(a.S("app"), a.S("folder"), a.B("add")); return true;
                case "fix": Need(token, pid); return e.Fix(a.S("id"));
                case "fix.undo": Need(token, pid); e.UndoFix(a.L("id")); return true;
                case "intel.import": Need(token, pid); return e.IntelImport(a.S("text"), a.S("name"), a.S("sha"), a.I("days", 90));
                case "intel.taxii": Need(token, pid); return e.TaxiiPull(a.S("url"), a.S("name"), a.I("days", 90));
                case "intel.mark": Need(token, pid); e.IntelMark(a.S("type"), a.S("value"), a.S("what")); return true;
                case "intel.source": Need(token, pid); e.IntelSource(a.L("id"), a.S("what")); return true;
                    case "intel.feed": return e.IntelFeed(a.S("id"));
                    case "intel.key": Need(token, pid); e.IntelKey(a.S("key")); return e.FeedInfo();
                    case "intel.lookup": return e.IntelLookup(a.S("sha"), a.S("path"));
                case "backup.restore": Need(token, pid); return e.BackupRestore(a.S("name"));
                // --- version 2 : autorisations, double authentification obligatoire
                case "publisher.trust": if (a.B("on")) Need(token, pid); e.TrustPublisher(a.S("name"), a.B("on")); return true;
                case "hash.allow": Need(token, pid); e.AllowHash(a.S("sha"), a.S("name")); return true;
                case "domains.import": Need(token, pid); return e.ImportDomains(a.S("text"));
                case "geo.import": Need(token, pid); e.Geo.Import(a.S("path")); return true;
                default: throw new Exception("Commande inconnue");
            }
        }
        public void Dispose() { stop = true; }
    }

    public static class Wire
    {
        public static void Write(Stream s, string t) { var b = Encoding.UTF8.GetBytes(t); var m = new byte[4 + b.Length]; BitConverter.GetBytes(b.Length).CopyTo(m, 0); b.CopyTo(m, 4); s.Write(m, 0, m.Length); s.Flush(); }
        public static string Read(Stream s, int max) { var h = Full(s, 4); if (h == null) return null; int n = BitConverter.ToInt32(h, 0); if (n <= 0 || n > max) return null; var b = Full(s, n); return b == null ? null : Encoding.UTF8.GetString(b); }
        static byte[] Full(Stream s, int n) { var b = new byte[n]; int o = 0; while (o < n) { int k = s.Read(b, o, n - o); if (k <= 0) return null; o += k; } return b; }
    }

    public sealed class IpcClient : IDisposable
    {
        NamedPipeClientStream p; readonly string pipe; readonly object gate = new object(); public string Token; public IpcClient(string name = null) { pipe = name ?? App.Pipe; }
        public bool VerifyServer = true;
        public object Call(string cmd, object args = null, int timeout = 1500)
        {
            lock (gate)
            {
                try
                {
                    if (p == null || !p.IsConnected)
                    {
                        if (p != null) p.Dispose(); p = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification); p.Connect(timeout);
                        // On ne donne jamais un mot de passe à un faux moteur.
                        if (VerifyServer) { uint sp; if (!Native.GetNamedPipeServerProcessId(p.SafePipeHandle.DangerousGetHandle(), out sp)) throw new IOException("Moteur non identifié"); var path = Native.ImagePath((int)sp); if (path == null || !path.Equals(Path.Combine(Paths.Install, "VadMull.Service.exe"), StringComparison.OrdinalIgnoreCase)) { p.Dispose(); p = null; throw new IOException("Le moteur qui répond n'est pas celui de VadMull"); } }
                    }
                    Wire.Write(p, Json.To(new Dictionary<string, object> { { "cmd", cmd }, { "a", args ?? new Dictionary<string, object>() }, { "token", Token ?? "" } })); var t = Wire.Read(p, 64 << 20); if (t == null) throw new IOException("Connexion coupée"); var o = new Obj(Json.Dict(t)); if (!o.B("ok")) throw new InvalidOperationException(o.S("error", "Erreur")); return o.Raw("r");
                }
                catch (IOException) { if (p != null) { p.Dispose(); p = null; } throw; }
                catch (TimeoutException) { if (p != null) { p.Dispose(); p = null; } throw new IOException("Moteur injoignable"); }
            }
        }
        public void Dispose() { if (p != null) p.Dispose(); }
    }

    /// <summary>Lecture du Centre de sécurité Windows. L'inscription officielle demande un accord avec Microsoft (programme MVI).</summary>
    public static class Wsc
    {
        /// <summary>Ce que le Centre de sécurité Windows affiche vraiment (lecture seule). VadMull n'y est pas inscrit : Microsoft réserve cette inscription aux membres de son programme MVI.</summary>
        public static object Products() { var l = new List<object>(); foreach (var k in new[] { "AntiVirusProduct", "FirewallProduct" }) try { using (var q = new System.Management.ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName,productState,pathToSignedProductExe FROM " + k)) foreach (System.Management.ManagementObject o in q.Get()) { int s = Convert.ToInt32(o["productState"]); var nm = Convert.ToString(o["displayName"]); l.Add(new { name = nm, kind = k == "FirewallProduct" ? "pare-feu" : "antivirus", on = (s & 0xF000) == 0x1000, upToDate = (s & 0xF0) == 0, self = nm.IndexOf("VadMull", StringComparison.OrdinalIgnoreCase) >= 0 }); } } catch { } return l; }
    }
}
