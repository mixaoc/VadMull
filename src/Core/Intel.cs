using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VadMull.Core
{
    public class Indicator { public string Type = "", Value = "", Name = "", Source = ""; public bool Verified; public long Expires; }
    public class CveRange { public string Product = "", Vendor = "", Exact = "", From = "", To = ""; public bool ToIncl, AnyVersion; }
    public class Cve { public string Id = "", Text = "", Due = ""; public double Score; public bool Exploited; public List<CveRange> R = new List<CveRange>(); }

    /// <summary>Lecture des formats publics d'indicateurs. Rien n'est cru d'office : tout arrive « non vérifié ».</summary>
    public static class IntelParse
    {
        static readonly Regex Sha = new Regex("^[0-9a-f]{64}$", RegexOptions.IgnoreCase), Host = new Regex(@"^(?=.{4,253}$)([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", RegexOptions.IgnoreCase);
        static readonly HashSet<string> Never = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "microsoft.com", "google.com", "windowsupdate.com", "github.com", "localhost.localdomain", "cloudflare.com", "amazonaws.com", "apple.com", "facebook.com", "youtube.com", "live.com", "office.com", "windows.com", "akamai.net", "mozilla.org" };
        /// <returns>sha256, ip, domain, ou vide si ce n'est pas un indicateur utilisable</returns>
        public static string Kind(ref string v) { v = (v ?? "").Trim().Trim('"').ToLowerInvariant().Replace("[.]", ".").Replace("hxxp", "http"); if (Sha.IsMatch(v)) return "sha256"; IPAddress a; if (v.IndexOf('.') > 0 || v.IndexOf(':') >= 0) if (IPAddress.TryParse(v, out a)) { v = a.ToString(); return Native.IsPublic(v) ? "ip" : ""; } Uri u; if (v.StartsWith("http") && Uri.TryCreate(v, UriKind.Absolute, out u)) { v = u.Host; if (IPAddress.TryParse(v, out a)) return Native.IsPublic(v) ? "ip" : ""; } return Host.IsMatch(v) && !Never.Contains(v) ? "domain" : ""; }
        public static List<Indicator> Read(string text, string source, int days, out string format)
        {
            var r = new Dictionary<string, Indicator>(); long def = Util.Now + days * 86400000L; Action<string, string, long> add = (v, n, ex) => { var k = Kind(ref v); if (k != "" && !r.ContainsKey(k + v) && r.Count < 300000) r[k + v] = new Indicator { Type = k, Value = v, Name = Util.Short(n ?? "", 160), Source = source, Expires = ex <= 0 ? def : ex }; };
            var t = text.TrimStart('﻿', ' ', '\r', '\n', '\t'); if (t.StartsWith("{") || t.StartsWith("["))
            {
                format = "STIX 2"; var o = new Obj(t.StartsWith("[") ? Json.Dict("{\"objects\":" + t + "}") : Json.Dict(t)); foreach (var x in o.A("objects"))
                {
                    if (x.S("type") == "indicator" && x.Raw("revoked") as bool? != true) { long ex = 0; DateTime d; if (DateTime.TryParse(x.S("valid_until"), null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out d)) ex = (long)(d - Util.Epoch).TotalMilliseconds; foreach (Match m in Regex.Matches(x.S("pattern"), @"(file:hashes\.'?""?SHA-?256""?'?|ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value)\s*=\s*'([^']+)'", RegexOptions.IgnoreCase)) add(m.Groups[2].Value, x.S("name"), ex); }
                    else if (x.S("type") == "domain-name" || x.S("type") == "ipv4-addr" || x.S("type") == "ipv6-addr" || x.S("type") == "url") add(x.S("value"), "Objet STIX", 0); else if (x.S("type") == "file") add(x.O("hashes").S("SHA-256"), x.S("name"), 0);
                }
                return r.Values.ToList();
            }
            format = "Liste ou CSV"; foreach (var l in t.Split('\n')) { var s = l.Trim(); if (s == "" || s[0] == '#' || s[0] == ';') continue; var p = s.Split(new[] { ',', ';', '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries); if (p.Length == 0) continue; if (p.Length >= 2 && (p[0] == "0.0.0.0" || p[0] == "127.0.0.1")) { add(p[1], "Liste hosts", 0); continue; } foreach (var f in p) { var v = f; if (Kind(ref v) != "") { add(f, string.Join(" ", p.Where(x => x != f).Take(6)), 0); break; } } }
            return r.Values.ToList();
        }
        /// <summary>Catalogue CISA KEV ou export NVD 2.0.</summary>
        public static List<Cve> Cves(string json, out string format)
        {
            var o = new Obj(Json.Dict(json.TrimStart('﻿'))); var r = new List<Cve>(); var l = o.A("vulnerabilities"); format = o.Has("catalogVersion") ? "CISA KEV " + o.S("catalogVersion") : "NVD"; foreach (var x in l)
            {
                if (x.Has("cveID")) { r.Add(new Cve { Id = x.S("cveID"), Text = x.S("vulnerabilityName") + ". " + x.S("shortDescription"), Due = x.S("dueDate"), Exploited = true, Score = 9, R = new List<CveRange> { new CveRange { Vendor = x.S("vendorProject").ToLowerInvariant(), Product = x.S("product").ToLowerInvariant(), AnyVersion = true } } }); continue; }
                var c = x.O("cve"); if (!c.Has("id")) continue; var v = new Cve { Id = c.S("id"), Text = c.A("descriptions").Where(d => d.S("lang") == "en").Select(d => d.S("value")).FirstOrDefault() ?? "" }; foreach (var m in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" }) { var a = c.O("metrics").A(m); if (a.Count > 0) { v.Score = a[0].O("cvssData").D("baseScore"); break; } }
                foreach (var cf in c.A("configurations")) foreach (var n in cf.A("nodes")) foreach (var m in n.A("cpeMatch")) { if (!m.B("vulnerable", true)) continue; var p = m.S("criteria").Replace("\\:", "\u0001").Split(':'); if (p.Length < 6 || p[2] != "a") continue; v.R.Add(new CveRange { Vendor = p[3].Replace('_', ' ').Replace("\\", ""), Product = p[4].Replace('_', ' ').Replace("\\", ""), Exact = p[5] == "*" || p[5] == "-" ? "" : p[5], From = m.S("versionStartIncluding", m.S("versionStartExcluding")), To = m.S("versionEndExcluding", m.S("versionEndIncluding")), ToIncl = m.Has("versionEndIncluding"), AnyVersion = p[5] == "*" && !m.Has("versionEndExcluding") && !m.Has("versionEndIncluding") }); } if (v.R.Count > 0) r.Add(v);
            }
            return r;
        }
        public static int Compare(string a, string b) { var x = Regex.Matches(a ?? "", @"\d+"); var y = Regex.Matches(b ?? "", @"\d+"); for (int i = 0; i < Math.Max(x.Count, y.Count); i++) { long p = 0, q = 0; if (i < x.Count) long.TryParse(x[i].Value, out p); if (i < y.Count) long.TryParse(y[i].Value, out q); if (p != q) return p < q ? -1 : 1; } return 0; }
        static string Norm(string s) { return " " + Regex.Replace((s ?? "").ToLowerInvariant(), @"[^a-z0-9+#.]+", " ").Trim() + " "; }
        /// <returns>0 rien, 1 à vérifier (version non précisée), 2 version touchée</returns>
        public static int Match(CveRange r, string name, string publisher, string version)
        {
            if (r.Product.Length < 3 && r.Product != "r") return 0; var n = Norm(name); if (!n.Contains(Norm(r.Product))) { if (r.Product != "windows" && r.Product.Contains(" ") && n.Contains(Norm(r.Product.Replace(r.Vendor, "").Trim())) && r.Product.Replace(r.Vendor, "").Trim().Length > 3) { } else return 0; } var p = Norm(publisher + " " + name); if (r.Vendor != "" && !p.Contains(Norm(r.Vendor).TrimEnd()) && !r.Vendor.Split(' ').Any(w => w.Length > 3 && p.Contains(w))) return 0; if (r.Product == "windows" || r.Product == "multiple products" || r.Product.StartsWith("windows ")) return 0; if (r.AnyVersion) return 1; if (string.IsNullOrEmpty(version) || !Regex.IsMatch(version, @"\d")) return 1; if (r.Exact != "") return Compare(version, r.Exact) == 0 ? 2 : 0; if (r.From != "" && Compare(version, r.From) < 0) return 0; if (r.To == "") return 1; int c = Compare(version, r.To); return c < 0 || c == 0 && r.ToIncl ? 2 : 0;
        }
    }

    public sealed partial class Engine
    {
        Dictionary<string, Indicator> ti = new Dictionary<string, Indicator>(); List<Cve> cves = new List<Cve>(); readonly Dictionary<string, object[]> cveOf = new Dictionary<string, object[]>();
        void IntelTables() { foreach (var s in new[] { "CREATE TABLE IF NOT EXISTS ti(type TEXT, value TEXT, name TEXT, source INTEGER, first INTEGER, expires INTEGER, state TEXT, hits INTEGER DEFAULT 0, lasthit INTEGER, PRIMARY KEY(type,value))", "CREATE TABLE IF NOT EXISTS tisource(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, name TEXT, format TEXT, sha TEXT, checked INTEGER, n INTEGER, state TEXT)", "CREATE TABLE IF NOT EXISTS cve(id TEXT PRIMARY KEY, body TEXT, source INTEGER)" }) Store.Db.Exec(s); LoadIntel(); }
        void LoadIntel()
        {
            var d = new Dictionary<string, Indicator>(); foreach (var r in Store.Db.Query("SELECT t.type,t.value,t.name,t.expires,t.state,s.name AS source FROM ti t LEFT JOIN tisource s ON s.id=t.source WHERE t.state IN('verifie','non verifie') AND t.expires>? AND (s.state IS NULL OR s.state='actif')", Util.Now)) { var o = new Obj(r); d[o.S("type") + "|" + o.S("value")] = new Indicator { Type = o.S("type"), Value = o.S("value"), Name = o.S("name"), Source = o.S("source"), Verified = o.S("state") == "verifie", Expires = o.L("expires") }; } ti = d;
            var l = new List<Cve>(); foreach (var r in Store.Db.Query("SELECT body FROM cve")) try { l.Add(Json.From<Cve>(Convert.ToString(r["body"]))); } catch { } foreach (var c in l) foreach (var x in c.R) { x.Product = x.Product ?? ""; } cves = l; lock (cveOf) cveOf.Clear();
        }
        Indicator IntelFind(string type, string v)
        {
            Indicator i; if (ti.Count == 0 || string.IsNullOrEmpty(v)) return null; v = v.TrimEnd('.').ToLowerInvariant(); if (type != "domain") return ti.TryGetValue(type + "|" + v, out i) && i.Expires > Util.Now ? i : null; for (var h = v; h.IndexOf('.') > 0; h = h.Substring(h.IndexOf('.') + 1)) if (ti.TryGetValue("domain|" + h, out i) && i.Expires > Util.Now) return i; return null;
        }
        void IntelSeen(Indicator i) { Store.Db.Exec("UPDATE ti SET hits=hits+1,lasthit=? WHERE type=? AND value=?", Util.Now, i.Type, i.Value); }
        static string IntelText(Indicator i) { return (i.Verified ? "Indicateur validé" : "Indicateur non vérifié") + " (" + i.Source + ") : " + i.Value + (i.Name == "" ? "" : ", " + i.Name); }
        void IntelFile(ProcState s) { if (s.Report == null) return; var i = IntelFind("sha256", s.Report.Sha256); if (i == null) return; IntelSeen(i); Fact(s, "ti.fichier", IntelText(i), i.Verified ? 60 : 30, "renseignement"); }
        // ---------------------------------------------------------------- import : contrôlé, jamais automatique
        public object IntelImport(string text, string name, string shaWanted, int days)
        {
            name = (name ?? "").Trim(); if (name.Length < 2) throw new Exception("Donne un nom à cette source"); var b = Encoding.UTF8.GetBytes(text ?? ""); var sha = Crypto.Sha256(b); bool ck = false; if (!string.IsNullOrWhiteSpace(shaWanted)) { if (!sha.Equals(shaWanted.Trim(), StringComparison.OrdinalIgnoreCase)) throw new Exception("L'empreinte du fichier ne correspond pas. Fichier refusé. Empreinte lue : " + sha); ck = true; }
            if (Store.Db.One("SELECT id FROM tisource WHERE sha=? AND state='actif'", sha) != null) throw new Exception("Ce fichier est déjà importé"); var head = (text ?? "").TrimStart('﻿', ' ', '\r', '\n'); string fmt; if (head.StartsWith("{") && head.IndexOf("\"vulnerabilities\"", StringComparison.Ordinal) >= 0) { var l = IntelParse.Cves(text, out fmt); if (l.Count == 0) throw new Exception("Aucune faille lisible dans ce fichier"); long sid = Store.Db.Insert("INSERT INTO tisource(t,name,format,sha,checked,n,state) VALUES(?,?,?,?,?,?,'actif')", Util.Now, name, fmt, sha, ck ? 1 : 0, l.Count); Store.Db.Tx(() => { foreach (var c in l) Store.Db.Exec("INSERT OR REPLACE INTO cve VALUES(?,?,?)", c.Id, Json.To(c), sid); }); LoadIntel(); Log.Write("Renseignement", "attention", l.Count + " failles importées de " + name, sha); return new { n = l.Count, format = fmt, sha, kind = "failles" }; }
            var ind = IntelParse.Read(text, name, Math.Max(1, Math.Min(3650, days)), out fmt); if (ind.Count == 0) throw new Exception("Aucun indicateur lisible dans ce fichier"); long id = Store.Db.Insert("INSERT INTO tisource(t,name,format,sha,checked,n,state) VALUES(?,?,?,?,?,?,'actif')", Util.Now, name, fmt, sha, ck ? 1 : 0, ind.Count); int fresh = 0; Store.Db.Tx(() => { foreach (var i in ind) fresh += Store.Db.Exec("INSERT INTO ti(type,value,name,source,first,expires,state) VALUES(?,?,?,?,?,?,'non verifie') ON CONFLICT(type,value) DO UPDATE SET expires=max(expires,excluded.expires)", i.Type, i.Value, i.Name, id, Util.Now, i.Expires); }); LoadIntel(); Log.Write("Renseignement", "attention", ind.Count + " indicateurs importés de " + name, sha); return new { n = ind.Count, format = fmt, sha, kind = "indicateurs" };
        }
        /// <summary>TAXII 2.1 : seulement quand l'utilisateur le demande, en HTTPS, vers l'adresse qu'il a tapée.</summary>
        public object TaxiiPull(string url, string name, int days)
        {
            Uri u; if (!Uri.TryCreate(url, UriKind.Absolute, out u) || u.Scheme != "https") throw new Exception("Adresse https nécessaire"); if (!u.AbsolutePath.Contains("/collections/")) throw new Exception("Donne l'adresse de la collection TAXII (…/collections/identifiant/)"); var full = new Uri(u.AbsoluteUri.TrimEnd('/') + (u.AbsolutePath.TrimEnd('/').EndsWith("/objects") ? "/" : "/objects/")); ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; var q = (HttpWebRequest)WebRequest.Create(full); q.Accept = "application/taxii+json;version=2.1"; q.UserAgent = "Mozilla/5.0"; q.Timeout = 30000; q.AllowAutoRedirect = false; string t; using (var r = (HttpWebResponse)q.GetResponse()) { if (r.StatusCode != HttpStatusCode.OK) throw new Exception("Réponse " + (int)r.StatusCode); using (var s = r.GetResponseStream()) using (var m = new MemoryStream()) { var b = new byte[65536]; int n; while ((n = s.Read(b, 0, b.Length)) > 0) { m.Write(b, 0, n); if (m.Length > 40 << 20) throw new Exception("Réponse trop grosse (plus de 40 Mo)"); } t = Encoding.UTF8.GetString(m.ToArray()); } } return IntelImport(t, string.IsNullOrWhiteSpace(name) ? u.Host : name, "", days);
        }
        /// verifie : l'indicateur devient bloquant. faux : il ne servira plus. retirer : effacé.
        public void IntelMark(string type, string value, string what)
        {
            var o = Store.Db.One("SELECT * FROM ti WHERE type=? AND value=?", type, value); if (o == null) throw new Exception("Indicateur introuvable"); if (what == "verifie") { Store.Db.Exec("UPDATE ti SET state='verifie' WHERE type=? AND value=?", type, value); if (type == "sha256") { Store.Db.Exec("INSERT OR IGNORE INTO hashes VALUES(?,?,?,?,?)", value, "bad", o.S("name") == "" ? "Indicateur validé" : o.S("name"), "renseignement", Util.Now); Bump(); } else if (type == "ip") Store.Db.Exec("INSERT OR IGNORE INTO ips VALUES(?,?,?)", value, "renseignement", Util.Now); else Store.Db.Exec("INSERT OR IGNORE INTO domains VALUES(?,?)", value, Util.Now); }
            else if (what == "faux") { Store.Db.Exec("UPDATE ti SET state='faux positif' WHERE type=? AND value=?", type, value); if (type == "sha256") { Store.Db.Exec("DELETE FROM hashes WHERE sha=? AND source='renseignement'", value); Bump(); } else if (type == "ip") Store.Db.Exec("DELETE FROM ips WHERE ip=? AND name='renseignement'", value); else Store.Db.Exec("DELETE FROM domains WHERE name=?", value); } else if (what == "retirer") Store.Db.Exec("DELETE FROM ti WHERE type=? AND value=?", type, value); else throw new Exception("Action inconnue"); LoadLists(); LoadTrust(); LoadIntel(); Log.Write("Renseignement", "attention", "Indicateur " + what + " : " + type + " " + value);
        }
        public void IntelSource(long id, string what) { if (what == "retirer") Store.Db.Tx(() => { Store.Db.Exec("DELETE FROM ti WHERE source=? AND state='non verifie'", id); Store.Db.Exec("DELETE FROM cve WHERE source=?", id); Store.Db.Exec("UPDATE tisource SET state='retirée' WHERE id=?", id); }); else Store.Db.Exec("UPDATE tisource SET state=? WHERE id=?", what == "pause" ? "en pause" : "actif", id); LoadIntel(); Log.Write("Renseignement", "attention", "Source " + id + " : " + what); }
        // ---------------------------------------------------------------- flux abuse.ch : listes publiques téléchargées. Rien de ce PC n'est envoyé, seulement la clé que l'utilisateur a créée.
        public static readonly string[][] Feeds = { new[] { "feodo", "abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "", "14", "Serveurs de commande de botnets (adresses IP)" }, new[] { "bazaar", "abuse.ch MalwareBazaar", "https://bazaar.abuse.ch/export/txt/sha256/recent/", "key", "90", "Empreintes de fichiers malveillants récents" }, new[] { "threatfox", "abuse.ch ThreatFox", "https://threatfox.abuse.ch/export/csv/recent/", "key", "30", "Adresses, domaines et empreintes signalés" } };
        static readonly Regex TfLine = new Regex(@"^""[^""]*"",\s*""\d+"",\s*""([^""]+)"",\s*""(ip:port|domain|sha256_hash)"",\s*""([^""]*)"",\s*""([^""]*)""", RegexOptions.Compiled);
        public static string HttpText(string url, string key, int maxMb)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; var q = (HttpWebRequest)WebRequest.Create(url); q.UserAgent = "VadMull"; q.Timeout = 60000; q.ReadWriteTimeout = 60000; q.AllowAutoRedirect = false; q.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate; if (!string.IsNullOrEmpty(key)) q.Headers["Auth-Key"] = key;
            try { using (var r = (HttpWebResponse)q.GetResponse()) using (var s = r.GetResponseStream()) using (var m = new MemoryStream()) { if (r.StatusCode != HttpStatusCode.OK) throw new Exception("Réponse " + (int)r.StatusCode); var b = new byte[65536]; int n; while ((n = s.Read(b, 0, b.Length)) > 0) { m.Write(b, 0, n); if (m.Length > (long)maxMb << 20) throw new Exception("Réponse trop grosse"); } return Encoding.UTF8.GetString(m.ToArray()); } }
            catch (WebException x) { var hr = x.Response as HttpWebResponse; if (hr == null) throw new Exception("Pas de réponse : " + x.Status); int c = (int)hr.StatusCode; throw new Exception(c == 401 || c == 403 ? "Clé refusée (" + c + ")" : c == 410 ? "Clé abuse.ch nécessaire (410)" : "Réponse " + c); }
        }
        string AbuseKey { get { var b = Store.Secret("abuse.key"); return b == null ? "" : Encoding.UTF8.GetString(b); } }
        public void IntelKey(string key) { key = (key ?? "").Trim(); if (key != "" && !Regex.IsMatch(key, "^[A-Za-z0-9_-]{16,128}$")) throw new Exception("Clé abuse.ch invalide"); Store.SetSecret("abuse.key", key == "" ? null : Encoding.UTF8.GetBytes(key)); Log.Write("Renseignement", "attention", key == "" ? "Clé abuse.ch effacée" : "Clé abuse.ch enregistrée (chiffrée)"); }
        /// <summary>Télécharge un flux et remplace ses indicateurs non vérifiés. Les avis de l'utilisateur (validé, faux positif) sont gardés.</summary>
        public object IntelFeed(string id)
        {
            var f = Feeds.FirstOrDefault(x => x[0] == id); if (f == null) throw new Exception("Flux inconnu"); var key = AbuseKey; if (f[3] == "key" && key == "") throw new Exception("Ce flux demande une clé abuse.ch gratuite (auth.abuse.ch), à créer toi-même");
            try
            {
                var raw = HttpText(f[2], f[3] == "key" ? key : "", 60); var sb = new StringBuilder(); foreach (var l0 in raw.Split('\n')) { var l = l0.Trim(); if (l == "" || l[0] == '#') continue; if (id == "threatfox") { var m = TfLine.Match(l); if (!m.Success) continue; var v = m.Groups[1].Value; if (m.Groups[2].Value == "ip:port") v = v.Substring(0, v.LastIndexOf(':') > 0 ? v.LastIndexOf(':') : v.Length).Trim('[', ']'); sb.Append(v).Append(' ').Append(m.Groups[4].Value == "" ? m.Groups[3].Value : m.Groups[4].Value).Append('\n'); } else sb.Append(l.Split(',', ' ', '\t')[0]).Append(id == "feodo" ? " serveur de commande (Feodo)" : " fichier signalé (MalwareBazaar)").Append('\n'); }
                string fmt; var ind = IntelParse.Read(sb.ToString(), f[1], int.Parse(f[4]), out fmt); if (ind.Count == 0) throw new Exception("Flux vide ou illisible"); var sha = Crypto.Sha256(Encoding.UTF8.GetBytes(raw));
                var o = Store.Db.Query("SELECT id FROM tisource WHERE name=? AND format='flux'", f[1]); long sid = o.Count > 0 ? Convert.ToInt64(o[0]["id"]) : Store.Db.Insert("INSERT INTO tisource(t,name,format,sha,checked,n,state) VALUES(?,?,'flux',?,0,0,'actif')", Util.Now, f[1], sha);
                Store.Db.Tx(() => { Store.Db.Exec("DELETE FROM ti WHERE source=? AND state='non verifie'", sid); foreach (var i in ind) Store.Db.Exec("INSERT INTO ti(type,value,name,source,first,expires,state) VALUES(?,?,?,?,?,?,'non verifie') ON CONFLICT(type,value) DO UPDATE SET expires=max(expires,excluded.expires)", i.Type, i.Value, i.Name, sid, Util.Now, i.Expires); Store.Db.Exec("UPDATE tisource SET t=?,sha=?,n=? WHERE id=?", Util.Now, sha, ind.Count, sid); });
                Store.Set("feed." + id + ".at", Util.Now); Store.Set("feed." + id + ".err", ""); Store.Set("feed." + id + ".n", ind.Count); LoadIntel(); Log.Write("Renseignement", "info", f[1] + " : " + ind.Count + " indicateurs à jour", sha); return new { n = ind.Count, sha };
            }
            catch (Exception x) { Store.Set("feed." + id + ".try", Util.Now); Store.Set("feed." + id + ".err", x.Message); throw; }
        }
        /// <summary>Réputation d'une adresse IP ou d'un site, d'après ce qui est gardé sur ce PC (rien n'est envoyé).</summary>
        public object NetRep(string v)
        {
            v = (v ?? "").Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant(); if (v.Length < 3 || v.Length > 260) throw new Exception("Adresse invalide"); var facts = new List<object>(); string risk = "aucun signalement"; IPAddress a; bool ip = IPAddress.TryParse(v, out a); if (ip) v = a.ToString();
            Action<string, string> f = (k, x) => facts.Add(new { k = k, v = x });
            if (ip) f("Type", Native.IsPublic(v) ? "publique (Internet)" : "locale : ton réseau ou ce PC");
            var i = IntelFind(ip ? "ip" : "domain", v); if (i != null) { f("Renseignement", IntelText(i) + (i.Expires > 0 ? " · " + "jusqu'au" + " " + Util.FromMs(i.Expires).ToString("dd/MM/yyyy") : "")); risk = i.Verified ? "dangereux" : "à surveiller"; }
            if (ip && badIps.Contains(v)) { f("Liste noire", "adresse bloquante (validée)"); risk = "dangereux"; }
            if (!ip) for (var h = v; h.IndexOf('.') > 0; h = h.Substring(h.IndexOf('.') + 1)) if (badDomains.Contains(h)) { f("Liste noire", "site bloquant (validé)" + (h != v ? " : " + h : "")); risk = "dangereux"; break; }
            if (ip) { var b = Store.Db.One("SELECT t,why FROM ipblock WHERE ip=?", v); if (b != null) f("Blocage", "bloquée sur ce PC" + " (" + b.S("why") + ")"); }
            var fp = Store.Db.One("SELECT count(*) AS n FROM ti WHERE value=? AND state='faux positif'", v); if (fp != null && fp.L("n") > 0) f("Ton avis", "marquée comme fausse alerte");
            return new { value = v, ip, risk, facts };
        }
        /// <summary>Vérifie une empreinte auprès de sources publiques : CIRCL hashlookup (fichiers connus, sans clé) et MalwareBazaar (fichiers malveillants, avec la clé). Seule l'empreinte part, jamais le fichier ni son nom.</summary>
        public object IntelLookup(string sha, string path)
        {
            sha = (sha ?? "").Trim().ToLowerInvariant(); if (!Regex.IsMatch(sha, "^[0-9a-f]{64}$")) throw new Exception("Empreinte SHA-256 invalide"); var res = new List<object>(); string err = null;
            try { var o = new Obj(Json.Dict(HttpText("https://hashlookup.circl.lu/lookup/sha256/" + sha, "", 2))); bool bad = o.Has("KnownMalicious"); var name = o.S("FileName", o.S("ProductName")); Store.Db.Exec("INSERT OR REPLACE INTO ext_scan VALUES(?,?,?,?,?,?,?,?)", sha, "circl", Util.Now, "", bad ? 1 : 0, bad ? "Signalé : " + o.S("KnownMalicious") : name, Util.Short(Json.To(o.Raw("hashlookup:trust")) + " " + o.S("source"), 300), path ?? ""); res.Add(new { source = "CIRCL hashlookup", found = true, bad, name, trust = o.I("hashlookup:trust") }); }
            catch (Exception x) { if (x.Message.Contains("404")) { Store.Db.Exec("INSERT OR REPLACE INTO ext_scan VALUES(?,?,?,?,?,?,?,?)", sha, "circl", Util.Now, "", 0, "", "inconnu", path ?? ""); res.Add(new { source = "CIRCL hashlookup", found = false, bad = false, name = "", trust = 0 }); } else err = "CIRCL : " + x.Message; }
            var key = AbuseKey; if (key != "") try
                {
                    var q = (HttpWebRequest)WebRequest.Create("https://mb-api.abuse.ch/api/v1/"); q.Method = "POST"; q.UserAgent = "VadMull"; q.Timeout = 30000; q.ContentType = "application/x-www-form-urlencoded"; q.Headers["Auth-Key"] = key; var body = Encoding.ASCII.GetBytes("query=get_info&hash=" + sha); using (var s = q.GetRequestStream()) s.Write(body, 0, body.Length);
                    string t; using (var r = (HttpWebResponse)q.GetResponse()) using (var rd = new StreamReader(r.GetResponseStream(), Encoding.UTF8)) t = rd.ReadToEnd(); var o = new Obj(Json.Dict(t)); var st = o.S("query_status"); if (st != "ok" && st != "hash_not_found") throw new Exception(st);
                    bool hit = st == "ok" && o.A("data").Count > 0; var d = hit ? o.A("data")[0] : new Obj(null); var sig = hit ? (d.S("signature") != "" ? d.S("signature") : "malveillant") : ""; Store.Db.Exec("INSERT OR REPLACE INTO ext_scan VALUES(?,?,?,?,?,?,?,?)", sha, "malwarebazaar", Util.Now, "", hit ? 2 : 0, sig, hit ? Util.Short("vu le " + d.S("first_seen") + " · " + string.Join(", ", d.Strings("tags")), 300) : "inconnu", path ?? "");
                    if (hit && Brain != null) Brain.Feed("renseignement", "ti.malwarebazaar", 0, "", path ?? "", sha, "malwarebazaar", "MalwareBazaar connaît ce fichier : " + sig, 40, ""); res.Add(new { source = "MalwareBazaar", found = hit, bad = hit, name = sig, trust = 0 });
                }
                catch (WebException x) { var hr = x.Response as HttpWebResponse; err = (err == null ? "" : err + " · ") + "MalwareBazaar : " + (hr == null ? x.Status.ToString() : "réponse " + (int)hr.StatusCode); }
                catch (Exception x) { err = (err == null ? "" : err + " · ") + "MalwareBazaar : " + x.Message; }
            Store.Set("lk." + sha, Util.Now); if (Brain != null) Brain.Rescore(sha); Log.Write("Renseignement", "info", "Empreinte vérifiée en ligne : " + sha.Substring(0, 16) + "… (" + res.Count + " réponse(s))" + (err == null ? "" : " · " + err)); return new { sha, results = res, err, key = key != "" };
        }
        /// <summary>Si l'utilisateur l'a activé : vérifie en ligne les fichiers des dossiers ouverts par l'IA (10 par passage, une fois par semaine par fichier).</summary>
        void LookupTick()
        {
            if (!Settings.B("intelLookup") || Gaming || Paused) return; int n = 0; foreach (var r in Store.Db.Query("SELECT DISTINCT sha,path FROM ai_case WHERE level>=1 AND sha<>'' AND t1>? ORDER BY score DESC LIMIT 60", Util.Now - 86400000L)) { var sha = Convert.ToString(r["sha"]); if (Util.Now - Store.GetL("lk." + sha) < 7 * 86400000L) continue; Diag.Try("Recherche en ligne", () => IntelLookup(sha, Convert.ToString(r["path"]))); if (++n >= 10) break; }
        }
        void FeedTick()
        {
            LookupTick();
            if (!Settings.B("intelFeeds") || Gaming || Paused) return; bool k = AbuseKey != ""; foreach (var f in Feeds) { if (f[3] == "key" && !k) continue; if (Util.Now - Store.GetL("feed." + f[0] + ".at") < 6 * 3600000L || Util.Now - Store.GetL("feed." + f[0] + ".try") < 3600000L) continue; Diag.Try("Flux " + f[1], () => IntelFeed(f[0])); }
        }
        public object FeedInfo() { bool k = AbuseKey != ""; return new { on = Settings.B("intelFeeds"), lookup = Settings.B("intelLookup"), key = k, feeds = Feeds.Select(f => new { id = f[0], name = f[1], what = f[5], needKey = f[3] == "key", ready = f[3] != "key" || k, at = Store.GetL("feed." + f[0] + ".at"), n = Store.GetL("feed." + f[0] + ".n"), err = Store.Get("feed." + f[0] + ".err", "") }).ToList() }; }
        public object IntelInfo(string q) { var like = "%" + (q ?? "").Replace("%", "") + "%"; return new { active = ti.Count, verified = ti.Values.Count(i => i.Verified), expired = Store.Db.Long("SELECT count(*) FROM ti WHERE expires<=?", Util.Now), falsep = Store.Db.Long("SELECT count(*) FROM ti WHERE state='faux positif'"), cves = cves.Count, hashes = Store.Db.Long("SELECT count(*) FROM hashes WHERE kind='bad'"), ips = badIps.Count, domains = badDomains.Count, rules = Scanner.Rules.Rules.Count, rulesVersion = Scanner.Rules.Version, sources = Store.Db.Query("SELECT * FROM tisource ORDER BY id DESC LIMIT 60"), items = Store.Db.Query("SELECT t.type,t.value,t.name,t.first,t.expires,t.state,t.hits,t.lasthit,s.name AS source FROM ti t LEFT JOIN tisource s ON s.id=t.source WHERE ?='' OR t.value LIKE ? OR t.name LIKE ? ORDER BY t.hits DESC,t.first DESC LIMIT 400", q ?? "", like, like), updates = Store.Db.Query("SELECT id,t,version,origin,state FROM rulesets ORDER BY id DESC LIMIT 20"), feeds = FeedInfo() }; }
        object[] Cves(AppInfo a)
        {
            if (cves.Count == 0) return new object[0]; object[] r; var k = a.Id + "|" + a.Version; lock (cveOf) if (cveOf.TryGetValue(k, out r)) return r; r = cves.Select(c => new { c, m = c.R.Select(x => IntelParse.Match(x, a.Name, a.Publisher, a.Version)).DefaultIfEmpty(0).Max() }).Where(x => x.m > 0).OrderByDescending(x => x.m).ThenByDescending(x => x.c.Score).Take(40).Select(x => (object)new { id = x.c.Id, text = Util.Short(x.c.Text, 400), score = x.c.Score, exploited = x.c.Exploited, sure = x.m == 2 }).ToArray(); lock (cveOf) cveOf[k] = r; return r;
        }
        int CveCount(AppInfo a) { return Cves(a).Length; }
        void IntelCare() { Store.Db.Exec("DELETE FROM ti WHERE expires<? AND state='non verifie'", Util.Now - 30L * 86400000); if (ti.Values.Any(i => i.Expires <= Util.Now)) LoadIntel(); }
    }

    /// <summary>Chaîne logicielle : de quoi un programme dépend, et nomenclatures SPDX / CycloneDX.</summary>
    public static class Supply
    {
        public static object[] Deps(string path)
        {
            var r = new List<object>(); try
            {
                if (!File.Exists(path)) return r.ToArray(); var dir = Path.GetDirectoryName(path); byte[] b; using (var f = Crypto.Open(path)) { b = new byte[(int)Math.Min(f.Length, 48 << 20)]; int n = 0, k; while (n < b.Length && (k = f.Read(b, n, b.Length - n)) > 0) n += k; } var pe = PeFile.Parse(b, b.Length); if (pe != null) foreach (var d in pe.Dlls.Distinct().Take(80)) { var loc = Path.Combine(dir, d); bool own = File.Exists(loc); var sys = Path.Combine(Paths.Windows, "System32", d); var p = own ? loc : File.Exists(sys) ? sys : ""; if (!own && (p != "" || d.StartsWith("api-ms", StringComparison.OrdinalIgnoreCase) || d.StartsWith("ext-ms", StringComparison.OrdinalIgnoreCase))) { r.Add(new { name = d, version = "", kind = "Windows", path = p, sig = "" }); continue; } string v = "", sg = ""; if (own) { try { v = FileVersionInfo.GetVersionInfo(p).FileVersion ?? ""; } catch { } var s = Authenticode.Check(p); sg = s.Status + (s.Publisher == "" ? "" : ", " + s.Publisher); } r.Add(new { name = d, version = v, kind = own ? "fournie avec le programme" : "introuvable", path = p, sig = sg }); }
                foreach (var f in Directory.GetFiles(dir, "*.deps.json").Take(1)) foreach (var k in new Obj(new Obj(Json.Dict(File.ReadAllText(f))).Raw("libraries")).Keys.Take(120)) { var p = k.Split('/'); r.Add(new { name = p[0], version = p.Length > 1 ? p[1] : "", kind = ".NET", path = "", sig = "" }); }
                foreach (var root in new[] { dir, Path.Combine(dir, "resources", "app"), Path.Combine(dir, "resources", "app.asar.unpacked") }) { var nm = Path.Combine(root, "node_modules"); if (!Directory.Exists(nm)) continue; foreach (var d in Directory.GetDirectories(nm).Take(150)) { var pj = Path.Combine(d, "package.json"); if (!File.Exists(pj)) continue; try { var o = new Obj(Json.Dict(File.ReadAllText(pj))); r.Add(new { name = o.S("name"), version = o.S("version"), kind = "npm", path = d, sig = "" }); } catch { } } }
                foreach (var sp in new[] { Path.Combine(dir, "Lib", "site-packages"), Path.Combine(dir, "_internal") }) if (Directory.Exists(sp)) foreach (var d in Directory.GetDirectories(sp, "*.dist-info").Take(150)) { var m = Regex.Match(Path.GetFileName(d), @"^(.+)-([^-]+)\.dist-info$"); if (m.Success) r.Add(new { name = m.Groups[1].Value, version = m.Groups[2].Value, kind = "Python", path = d, sig = "" }); }
            }
            catch (Exception e) { Diag.Error("Dépendances", e); } return r.ToArray();
        }
    }

    public sealed partial class Engine
    {
        void SupplyTables() { Store.Db.Exec("CREATE TABLE IF NOT EXISTS manifests(dir TEXT, file TEXT, sha TEXT, t INTEGER, PRIMARY KEY(dir,file))"); }
        /// <summary>Nomenclature de ce PC au format public demandé.</summary>
        public string Sbom(string format)
        {
            var l = AppsNow().GroupBy(a => a.Id).Select(g => g.First()).ToList(); var iso = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"); Func<AppInfo, string> sha = a => { if (a.Exe == "") return ""; var o = Store.Db.One("SELECT sha FROM cache WHERE path=?", a.Exe.ToLowerInvariant()); return o == null ? "" : o.S("sha"); };
            if (format == "spdx") return Json.To(new Dictionary<string, object> { { "spdxVersion", "SPDX-2.3" }, { "dataLicense", "CC0-1.0" }, { "SPDXID", "SPDXRef-DOCUMENT" }, { "name", "VadMull-inventaire" }, { "documentNamespace", "urn:uuid:" + Guid.NewGuid() }, { "creationInfo", new { created = iso, creators = new[] { "Tool: VadMull-" + App.Version } } }, { "packages", l.Select((a, i) => { var d = new Dictionary<string, object> { { "SPDXID", "SPDXRef-P" + i }, { "name", a.Name }, { "versionInfo", a.Version }, { "supplier", a.Publisher == "" ? "NOASSERTION" : "Organization: " + a.Publisher }, { "downloadLocation", "NOASSERTION" }, { "filesAnalyzed", false } }; var h = sha(a); if (h != "") d["checksums"] = new[] { new { algorithm = "SHA256", checksumValue = h } }; return d; }).ToArray() }, { "relationships", l.Select((a, i) => new { spdxElementId = "SPDXRef-DOCUMENT", relationshipType = "DESCRIBES", relatedSpdxElement = "SPDXRef-P" + i }).ToArray() } });
            return Json.To(new Dictionary<string, object> { { "bomFormat", "CycloneDX" }, { "specVersion", "1.5" }, { "serialNumber", "urn:uuid:" + Guid.NewGuid() }, { "version", 1 }, { "metadata", new { timestamp = iso, tools = new[] { new { vendor = "VadMull", name = "VadMull", version = App.Version } } } }, { "components", l.Select(a => { var d = new Dictionary<string, object> { { "type", "application" }, { "name", a.Name }, { "version", a.Version } }; if (a.Publisher != "") d["publisher"] = a.Publisher; var h = sha(a); if (h != "") d["hashes"] = new[] { new { alg = "SHA-256", content = h } }; return d; }).ToArray() } });
        }
        /// <summary>Lit une nomenclature et la compare à tes logiciels et aux failles importées.</summary>
        public object SbomRead(string json)
        {
            var o = new Obj(Json.Dict(json.TrimStart('﻿'))); var comps = o.S("bomFormat") == "CycloneDX" ? o.A("components").Select(c => new AppInfo { Name = c.S("name"), Version = c.S("version"), Publisher = c.S("publisher", c.S("group")), Exe = c.A("hashes").Where(h => h.S("alg") == "SHA-256").Select(h => h.S("content")).FirstOrDefault() ?? "" }).ToList() : o.Has("spdxVersion") ? o.A("packages").Select(c => new AppInfo { Name = c.S("name"), Version = c.S("versionInfo"), Publisher = c.S("supplier").Replace("Organization: ", ""), Exe = c.A("checksums").Where(h => h.S("algorithm") == "SHA256").Select(h => h.S("checksumValue")).FirstOrDefault() ?? "" }).ToList() : null; if (comps == null) throw new Exception("Ce fichier n'est ni CycloneDX ni SPDX"); var mine = AppsNow(); return comps.Take(3000).Select(c => { c.Id = "sbom|" + c.Name; var m = mine.FirstOrDefault(a => a.Name.Equals(c.Name, StringComparison.OrdinalIgnoreCase)); var bad = c.Exe != "" && Store.Db.One("SELECT sha FROM hashes WHERE sha=? AND kind='bad'", c.Exe.ToLowerInvariant()) != null; return new { name = c.Name, version = c.Version, publisher = c.Publisher, here = m == null ? "" : m.Version, differs = m != null && m.Version != c.Version, cves = Cves(c).Length, bad }; }).ToArray();
        }
        /// <summary>Photo des programmes d'un dossier, pour voir plus tard ce qui a changé.</summary>
        public int ManifestSave(string dir) { if (!Directory.Exists(dir) || dir.Length < 6) throw new Exception("Dossier introuvable ou trop large"); int n = 0; var l = new List<Tuple<string, string>>(); foreach (var f in Walk.Files(dir, 8, () => n > 1500)) { if (!Scanner.ExeExt.Contains(Path.GetExtension(f))) continue; n++; try { long z; l.Add(Tuple.Create(f, Crypto.Sha256File(f, out z))); } catch { } } Store.Db.Tx(() => { Store.Db.Exec("DELETE FROM manifests WHERE dir=?", dir); foreach (var x in l) Store.Db.Exec("INSERT OR REPLACE INTO manifests VALUES(?,?,?,?)", dir, x.Item1, x.Item2, Util.Now); }); Log.Write("Application", "info", "Photo de " + dir + " : " + l.Count + " fichiers"); return l.Count; }
        public object ManifestCheck(string dir) { var old = Store.Db.Query("SELECT file,sha,t FROM manifests WHERE dir=?", dir); if (old.Count == 0) throw new Exception("Aucune photo de ce dossier : fais-en une d'abord"); var r = new List<object>(); var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase); foreach (var o in old) { var f = Convert.ToString(o["file"]); seen.Add(f); if (!File.Exists(f)) { r.Add(new { file = f, state = "supprimé", sig = "" }); continue; } long z; try { if (Crypto.Sha256File(f, out z) != Convert.ToString(o["sha"])) { var s = Authenticode.Check(f); r.Add(new { file = f, state = "modifié", sig = s.Status + (s.Publisher == "" ? "" : ", " + s.Publisher) }); } } catch { r.Add(new { file = f, state = "illisible", sig = "" }); } } int n = 0; foreach (var f in Walk.Files(dir, 8, () => n > 1500)) { if (!Scanner.ExeExt.Contains(Path.GetExtension(f))) continue; n++; if (!seen.Contains(f)) { var s = Authenticode.Check(f); r.Add(new { file = f, state = "nouveau", sig = s.Status + (s.Publisher == "" ? "" : ", " + s.Publisher) }); } } return new { t = old[0]["t"], total = old.Count, changes = r.ToArray() }; }
        public object SupplyInfo() { FlushEvents(); return new { changes = Store.Db.Query("SELECT t,kind,name,path,text FROM events WHERE kind IN('installation','désinstallation','mise à jour','éditeur','fichier modifié') ORDER BY id DESC LIMIT 300"), manifests = Store.Db.Query("SELECT dir,count(*) AS n,max(t) AS t FROM manifests GROUP BY dir ORDER BY t DESC LIMIT 100"), unsigned = AppsNow().Where(a => a.Exe != "" && File.Exists(a.Exe)).Select(a => new { a, c = Store.Db.One("SELECT report FROM cache WHERE path=?", a.Exe.ToLowerInvariant()) }).Where(x => x.c != null && x.c.S("report").IndexOf("Non sign", StringComparison.Ordinal) >= 0).Select(x => new { name = x.a.Name, exe = x.a.Exe, version = x.a.Version }).Take(100).ToArray() }; }
    }
}
