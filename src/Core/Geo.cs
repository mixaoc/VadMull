using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace VadMull.Core
{
    /// <summary>Lecteur de base .mmdb (format public MaxMind), sans dépendance. Le fichier est projeté en mémoire : presque aucune RAM utilisée.</summary>
    public sealed unsafe class Mmdb : IDisposable
    {
        readonly MemoryMappedFile map; readonly MemoryMappedViewAccessor v; readonly byte* d; readonly long len; readonly long nodes, data; readonly int rec, ipv; public readonly long Epoch; public readonly string Type;
        public Mmdb(string file)
        {
            len = new FileInfo(file).Length; if (len < 4096) throw new Exception("Base trop petite"); map = MemoryMappedFile.CreateFromFile(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, false); v = map.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read); byte* p = null; v.SafeMemoryMappedViewHandle.AcquirePointer(ref p); d = p;
            var mark = new byte[] { 0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D, 0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D }; long m = -1; for (long i = len - mark.Length; i >= Math.Max(0, len - 131072); i--) { int k = 0; while (k < mark.Length && d[i + k] == mark[k]) k++; if (k == mark.Length) { m = i + k; break; } }
            if (m < 0) { Dispose(); throw new Exception("Ce n'est pas une base .mmdb"); } long o = m; var meta = new Obj(Dec(ref o, m, 0)); nodes = meta.L("node_count"); rec = meta.I("record_size"); ipv = meta.I("ip_version"); Epoch = meta.L("build_epoch"); Type = meta.S("database_type"); data = rec / 4 * nodes + 16; if (rec != 24 && rec != 28 && rec != 32 || nodes <= 0 || data >= len) { Dispose(); throw new Exception("Base abîmée"); }
        }
        byte At(long o) { if (o < 0 || o >= len) throw new Exception("Base abîmée"); return d[o]; }
        long Num(long o, int n) { long r = 0; for (int i = 0; i < n; i++) r = r << 8 | At(o + i); return r; }
        object Dec(ref long o, long b, int depth)
        {
            if (depth > 32) throw new Exception("Base abîmée"); int c = At(o++), t = c >> 5; if (t == 1) { int s = (c >> 3) & 3; long p = s == 3 ? Num(o, 4) : s == 0 ? ((long)(c & 7) << 8 | At(o)) : s == 1 ? (((long)(c & 7) << 16 | Num(o, 2)) + 2048) : (((long)(c & 7) << 24 | Num(o, 3)) + 526336); o += s == 3 ? 4 : s + 1; long q = b + p; return Dec(ref q, b, depth + 1); }
            if (t == 0) t = At(o++) + 7; int n = c & 31; if (n == 29) n = 29 + At(o++); else if (n == 30) { n = 285 + (int)Num(o, 2); o += 2; } else if (n == 31) { n = 65821 + (int)Num(o, 3); o += 3; }
            if (t == 7) { var r = new Dictionary<string, object>(); for (int i = 0; i < n; i++) { var k = Convert.ToString(Dec(ref o, b, depth + 1)); r[k] = Dec(ref o, b, depth + 1); } return r; }
            if (t == 11) { var r = new List<object>(); for (int i = 0; i < n; i++) r.Add(Dec(ref o, b, depth + 1)); return r; }
            if (t == 14) return n != 0; if (n > 65536 || o + n > len) throw new Exception("Base abîmée"); long x = o; o += n; if (t == 2) { var s = new byte[n]; for (int i = 0; i < n; i++) s[i] = d[x + i]; return Encoding.UTF8.GetString(s); } if (t == 3) return BitConverter.Int64BitsToDouble(Num(x, 8)); if (t == 15) return (double)BitConverter.ToSingle(BitConverter.GetBytes((int)Num(x, 4)), 0); if (t == 5 || t == 6 || t == 9) return Num(x, n); if (t == 8) return (long)(int)Num(x, n); return null;
        }
        long Child(long n, int bit) { if (rec == 24) return Num(n * 6 + 3 * bit, 3); if (rec == 32) return Num(n * 8 + 4 * bit, 4); long o = n * 7; int mid = At(o + 3); return bit == 0 ? (long)(mid >> 4) << 24 | Num(o, 3) : (long)(mid & 15) << 24 | Num(o + 4, 3); }
        public Obj Lookup(string ip)
        {
            IPAddress a; if (!IPAddress.TryParse(ip, out a)) return null; if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4(); var b = a.GetAddressBytes(); if (b.Length == 16 && ipv == 4) return null; if (b.Length == 4 && ipv == 6) b = new byte[12].Concat(b).ToArray(); long n = 0; for (int i = 0; i < b.Length * 8 && n < nodes; i++) n = Child(n, (b[i / 8] >> (7 - i % 8)) & 1); if (n <= nodes) return null; long o = data + n - nodes - 16; return new Obj(Dec(ref o, data, 0));
        }
        /// <summary>Positions présentes dans la base, arrondies au degré : elles dessinent les continents en pointillés.</summary>
        public List<double[]> Dots(Func<bool> stop)
        {
            var cells = new Dictionary<int, int>(); long o = data, end = len - 200; int bad = 0; while (o < end && !stop()) { object x; long s = o; try { x = Dec(ref o, data, 0); } catch { o = s + 1; if (++bad > 1000) break; continue; } var m = x as IDictionary<string, object>; if (m == null) continue; var e = new Obj(m); var l = e.Has("location") ? e.O("location") : e; if (!l.Has("latitude") || !l.Has("longitude")) continue; int la = (int)Math.Round(l.D("latitude")), lo = (int)Math.Round(l.D("longitude")); if (la < -60 || la > 84 || la == 0 && lo == 0) continue; int k = (la + 90) * 400 + lo + 180, c; cells.TryGetValue(k, out c); cells[k] = c + 1; }
            return cells.Select(c => new double[] { c.Key / 400 - 90, c.Key % 400 - 180 }).ToList();
        }
        public void Dispose() { try { v.SafeMemoryMappedViewHandle.ReleasePointer(); v.Dispose(); map.Dispose(); } catch { } }
    }

    public class IpInfo { public string Ip = "", Cc = "", Tz = "", Host = "", Org = "", Net = "", Abuse = ""; public double Lat, Lon; public bool Located; public int Ping = -2; public long PingAt, HostAt; }

    /// <summary>Tout sur une adresse IP. Pays et position : base locale, rien n'est envoyé. Ping : vers l'adresse déjà contactée. Fournisseur : registre officiel, à la demande.</summary>
    public sealed class Geo : IDisposable
    {
        readonly ConcurrentDictionary<string, IpInfo> all = new ConcurrentDictionary<string, IpInfo>(); Mmdb db; public string File = ""; public string Problem = ""; readonly Store store; readonly SemaphoreSlim gate = new SemaphoreSlim(8); long whoAt; readonly ConcurrentDictionary<string, byte> asked = new ConcurrentDictionary<string, byte>(); List<double[]> dots; readonly object L = new object();
        public Geo(Store s) { store = s; Diag.Try("Géolocalisation", Open); }
        public static IEnumerable<string> Candidates() { yield return Path.Combine(Paths.Data, "geo.mmdb"); foreach (var u in Autoruns.UserDirs()) { var d = Path.Combine(u, @"AppData\Local\camoufox\camoufox\Cache\geoip\mmdb"); string[] f = null; try { if (Directory.Exists(d)) f = Directory.GetFiles(d, "*.mmdb"); } catch { } if (f != null) foreach (var x in f) yield return x; yield return Path.Combine(u, @"AppData\Local\Programs\Session\resources\dynamic_assets\GeoLite2-Country.mmdb"); } }
        void Open() { lock (L) { if (db != null) db.Dispose(); db = null; File = ""; foreach (var f in Candidates()) if (System.IO.File.Exists(f)) try { var m = new Mmdb(f); if (m.Type.IndexOf("City", StringComparison.OrdinalIgnoreCase) < 0 && m.Type.IndexOf("Country", StringComparison.OrdinalIgnoreCase) < 0) { m.Dispose(); continue; } db = m; File = f; break; } catch (Exception e) { Problem = e.Message; } all.Clear(); dots = null; } }
        public bool Ready { get { return db != null; } }
        public long Epoch { get { return db == null ? 0 : db.Epoch * 1000; } }
        public void Import(string file) { using (var t = new Mmdb(file)) { } var dst = Path.Combine(Paths.Data, "geo.mmdb"); lock (L) { if (db != null) { db.Dispose(); db = null; } System.IO.File.Copy(file, dst, true); } Open(); }
        public IpInfo Of(string ip)
        {
            return all.GetOrAdd(ip, k => { if (all.Count > 6000) all.Clear(); var i = new IpInfo { Ip = k }; try { lock (L) { var r = db == null ? null : db.Lookup(k); if (r != null) { i.Cc = r.O("country").S("iso_code"); if (i.Cc == "") i.Cc = r.O("registered_country").S("iso_code"); var l = r.O("location"); if (l.Has("latitude")) { i.Lat = l.D("latitude"); i.Lon = l.D("longitude"); i.Located = true; } i.Tz = l.S("time_zone"); } } } catch (Exception e) { Diag.Error("IP", e); } var o = store.Db.One("SELECT org,net,abuse FROM ipinfo WHERE ip=?", k); if (o != null) { i.Org = o.S("org"); i.Net = o.S("net"); i.Abuse = o.S("abuse"); } return i; });
        }
        /// <summary>Ping et nom, au plus une fois par minute et par adresse, 8 à la fois.</summary>
        public void Refresh(IpInfo i, bool ping, bool name, bool who = false)
        {
            if (who && i.Org == "" && Util.Now - whoAt > 1500 && asked.TryAdd(i.Ip, 1)) { whoAt = Util.Now; Task.Run(() => { try { Whois(i.Ip); } catch (Exception e) { Diag.Error("Fournisseur", e); } }); }
            if (ping && Util.Now - i.PingAt > 60000) { i.PingAt = Util.Now; Task.Run(async () => { await gate.WaitAsync(); try { using (var p = new Ping()) { var r = await p.SendPingAsync(i.Ip, 1500); i.Ping = r.Status == IPStatus.Success ? (int)r.RoundtripTime : -1; } } catch { i.Ping = -1; } finally { gate.Release(); } }); }
            if (name && i.Host == "" && Util.Now - i.HostAt > 3600000) { i.HostAt = Util.Now; Task.Run(async () => { await gate.WaitAsync(); try { var h = await System.Net.Dns.GetHostEntryAsync(i.Ip); if (h.HostName != i.Ip) i.Host = h.HostName; } catch { } finally { gate.Release(); } }); }
        }
        public List<double[]> Dots() { lock (L) { if (dots != null) return dots; if (db == null) return new List<double[]>(); var w = System.Diagnostics.Stopwatch.StartNew(); return dots = db.Dots(() => w.ElapsedMilliseconds > 20000); } }
        static readonly HashSet<string> Rir = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net" };
        /// <summary>Fournisseur d'une adresse, demandé au registre officiel (ARIN, RIPE, APNIC, LACNIC, AFRINIC). L'adresse, et rien d'autre, est envoyée.</summary>
        public IpInfo Whois(string ip)
        {
            if (!Native.IsPublic(ip)) throw new Exception("Adresse locale : aucun fournisseur"); ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; var u = new Uri("https://rdap.arin.net/registry/ip/" + ip); string j = null;
            for (int i = 0; i < 5 && j == null; i++) { if (u.Scheme != "https" || !Rir.Contains(u.Host)) throw new Exception("Registre non reconnu : " + u.Host); var q = (HttpWebRequest)WebRequest.Create(u); q.Timeout = 12000; q.ReadWriteTimeout = 12000; q.AllowAutoRedirect = false; q.Accept = "application/rdap+json"; q.UserAgent = "rdap-client"; HttpWebResponse r; try { r = (HttpWebResponse)q.GetResponse(); } catch (WebException e) { throw new Exception("Registre injoignable : " + e.Message); } using (r) { int c = (int)r.StatusCode; if (c >= 300 && c < 400) { u = new Uri(u, r.Headers["Location"]); continue; } using (var s = new StreamReader(r.GetResponseStream(), Encoding.UTF8)) { var b = new char[1 << 20]; int n = s.ReadBlock(b, 0, b.Length); j = new string(b, 0, n); } } }
            if (j == null) throw new Exception("Trop de redirections"); var o = new Obj(Json.Dict(j)); var x = Of(ip); x.Net = o.S("startAddress") + " – " + o.S("endAddress") + "  " + o.S("name"); string org = "", abuse = ""; Action<List<Obj>> walk = null; walk = l => { foreach (var e in l) { var roles = e.Strings("roles"); string fn = "", mail = ""; var vc = e.Raw("vcardArray") as System.Collections.IList; if (vc != null && vc.Count > 1) foreach (System.Collections.IList f in (System.Collections.IList)vc[1]) if (f.Count > 3) { var n = Convert.ToString(f[0]); if (n == "fn") fn = Convert.ToString(f[3]); if (n == "email") mail = Convert.ToString(f[3]); } if (roles.Contains("registrant") && org == "") org = fn; if (roles.Contains("abuse") && abuse == "") abuse = mail; walk(e.A("entities")); } }; walk(o.A("entities")); if (org == "") { var rem = o.A("remarks").SelectMany(r => r.Strings("description")).FirstOrDefault(); org = string.IsNullOrEmpty(rem) ? o.S("name") : rem; } x.Org = org; x.Abuse = abuse; if (x.Cc == "") x.Cc = o.S("country"); store.Db.Exec("INSERT OR REPLACE INTO ipinfo VALUES(?,?,?,?,?)", ip, x.Org, x.Net, x.Abuse, Util.Now); return x;
        }
        public void Dispose() { lock (L) if (db != null) { db.Dispose(); db = null; } }
    }

    /// <summary>Sites qui imitent une marque connue. Reste local : seul le nom demandé par le PC est regardé.</summary>
    public static class Phish
    {
        static readonly Dictionary<string, string[]> Brands = new Dictionary<string, string[]> { { "paypal", new[] { "paypal.com", "paypalobjects.com", "paypal.me", "paypalcorp.com" } }, { "microsoft", new[] { "microsoft.com", "microsoftonline.com", "microsoft365.com", "microsoftedge.com", "microsoftapp.net" } }, { "google", new[] { "google.com", "googleapis.com", "googleusercontent.com", "googlevideo.com", "googletagmanager.com", "googlesyndication.com", "googleadservices.com", "google-analytics.com" } }, { "amazon", new[] { "amazon.com", "amazon.fr", "amazonaws.com", "amazonvideo.com", "amazon-adsystem.com" } }, { "facebook", new[] { "facebook.com", "facebook.net" } }, { "instagram", new[] { "instagram.com" } }, { "netflix", new[] { "netflix.com", "netflix.net" } }, { "steamcommunity", new[] { "steamcommunity.com", "steamcommunity-a.akamaihd.net" } }, { "steampowered", new[] { "steampowered.com" } }, { "discord", new[] { "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discord.dev" } }, { "binance", new[] { "binance.com", "binance.org" } }, { "coinbase", new[] { "coinbase.com" } }, { "metamask", new[] { "metamask.io" } }, { "roblox", new[] { "roblox.com" } }, { "epicgames", new[] { "epicgames.com", "epicgames.dev" } }, { "telegram", new[] { "telegram.org", "telegram.me" } }, { "whatsapp", new[] { "whatsapp.com", "whatsapp.net" } }, { "leboncoin", new[] { "leboncoin.fr" } }, { "impots", new[] { "impots.gouv.fr" } }, { "laposte", new[] { "laposte.fr", "laposte.net" } }, { "chronopost", new[] { "chronopost.fr" } }, { "creditagricole", new[] { "credit-agricole.fr" } }, { "labanquepostale", new[] { "labanquepostale.fr" } }, { "boursorama", new[] { "boursorama.com" } } };
        static readonly string[] Bait = { "login", "log-in", "signin", "secure", "verif", "account", "compte", "support", "update", "wallet", "bonus", "gift", "nitro", "free", "connexion", "confirm", "unlock", "billing", "paiement", "remboursement" };
        static string Fold(string s) { return s.Replace("0", "o").Replace("1", "l").Replace("3", "e").Replace("5", "s").Replace("rn", "m").Replace("vv", "w").Replace("-", ""); }
        static int Dist(string a, string b) { if (Math.Abs(a.Length - b.Length) > 1) return 9; var p = new int[b.Length + 1]; for (int j = 0; j <= b.Length; j++) p[j] = j; for (int i = 1; i <= a.Length; i++) { int prev = p[0]; p[0] = i; for (int j = 1; j <= b.Length; j++) { int t = p[j]; p[j] = Math.Min(Math.Min(p[j] + 1, p[j - 1] + 1), prev + (a[i - 1] == b[j - 1] ? 0 : 1)); prev = t; } } return p[b.Length]; }
        static readonly HashSet<string> Fine = new HashSet<string> { "paypay", "discards", "records", "telegraf", "impost", "imports", "robux", "finance", "goggle", "lapost" };
        /// <returns>raison, ou null si rien d'anormal</returns>
        public static string Check(string host)
        {
            host = (host ?? "").TrimEnd('.').ToLowerInvariant(); var p = host.Split('.'); if (p.Length < 2 || host.Length > 200) return null; foreach (var b in Brands.Values) foreach (var d in b) if (host == d || host.EndsWith("." + d)) return null; var label = p[p.Length - 2]; if (label.Length <= 3 && p.Length > 2) label = p[p.Length - 3]; string uni = label; bool puny = label.StartsWith("xn--"); if (puny) try { uni = new System.Globalization.IdnMapping().GetUnicode(label); } catch { }
            var ascii = new string(uni.Normalize(NormalizationForm.FormD).Select(c => c == 'а' ? 'a' : c == 'е' ? 'e' : c == 'о' ? 'o' : c == 'р' ? 'p' : c == 'с' ? 'c' : c == 'і' ? 'i' : c == 'ѕ' ? 's' : c).Where(c => c < 128).ToArray()); foreach (var b in Brands.Keys) { if (puny && ascii.Replace("-", "").Contains(b)) return "Imite « " + b + " » avec des lettres étrangères"; if (b.Length < 6 || Fine.Contains(label)) continue; var f = Fold(label); if (label != b && f == Fold(b)) return "Imite « " + b + " » en changeant des lettres"; if (label != b && Dist(label, b) == 1) return "Nom presque identique à « " + b + " »"; if (label != b && label.Contains(b) && Bait.Any(label.Contains)) return "Utilise « " + b + " » avec un mot piège"; }
            return null;
        }
    }
}
