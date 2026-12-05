using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VadMull.Core
{
    // ==================================================================== lecture des exécutables
    public class PeSection { public string Name; public uint VSize, RawSize, RawPtr, VAddr, Flags; public double Entropy; }
    public class PeFile
    {
        public bool Is64, IsDll, IsDriver, IsNet, HasDebug, HasTls, HasSig, HasRes; public int Subsystem; public uint TimeStamp, EntryRva, Checksum;
        public List<PeSection> Sections = new List<PeSection>(); public List<string> Dlls = new List<string>(); public HashSet<string> Imports = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public long OverlaySize; public double OverlayEntropy; public int Exports; public string EntrySection = "";

        public static double Entropy(byte[] b, long off, long len)
        {
            if (len <= 0) return 0; var c = new int[256]; long end = Math.Min(b.Length, off + len), n = end - off; if (n <= 0) return 0;
            for (long i = off; i < end; i++) c[b[i]]++;
            double e = 0; foreach (int x in c) if (x > 0) { double p = (double)x / n; e -= p * Math.Log(p, 2); }
            return e;
        }
        public static PeFile Parse(byte[] b, long fileSize)
        {
            try
            {
                if (b.Length < 512 || b[0] != 'M' || b[1] != 'Z') return null;
                int o = BitConverter.ToInt32(b, 0x3C); if (o <= 0 || o + 264 > b.Length || BitConverter.ToUInt32(b, o) != 0x4550) return null;
                var p = new PeFile(); int ns = BitConverter.ToUInt16(b, o + 6); p.TimeStamp = BitConverter.ToUInt32(b, o + 8); int os = BitConverter.ToUInt16(b, o + 20); p.IsDll = (BitConverter.ToUInt16(b, o + 22) & 0x2000) != 0;
                int h = o + 24; p.Is64 = BitConverter.ToUInt16(b, h) == 0x20b; p.EntryRva = BitConverter.ToUInt32(b, h + 16); p.Checksum = BitConverter.ToUInt32(b, h + 64); p.Subsystem = BitConverter.ToUInt16(b, h + 68); p.IsDriver = p.Subsystem == 1;
                int dd = h + (p.Is64 ? 112 : 96);
                Func<int, uint> dir = i => dd + i * 8 + 8 <= b.Length ? BitConverter.ToUInt32(b, dd + i * 8) : 0;
                p.HasSig = dir(4) != 0; p.HasDebug = dir(6) != 0; p.HasTls = dir(9) != 0; p.IsNet = dir(14) != 0; p.HasRes = dir(2) != 0;
                long end = 0;
                for (int i = 0; i < ns && i < 96; i++)
                {
                    int s = h + os + i * 40; if (s + 40 > b.Length) break;
                    var sec = new PeSection { Name = Encoding.ASCII.GetString(b, s, 8).TrimEnd('\0'), VSize = BitConverter.ToUInt32(b, s + 8), VAddr = BitConverter.ToUInt32(b, s + 12), RawSize = BitConverter.ToUInt32(b, s + 16), RawPtr = BitConverter.ToUInt32(b, s + 20), Flags = BitConverter.ToUInt32(b, s + 36) };
                    sec.Entropy = Entropy(b, sec.RawPtr, Math.Min((long)sec.RawSize, 4 << 20)); p.Sections.Add(sec); end = Math.Max(end, (long)sec.RawPtr + sec.RawSize);
                    if (p.EntryRva >= sec.VAddr && p.EntryRva < sec.VAddr + Math.Max(sec.VSize, sec.RawSize)) p.EntrySection = sec.Name;
                }
                Func<uint, long> off = rva => { foreach (var s in p.Sections) if (rva >= s.VAddr && rva < s.VAddr + Math.Max(s.VSize, s.RawSize)) { long x = (long)s.RawPtr + (rva - s.VAddr); return x < b.Length ? x : -1; } return -1; };
                Func<long, string> str = x => { if (x < 0 || x >= b.Length) return ""; int n = 0; while (n < 128 && x + n < b.Length && b[x + n] != 0) n++; return Encoding.ASCII.GetString(b, (int)x, n); };
                long im = dir(1) == 0 ? -1 : off(dir(1));
                for (int i = 0; im > 0 && i < 256 && im + i * 20 + 20 <= b.Length; i++)
                {
                    long e = im + i * 20; uint orig = BitConverter.ToUInt32(b, (int)e), nm = BitConverter.ToUInt32(b, (int)e + 12), ft = BitConverter.ToUInt32(b, (int)e + 16); if (nm == 0) break;
                    p.Dlls.Add(str(off(nm)).ToLowerInvariant()); long th = off(orig != 0 ? orig : ft); int step = p.Is64 ? 8 : 4;
                    for (int k = 0; th > 0 && k < 4096 && th + step <= b.Length; k++, th += step)
                    {
                        ulong v = p.Is64 ? BitConverter.ToUInt64(b, (int)th) : BitConverter.ToUInt32(b, (int)th); if (v == 0) break;
                        if ((v & (p.Is64 ? 0x8000000000000000UL : 0x80000000UL)) != 0) continue; var n = str(off((uint)v) + 2); if (n.Length > 1) p.Imports.Add(n);
                    }
                }
                long ex = dir(0) == 0 ? -1 : off(dir(0)); if (ex > 0 && ex + 28 < b.Length) p.Exports = (int)Math.Min(65535, BitConverter.ToUInt32(b, (int)ex + 24));
                long certEnd = p.HasSig ? dir(4) : 0; if (certEnd > end || certEnd == 0) { long stop = certEnd > 0 ? certEnd : fileSize; if (stop > end) { p.OverlaySize = stop - end; p.OverlayEntropy = end < b.Length ? Entropy(b, end, Math.Min(p.OverlaySize, 1 << 20)) : 0; } }
                return p;
            }
            catch { return null; }
        }
        bool Has(params string[] n) { return n.Any(x => Imports.Contains(x) || Imports.Contains(x + "A") || Imports.Contains(x + "W")); }
        public bool Injection { get { return Has("WriteProcessMemory", "NtWriteVirtualMemory") && Has("CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "RtlCreateUserThread"); } }
        public bool Keylog { get { return Has("SetWindowsHookEx", "GetAsyncKeyState", "RegisterRawInputDevices") && Has("GetForegroundWindow"); } }
        public bool Network { get { return Dlls.Any(d => d == "ws2_32.dll" || d == "wininet.dll" || d == "winhttp.dll" || d == "urlmon.dll"); } }
        public bool AntiDebug { get { return Has("IsDebuggerPresent") && Has("CheckRemoteDebuggerPresent", "NtQueryInformationProcess"); } }
        public bool ScreenCap { get { return Has("BitBlt") && Has("GetDC", "GetWindowDC", "CreateDC"); } }
        public bool CryptApi { get { return Has("CryptEncrypt", "BCryptEncrypt", "CryptGenKey"); } }
        public bool EnumFiles { get { return Has("FindFirstFile", "FindFirstFileEx") && Has("FindNextFile"); } }
        public bool RegWrite { get { return Has("RegSetValueEx", "RegSetKeyValue"); } }
        public bool SvcCreate { get { return Has("CreateService"); } }
        public bool DynApi { get { return Has("GetProcAddress") && Has("LoadLibrary", "LoadLibraryEx"); } }
        public bool Priv { get { return Has("AdjustTokenPrivileges"); } }

        /// <summary>Caractéristiques numériques utilisées par l'IA locale.</summary>
        public double[] Features(long size)
        {
            double b = 1; var code = Sections.Where(s => (s.Flags & 0x20000000) != 0).ToList(); Func<bool, double> B = v => v ? 1 : 0;
            return new[] {
                Math.Log(size + 1, 2), Sections.Count, Sections.Count == 0 ? 0 : Sections.Max(s => s.Entropy), Sections.Count == 0 ? 0 : Sections.Average(s => s.Entropy),
                code.Count, code.Count == 0 ? 0 : code.Max(s => s.Entropy), Sections.Count(s => (s.Flags & 0xA0000000) == 0xA0000000), Sections.Count(s => s.RawSize == 0 && s.VSize > 0),
                Dlls.Count, Math.Log(Imports.Count + 1, 2), Math.Log(Exports + 1, 2), Math.Log(OverlaySize + 1, 2), OverlayEntropy,
                B(Is64), B(IsDll), B(IsNet), B(HasDebug), B(HasTls), B(HasRes), Subsystem, B(Checksum != 0),
                B(Injection), B(Keylog), B(Network), B(AntiDebug), B(ScreenCap), B(CryptApi), B(EnumFiles), B(RegWrite), B(SvcCreate), B(DynApi), B(Priv),
                B(EntrySection == ".text" || EntrySection == "" || EntrySection == "CODE"), Sections.Count(s => !Regex.IsMatch(s.Name, @"^[\.\w$/@]{1,8}$")) * b };
        }
        static readonly Regex Packer = new Regex(@"^(UPX\d|\.?aspack|\.adata|\.vmp\d|\.themida|\.winlice|\.MPRESS\d|\.petite|\.enigma\d|PEC2|\.nsp\d|\.perplex)", RegexOptions.IgnoreCase);
        public string PackerName { get { var s = Sections.FirstOrDefault(x => Packer.IsMatch(x.Name)); return s == null ? null : s.Name; } }
    }

    // ==================================================================== règles
    public class Pat { public string Text, Hex; public byte[] Bytes; }
    public class Rule
    {
        public string Id, Name, Category, Condition, Kind; public int Score; public bool Confirm; public List<byte[]> Patterns = new List<byte[]>(); public List<Regex> Regexes = new List<Regex>(); public int Need;
    }
    /// <summary>Moteur de règles : recherche simultanée de tous les motifs (Aho-Corasick), sans tenir compte des majuscules.</summary>
    public class RuleSet
    {
        public string Version = "vide"; public List<Rule> Rules = new List<Rule>(); public int PatternCount;
        int[] next; List<int>[] outp; readonly List<Tuple<Rule, int>> owner = new List<Tuple<Rule, int>>();
        static byte Low(byte b) { return b >= 65 && b <= 90 ? (byte)(b + 32) : b; }

        public static RuleSet Load(string json)
        {
            var o = new Obj(Json.Dict(json)); var rs = new RuleSet { Version = o.S("version", "?") };
            foreach (var r in o.A("rules"))
            {
                var x = new Rule { Id = r.S("id"), Name = r.S("name"), Category = r.S("category", "malware"), Kind = r.S("kind", "any"), Score = r.I("score", 20), Confirm = r.B("confirm"), Condition = r.S("need", "all") };
                if (x.Id == "") throw new Exception("Règle sans identifiant");
                if (x.Score < 0 || x.Score > 100) throw new Exception("Score invalide : " + x.Id);
                foreach (var t in r.Strings("text")) { if (t.Length < 4) throw new Exception("Motif trop court : " + x.Id); x.Patterns.Add(Encoding.UTF8.GetBytes(t)); }
                foreach (var t in r.Strings("wide")) { if (t.Length < 4) throw new Exception("Motif trop court : " + x.Id); x.Patterns.Add(Encoding.Unicode.GetBytes(t)); }
                foreach (var t in r.Strings("hex")) { var b = Crypto.UnHex(t); if (b.Length < 4) throw new Exception("Motif trop court : " + x.Id); x.Patterns.Add(b); }
                foreach (var t in r.Strings("regex")) x.Regexes.Add(new Regex(t, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250)));
                int total = x.Patterns.Count + x.Regexes.Count; if (total == 0) throw new Exception("Règle vide : " + x.Id);
                int n; x.Need = x.Condition == "all" ? total : x.Condition == "any" ? 1 : int.TryParse(x.Condition, out n) ? n : total;
                rs.Rules.Add(x);
            }
            if (rs.Rules.Select(r => r.Id).Distinct().Count() != rs.Rules.Count) throw new Exception("Identifiants de règle en double");
            rs.Build(); return rs;
        }
        void Build()
        {
            var nodes = new List<int[]>(); var outs = new List<List<int>>(); Func<int> add = () => { var a = new int[256]; for (int i = 0; i < 256; i++) a[i] = -1; nodes.Add(a); outs.Add(null); return nodes.Count - 1; }; add();
            foreach (var r in Rules) for (int k = 0; k < r.Patterns.Count; k++)
                {
                    int s = 0; foreach (var raw in r.Patterns[k]) { var c = Low(raw); if (nodes[s][c] < 0) nodes[s][c] = add(); s = nodes[s][c]; }
                    if (outs[s] == null) outs[s] = new List<int>(); outs[s].Add(owner.Count); owner.Add(Tuple.Create(r, k));
                }
            PatternCount = owner.Count; var fail = new int[nodes.Count]; var q = new Queue<int>();
            for (int c = 0; c < 256; c++) { int v = nodes[0][c]; if (v < 0) nodes[0][c] = 0; else q.Enqueue(v); }
            while (q.Count > 0)
            {
                int u = q.Dequeue();
                for (int c = 0; c < 256; c++)
                {
                    int v = nodes[u][c]; if (v < 0) { nodes[u][c] = nodes[fail[u]][c]; continue; }
                    fail[v] = nodes[fail[u]][c]; if (outs[fail[v]] != null) { if (outs[v] == null) outs[v] = new List<int>(); outs[v].AddRange(outs[fail[v]]); }
                    q.Enqueue(v);
                }
            }
            next = new int[nodes.Count * 256]; for (int i = 0; i < nodes.Count; i++) for (int c = 0; c < 256; c++) next[i * 256 + c] = nodes[i][Low((byte)c)];
            outp = outs.ToArray();
        }
        public List<Finding> Match(byte[] b, int len, string kind)
        {
            var hits = new Dictionary<Rule, HashSet<int>>(); int s = 0;
            if (owner.Count > 0) for (int i = 0; i < len; i++)
                {
                    s = next[s * 256 + b[i]]; var o = outp[s]; if (o == null) continue;
                    foreach (int id in o) { var w = owner[id]; HashSet<int> h; if (!hits.TryGetValue(w.Item1, out h)) hits[w.Item1] = h = new HashSet<int>(); h.Add(w.Item2); }
                }
            var r = new List<Finding>(); string txt = null;
            foreach (var rule in Rules)
            {
                if (rule.Kind != "any" && rule.Kind != kind) continue;
                HashSet<int> h; int n = hits.TryGetValue(rule, out h) ? h.Count : 0;
                if (rule.Regexes.Count > 0 && n + rule.Regexes.Count >= rule.Need)
                {
                    if (txt == null) { txt = Encoding.UTF8.GetString(b, 0, Math.Min(len, 1 << 20)); if (txt.Length > 4 && txt.Count(c => c == '\0') > txt.Length / 4) txt = Encoding.Unicode.GetString(b, 0, Math.Min(len, 1 << 20)); }
                    foreach (var x in rule.Regexes) try { if (x.IsMatch(txt)) n++; } catch (RegexMatchTimeoutException) { }
                }
                if (n >= rule.Need) r.Add(new Finding(rule.Id, "règle", rule.Name, rule.Score, rule.Confirm));
            }
            return r;
        }
    }

    // ==================================================================== IA locale
    /// <summary>Forêt d'isolement : apprend à quoi ressemblent les programmes sains de CE PC, puis mesure l'écart. Tourne hors ligne, en quelques microsecondes.</summary>
    public class IsolationForest
    {
        class Node { public int F = -1, L, R; public double V; public int Size; }
        List<List<Node>> trees = new List<List<Node>>(); int sample; public int Trained;
        static double C(double n) { return n <= 1 ? 0 : n == 2 ? 1 : 2 * (Math.Log(n - 1) + 0.5772156649) - 2 * (n - 1) / n; }
        public static IsolationForest Train(List<double[]> data, int nTrees = 120, int sampleSize = 256, int seed = 7)
        {
            var f = new IsolationForest { sample = Math.Min(sampleSize, data.Count), Trained = data.Count }; var rnd = new Random(seed); int max = (int)Math.Ceiling(Math.Log(Math.Max(2, f.sample), 2));
            for (int t = 0; t < nTrees; t++)
            {
                var idx = Enumerable.Range(0, data.Count).ToArray(); for (int i = 0; i < f.sample; i++) { int j = rnd.Next(i, idx.Length); int x = idx[i]; idx[i] = idx[j]; idx[j] = x; }
                var nodes = new List<Node>(); f.Grow(nodes, idx.Take(f.sample).Select(i => data[i]).ToList(), 0, max, rnd); f.trees.Add(nodes);
            }
            return f;
        }
        int Grow(List<Node> n, List<double[]> d, int depth, int max, Random r)
        {
            int me = n.Count; var nd = new Node { Size = d.Count }; n.Add(nd); if (depth >= max || d.Count <= 1) return me;
            var can = Enumerable.Range(0, d[0].Length).Where(i => { double a = d[0][i]; return d.Any(x => x[i] != a); }).ToList(); if (can.Count == 0) return me;
            int f = can[r.Next(can.Count)]; double lo = d.Min(x => x[f]), hi = d.Max(x => x[f]), v = lo + r.NextDouble() * (hi - lo);
            var left = d.Where(x => x[f] < v).ToList(); var right = d.Where(x => x[f] >= v).ToList(); if (left.Count == 0 || right.Count == 0) return me;
            nd.F = f; nd.V = v; nd.L = Grow(n, left, depth + 1, max, r); nd.R = Grow(n, right, depth + 1, max, r); return me;
        }
        /// <returns>0 à 1 ; vers 0,5 = banal, au-delà de 0,62 = très inhabituel</returns>
        public double Score(double[] x)
        {
            if (trees.Count == 0) return 0; double sum = 0;
            foreach (var t in trees) { int i = 0, d = 0; while (t[i].F >= 0) { i = x[t[i].F] < t[i].V ? t[i].L : t[i].R; d++; } sum += d + C(t[i].Size); }
            return Math.Pow(2, -(sum / trees.Count) / C(sample));
        }
        public string Save() { return Json.To(new Dictionary<string, object> { { "s", sample }, { "n", Trained }, { "t", trees.Select(t => t.SelectMany(x => new[] { x.F, x.V, x.L, x.R, (double)x.Size }).ToArray()).ToArray() } }); }
        public static IsolationForest Load(string s)
        {
            var o = new Obj(Json.Dict(s)); var f = new IsolationForest { sample = o.I("s"), Trained = o.I("n") };
            foreach (var t in (System.Collections.IEnumerable)o.Raw("t")) { var v = ((System.Collections.IEnumerable)t).Cast<object>().Select(Convert.ToDouble).ToArray(); var l = new List<Node>(); for (int i = 0; i + 4 < v.Length; i += 5) l.Add(new Node { F = (int)v[i], V = v[i + 1], L = (int)v[i + 2], R = (int)v[i + 3], Size = (int)v[i + 4] }); f.trees.Add(l); }
            return f;
        }
    }

    /// <summary>Apprentissage à partir des décisions validées par l'administrateur (faux positif / vraie menace). Effet borné à ±15 points.</summary>
    public class DecisionModel
    {
        public Dictionary<string, double> W = new Dictionary<string, double>(); public double Bias; public int N;
        public static DecisionModel Train(List<Tuple<List<string>, bool>> data)
        {
            var m = new DecisionModel { N = data.Count };
            for (int ep = 0; ep < 60; ep++) foreach (var d in data)
                {
                    double g = (d.Item2 ? 1 : 0) - m.P(d.Item1); m.Bias += 0.1 * g;
                    foreach (var k in d.Item1) { double w; m.W.TryGetValue(k, out w); m.W[k] = w * 0.998 + 0.1 * g; }
                }
            return m;
        }
        public double P(IEnumerable<string> f) { double z = Bias; foreach (var k in f) { double w; if (W.TryGetValue(k, out w)) z += w; } return 1 / (1 + Math.Exp(-z)); }
        public int Adjust(IEnumerable<string> f) { var l = f.Where(W.ContainsKey).ToList(); if (N < 8 || l.Count == 0) return 0; return (int)Math.Round((P(l) - 0.5) * 30); }
        public string Save() { return Json.To(new Dictionary<string, object> { { "b", Bias }, { "n", N }, { "w", W.ToDictionary(x => x.Key, x => (object)x.Value) } }); }
        public static DecisionModel Load(string s) { var o = new Obj(Json.Dict(s)); var m = new DecisionModel { Bias = o.D("b"), N = o.I("n") }; var w = o.O("w"); foreach (var k in w.Keys) m.W[k] = w.D(k); return m; }
    }

    // ==================================================================== analyse d'un fichier
    public class Scanner
    {
        public RuleSet Rules = new RuleSet(); public IsolationForest Forest; public DecisionModel Decisions; public readonly Amsi Amsi = new Amsi();
        public Func<byte[], int, string, FileReport, bool, IEnumerable<Finding>> External; public Action<FileReport> OnScanned; public bool UseAmsi = true, UseAi = true; public int MaxMb = 64; readonly Store store; public HashSet<string> TrustedPublishers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long scanned, cached; public long Scanned { get { return Interlocked.Read(ref scanned); } } public long Cached { get { return Interlocked.Read(ref cached); } }
        public Scanner(Store s) { store = s; }

        public static readonly HashSet<string> ExeExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".msi", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".pif", ".reg", ".chm", ".iso", ".img", ".docm", ".xlsm", ".pptm", ".doc", ".xls", ".zip", ".url", ".ahk", ".pyw" };
        static readonly HashSet<string> Script = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".reg", ".ahk", ".pyw", ".url" };
        public string Stamp(string path) { string u; if (Native.FileUsn(path, out u)) return "u" + u; var f = new FileInfo(path); return "d" + f.Length + ":" + f.LastWriteTimeUtc.Ticks; }
        string CacheTag { get { return Rules.Version + "/" + (Forest == null ? 0 : Forest.Trained) + "/" + (Decisions == null ? 0 : Decisions.N) + "/" + store.GetL("hash.version") + (UseAmsi ? "a" : "") + (UseAi ? "i" : ""); } }

        public FileReport Scan(string path, bool useCache = true)
        {
            var t0 = Environment.TickCount; var r = new FileReport { Path = path };
            try
            {
                var fi = new FileInfo(path); if (!fi.Exists) { r.Error = "Fichier absent"; return r; }
                r.Size = fi.Length; var stamp = Stamp(path); var tag = CacheTag;
                if (useCache)
                {
                    var c = store.Db.One("SELECT report FROM cache WHERE path=? AND stamp=? AND rules=?", path.ToLowerInvariant(), stamp, tag);
                    if (c != null) { var k = Json.From<FileReport>(c.S("report")); k.Path = path; k.FromCache = true; Interlocked.Increment(ref cached); return k; }
                }
                byte[] buf; int len; long size; r.Sha256 = null;
                using (var f = Crypto.Open(path))
                {
                    size = f.Length; len = (int)Math.Min(size, (long)MaxMb << 20); buf = new byte[len]; int n = 0; while (n < len) { int k = f.Read(buf, n, len - n); if (k <= 0) break; n += k; }
                    len = n; f.Position = 0; using (var h = System.Security.Cryptography.SHA256.Create()) r.Sha256 = Crypto.Hex(h.ComputeHash(f));
                }
                r.Size = size; Analyze(r, buf, len, path, true);
                // Si le fichier a changé pendant l'analyse, le résultat n'est pas gardé.
                if (Stamp(path) == stamp && r.Error == null)
                    store.Db.Exec("INSERT OR REPLACE INTO cache VALUES(?,?,?,?,?,?,?)", path.ToLowerInvariant(), stamp, r.Sha256, r.Size, Json.To(r), tag, Util.Now);
                Interlocked.Increment(ref scanned); var sc = OnScanned; if (sc != null && r.Error == null) try { sc(r); } catch { }
            }
            catch (UnauthorizedAccessException) { r.Error = "Accès refusé"; }
            catch (IOException e) { r.Error = "Lecture impossible : " + e.Message; }
            catch (OutOfMemoryException) { r.Error = "Mémoire insuffisante"; }
            r.Ms = Environment.TickCount - t0; return r;
        }

        public void Analyze(FileReport r, byte[] buf, int len, string path, bool onDisk)
        {
            var known = store.Db.One("SELECT kind,name FROM hashes WHERE sha=?", r.Sha256);
            if (known != null && known.S("kind") == "good") { r.Trusted = true; r.Verdict = Verdict.Clean; r.Kind = "confiance"; r.Findings.Add(new Finding("trusted", "mémoire", "Validé par l'administrateur : " + known.S("name"), 0)); return; }
            if (known != null && known.S("kind") == "bad") r.Findings.Add(new Finding("hash", "signature", "Empreinte connue comme malveillante : " + known.S("name"), 100, true));
            var ext = Path.GetExtension(path) ?? ""; var name = Path.GetFileName(path); var sig = new SigInfo();
            var pe = PeFile.Parse(buf, r.Size);
            r.Kind = pe != null ? "pe" : Script.Contains(ext) ? "script" : len > 4 && buf[0] == 'P' && buf[1] == 'K' && buf[2] == 3 ? "archive" : ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase) ? "lnk" : len > 8 && buf[0] == 0xD0 && buf[1] == 0xCF && buf[2] == 0x11 ? "ole" : "autre";
            if (onDisk && (pe != null || ext == ".msi" || ext == ".ps1")) { sig = Authenticode.Check(path); r.Signature = sig.Status; r.Publisher = sig.Publisher; r.Microsoft = sig.Microsoft; }
            else r.Signature = "Sans objet";
            if (sig.Tampered) r.Findings.Add(new Finding("sig.tampered", "signature", "Le fichier a été modifié après sa signature", 35));
            if (sig.Status == "Certificat révoqué") r.Findings.Add(new Finding("sig.revoked", "signature", "Le certificat de l'éditeur a été révoqué", 45));
            NameChecks(r, name, pe != null);
            if (!sig.Microsoft) r.Findings.AddRange(Rules.Match(buf, len, r.Kind));
            if (pe != null) PeChecks(r, pe, sig);
            if (r.Kind == "archive") ArchiveChecks(r, buf, len, 0);
            if (r.Kind == "ole" && Contains(buf, len, "_VBA_PROJECT", true)) r.Findings.Add(new Finding("ole.macro", "document", "Document contenant des macros", 10));
            if (r.Kind == "ole" && Contains(buf, len, "_VBA_PROJECT", true) && (Contains(buf, len, "AutoOpen", false) || Contains(buf, len, "Document_Open", false) || Contains(buf, len, "Workbook_Open", false)))
                r.Findings.Add(new Finding("ole.auto", "document", "Macro lancée automatiquement à l'ouverture", 30));
            // Second avis : moteur antivirus déjà installé sur Windows
            if (UseAmsi && !sig.Microsoft && Amsi.Ready && len > 0 && len <= 32 << 20)
            {
                int a = Amsi.Scan(buf, len, path);
                if (a >= 32768) r.Findings.Add(new Finding("amsi", "amsi", "Le moteur antivirus de Windows (AMSI) classe ce contenu comme malveillant", 100, true));
                else if (a >= 16384 && a <= 20479) r.Findings.Add(new Finding("amsi.policy", "amsi", "Contenu bloqué par une règle d'administration (AMSI)", 30));
            }
            // Moteurs externes appelés pendant l'analyse (ClamAV) : ils voient les mêmes octets.
            var extf = External; if (extf != null && !sig.Microsoft && len > 0) try { r.Findings.AddRange(extf(buf, len, path, r, sig.Valid).ToList()); } catch (Exception x) { Diag.Error("Moteurs externes", x); }
            if (pe != null && UseAi && Forest != null && !sig.Valid)
            {
                r.Anomaly = Math.Round(Forest.Score(pe.Features(r.Size)), 3);
                if (r.Anomaly >= 0.68) r.Findings.Add(new Finding("ia.rare", "ia", "Structure très différente des programmes sains de ce PC (" + r.Anomaly.ToString("0.00") + ")", 20));
                else if (r.Anomaly >= 0.62) r.Findings.Add(new Finding("ia.inhabituel", "ia", "Structure inhabituelle (" + r.Anomaly.ToString("0.00") + ")", 10));
            }
            // Éditeur autorisé par l'administrateur : seulement si la signature est valide, et jamais contre une preuve directe.
            if (sig.Valid && !string.IsNullOrEmpty(sig.Publisher) && TrustedPublishers.Contains(sig.Publisher) && !r.Findings.Any(f => f.Confirms)) { r.Findings.Clear(); r.Findings.Add(new Finding("editeur", "mémoire", "Éditeur autorisé : " + sig.Publisher, 0)); }
            Conclude(r, sig.Valid, pe != null || r.Kind == "script");
        }
        /// <summary>Transforme les constats en verdict. Inconnu ne veut jamais dire malveillant.</summary>
        public void Conclude(FileReport r, bool validSig, bool executable)
        {
            int s = r.Findings.Sum(f => f.Score);
            if (Decisions != null && UseAi && !r.Findings.Any(f => f.Confirms)) { int adj = Decisions.Adjust(r.Findings.Select(f => f.Id)); if (adj != 0 && s > 0) { r.Findings.Add(new Finding("ia.memoire", "ia", "Ajusté d'après tes décisions passées (" + (adj > 0 ? "+" : "") + adj + ")", adj)); s += adj; } }
            bool confirmed = r.Findings.Any(f => f.Confirms);
            if (validSig && !confirmed) s = Math.Max(0, s - 30);
            // L'IA seule ne peut jamais faire plus que « inconnu ».
            bool onlyAi = r.Findings.Where(f => f.Score > 0).All(f => f.Source == "ia");
            r.Score = Math.Max(0, Math.Min(100, confirmed ? 100 : s));
            if (confirmed) r.Verdict = Verdict.Confirmed;
            else if (r.Score >= 80 && !validSig && !onlyAi) r.Verdict = Verdict.Probable;
            else if (r.Score >= 45 && !onlyAi) r.Verdict = Verdict.Suspicious;
            else r.Verdict = executable && !validSig ? Verdict.Unknown : Verdict.Clean;
        }
        static readonly Regex DoubleExt = new Regex(@"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|avi|zip|rar)\s*\.(exe|scr|com|pif|bat|cmd|vbs|js|hta|lnk)$", RegexOptions.IgnoreCase);
        static void NameChecks(FileReport r, string n, bool pe)
        {
            if (DoubleExt.IsMatch(n)) r.Findings.Add(new Finding("nom.double", "fichier", "Double extension : se fait passer pour un document", 40));
            if (n.IndexOf('‮') >= 0) r.Findings.Add(new Finding("nom.rtlo", "fichier", "Nom inversé par un caractère invisible", 55));
            if (Regex.IsMatch(n, @"\s{8,}\.\w+$")) r.Findings.Add(new Finding("nom.espaces", "fichier", "Extension cachée derrière des espaces", 35));
            var ext = Path.GetExtension(n).ToLowerInvariant();
            if (pe && (ext == ".jpg" || ext == ".png" || ext == ".pdf" || ext == ".txt" || ext == ".docx" || ext == ".mp4")) r.Findings.Add(new Finding("nom.deguise", "fichier", "Programme déguisé en " + ext, 45));
        }
        static void PeChecks(FileReport r, PeFile p, SigInfo sig)
        {
            if (sig.Valid) return;
            var k = p.PackerName; if (k != null) r.Findings.Add(new Finding("pe.packer", "pe", "Compressé ou protégé (" + k + ")", 12));
            else if (!p.IsNet && p.Sections.Any(s => (s.Flags & 0x20000000) != 0 && s.Entropy > 7.2 && s.RawSize > 4096)) r.Findings.Add(new Finding("pe.chiffre", "pe", "Code chiffré ou compressé", 18));
            if (p.Sections.Any(s => (s.Flags & 0xA0000000) == 0xA0000000)) r.Findings.Add(new Finding("pe.rwx", "pe", "Section à la fois modifiable et exécutable", 10));
            if (p.Injection) r.Findings.Add(new Finding("pe.injection", "pe", "Fonctions d'injection dans d'autres programmes", 20));
            if (p.Keylog) r.Findings.Add(new Finding("pe.clavier", "pe", "Peut lire le clavier en arrière-plan", 12));
            if (p.Keylog && p.Network && p.ScreenCap) r.Findings.Add(new Finding("pe.espion", "pe", "Clavier + capture d'écran + réseau", 12));
            if (p.AntiDebug && p.Injection) r.Findings.Add(new Finding("pe.antidebug", "pe", "Cherche à éviter l'analyse", 8));
            if (p.CryptApi && p.EnumFiles && !p.Network && p.Imports.Count < 60 && !p.IsDll) r.Findings.Add(new Finding("pe.rancon", "pe", "Parcourt et chiffre des fichiers", 12));
            if (p.IsDriver) r.Findings.Add(new Finding("pe.pilote", "pe", "Pilote non signé", 30));
            if (!p.IsNet && p.Imports.Count > 0 && p.Imports.Count < 6 && p.DynApi) r.Findings.Add(new Finding("pe.masque", "pe", "Presque aucune fonction visible, tout est chargé à la volée", 12));
            if (p.OverlaySize > 65536 && p.OverlayEntropy > 7.8 && p.Injection) r.Findings.Add(new Finding("pe.charge", "pe", "Données chiffrées cachées en fin de fichier", 10));
        }
        void ArchiveChecks(FileReport r, byte[] buf, int len, int depth)
        {
            if (depth > 1) return; long total = 0; int count = 0;
            try
            {
                using (var z = new ZipArchive(new MemoryStream(buf, 0, len), ZipArchiveMode.Read)) foreach (var e in z.Entries)
                    {
                        if (++count > 400 || total > 96L << 20) break;
                        if (e.FullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase)) { r.Findings.Add(new Finding("ole.macro", "document", "Document contenant des macros", 10)); continue; }
                        if (DoubleExt.IsMatch(e.Name)) r.Findings.Add(new Finding("zip.double", "archive", "Archive contenant « " + e.Name + " » (double extension)", 40));
                        if (!ExeExt.Contains(Path.GetExtension(e.Name)) || e.Length > 24 << 20 || (e.CompressedLength > 0 && e.Length / e.CompressedLength > 200 && e.Length > 4 << 20)) continue;
                        byte[] d; using (var s = e.Open()) using (var m = new MemoryStream()) { var b = new byte[65536]; int n; while ((n = s.Read(b, 0, b.Length)) > 0 && m.Length < 24 << 20) m.Write(b, 0, n); d = m.ToArray(); }
                        total += d.Length; var sub = new FileReport { Path = r.Path + " » " + e.FullName, Sha256 = Crypto.Sha256(d), Size = d.Length }; Analyze(sub, d, d.Length, e.Name, false);
                        if (sub.Verdict == Verdict.Confirmed) r.Findings.Add(new Finding("zip.menace", "archive", "Contient « " + e.FullName + " » : " + sub.Findings.First(f => f.Confirms).Text, 100, true));
                        else if (sub.Verdict >= Verdict.Suspicious) r.Findings.Add(new Finding("zip.suspect", "archive", "Contient un fichier suspect « " + e.FullName + " »", 45));
                    }
            }
            catch (InvalidDataException) { if (count == 0) r.Findings.Add(new Finding("zip.illisible", "archive", "Archive chiffrée ou abîmée : contenu non vérifié", 0)); }
            catch (Exception e) { Diag.Error("Archive", e); }
        }
        static bool Contains(byte[] b, int len, string s, bool wide) { var p = wide ? Encoding.Unicode.GetBytes(s) : Encoding.ASCII.GetBytes(s); for (int i = 0; i <= len - p.Length; i++) { int k = 0; while (k < p.Length && b[i + k] == p[k]) k++; if (k == p.Length) return true; } return false; }

        public IsolationForest TrainForest(IEnumerable<string> dirs, int max, Func<bool> stop, Action<int> progress)
        {
            var data = new List<double[]>();
            foreach (var d in dirs) foreach (var f in Walk.Files(d, 4, stop))
                {
                    if (stop() || data.Count >= max) break; var e = Path.GetExtension(f).ToLowerInvariant(); if (e != ".exe" && e != ".dll") continue;
                    try { var fi = new FileInfo(f); if (fi.Length < 4096 || fi.Length > 12 << 20) continue; if (!Authenticode.Check(f).Valid) continue; var p = PeFile.Parse(File.ReadAllBytes(f), fi.Length); if (p != null) { data.Add(p.Features(fi.Length)); progress(data.Count); } } catch { }
                }
            return data.Count < 100 ? null : IsolationForest.Train(data);
        }
    }

    public static class Walk
    {
        /// <summary>Parcours sans suivre les jonctions, sans s'arrêter aux dossiers interdits.</summary>
        public static IEnumerable<string> Files(string root, int depth, Func<bool> stop)
        {
            var st = new Stack<Tuple<string, int>>(); st.Push(Tuple.Create(root, 0));
            while (st.Count > 0)
            {
                if (stop()) yield break; var c = st.Pop(); string[] fs = null, ds = null;
                try { fs = Directory.GetFiles(c.Item1); ds = Directory.GetDirectories(c.Item1); } catch { }
                if (fs != null) foreach (var f in fs) yield return f;
                if (ds != null && c.Item2 < depth) foreach (var d in ds) { try { if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue; } catch { continue; } st.Push(Tuple.Create(d, c.Item2 + 1)); }
            }
        }
    }
}
