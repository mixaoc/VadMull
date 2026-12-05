using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace VadMull.Core
{
    public static class App
    {
        public const string Name = "VadMull";
        public const string Version = "3.2.1";
        public const string ServiceName = "VadMullService";
        public const string PipeName = "VadMull.Engine.v1";
        /// <summary>Plusieurs moteurs de développement côte à côte. Ignoré dans la version installée : rien ne peut détourner l'interface vers un autre moteur.</summary>
        public static readonly string Instance = Dev();
        static string Dev() { try { var d = AppDomain.CurrentDomain.BaseDirectory; foreach (var f in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }) if (d.StartsWith(Environment.GetFolderPath(f), StringComparison.OrdinalIgnoreCase)) return ""; return Environment.GetEnvironmentVariable("VADMULL_INSTANCE") ?? ""; } catch { return ""; } }
        public static string Pipe { get { return PipeName + Instance; } }
    }

    /// <summary>Niveau de confiance. L'action automatique dépend toujours de ce niveau.</summary>
    public enum Verdict { Clean = 0, Unknown = 1, Suspicious = 2, Probable = 3, Confirmed = 4 }

    public class Finding
    {
        public string Id { get; set; }
        public string Source { get; set; }     // signature, regle, pe, ia, amsi, comportement
        public string Text { get; set; }
        public int Score { get; set; }
        public bool Confirms { get; set; }     // preuve directe (empreinte connue, AMSI, règle confirmée)
        public Finding() { }
        public Finding(string id, string source, string text, int score, bool confirms = false)
        { Id = id; Source = source; Text = text; Score = score; Confirms = confirms; }
    }

    public class FileReport
    {
        public string Path { get; set; }
        public string Sha256 { get; set; }
        public long Size { get; set; }
        public string Kind { get; set; }
        public string Publisher { get; set; }
        public string Signature { get; set; }
        public bool Microsoft { get; set; }
        public Verdict Verdict { get; set; }
        public int Score { get; set; }
        public double Anomaly { get; set; }
        public bool FromCache { get; set; }
        public bool Trusted { get; set; }
        public string Error { get; set; }
        public int Ms { get; set; }
        public List<Finding> Findings { get; set; } = new List<Finding>();
    }

    public static class Paths
    {
        static string _data;
        public static string Data
        {
            get { return _data ?? (_data = Environment.GetEnvironmentVariable("VADMULL_DATA") ?? System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VadMull")); }
            set { _data = value; }
        }
        public static string Install { get { return AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'); } }
        public static string Db { get { return Path.Combine(Data, "vadmull.db"); } }
        public static string Quarantine { get { return Path.Combine(Data, "Quarantine"); } }
        public static string Windows { get { return Environment.GetFolderPath(Environment.SpecialFolder.Windows); } }

        /// <summary>Crée le dossier de données. En service (SYSTEM), l'accès est réservé à SYSTEM et aux administrateurs.</summary>
        public static void Prepare(bool lockDown)
        {
            Directory.CreateDirectory(Data);
            if (lockDown)
            {
                var ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(true, false);
                foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                    ds.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                Directory.SetAccessControl(Data, ds);
            }
            Directory.CreateDirectory(Quarantine);
        }
    }

    public static class Json
    {
        static JavaScriptSerializer S() { return new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024, RecursionLimit = 64 }; }
        public static string To(object o) { return S().Serialize(o); }
        public static T From<T>(string s) { return S().Deserialize<T>(s); }
        public static Dictionary<string, object> Dict(string s) { return S().Deserialize<Dictionary<string, object>>(s); }
    }

    /// <summary>Lecture tolérante d'un objet JSON.</summary>
    public class Obj
    {
        readonly IDictionary<string, object> d;
        public Obj(object o) { d = o as IDictionary<string, object> ?? new Dictionary<string, object>(); }
        public bool Has(string k) { return d.ContainsKey(k) && d[k] != null; }
        public string S(string k, string def = "") { object v; return d.TryGetValue(k, out v) && v != null ? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) : def; }
        public long L(string k, long def = 0) { object v; if (!d.TryGetValue(k, out v) || v == null) return def; try { return Convert.ToInt64(v, System.Globalization.CultureInfo.InvariantCulture); } catch { return def; } }
        public int I(string k, int def = 0) { return (int)L(k, def); }
        public double D(string k, double def = 0) { object v; if (!d.TryGetValue(k, out v) || v == null) return def; try { return Convert.ToDouble(v, System.Globalization.CultureInfo.InvariantCulture); } catch { return def; } }
        public bool B(string k, bool def = false) { object v; if (!d.TryGetValue(k, out v) || v == null) return def; if (v is bool) return (bool)v; try { return Convert.ToInt64(v) != 0; } catch { return def; } }
        public Obj O(string k) { object v; d.TryGetValue(k, out v); return new Obj(v); }
        public List<Obj> A(string k) { object v; var r = new List<Obj>(); if (d.TryGetValue(k, out v) && v is IEnumerable && !(v is string)) foreach (var x in (IEnumerable)v) r.Add(new Obj(x)); return r; }
        public List<string> Strings(string k) { object v; var r = new List<string>(); if (d.TryGetValue(k, out v) && v is IEnumerable && !(v is string)) foreach (var x in (IEnumerable)v) r.Add(Convert.ToString(x)); return r; }
        public List<double> Numbers(string k) { object v; var r = new List<double>(); if (d.TryGetValue(k, out v) && v is IEnumerable && !(v is string)) foreach (var x in (IEnumerable)v) r.Add(Convert.ToDouble(x)); return r; }
        public IEnumerable<string> Keys { get { return d.Keys; } }
        public object Raw(string k) { object v; d.TryGetValue(k, out v); return v; }
    }

    public static class Crypto
    {
        public static byte[] Random(int n) { var b = new byte[n]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); return b; }
        public static string Hex(byte[] b) { var sb = new StringBuilder(b.Length * 2); foreach (var x in b) sb.Append(x.ToString("x2")); return sb.ToString(); }
        public static byte[] UnHex(string s)
        {
            s = s.Replace(" ", ""); var b = new byte[s.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return b;
        }
        public static string Sha256(byte[] b) { using (var h = SHA256.Create()) return Hex(h.ComputeHash(b)); }
        public static string Sha256File(string path, out long size)
        {
            using (var f = Open(path)) using (var h = SHA256.Create()) { size = f.Length; return Hex(h.ComputeHash(f)); }
        }
        public static FileStream Open(string path) { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.SequentialScan); }
        public static bool Same(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0; for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i]; return d == 0;
        }
        static readonly byte[] Entropy = Encoding.ASCII.GetBytes("VadMull.v1");
        // En service : la machine (le dossier est déjà fermé aux utilisateurs). En test : l'utilisateur courant.
        public static DataProtectionScope Scope = DataProtectionScope.LocalMachine;
        public static byte[] Protect(byte[] b) { return ProtectedData.Protect(b, Entropy, Scope); }
        public static byte[] Unprotect(byte[] b) { return ProtectedData.Unprotect(b, Entropy, Scope); }

        const string B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        public static string Base32(byte[] d)
        {
            var sb = new StringBuilder(); int bits = 0, v = 0;
            foreach (var b in d) { v = (v << 8) | b; bits += 8; while (bits >= 5) { sb.Append(B32[(v >> (bits - 5)) & 31]); bits -= 5; } v &= (1 << bits) - 1; }
            if (bits > 0) sb.Append(B32[(v << (5 - bits)) & 31]);
            return sb.ToString();
        }
        public static byte[] UnBase32(string s)
        {
            var o = new List<byte>(); int bits = 0, v = 0;
            foreach (var ch in s.ToUpperInvariant()) { int i = B32.IndexOf(ch); if (i < 0) continue; v = (v << 5) | i; bits += 5; if (bits >= 8) { o.Add((byte)(v >> (bits - 8))); bits -= 8; v &= (1 << bits) - 1; } }
            return o.ToArray();
        }
    }

    /// <summary>Journal technique (erreurs internes). Le journal de sécurité est dans SecureLog.</summary>
    public static class Diag
    {
        static readonly object L = new object();
        public static Action<string> Echo;
        public static void Write(string s)
        {
            try
            {
                var line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff ") + s;
                if (Echo != null) Echo(line);
                lock (L)
                {
                    var f = Path.Combine(Paths.Data, "diag.log");
                    if (File.Exists(f) && new FileInfo(f).Length > 4 * 1024 * 1024) { File.Delete(f + ".1"); File.Move(f, f + ".1"); }
                    File.AppendAllText(f, line + Environment.NewLine);
                }
            }
            catch { }
        }
        public static void Error(string where, Exception e) { Write("ERREUR " + where + " : " + e.GetType().Name + " " + e.Message); }
        public static void Try(string where, Action a) { var t = System.Diagnostics.Stopwatch.GetTimestamp(); bool bad = false; try { a(); } catch (Exception e) { bad = true; Error(where, e); } PerfLog.Add(where, System.Diagnostics.Stopwatch.GetTimestamp() - t, bad); }
    }

    public static class Util
    {
        public static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        public static long Now { get { return (long)(DateTime.UtcNow - Epoch).TotalMilliseconds; } }
        public static DateTime FromMs(long ms) { return Epoch.AddMilliseconds(ms).ToLocalTime(); }
        public static string Short(string p, int n = 60) { if (p == null) return ""; return p.Length <= n ? p : p.Substring(0, n / 2 - 1) + "…" + p.Substring(p.Length - n / 2); }
        public static bool In(string path, string dir) { return path != null && dir != null && path.StartsWith(dir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase); }
        public static string LevelName(Verdict v)
        {
            switch (v) { case Verdict.Confirmed: return "Menace confirmée"; case Verdict.Probable: return "Menace probable"; case Verdict.Suspicious: return "Comportement suspect"; case Verdict.Unknown: return "Fichier inconnu"; default: return "Sain"; }
        }
    }
}
