using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;

namespace VadMull.Core
{
    // ==================================================================== quarantaine
    /// <summary>Fichiers chiffrés (AES-256 + HMAC, clé unique par fichier) : ils ne peuvent plus être exécutés.</summary>
    public class Quarantine
    {
        readonly Store s; public Quarantine(Store store) { s = store; }
        static void Keys(byte[] k, out byte[] enc, out byte[] mac) { using (var h = new HMACSHA256(k)) { enc = h.ComputeHash(new byte[] { 1 }); mac = h.ComputeHash(new byte[] { 2 }); } }
        string FileOf(string id) { Guid g; if (!Guid.TryParse(id, out g)) throw new ArgumentException("Identifiant invalide"); return Path.Combine(Paths.Quarantine, g.ToString("N") + ".vq"); }

        /// <summary>Refuse les fichiers dont Windows a besoin, quel que soit le verdict.</summary>
        public static string Refusal(string path, FileReport r)
        {
            if (r.Microsoft) return "Fichier signé par Microsoft";
            if (Native.IsProtectedSystemFile(path)) return "Fichier protégé par Windows";
            if (Util.In(path, Paths.Install)) return "Composant de VadMull";
            if (Util.In(path, Path.Combine(Paths.Windows, "System32")) && r.Verdict < Verdict.Confirmed) return "Fichier système : action automatique refusée sans preuve directe";
            return null;
        }
        public string Put(FileReport r)
        {
            var no = Refusal(r.Path, r); if (no != null) throw new InvalidOperationException(no);
            var id = Guid.NewGuid().ToString("N"); var key = Crypto.Random(32); byte[] ek, mk; Keys(key, out ek, out mk); var fi = new FileInfo(r.Path); var dst = FileOf(id); string sddl = null;
            try { sddl = File.GetAccessControl(r.Path, AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access); } catch { }
            long ct = fi.CreationTimeUtc.Ticks, mt = fi.LastWriteTimeUtc.Ticks; int at = (int)fi.Attributes; string sha;
            // Le fichier est gardé ouvert en exclusivité : il ne peut pas être échangé entre la copie et la suppression.
            using (var src = OpenLocked(r.Path))
            using (var o = new FileStream(dst, FileMode.CreateNew, FileAccess.ReadWrite))
            using (var aes = new AesCryptoServiceProvider { KeySize = 256, Key = ek }) using (var h = SHA256.Create())
            {
                aes.GenerateIV(); o.Write(Encoding.ASCII.GetBytes("VMQ1"), 0, 4); o.Write(aes.IV, 0, 16);
                var cs = new CryptoStream(o, aes.CreateEncryptor(), CryptoStreamMode.Write); var b = new byte[65536]; int n;
                while ((n = src.Read(b, 0, b.Length)) > 0) { h.TransformBlock(b, 0, n, null, 0); cs.Write(b, 0, n); }
                h.TransformFinalBlock(b, 0, 0); sha = Crypto.Hex(h.Hash); cs.FlushFinalBlock(); o.Position = 0;
                byte[] tag; using (var m = new HMACSHA256(mk)) tag = m.ComputeHash(o); o.Seek(0, SeekOrigin.End); o.Write(tag, 0, 32); o.Flush(true);
                if (r.Sha256 != null && sha != r.Sha256) { o.Close(); File.Delete(dst); throw new IOException("Le fichier a changé depuis l'analyse"); }
                s.Db.Exec("INSERT INTO quarantine VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", id, Util.Now, r.Path, sha, fi.Length, (int)r.Verdict, string.Join("\n", r.Findings.Select(f => f.Text)), r.Publisher ?? "", sddl, at, ct, mt, Crypto.Protect(key), "en cours");
                try { if ((at & 1) != 0) File.SetAttributes(r.Path, FileAttributes.Normal); File.Delete(r.Path); s.Db.Exec("UPDATE quarantine SET state='isolé' WHERE id=?", id); }
                catch (Exception e)
                {
                    if (Native.MoveFileEx(r.Path, null, 4)) { s.Db.Exec("UPDATE quarantine SET state='isolé au redémarrage' WHERE id=?", id); }
                    else { s.Db.Exec("DELETE FROM quarantine WHERE id=?", id); o.Close(); File.Delete(dst); throw new IOException("Suppression impossible : " + e.Message); }
                }
            }
            return id;
        }
        static FileStream OpenLocked(string p) { try { return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete); } catch (IOException) { return Crypto.Open(p); } }
        byte[] Decrypt(Obj q)
        {
            byte[] ek, mk; Keys(Crypto.Unprotect((byte[])q.Raw("key")), out ek, out mk); var d = File.ReadAllBytes(FileOf(q.S("id"))); if (d.Length < 68) throw new IOException("Fichier de quarantaine abîmé");
            byte[] tag; using (var m = new HMACSHA256(mk)) tag = m.ComputeHash(d, 0, d.Length - 32); if (!Crypto.Same(tag, d.Skip(d.Length - 32).ToArray())) throw new CryptographicException("Fichier de quarantaine modifié");
            using (var aes = new AesCryptoServiceProvider { KeySize = 256, Key = ek, IV = d.Skip(4).Take(16).ToArray() }) using (var t = aes.CreateDecryptor()) return t.TransformFinalBlock(d, 20, d.Length - 52);
        }
        public string Restore(string id, string to = null)
        {
            var q = s.Db.One("SELECT * FROM quarantine WHERE id=?", id); if (q == null) throw new Exception("Introuvable"); var data = Decrypt(q); if (Crypto.Sha256(data) != q.S("sha")) throw new CryptographicException("Empreinte différente");
            var p = to ?? q.S("path"); if (File.Exists(p)) throw new IOException("Un fichier existe déjà à cet endroit"); Directory.CreateDirectory(Path.GetDirectoryName(p)); File.WriteAllBytes(p, data);
            try { File.SetCreationTimeUtc(p, new DateTime(q.L("ctime"))); File.SetLastWriteTimeUtc(p, new DateTime(q.L("mtime"))); if (q.S("sddl") != "") { var fs = new FileSecurity(); fs.SetSecurityDescriptorSddlForm(q.S("sddl"), AccessControlSections.Access); File.SetAccessControl(p, fs); } } catch (Exception e) { Diag.Error("Restauration des droits", e); }
            File.Delete(FileOf(id)); s.Db.Exec("DELETE FROM quarantine WHERE id=?", id); return p;
        }
        public void Delete(string id) { var f = FileOf(id); if (File.Exists(f)) File.Delete(f); s.Db.Exec("DELETE FROM quarantine WHERE id=?", id); }
        public List<Dictionary<string, object>> List() { return s.Db.Query("SELECT id,t,path,sha,size,level,reasons,publisher,state FROM quarantine ORDER BY t DESC"); }
    }

    // ==================================================================== double authentification
    public static class Totp
    {
        public static string Code(byte[] secret, long step)
        {
            var c = BitConverter.GetBytes(step); if (BitConverter.IsLittleEndian) Array.Reverse(c); byte[] h; using (var m = new HMACSHA1(secret)) h = m.ComputeHash(c);
            int o = h[19] & 15; int v = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]; return (v % 1000000).ToString("D6");
        }
        public static long Step(DateTime utc) { return (long)(utc - Util.Epoch).TotalSeconds / 30; }
        /// <returns>Le pas accepté, ou -1. Un code ne sert qu'une fois.</returns>
        public static long Verify(byte[] secret, string code, long lastUsed, DateTime utc)
        {
            code = (code ?? "").Replace(" ", ""); if (code.Length != 6) return -1; long now = Step(utc), ok = -1;
            for (long s = now - 1; s <= now + 1; s++) if (Crypto.Same(Encoding.ASCII.GetBytes(Code(secret, s)), Encoding.ASCII.GetBytes(code)) && s > lastUsed) ok = s;
            return ok;
        }
        public static string Uri(byte[] secret) { return "otpauth://totp/VadMull:" + Uri2(Environment.MachineName) + "?secret=" + Crypto.Base32(secret) + "&issuer=VadMull&algorithm=SHA1&digits=6&period=30"; }
        static string Uri2(string s) { return System.Uri.EscapeDataString(s); }
    }

    public static class Recovery
    {
        /// <summary>Paire de clés P-256. La clé privée reste chez l'utilisateur ; le moteur ne garde que la clé publique.</summary>
        public static string Generate(out string publicKey)
        {
            using (var e = ECDsa.Create(ECCurve.NamedCurves.nistP256)) { var p = e.ExportParameters(true); publicKey = Convert.ToBase64String(p.Q.X.Concat(p.Q.Y).ToArray()); var raw = p.D.Concat(p.Q.X).Concat(p.Q.Y).ToArray(); return "VADMULL-RECOVERY-1:" + Convert.ToBase64String(raw); }
        }
        public static byte[] Sign(string privateKey, byte[] challenge)
        {
            var b = Convert.FromBase64String(privateKey.Trim().Replace("VADMULL-RECOVERY-1:", "")); if (b.Length != 96) throw new FormatException("Clé de récupération invalide");
            using (var e = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = b.Take(32).ToArray(), Q = new ECPoint { X = b.Skip(32).Take(32).ToArray(), Y = b.Skip(64).ToArray() } })) return e.SignData(challenge, HashAlgorithmName.SHA256);
        }
        public static bool Check(string publicKey, byte[] challenge, byte[] sig)
        {
            var b = Convert.FromBase64String(publicKey); if (b.Length != 64) return false;
            using (var e = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = b.Take(32).ToArray(), Y = b.Skip(32).ToArray() } })) return e.VerifyData(challenge, sig, HashAlgorithmName.SHA256);
        }
    }

    public class Auth
    {
        const int Iter = 600000; readonly Store s; readonly object gate = new object();
        readonly Dictionary<string, Tuple<int, DateTime>> sessions = new Dictionary<string, Tuple<int, DateTime>>(); byte[] pending; DateTime pendingAt; byte[] challenge; DateTime challengeAt;
        public Func<DateTime> Clock = () => DateTime.UtcNow;
        public Auth(Store store) { s = store; }
        public bool Enrolled { get { return s.Get("auth.enrolled") == "1"; } }
        static byte[] Kdf(string pw, byte[] salt) { using (var k = new Rfc2898DeriveBytes(pw, salt, Iter, HashAlgorithmName.SHA256)) return k.GetBytes(32); }
        public static string PasswordProblem(string p)
        {
            if (p == null || p.Length < 10) return "Au moins 10 caractères"; if (p.Distinct().Count() < 5) return "Trop répétitif"; return null;
        }
        // --- configuration : le QR code n'est donné qu'une fois, pendant la configuration
        public string Begin() { lock (gate) { pending = Crypto.Random(20); pendingAt = Clock(); return Totp.Uri(pending); } }
        public void Confirm(string password, string code, string recoveryPublic)
        {
            lock (gate)
            {
                if (pending == null || (Clock() - pendingAt).TotalMinutes > 15) throw new Exception("Configuration expirée, recommence");
                var pb = PasswordProblem(password); if (pb != null) throw new Exception(pb); if (Convert.FromBase64String(recoveryPublic).Length != 64) throw new Exception("Clé de récupération invalide");
                long st = Totp.Verify(pending, code, 0, Clock()); if (st < 0) throw new Exception("Code à 6 chiffres incorrect");
                var salt = Crypto.Random(16); var h = Kdf(password, salt); var sec = pending;
                s.Db.Tx(() => { s.SetSecret("auth.pw", salt.Concat(h).ToArray()); s.SetSecret("auth.totp", sec); s.SetSecret("auth.recovery", Encoding.ASCII.GetBytes(recoveryPublic)); s.Set("auth.laststep", st); s.Set("auth.fails", 0); s.Set("auth.lock", 0); s.Set("auth.enrolled", 1); });
                pending = null; sessions.Clear();
            }
        }
        // --- connexion : mot de passe ET code, blocage progressif après 5 échecs
        public string Login(string password, string code, int clientPid)
        {
            lock (gate)
            {
                if (!Enrolled) throw new Exception("Authentification pas encore configurée"); long until = s.GetL("auth.lock"); long now = (long)(Clock() - Util.Epoch).TotalMilliseconds;
                if (now < until) throw new Exception("Trop d'essais. Réessaie dans " + ((until - now) / 1000 + 1) + " s");
                var pw = s.Secret("auth.pw"); bool ok = Crypto.Same(Kdf(password ?? "", pw.Take(16).ToArray()), pw.Skip(16).ToArray()); long st = Totp.Verify(s.Secret("auth.totp"), code, s.GetL("auth.laststep"), Clock());
                if (!ok || st < 0) { long f = s.GetL("auth.fails") + 1; s.Set("auth.fails", f); if (f >= 5) s.Set("auth.lock", now + Math.Min(3600, 30 * (long)Math.Pow(2, f - 5)) * 1000); throw new Exception("Mot de passe ou code incorrect"); }
                s.Set("auth.laststep", st); s.Set("auth.fails", 0); return Open(clientPid);
            }
        }
        string Open(int pid) { var t = Crypto.Hex(Crypto.Random(32)); sessions[t] = Tuple.Create(pid, Clock().AddMinutes(5)); return t; }
        public bool Valid(string token, int pid) { lock (gate) { Tuple<int, DateTime> x; if (token == null || !sessions.TryGetValue(token, out x)) return false; if (x.Item2 < Clock()) { sessions.Remove(token); return false; } return x.Item1 == pid; } }
        public void Logout(string token) { lock (gate) if (token != null) sessions.Remove(token); }
        // --- récupération : prouver qu'on a la clé privée en signant un défi à usage unique
        public string Challenge() { lock (gate) { challenge = Crypto.Random(32); challengeAt = Clock(); return Convert.ToBase64String(challenge); } }
        public string Recover(string signature, int pid)
        {
            lock (gate)
            {
                var c = challenge; challenge = null; if (c == null || (Clock() - challengeAt).TotalMinutes > 5) throw new Exception("Demande expirée"); var pub = s.Secret("auth.recovery");
                if (pub == null || !Recovery.Check(Encoding.ASCII.GetString(pub), c, Convert.FromBase64String(signature))) throw new Exception("Clé de récupération incorrecte");
                s.Set("auth.fails", 0); s.Set("auth.lock", 0); return Open(pid);
            }
        }
    }

    // ==================================================================== QR code (mode octet, correction M, versions 1 à 10)
    public static class Qr
    {
        static readonly int[] EcPer = { 0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26 }; static readonly int[][] Blocks = { null, new[] { 1, 16, 0, 0 }, new[] { 1, 28, 0, 0 }, new[] { 1, 44, 0, 0 }, new[] { 2, 32, 0, 0 }, new[] { 2, 43, 0, 0 }, new[] { 4, 27, 0, 0 }, new[] { 4, 31, 0, 0 }, new[] { 2, 38, 2, 39 }, new[] { 3, 36, 2, 37 }, new[] { 4, 43, 1, 44 } };
        static readonly int[][] Align = { null, new int[0], new[] { 6, 18 }, new[] { 6, 22 }, new[] { 6, 26 }, new[] { 6, 30 }, new[] { 6, 34 }, new[] { 6, 22, 38 }, new[] { 6, 24, 42 }, new[] { 6, 26, 46 }, new[] { 6, 28, 50 } };
        static readonly byte[] Exp = new byte[512], Log = new byte[256];
        static Qr() { int x = 1; for (int i = 0; i < 255; i++) { Exp[i] = (byte)x; Log[x] = (byte)i; x <<= 1; if (x > 255) x ^= 0x11D; } for (int i = 255; i < 512; i++) Exp[i] = Exp[i - 255]; }
        static byte Mul(byte a, byte b) { return a == 0 || b == 0 ? (byte)0 : Exp[Log[a] + Log[b]]; }
        static byte[] Ecc(byte[] d, int n)
        {
            var g = new byte[] { 1 }; for (int i = 0; i < n; i++) { var t = new byte[g.Length + 1]; for (int j = 0; j < g.Length; j++) { t[j] ^= g[j]; t[j + 1] ^= Mul(g[j], Exp[i]); } g = t; }
            var r = new byte[d.Length + n]; d.CopyTo(r, 0); for (int i = 0; i < d.Length; i++) { var c = r[i]; if (c != 0) for (int j = 0; j < g.Length; j++) r[i + j] ^= Mul(g[j], c); }
            return r.Skip(d.Length).ToArray();
        }
        public static bool[,] Make(string text)
        {
            var data = Encoding.UTF8.GetBytes(text); int v = 0, cap = 0;
            for (int i = 1; i <= 10; i++) { var b = Blocks[i]; cap = b[0] * b[1] + b[2] * b[3]; if (4 + (i < 10 ? 8 : 16) + data.Length * 8 <= cap * 8) { v = i; break; } }
            if (v == 0) throw new Exception("Texte trop long pour le QR code");
            var bits = new List<bool>(); Action<int, int> put = (x, n) => { for (int i = n - 1; i >= 0; i--) bits.Add(((x >> i) & 1) == 1); };
            put(4, 4); put(data.Length, v < 10 ? 8 : 16); foreach (var x in data) put(x, 8); put(0, Math.Min(4, cap * 8 - bits.Count)); while (bits.Count % 8 != 0) bits.Add(false);
            for (int k = 0; bits.Count < cap * 8; k++) put(k % 2 == 0 ? 0xEC : 0x11, 8);
            var cw = new byte[cap]; for (int i = 0; i < bits.Count; i++) if (bits[i]) cw[i / 8] |= (byte)(128 >> (i % 8));
            var bl = Blocks[v]; var ds = new List<byte[]>(); int pos = 0; for (int g = 0; g < 4; g += 2) for (int i = 0; i < bl[g]; i++) { ds.Add(cw.Skip(pos).Take(bl[g + 1]).ToArray()); pos += bl[g + 1]; }
            var es = ds.Select(d => Ecc(d, EcPer[v])).ToList(); var all = new List<byte>(); int mx = ds.Max(d => d.Length); for (int i = 0; i < mx; i++) foreach (var d in ds) if (i < d.Length) all.Add(d[i]); for (int i = 0; i < EcPer[v]; i++) foreach (var e in es) all.Add(e[i]);
            int size = 17 + 4 * v; var m = new bool[size, size]; var f = new bool[size, size]; Action<int, int, bool> set = (r, c, b) => { if (r >= 0 && c >= 0 && r < size && c < size) { m[r, c] = b; f[r, c] = true; } };
            Action<int, int> finder = (r, c) => { for (int y = -1; y <= 7; y++) for (int x = -1; x <= 7; x++) { int d = Math.Max(Math.Abs(y - 3), Math.Abs(x - 3)); set(r + y, c + x, d != 2 && d != 4); } };
            finder(0, 0); finder(0, size - 7); finder(size - 7, 0); for (int i = 8; i < size - 8; i++) { set(6, i, i % 2 == 0); set(i, 6, i % 2 == 0); }
            var al = Align[v]; foreach (int r in al) foreach (int c in al) { if ((r == 6 && c == 6) || (r == 6 && c == size - 7) || (r == size - 7 && c == 6)) continue; for (int y = -2; y <= 2; y++) for (int x = -2; x <= 2; x++) set(r + y, c + x, Math.Max(Math.Abs(y), Math.Abs(x)) != 1); }
            for (int i = 0; i < 9; i++) { if (!f[8, i]) set(8, i, false); if (!f[i, 8]) set(i, 8, false); } for (int i = 0; i < 8; i++) { set(8, size - 1 - i, false); set(size - 1 - i, 8, false); } set(size - 8, 8, true);
            if (v >= 7) { int rem = v; for (int i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25); int vb = (v << 12) | rem; for (int i = 0; i < 18; i++) { bool b = ((vb >> i) & 1) == 1; set(size - 11 + i % 3, i / 3, b); set(i / 3, size - 11 + i % 3, b); } }
            int bi = 0; for (int right = size - 1; right >= 1; right -= 2) { if (right == 6) right = 5; for (int vert = 0; vert < size; vert++) for (int j = 0; j < 2; j++) { int c = right - j; bool up = ((right + 1) & 2) == 0; int r = up ? size - 1 - vert : vert; if (!f[r, c] && bi < all.Count * 8) { m[r, c] = ((all[bi / 8] >> (7 - bi % 8)) & 1) == 1; bi++; } } }
            bool[,] best = null; int bestP = int.MaxValue;
            for (int k = 0; k < 8; k++)
            {
                var t = (bool[,])m.Clone(); for (int r = 0; r < size; r++) for (int c = 0; c < size; c++) if (!f[r, c] && Mask(k, r, c)) t[r, c] = !t[r, c];
                int fd = (0 << 3) | k, rm = fd; for (int i = 0; i < 10; i++) rm = (rm << 1) ^ ((rm >> 9) * 0x537); int fb = ((fd << 10) | rm) ^ 0x5412; Func<int, bool> bit = i => ((fb >> i) & 1) == 1;
                for (int i = 0; i <= 5; i++) t[i, 8] = bit(i); t[7, 8] = bit(6); t[8, 8] = bit(7); t[8, 7] = bit(8); for (int i = 9; i < 15; i++) t[8, 14 - i] = bit(i);
                for (int i = 0; i < 8; i++) t[8, size - 1 - i] = bit(i); for (int i = 8; i < 15; i++) t[size - 15 + i, 8] = bit(i); t[size - 8, 8] = true;
                int p = Penalty(t, size); if (p < bestP) { bestP = p; best = t; }
            }
            return best;
        }
        static bool Mask(int k, int r, int c) { switch (k) { case 0: return (r + c) % 2 == 0; case 1: return r % 2 == 0; case 2: return c % 3 == 0; case 3: return (r + c) % 3 == 0; case 4: return (r / 2 + c / 3) % 2 == 0; case 5: return r * c % 2 + r * c % 3 == 0; case 6: return (r * c % 2 + r * c % 3) % 2 == 0; default: return ((r + c) % 2 + r * c % 3) % 2 == 0; } }
        static int Penalty(bool[,] m, int n)
        {
            int p = 0, dark = 0; for (int o = 0; o < 2; o++) for (int a = 0; a < n; a++) { int run = 1; for (int b = 1; b <= n; b++) { if (b < n && (o == 0 ? m[a, b] == m[a, b - 1] : m[b, a] == m[b - 1, a])) run++; else { if (run >= 5) p += run - 2; run = 1; } } }
            for (int r = 0; r < n; r++) for (int c = 0; c < n; c++) { if (m[r, c]) dark++; if (r + 1 < n && c + 1 < n && m[r, c] == m[r + 1, c] && m[r, c] == m[r, c + 1] && m[r, c] == m[r + 1, c + 1]) p += 3; }
            return p + Math.Abs(dark * 20 - n * n * 10) / (n * n) * 10;
        }
    }

    // ==================================================================== intégrité et mises à jour signées
    public static class Signing
    {
        public static string PublicKey = BuildKey.Public;
        public static bool Verify(byte[] data, byte[] sig)
        {
            try { using (var r = new RSACng()) { r.ImportParameters(Parse(PublicKey)); return r.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss); } } catch { return false; }
        }
        public static RSAParameters Parse(string s) { var p = s.Split('|'); return new RSAParameters { Modulus = Convert.FromBase64String(p[0]), Exponent = Convert.FromBase64String(p[1]) }; }
        /// <summary>Format : "VMU1" + longueur signature (4) + signature + zip. Le zip contient manifest.json, rules.json, hashes.txt, ips.txt.</summary>
        public static Dictionary<string, byte[]> OpenPackage(byte[] b)
        {
            if (b.Length < 12 || Encoding.ASCII.GetString(b, 0, 4) != "VMU1") throw new Exception("Ce n'est pas une mise à jour VadMull"); int n = BitConverter.ToInt32(b, 4); if (n < 64 || n > 1024 || b.Length < 8 + n) throw new Exception("Mise à jour abîmée");
            var body = b.Skip(8 + n).ToArray(); if (!Verify(body, b.Skip(8).Take(n).ToArray())) throw new Exception("Signature de la mise à jour invalide"); return Unzip(body);
        }
        public static Dictionary<string, byte[]> Unzip(byte[] body) { var r = new Dictionary<string, byte[]>(); using (var z = new ZipArchive(new MemoryStream(body))) foreach (var e in z.Entries) using (var s = e.Open()) using (var m = new MemoryStream()) { s.CopyTo(m); r[e.FullName] = m.ToArray(); } return r; }
        /// <summary>Compare chaque composant à la liste signée à la fabrication.</summary>
        public static List<string> CheckInstall(string dir)
        {
            var bad = new List<string>(); var mf = Path.Combine(dir, "integrity.json"); var sf = Path.Combine(dir, "integrity.sig"); if (!File.Exists(mf) || !File.Exists(sf)) { bad.Add("Liste d'intégrité absente"); return bad; }
            var b = File.ReadAllBytes(mf); if (!Verify(b, File.ReadAllBytes(sf))) { bad.Add("Liste d'intégrité modifiée"); return bad; }
            foreach (var kv in Json.Dict(Encoding.UTF8.GetString(b))) { var f = Path.Combine(dir, kv.Key); long z; if (!File.Exists(f)) bad.Add(kv.Key + " absent"); else if (Crypto.Sha256File(f, out z) != Convert.ToString(kv.Value)) bad.Add(kv.Key + " modifié"); }
            return bad;
        }
    }
}
