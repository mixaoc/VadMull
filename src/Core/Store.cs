using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace VadMull.Core
{
    /// <summary>Accès à SQLite fourni avec Windows (winsqlite3.dll). Toutes les requêtes sont paramétrées.</summary>
    public sealed class Sqlite : IDisposable
    {
        const string D = "winsqlite3.dll"; const CallingConvention C = CallingConvention.StdCall;
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_open_v2(byte[] f, out IntPtr db, int fl, IntPtr v);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_close_v2(IntPtr db);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_prepare_v2(IntPtr db, byte[] s, int n, out IntPtr st, IntPtr t);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_step(IntPtr s);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_finalize(IntPtr s);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_bind_text(IntPtr s, int i, byte[] v, int n, IntPtr d);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_bind_int64(IntPtr s, int i, long v);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_bind_double(IntPtr s, int i, double v);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_bind_blob(IntPtr s, int i, byte[] v, int n, IntPtr d);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_bind_null(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_column_count(IntPtr s);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_column_type(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern IntPtr sqlite3_column_name(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern long sqlite3_column_int64(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern double sqlite3_column_double(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern IntPtr sqlite3_column_text(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern IntPtr sqlite3_column_blob(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_column_bytes(IntPtr s, int i);
        [DllImport(D, CallingConvention = C)] static extern IntPtr sqlite3_errmsg(IntPtr db);
        [DllImport(D, CallingConvention = C)] static extern long sqlite3_last_insert_rowid(IntPtr db);
        [DllImport(D, CallingConvention = C)] static extern int sqlite3_changes(IntPtr db);
        IntPtr db; readonly object gate = new object();
        public object Gate { get { return gate; } }

        public Sqlite(string file)
        {
            if (sqlite3_open_v2(Z(file), out db, 2 | 4 | 0x10000, IntPtr.Zero) != 0) throw new Exception("Base de données impossible à ouvrir : " + file);
            Exec("PRAGMA journal_mode=WAL"); Exec("PRAGMA synchronous=NORMAL"); Exec("PRAGMA busy_timeout=4000"); Exec("PRAGMA cache_size=-2048");
        }
        static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
        static string U(IntPtr p, int n) { if (p == IntPtr.Zero) return null; var b = new byte[n]; Marshal.Copy(p, b, 0, n); return Encoding.UTF8.GetString(b); }
        static string U0(IntPtr p) { int n = 0; while (Marshal.ReadByte(p, n) != 0) n++; return U(p, n); }
        IntPtr Prep(string sql, object[] a)
        {
            IntPtr st; var z = Z(sql);
            if (sqlite3_prepare_v2(db, z, z.Length, out st, IntPtr.Zero) != 0) throw new Exception("SQL : " + U0(sqlite3_errmsg(db)) + " | " + sql);
            var T = (IntPtr)(-1);
            for (int i = 0; i < a.Length; i++)
            {
                var v = a[i]; int k = i + 1;
                if (v == null) sqlite3_bind_null(st, k);
                else if (v is string) { var b = Encoding.UTF8.GetBytes((string)v); sqlite3_bind_text(st, k, b.Length == 0 ? new byte[1] : b, b.Length, T); }
                else if (v is byte[]) sqlite3_bind_blob(st, k, (byte[])v, ((byte[])v).Length, T);
                else if (v is double || v is float) sqlite3_bind_double(st, k, Convert.ToDouble(v));
                else if (v is bool) sqlite3_bind_int64(st, k, (bool)v ? 1 : 0);
                else sqlite3_bind_int64(st, k, Convert.ToInt64(v));
            }
            return st;
        }
        public int Exec(string sql, params object[] a)
        {
            lock (gate)
            {
                var st = Prep(sql, a);
                try { int r; do r = sqlite3_step(st); while (r == 100); if (r != 101) throw new Exception("SQL : " + U0(sqlite3_errmsg(db)) + " | " + sql); return sqlite3_changes(db); }
                finally { sqlite3_finalize(st); }
            }
        }
        public long Insert(string sql, params object[] a) { lock (gate) { Exec(sql, a); return sqlite3_last_insert_rowid(db); } }
        public List<Dictionary<string, object>> Query(string sql, params object[] a)
        {
            lock (gate)
            {
                var r = new List<Dictionary<string, object>>(); var st = Prep(sql, a);
                try
                {
                    int n = sqlite3_column_count(st), rc;
                    while ((rc = sqlite3_step(st)) == 100)
                    {
                        var row = new Dictionary<string, object>();
                        for (int i = 0; i < n; i++)
                        {
                            object v = null;
                            switch (sqlite3_column_type(st, i))
                            {
                                case 1: v = sqlite3_column_int64(st, i); break;
                                case 2: v = sqlite3_column_double(st, i); break;
                                case 3: v = U(sqlite3_column_text(st, i), sqlite3_column_bytes(st, i)); break;
                                case 4: var p = sqlite3_column_blob(st, i); int l = sqlite3_column_bytes(st, i); var b = new byte[l]; if (l > 0) Marshal.Copy(p, b, 0, l); v = b; break;
                            }
                            row[U0(sqlite3_column_name(st, i))] = v;
                        }
                        r.Add(row);
                    }
                    if (rc != 101) throw new Exception("SQL : " + U0(sqlite3_errmsg(db)));
                }
                finally { sqlite3_finalize(st); }
                return r;
            }
        }
        public Obj One(string sql, params object[] a) { var r = Query(sql, a); return r.Count == 0 ? null : new Obj(r[0]); }
        public long Long(string sql, params object[] a) { var r = Query(sql, a); if (r.Count == 0) return 0; foreach (var v in r[0].Values) return v == null ? 0 : Convert.ToInt64(v); return 0; }
        int depth; public void Tx(Action f) { lock (gate) { if (depth > 0) { f(); return; } Exec("BEGIN IMMEDIATE"); depth++; try { f(); Exec("COMMIT"); } catch { try { Exec("ROLLBACK"); } catch { } throw; } finally { depth--; } } }
        public void Dispose() { lock (gate) { if (db != IntPtr.Zero) { sqlite3_close_v2(db); db = IntPtr.Zero; } } }
    }

    /// <summary>Mémoire persistante de VadMull.</summary>
    public sealed class Store : IDisposable
    {
        public readonly Sqlite Db;
        public Store(string file)
        {
            Db = new Sqlite(file);
            foreach (var s in new[] {
                "CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT)",
                "CREATE TABLE IF NOT EXISTS secrets(k TEXT PRIMARY KEY, v BLOB)",
                "CREATE TABLE IF NOT EXISTS cache(path TEXT PRIMARY KEY, stamp TEXT, sha TEXT, size INTEGER, report TEXT, rules TEXT, t INTEGER)",
                "CREATE TABLE IF NOT EXISTS hashes(sha TEXT PRIMARY KEY, kind TEXT, name TEXT, source TEXT, t INTEGER)",
                "CREATE TABLE IF NOT EXISTS ips(ip TEXT PRIMARY KEY, name TEXT, t INTEGER)",
                "CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, level INTEGER, category TEXT, title TEXT, process TEXT, pid INTEGER, path TEXT, publisher TEXT, sha TEXT, score INTEGER, reasons TEXT, explain TEXT, action TEXT, state TEXT, n INTEGER DEFAULT 1, dedup TEXT)",
                "CREATE INDEX IF NOT EXISTS ix_alerts ON alerts(dedup, t)",
                "CREATE TABLE IF NOT EXISTS quarantine(id TEXT PRIMARY KEY, t INTEGER, path TEXT, sha TEXT, size INTEGER, level INTEGER, reasons TEXT, publisher TEXT, sddl TEXT, attrs INTEGER, ctime INTEGER, mtime INTEGER, key BLOB, state TEXT)",
                "CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, category TEXT, level TEXT, text TEXT, data TEXT, mac TEXT)",
                "CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, alert INTEGER, sha TEXT, label INTEGER, features TEXT)",
                "CREATE TABLE IF NOT EXISTS rulesets(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, version TEXT, origin TEXT, body TEXT, state TEXT)",
                "CREATE TABLE IF NOT EXISTS models(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, name TEXT, body TEXT, info TEXT, active INTEGER)",
                "CREATE TABLE IF NOT EXISTS proposals(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, text TEXT, body TEXT, state TEXT)",
                "CREATE TABLE IF NOT EXISTS lineage(pair TEXT PRIMARY KEY, n INTEGER, t INTEGER)",
                "CREATE TABLE IF NOT EXISTS persistence(k TEXT PRIMARY KEY, v TEXT, t INTEGER)",
                "CREATE TABLE IF NOT EXISTS nethist(t INTEGER, proc TEXT, tx INTEGER, rx INTEGER, ptx INTEGER, prx INTEGER, PRIMARY KEY(t, proc))",
                "CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, kind TEXT, app TEXT, start INTEGER, stop INTEGER)",
                "CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, kind TEXT, files INTEGER, threats INTEGER, ms INTEGER, state TEXT)",
                "CREATE TABLE IF NOT EXISTS exclusions(path TEXT PRIMARY KEY, t INTEGER)",
                "CREATE TABLE IF NOT EXISTS netblock(path TEXT PRIMARY KEY, t INTEGER)" }) Db.Exec(s);
        }
        public string Get(string k, string def = null) { var o = Db.One("SELECT v FROM kv WHERE k=?", k); return o == null ? def : o.S("v", def); }
        public long GetL(string k, long def = 0) { long v; return long.TryParse(Get(k), out v) ? v : def; }
        public void Set(string k, object v) { Db.Exec("INSERT OR REPLACE INTO kv VALUES(?,?)", k, Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture)); }
        public byte[] Secret(string k) { var r = Db.Query("SELECT v FROM secrets WHERE k=?", k); return r.Count == 0 || r[0]["v"] == null ? null : Crypto.Unprotect((byte[])r[0]["v"]); }
        public void SetSecret(string k, byte[] v) { if (v == null) Db.Exec("DELETE FROM secrets WHERE k=?", k); else Db.Exec("INSERT OR REPLACE INTO secrets VALUES(?,?)", k, Crypto.Protect(v)); }
        public void Dispose() { Db.Dispose(); }
    }

    /// <summary>Journal de sécurité : chaque ligne est scellée avec la précédente (HMAC). Une modification ou suppression se voit.</summary>
    public sealed class SecureLog
    {
        readonly Store s; readonly byte[] key; string last; long lastId;
        public event Action<Dictionary<string, object>> Added;
        public SecureLog(Store store)
        {
            s = store; key = s.Secret("log.key"); if (key == null) { key = Crypto.Random(32); s.SetSecret("log.key", key); }
            var o = s.Db.One("SELECT id,mac FROM log ORDER BY id DESC LIMIT 1");
            if (o != null) { last = o.S("mac"); lastId = o.L("id"); }
            else { var h = Head(); last = h == null ? "genesis" : h.Item2; lastId = h == null ? 0 : h.Item1; }
        }
        string Mac(string prev, long id, long t, string c, string l, string x, string d)
        {
            using (var h = new HMACSHA256(key)) return Crypto.Hex(h.ComputeHash(Encoding.UTF8.GetBytes(Json.To(new object[] { prev, id, t, c, l, x, d }))));
        }
        // La tête (dernier numéro + sceau) est gardée à part, chiffrée : couper la fin du journal se voit aussi.
        Tuple<long, string> Head() { var b = s.Secret("log.head"); if (b == null) return null; var p = Encoding.ASCII.GetString(b).Split('|'); return Tuple.Create(long.Parse(p[0]), p[1]); }
        /// <summary>Sceau d'une pièce exportée : seul ce moteur peut le refaire.</summary>
        public string Seal(string s) { using (var h = new HMACSHA256(key)) return Crypto.Hex(h.ComputeHash(Encoding.UTF8.GetBytes("piece|" + s))); }
        public void Write(string category, string level, string text, string data = "")
        {
            lock (s.Db.Gate)
            {
                long id = lastId + 1, t = Util.Now; var m = Mac(last, id, t, category, level, text, data ?? "");
                s.Db.Tx(() =>
                {
                    s.Db.Exec("INSERT INTO log(id,t,category,level,text,data,mac) VALUES(?,?,?,?,?,?,?)", id, t, category, level, text, data ?? "", m);
                    s.SetSecret("log.head", Encoding.ASCII.GetBytes(id + "|" + m));
                });
                last = m; lastId = id;
            }
            var a = Added; if (a != null) a(null);
        }
        public bool Verify(out string problem)
        {
            problem = null;
            lock (s.Db.Gate)
            {
                string prev = "genesis"; long want = 1; var anchor = s.Secret("log.anchor");
                if (anchor != null) { var p = Encoding.ASCII.GetString(anchor).Split('|'); want = long.Parse(p[0]) + 1; prev = p[1]; }
                foreach (var r in s.Db.Query("SELECT * FROM log ORDER BY id"))
                {
                    var o = new Obj(r); long id = o.L("id");
                    if (id != want) { problem = "Ligne " + want + " manquante"; return false; }
                    if (Mac(prev, id, o.L("t"), o.S("category"), o.S("level"), o.S("text"), o.S("data")) != o.S("mac")) { problem = "Ligne " + id + " modifiée"; return false; }
                    prev = o.S("mac"); want++;
                }
                var h = Head(); if (h != null && (h.Item1 != want - 1 || h.Item2 != prev)) { problem = "Fin du journal supprimée"; return false; }
                return true;
            }
        }
        public int Prune(int days)
        {
            lock (s.Db.Gate)
            {
                long lim = Util.Now - days * 86400000L; var o = s.Db.One("SELECT id,mac FROM log WHERE t<? ORDER BY id DESC LIMIT 1", lim); if (o == null) return 0;
                int n = 0; s.Db.Tx(() => { s.SetSecret("log.anchor", Encoding.ASCII.GetBytes(o.L("id") + "|" + o.S("mac"))); n = s.Db.Exec("DELETE FROM log WHERE id<=?", o.L("id")); }); return n;
            }
        }
    }
}
