using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Windows;
using VadMull.Core;

namespace VadMull.UI
{
    /// <summary>Langues. La clé est le texte français. Ordre : langue choisie, puis anglais, puis français.</summary>
    public static class Lang
    {
        static readonly string[][] Names = { new[] { "fr", "Français" }, new[] { "en", "English" }, new[] { "de", "Deutsch" }, new[] { "es", "Español" }, new[] { "it", "Italiano" }, new[] { "pt", "Português" }, new[] { "nl", "Nederlands" }, new[] { "pl", "Polski" }, new[] { "ru", "Русский" }, new[] { "ar", "العربية" }, new[] { "tr", "Türkçe" }, new[] { "zh", "中文" }, new[] { "ja", "日本語" }, new[] { "ko", "한국어" } };
        static Dictionary<string, Dictionary<string, string>> all; static Dictionary<string, string> cur = new Dictionary<string, string>(), en = new Dictionary<string, string>(); public static readonly HashSet<string> Seen = new HashSet<string>(); public static bool Record; public static bool Rtl;
        static string Dir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VadMull", "langues"); } }
        static void Init()
        {
            if (all != null) return; all = new Dictionary<string, Dictionary<string, string>>(); try { using (var s = typeof(Lang).Assembly.GetManifestResourceStream("lang.tsv")) using (var g = new GZipStream(s, CompressionMode.Decompress)) using (var r = new StreamReader(g, Encoding.UTF8)) { var head = r.ReadLine().Split('|'); foreach (var h in head.Skip(1)) all[h] = new Dictionary<string, string>(); string l; while ((l = r.ReadLine()) != null) { var c = l.Split('|'); if (c[0] == "") continue; for (int i = 1; i < c.Length && i < head.Length; i++) if (c[i] != "") all[head[i]][c[0]] = c[i]; } } } catch (Exception e) { Program.Log(e); }
            try { if (Directory.Exists(Dir)) foreach (var f in Directory.GetFiles(Dir, "*.json")) { var o = new Obj(Json.Dict(File.ReadAllText(f))); var d = new Dictionary<string, string>(); foreach (var k in o.O("texts").Keys) { var v = o.O("texts").S(k); if (v != "") d[k] = v; } all[Path.GetFileNameWithoutExtension(f)] = d; } } catch (Exception e) { Program.Log(e); }
        }
        /// <summary>« auto » : la langue d'affichage de Windows si VadMull la connaît, sinon l'anglais.</summary>
        public static string Resolve(string code) { if (!string.IsNullOrEmpty(code) && code != "auto") return code; Init(); var w = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.ToLowerInvariant(); return w == "fr" || all.ContainsKey(w) ? w : "en"; }
        public static string Code = "fr";
        public static void Load(string code) { Init(); code = Resolve(code); Code = code; Dictionary<string, string> d; cur = code == "fr" ? null : all.TryGetValue(code, out d) ? d : null; all.TryGetValue("en", out en); Rtl = code == "ar" || code == "he" || code == "fa"; }
        public static string T(string s)
        {
            if (string.IsNullOrEmpty(s)) return s; if (Record && s.Length > 1 && s.Any(char.IsLetter)) Seen.Add(s); if (cur == null) return s; string r; if (cur.TryGetValue(s, out r) || en != null && en.TryGetValue(s, out r)) return r;
            // « Risque : 12 » : le début est traduit, la valeur ne bouge pas.
            int i = s.IndexOf(" : "); if (i > 0 && i < 60) { var h = s.Substring(0, i); if (cur.TryGetValue(h, out r) || en != null && en.TryGetValue(h, out r)) return r + ": " + s.Substring(i + 3); } return s;
        }
        public static IEnumerable<string> Missing() { return Seen.Where(s => cur != null && !cur.ContainsKey(s) && !(en != null && en.ContainsKey(s))).OrderBy(s => s); }
        public static List<Tuple<string, string, int>> Available()
        {
            Init(); int n = Math.Max(1, all.ContainsKey("en") ? all["en"].Count : 1); return all.Keys.Concat(new[] { "fr" }).Distinct().Select(k => { var nm = Names.FirstOrDefault(x => x[0] == k); string name = nm != null ? nm[1] : k; if (nm == null) try { name = System.Globalization.CultureInfo.GetCultureInfo(k).NativeName; } catch { } return Tuple.Create(k, name, k == "fr" ? 100 : Math.Min(100, all[k].Count * 100 / n)); }).OrderBy(x => { int i = Array.FindIndex(Names, y => y[0] == x.Item1); return i < 0 ? 99 : i; }).ToList();
        }
        public static string Template() { Init(); return Json.To(new { code = "xx", texts = all["en"].Keys.ToDictionary(k => k, k => "") }).Replace("\",\"", "\",\r\n\""); }
        public static string Import(string f) { Init(); var o = new Obj(Json.Dict(File.ReadAllText(f))); var code = o.S("code").ToLowerInvariant(); if (!System.Text.RegularExpressions.Regex.IsMatch(code, "^[a-z]{2,3}(-[a-z]{2,4})?$") || code == "xx" || code == "fr") throw new Exception("Code de langue invalide (exemple : sv)"); if (!o.O("texts").Keys.Any()) throw new Exception("Aucun texte"); Directory.CreateDirectory(Dir); File.Copy(f, Path.Combine(Dir, code + ".json"), true); all = null; Init(); return code; }
    }
}
