using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using VadMull.Core;

namespace VadMull.UI
{
    /// <summary>Menu clic droit d'un fichier, le même partout (alertes, quarantaine, VadMull AI, applications, Explorateur Windows).</summary>
    public partial class Shell
    {
        /// <param name="level">niveau connu du fichier (0 sain … 4 menace confirmée), -1 si inconnu</param>
        /// <param name="qid">identifiant en quarantaine : seules restauration et suppression sont proposées</param>
        public ContextMenu FileMenu(string path, int level = -1, string qid = null)
        {
            if (string.IsNullOrEmpty(path)) return null; var m = new ContextMenu(); bool ex = File.Exists(path); var name = Path.GetFileName(path);
            var head = new StackPanel { Margin = new Thickness(10, 6, 10, 8), MaxWidth = 340 }; head.Children.Add(new TextBlock { Text = name, FontWeight = FontWeights.SemiBold, FontSize = 13.5, Foreground = Brushes.White, TextTrimming = TextTrimming.CharacterEllipsis });
            var st = qid != null ? Lang.T("En quarantaine") : !ex ? Lang.T("Fichier introuvable") : level >= 3 ? Kit.Level(level) : level == 2 ? Kit.Level(2) : level == 0 ? Lang.T("Sain") : level == 1 ? Lang.T("Inconnu : pas jugé dangereux") : Lang.T("Pas encore jugé");
            var chip = new TextBlock { Text = "●  " + st, FontSize = 11.5, Margin = new Thickness(0, 3, 0, 0), Foreground = new SolidColorBrush(qid != null ? Color.FromRgb(0xA7, 0x8B, 0xFA) : level >= 3 ? Color.FromRgb(0xF8, 0x71, 0x71) : level == 2 ? Color.FromRgb(0xFB, 0xBF, 0x24) : level == 0 ? Color.FromRgb(0x4A, 0xDE, 0x80) : Color.FromRgb(0x9C, 0xA3, 0xAF)) }; head.Children.Add(chip); m.Items.Add(head); m.Items.Add(new Separator());
            Action<string, string, Action, bool, Brush> add = (g, t, a, en, fg) => { var ic = Kit.Icon(g, 15); if (fg != null) ic.Foreground = fg; var mi = new MenuItem { Header = Lang.T(t), Icon = ic, IsEnabled = en }; if (fg != null) mi.Foreground = fg; mi.Click += (s, e) => a(); m.Items.Add(mi); };
            var danger = Kit.B("Danger");
            if (qid != null)
            {
                add("", "Restaurer", () => Confirm("Restaurer ce fichier ?", path + "\n\n" + Lang.T("Il retrouvera sa place et pourra de nouveau être lancé."), "Restaurer", () => Do("quarantine.restore", new { id = qid }, _ => { Toast("Fichier restauré"); Pop("reussite", "Quarantaine", Lang.T("Fichier restauré"), path); if (slow != null) if (slow != null) slow(); }, Toast)), true, null);
                add("", "Supprimer définitivement", () => Confirm("Supprimer définitivement ?", path + "\n\n" + Lang.T("Le fichier mis en quarantaine sera effacé. Ce n'est pas annulable."), "Supprimer", () => Do("quarantine.delete", new { id = qid }, _ => { Toast("Supprimé"); if (slow != null) if (slow != null) slow(); }, Toast)), true, danger);
                return m;
            }
            add("", "Analyser", () => QuickScan(path), ex, null);
            add("", "Analyser avec tous les moteurs et l'IA", () => { Reveal(); ScanAllUi(path); }, ex, null);
            m.Items.Add(new Separator());
            add("", "Voir les informations", () => { Reveal(); FileCard(path); }, ex, null);
            add("", "Voir l'emplacement", () => { try { Process.Start("explorer.exe", "/select,\"" + path + "\""); } catch (Exception x) { Toast(x.Message); } }, ex, null);
            add("", "Ouvrir le répertoire", () => { try { var d = Path.GetDirectoryName(path); if (Directory.Exists(d)) Process.Start("explorer.exe", "\"" + d + "\""); } catch (Exception x) { Toast(x.Message); } }, Directory.Exists(Path.GetDirectoryName(path) ?? ""), null);
            add("", "Vérifier le SHA-256", () => { Reveal(); ShowSha(path); }, ex, null);
            add("", "Propriétés", () => { try { SHObjectProperties(IntPtr.Zero, 2, path, null); } catch (Exception x) { Toast(x.Message); } }, ex, null);
            m.Items.Add(new Separator());
            add("", "Mettre en quarantaine", () => { Reveal(); Confirm("Mettre en quarantaine ?", path + "\n\n" + Lang.T("Le programme sera fermé et le fichier rendu inutilisable. Tu pourras le restaurer."), "Mettre en quarantaine", () => Do("file.quarantine", new { path }, _ => { Toast("Fichier mis en quarantaine"); Pop("reussite", "Quarantaine", Lang.T("Fichier mis en quarantaine"), path); if (slow != null) if (slow != null) slow(); }, Toast)); }, ex, level >= 2 ? danger : null);
            add("", "Supprimer (corbeille)", () => { Reveal(); Confirm("Mettre à la corbeille ?", path + "\n\n" + Lang.T("Tu pourras le récupérer depuis la corbeille de Windows."), "Supprimer", () => { if (Recycle(path)) { Toast("Fichier mis à la corbeille"); Pop("reussite", "Fichier", Lang.T("Mis à la corbeille"), path); if (slow != null) if (slow != null) slow(); } else Toast("Suppression refusée par Windows"); }); }, ex, null);
            return m;
        }
        /// <summary>Menu par défaut des tableaux : si la ligne parle d'un fichier qui existe, le menu du fichier.</summary>
        public ContextMenu RowMenu(Row r)
        {
            var o = r == null ? null : r.Tag as Obj; if (o == null) return null; var p = new[] { "path", "Path", "exe", "image" }.Select(k => o.S(k)).FirstOrDefault(x => x.Length > 3 && x[1] == ':' && File.Exists(x)); if (p == null) return null;
            int lv = o.Has("level") ? o.I("level") : o.Has("Verdict") ? o.I("Verdict") : -1; return FileMenu(p, lv);
        }
        /// <summary>Analyse rapide par VadMull (ClamAV compris) et résultat en notification, avec les choix si le fichier est suspect.</summary>
        public void QuickScan(string path)
        {
            Toast(Lang.T("Analyse de") + " " + Path.GetFileName(path) + "…");
            Do("scan.file", new { path }, r =>
            {
                var o = new Obj(r); int v = o.I("Verdict"); var why = string.Join("\n", o.A("Findings").Where(f => f.I("Score") > 0).OrderByDescending(f => f.I("Score")).Take(3).Select(f => "• " + f.S("Text")));
                if (v >= 2) { var b = new System.Collections.Generic.List<Tuple<string, Action, bool>> { B("Mettre en quarantaine", () => { Reveal(); Do("file.quarantine", new { path }, _ => { Toast("Fichier mis en quarantaine"); if (slow != null) if (slow != null) slow(); }, Toast); }, true), B("Analyse approfondie", () => { Reveal(); ScanAllUi(path); }), B("Détails", () => { Reveal(); FileCard(path); }) }; AlertToast.Show(v, "", Kit.Level(v), Path.GetFileName(path), path, why, b, 60); Sounds.Play(v >= 3 ? "menace" : "alerte"); }
                else Pop("analyse", "Analyse terminée", Path.GetFileName(path) + " : " + Kit.Level(v) + " (" + o.S("Score") + ")", path);
            }, Toast);
        }
        /// <summary>SHA-256 calculé ici, à comparer avec celui donné par l'éditeur, ou à vérifier en ligne (seule l'empreinte part).</summary>
        public void ShowSha(string path)
        {
            var box = new TextBox { IsReadOnly = true, Text = Lang.T("Calcul…"), FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 13, Margin = new Thickness(0, 6, 0, 10) }; var cmp = new TextBox { Margin = new Thickness(0, 4, 0, 6) }; var res = Kit.Text("", 13); var online = Kit.Text("", 12.5, true);
            cmp.TextChanged += (s, e) => { var a = cmp.Text.Trim().ToLowerInvariant(); if (a == "") { res.Text = ""; return; } bool ok = a == box.Text.ToLowerInvariant(); res.Text = Lang.T(ok ? "✓ Identique : c'est bien le même fichier" : "✗ Différent : ce n'est pas le fichier attendu"); res.Foreground = ok ? new SolidColorBrush(Color.FromRgb(0x4A, 0xDE, 0x80)) : Kit.B("Danger"); };
            Overlay(Kit.V(Kit.Title("Empreinte SHA-256", 20), Kit.Text(path, 12, true), box, Kit.Text("Coller l'empreinte annoncée par l'éditeur pour comparer", 12.5, true), cmp, res,
                Kit.M(Kit.H(Kit.Btn("Copier", () => { try { Clipboard.SetText(box.Text); Toast("Copié"); } catch { } }, true), Kit.M(Kit.Btn("Vérifier en ligne", () => { if (box.Text.Length != 64) return; online.Text = Lang.T("Recherche…"); Do("intel.lookup", new { sha = box.Text, path }, x => { var q = new Obj(x); online.Text = string.Join("\n", q.A("results").Select(y => y.S("source") + " : " + (y.B("bad") ? Lang.T("connu comme malveillant") + " (" + y.S("name") + ")" : y.B("found") ? Lang.T("fichier connu") + (y.S("name") == "" ? "" : " (" + y.S("name") + ")") : Lang.T("inconnu")))) + (q.S("err") == "" ? "" : "\n" + q.S("err")); }, m2 => online.Text = m2); }), 8, 0, 0, 0), Kit.M(Kit.Btn("Fermer", CloseOverlay), 8, 0, 0, 0)), 0, 10), online), 640);
            ThreadPool.QueueUserWorkItem(_ => { string h; try { using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) using (var s = System.Security.Cryptography.SHA256.Create()) h = BitConverter.ToString(s.ComputeHash(f)).Replace("-", "").ToLowerInvariant(); } catch (Exception x) { h = Lang.T("Lecture impossible : ") + x.Message; } Dispatcher.BeginInvoke(new Action(() => box.Text = h)); });
        }
        /// <summary>Actions demandées par le menu « VadMull » de l'Explorateur : VadMull.exe --file=action|chemin</summary>
        public void FileRequest(string req)
        {
            if (string.IsNullOrEmpty(req)) return; int i = req.IndexOf('|'); if (i < 0) return; var act = req.Substring(0, i); var path = req.Substring(i + 1).Trim('"'); if (!File.Exists(path) && !Directory.Exists(path)) { Toast("Fichier introuvable"); return; } Reveal();
            switch (act) { case "scan": QuickScan(path); break; case "all": ScanAllUi(path); break; case "info": FileCard(path); break; case "sha": ShowSha(path); break; case "quarantine": Confirm("Mettre en quarantaine ?", path, "Mettre en quarantaine", () => Do("file.quarantine", new { path }, _ => { Toast("Fichier mis en quarantaine"); Pop("reussite", "Quarantaine", Lang.T("Fichier mis en quarantaine"), path); }, Toast)); break; default: if (Directory.Exists(path)) Do("scan", new { kind = "perso", path }, _ => { Go("analyse"); Toast("Analyse du dossier lancée"); }, Toast); else QuickScan(path); break; }
        }
        public static string RequestFile { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VadMull", "request.txt"); } }
        static bool Recycle(string path) { var op = new SHFILEOPSTRUCT { wFunc = 3, pFrom = path + "\0\0", fFlags = 0x40 | 0x10 | 0x400 | 0x4 }; return SHFileOperation(ref op) == 0 && !op.fAnyOperationsAborted && !File.Exists(path); }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SHFILEOPSTRUCT { public IntPtr hwnd; public uint wFunc; public string pFrom; public string pTo; public ushort fFlags; [MarshalAs(UnmanagedType.Bool)] public bool fAnyOperationsAborted; public IntPtr hNameMappings; public string lpszProgressTitle; }
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SHFileOperation(ref SHFILEOPSTRUCT op);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern bool SHObjectProperties(IntPtr hwnd, uint type, string name, string page);
    }
}
