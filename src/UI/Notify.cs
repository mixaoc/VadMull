using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Media;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Threading;
using VadMull.Core;

namespace VadMull.UI
{
    /// <summary>Sons de VadMull, fabriqués en mémoire (aucun fichier). Volume réglable, coupables.</summary>
    public static class Sounds
    {
        public static readonly string[] Kinds = { "menace", "alerte", "analyse", "reussite", "avertissement" };
        public static readonly string[] Names = { "Menace détectée", "Alerte de sécurité", "Analyse terminée", "Opération réussie", "Avertissement" };
        // note : départ (s), fréquence (Hz), durée de résonance (s), force, timbre (0 cloche, 1 marimba, 2 doux)
        static readonly Dictionary<string, double[][]> Notes = new Dictionary<string, double[][]> {
            { "menace", new[] { new[] { 0, 659.26, .5, .9, 1 }, new[] { .13, 523.25, .5, .9, 1 }, new[] { .26, 440.0, 1.1, 1, 0 }, new[] { .26, 220.0, 1.0, .55, 2 }, new[] { .26, 329.63, 1.0, .35, 2 } } },
            { "alerte", new[] { new[] { 0, 987.77, .45, .8, 1 }, new[] { .16, 1318.5, .7, .85, 1 }, new[] { .16, 659.26, .6, .3, 2 } } },
            { "analyse", new[] { new[] { 0, 1046.5, .6, .6, 0 }, new[] { .09, 1318.5, .6, .6, 0 }, new[] { .18, 1567.98, 1.0, .7, 0 } } },
            { "reussite", new[] { new[] { 0, 783.99, .5, .7, 0 }, new[] { .11, 1174.66, 1.1, .75, 0 }, new[] { .11, 1567.98, 1.1, .35, 0 }, new[] { .11, 587.33, .9, .3, 2 } } },
            { "avertissement", new[] { new[] { 0, 880.0, .55, .7, 2 }, new[] { .17, 739.99, .9, .75, 2 } } } };
        static readonly Dictionary<string, byte[]> cache = new Dictionary<string, byte[]>();
        static int playing;
        /// <summary>Petits sons doux : partiels de cloche ou de marimba, attaque adoucie, légère réverbération. Calculés en mémoire.</summary>
        public static byte[] Wave(string kind, double volume)
        {
            double[][] n; if (!Notes.TryGetValue(kind, out n)) n = Notes["avertissement"]; const int rate = 44100; double end = n.Max(x => x[0] + x[2]) + .45; var buf = new double[(int)(rate * end)];
            // timbres : (rapport de fréquence, force, vitesse d'extinction) par partiel
            double[][] parts = { new[] { 1, 1, 1, 2.0, .45, 1.6, 2.76, .25, 2.6, 5.4, .1, 4.2 }, new[] { 1, 1, 1, 3.9, .3, 2.8, 9.8, .08, 6.0 }, new[] { 1, 1, 1, 2.0, .12, 1.8 } };
            foreach (var x in n)
            {
                int s0 = (int)(x[0] * rate), len = (int)(x[2] * rate); var p = parts[(int)x[4]];
                for (int k = 0; k + 2 < p.Length; k += 3)
                {
                    double ratio = p[k], amp = p[k + 1], dec = p[k + 2], f = x[1] * ratio; if (f > 16000) continue; double tau = x[2] / (1.2 * dec);
                    for (int i = 0; i < len && s0 + i < buf.Length; i++) { double t = (double)i / rate, env = (1 - Math.Exp(-t / .004)) * Math.Exp(-t / tau); buf[s0 + i] += x[3] * amp * env * Math.Sin(2 * Math.PI * f * t + (x[4] == 2 ? .3 * Math.Sin(2 * Math.PI * 5 * t) : 0)); }
                }
            }
            // réverbération légère : trois échos amortis
            var wet = (double[])buf.Clone(); foreach (var d in new[] { new[] { .029, .32 }, new[] { .037, .27 }, new[] { .053, .2 } }) { int dl = (int)(d[0] * rate); for (int i = dl; i < wet.Length; i++) wet[i] += wet[i - dl] * d[1] * .6; }
            double peak = 1e-9; for (int i = 0; i < buf.Length; i++) { buf[i] = buf[i] * .78 + wet[i] * .22; peak = Math.Max(peak, Math.Abs(buf[i])); }
            int fade = rate / 25; for (int i = 0; i < fade && i < buf.Length; i++) buf[buf.Length - 1 - i] *= (double)i / fade;
            double g = .82 * Math.Max(0, Math.Min(1, volume)) / peak;
            using (var m = new MemoryStream()) using (var w = new BinaryWriter(m))
            {
                int data = buf.Length * 2; w.Write("RIFF".ToCharArray()); w.Write(36 + data); w.Write("WAVEfmt ".ToCharArray()); w.Write(16); w.Write((short)1); w.Write((short)1); w.Write(rate); w.Write(rate * 2); w.Write((short)2); w.Write((short)16); w.Write("data".ToCharArray()); w.Write(data); foreach (var s in buf) w.Write((short)Math.Max(-32767, Math.Min(32767, s * g * 32767))); w.Flush(); return m.ToArray();
            }
        }
        /// <param name="force">vrai pour l'essai depuis les réglages, même sons coupés</param>
        public static void Play(string kind, bool force = false)
        {
            var p = Kit.P; if (!force && !p.Sound) return; if (p.SoundKind > 0) { Legacy(p.SoundKind); return; } if (Interlocked.CompareExchange(ref playing, 1, 0) != 0) return;
            double vol = p.SoundVolume / 100.0; ThreadPool.QueueUserWorkItem(_ => { try { byte[] b; var key = kind + "|" + Math.Round(vol, 2); lock (cache) if (!cache.TryGetValue(key, out b)) cache[key] = b = Wave(kind, vol); using (var s = new MemoryStream(b)) using (var sp = new SoundPlayer(s)) sp.PlaySync(); } catch { } finally { playing = 0; } });
        }
        static void Legacy(int k) { switch (k) { case 2: SystemSounds.Asterisk.Play(); break; case 3: SystemSounds.Hand.Play(); break; case 4: SystemSounds.Beep.Play(); break; default: SystemSounds.Exclamation.Play(); break; } }
    }

    public partial class Shell
    {
        static Tuple<string, Action, bool> B(string t, Action a, bool main = false) { return Tuple.Create(Lang.T(t), a, main); }
        /// <summary>Notification d'une alerte, avec les choix adaptés : menace sûre (déjà traitée), suspect (tu choisis), information.</summary>
        void AlertPop(Obj a)
        {
            int lv = a.I("level"); long id = a.L("id"); var path = a.S("path"); bool file = path != "" && File.Exists(path); string why = "";
            try { var r = new System.Web.Script.Serialization.JavaScriptSerializer().DeserializeObject(a.S("reasons", "[]")) as object[]; if (r != null) why = string.Join("\n", r.Select(x => new Obj(x)).Where(x => x.I("Score") > 0).OrderByDescending(x => x.I("Score")).Take(2).Select(x => "• " + x.S("Text"))); } catch { }
            if (a.S("action") != "") why = (why == "" ? "" : why + "\n") + a.S("action");
            Action details = () => { Reveal(); ShowAlert(id); };
            Action<string, string> dec = (w, ok) => { Reveal(); Do("decide", new { id, what = w }, _ => { Toast(ok); Pop("reussite", "Fait", ok, Path.GetFileName(path)); }, Toast); };
            var b = new List<Tuple<string, Action, bool>>();
            if (lv >= 3) { b.Add(B("Voir les détails", details, true)); if (file) b.Add(B("Mettre en quarantaine", () => dec("quarantaine", Lang.T("Fichier mis en quarantaine")))); }
            else if (lv == 2) { if (file) b.Add(B("Mettre en quarantaine", () => dec("quarantaine", Lang.T("Fichier mis en quarantaine")), true)); if (file) b.Add(B("Analyse approfondie", () => { Reveal(); ScanAllUi(path); })); if (file) b.Add(B("Autoriser ce fichier", () => dec("faux", Lang.T("Fichier autorisé : VadMull s'en souviendra")))); b.Add(B("Détails", details, !file)); }
            else b.Add(B("Détails", details, true));
            AlertToast.Show(lv, "", Kit.Level(lv), a.S("title"), file ? path : a.S("category"), why, b, lv >= 3 ? 90 : lv == 2 ? 60 : 12);
            Sounds.Play(lv >= 3 ? "menace" : lv == 2 ? "alerte" : "avertissement");
        }
        /// <summary>Notification simple : analyse terminée, opération réussie, avertissement.</summary>
        public void Pop(string kind, string head, string title, string sub)
        {
            if (!Kit.P.Notify || Kit.P.Silent) return; AlertToast.Show(kind == "avertissement" ? 2 : 1, kind, head, title, sub, null, new List<Tuple<string, Action, bool>>(), 7); Sounds.Play(kind);
        }
    }

    /// <summary>Notification de VadMull : en bas à droite, au-dessus des fenêtres, avec les actions possibles. Ne prend pas le clavier.</summary>
    public class AlertToast : Window
    {
        static readonly List<AlertToast> open = new List<AlertToast>();
        readonly DispatcherTimer life = new DispatcherTimer(); readonly TranslateTransform move = new TranslateTransform(60, 0); bool closing;
        public static Color[] Tint(int level, string kind)
        {
            if (kind == "reussite") return new[] { Color.FromRgb(0x22, 0xC5, 0x5E), Color.FromRgb(0x14, 0xB8, 0xA6) };
            if (level >= 4) return new[] { Color.FromRgb(0xEF, 0x44, 0x44), Color.FromRgb(0xB9, 0x1C, 0x1C) };
            if (level == 3) return new[] { Color.FromRgb(0xF9, 0x73, 0x16), Color.FromRgb(0xEF, 0x44, 0x44) };
            if (level == 2) return new[] { Color.FromRgb(0xF5, 0x9E, 0x0B), Color.FromRgb(0xF9, 0x73, 0x16) };
            return new[] { Color.FromRgb(0x38, 0xBD, 0xF8), Color.FromRgb(0x63, 0x66, 0xF1) };
        }
        /// <param name="buttons">texte, action ; la notification se ferme après le clic</param>
        public static AlertToast Show(int level, string kind, string head, string title, string sub, string why, IList<Tuple<string, Action, bool>> buttons, int seconds)
        {
            var w = new AlertToast(level, kind, head, title, sub, why, buttons, seconds); w.Place(); w.Show(); return w;
        }
        AlertToast(int level, string kind, string head, string title, string sub, string why, IList<Tuple<string, Action, bool>> buttons, int seconds)
        {
            WindowStyle = WindowStyle.None; AllowsTransparency = true; Background = Brushes.Transparent; Topmost = true; ShowInTaskbar = false; ShowActivated = false; ResizeMode = ResizeMode.NoResize; SizeToContent = SizeToContent.Height; Width = 420; FontFamily = (FontFamily)Application.Current.Resources["UiFont"];
            var c = Tint(level, kind); var grad = new LinearGradientBrush(c[0], c[1], 45);
            var card = new Border { CornerRadius = new CornerRadius(16), Margin = new Thickness(14), Background = new LinearGradientBrush(Color.FromRgb(0x1B, 0x1E, 0x26), Color.FromRgb(0x10, 0x12, 0x17), 90), BorderBrush = new SolidColorBrush(Color.FromArgb(0x40, c[0].R, c[0].G, c[0].B)), BorderThickness = new Thickness(1), Effect = new DropShadowEffect { BlurRadius = 24, ShadowDepth = 4, Opacity = .45, Color = Colors.Black }, RenderTransform = move, Opacity = 0 };
            var g = new Grid(); g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) }); g.ColumnDefinitions.Add(new ColumnDefinition());
            var bar = new Border { Background = new LinearGradientBrush(c[0], c[1], 90) }; g.Children.Add(bar);
            var body = new StackPanel { Margin = new Thickness(16, 14, 16, 14) }; Grid.SetColumn(body, 1); g.Children.Add(body);
            var top = new DockPanel(); var icon = new Border { Width = 34, Height = 34, CornerRadius = new CornerRadius(17), Background = grad, Margin = new Thickness(0, 0, 12, 0), VerticalAlignment = VerticalAlignment.Top };
            var glyph = Kit.Icon(kind == "reussite" ? "" : level >= 3 ? "" : level == 2 ? "" : "", 17); glyph.Foreground = Brushes.White; glyph.HorizontalAlignment = HorizontalAlignment.Center; glyph.VerticalAlignment = VerticalAlignment.Center; icon.Child = glyph; DockPanel.SetDock(icon, Dock.Left); top.Children.Add(icon);
            var x = new Border { Child = Kit.Icon("", 11), Width = 28, Height = 28, CornerRadius = new CornerRadius(14), Background = Brushes.Transparent, Cursor = System.Windows.Input.Cursors.Hand, VerticalAlignment = VerticalAlignment.Top, ToolTip = Lang.T("Fermer") }; ((TextBlock)x.Child).Foreground = new SolidColorBrush(Color.FromRgb(0x9C, 0xA3, 0xAF)); ((TextBlock)x.Child).HorizontalAlignment = HorizontalAlignment.Center; ((TextBlock)x.Child).VerticalAlignment = VerticalAlignment.Center; x.MouseEnter += (s, e) => x.Background = new SolidColorBrush(Color.FromArgb(0x26, 255, 255, 255)); x.MouseLeave += (s, e) => x.Background = Brushes.Transparent; x.MouseLeftButtonUp += (s, e) => { e.Handled = true; Dismiss(); }; DockPanel.SetDock(x, Dock.Right); top.Children.Add(x);
            var tt = new StackPanel(); var h = new TextBlock { Text = Lang.T(head).ToUpperInvariant(), FontSize = 10.5, FontWeight = FontWeights.SemiBold, Foreground = grad, Margin = new Thickness(0, 0, 0, 2) }; tt.Children.Add(h);
            tt.Children.Add(new TextBlock { Text = title, FontSize = 15, FontWeight = FontWeights.SemiBold, Foreground = Brushes.White, TextWrapping = TextWrapping.Wrap, FontFamily = (FontFamily)Application.Current.Resources["TitleFont"] });
            if (!string.IsNullOrEmpty(sub)) tt.Children.Add(new TextBlock { Text = sub, FontSize = 12, Foreground = new SolidColorBrush(Color.FromRgb(0x9C, 0xA3, 0xAF)), TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 3, 0, 0), ToolTip = sub });
            top.Children.Add(tt); body.Children.Add(top);
            if (!string.IsNullOrEmpty(why)) body.Children.Add(new TextBlock { Text = why, FontSize = 12.5, Foreground = new SolidColorBrush(Color.FromRgb(0xD1, 0xD5, 0xDB)), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(46, 8, 0, 0), MaxHeight = 70, TextTrimming = TextTrimming.WordEllipsis });
            if (buttons != null && buttons.Count > 0)
            {
                var row = new WrapPanel { Margin = new Thickness(46, 12, 0, 0) }; foreach (var b in buttons) { var act = b.Item2; var bt = Kit.Btn(b.Item1, () => { Dismiss(); act(); }, b.Item3); bt.Margin = new Thickness(0, 0, 8, 6); bt.Focusable = false; row.Children.Add(bt); } body.Children.Add(row);
            }
            var prog = new Border { Height = 2, Background = grad, HorizontalAlignment = HorizontalAlignment.Left, Width = 380, Margin = new Thickness(0, 0, 0, 0), CornerRadius = new CornerRadius(1), Opacity = .7 }; var outer = new StackPanel(); outer.Children.Add(g); var pg = new Border { Padding = new Thickness(16, 0, 16, 10), Child = prog }; Grid.SetColumn(pg, 1); outer.Children.Add(pg); card.Child = outer; outer.SizeChanged += (s, e) => outer.Clip = new RectangleGeometry(new Rect(0, 0, outer.ActualWidth, outer.ActualHeight), 15, 15); Content = card;
            life.Interval = TimeSpan.FromSeconds(seconds); life.Tick += (s, e) => Dismiss();
            Loaded += (s, e) =>
            {
                double sp = Kit.P.Animate ? 1 / Math.Max(.25, Kit.P.Speed) : 0.01; var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
                card.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(260 * sp)) { EasingFunction = ease }); move.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(60, 0, TimeSpan.FromMilliseconds(320 * sp)) { EasingFunction = ease });
                prog.BeginAnimation(WidthProperty, new DoubleAnimation(380, 0, TimeSpan.FromSeconds(seconds))); life.Start();
            };
            MouseEnter += (s, e) => { life.Stop(); prog.BeginAnimation(WidthProperty, null); prog.Width = 380; }; MouseLeave += (s, e) => { if (!closing) { life.Start(); prog.BeginAnimation(WidthProperty, new DoubleAnimation(380, 0, life.Interval)); } };
            Closed += (s, e) => { lock (open) open.Remove(this); Restack(); };
        }
        void Place() { lock (open) { while (open.Count >= 4) { var o = open[0]; open.RemoveAt(0); o.Close(); } open.Add(this); } Restack(); }
        static void Restack()
        {
            var wa = SystemParameters.WorkArea; double y = wa.Bottom; List<AlertToast> l; lock (open) l = open.ToList(); for (int i = l.Count - 1; i >= 0; i--) { var w = l[i]; w.UpdateLayout(); var hgt = w.ActualHeight > 0 ? w.ActualHeight : 180; y -= hgt; w.Left = wa.Right - w.Width - 4; if (w.IsLoaded && Kit.P.Animate && Math.Abs(w.Top - y) > 1 && !double.IsNaN(w.Top)) w.BeginAnimation(TopProperty, new DoubleAnimation(w.Top, y, TimeSpan.FromMilliseconds(220)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } }); else { w.BeginAnimation(TopProperty, null); w.Top = y; } }
        }
        public void Dismiss()
        {
            if (closing) return; closing = true; life.Stop(); var card = (Border)Content; if (!Kit.P.Animate) { Close(); return; }
            var a = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(200)); a.Completed += (s, e) => Close(); card.BeginAnimation(OpacityProperty, a); move.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(0, 50, TimeSpan.FromMilliseconds(200)));
        }
        protected override void OnSourceInitialized(EventArgs e) { base.OnSourceInitialized(e); try { var h = new System.Windows.Interop.WindowInteropHelper(this).Handle; int ex = GetWindowLong(h, -20); SetWindowLong(h, -20, ex | 0x80 | 0x08000000); } catch { } }   // pas dans Alt+Tab, ne vole pas le clavier
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern int SetWindowLong(IntPtr h, int i, int v);
    }
}
