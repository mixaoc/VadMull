using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using VadMull.Core;
using Path = System.IO.Path;

namespace VadMull.UI
{
    /// <summary>Préférences d'apparence, propres à l'utilisateur. Elles ne touchent jamais à la protection.</summary>
    public class Prefs
    {
        public string Wallpaper = "", Animation = "glisse"; public double Opacity = .9, WallOpacity = .45, Speed = 1; public bool Animate = true, Notify = true, NotifyInfo = false, Sound = false, Splash = true, Planet = true; public List<string> Hidden = new List<string>(); public double W = 1240, H = 800;
        public string Lang = "auto"; public bool Silent, SilentGame = true, CriticalAlways = true; public int SoundKind; public double SoundVolume = 70; public List<string> Muted = new List<string>();
        static string F { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VadMull", "ui.json"); } }
        public static Prefs Load() { var p = new Prefs(); try { var o = new Obj(Json.Dict(File.ReadAllText(F))); p.Wallpaper = o.S("Wallpaper"); p.Animation = o.S("Animation", "glisse"); p.Opacity = o.D("Opacity", .9); p.WallOpacity = o.D("WallOpacity", .45); p.Speed = Math.Max(.25, Math.Min(3, o.D("Speed", 1))); p.Animate = o.B("Animate", true); p.Notify = o.B("Notify", true); p.NotifyInfo = o.B("NotifyInfo"); p.Sound = o.B("Sound"); p.Splash = o.B("Splash", true); p.Planet = o.B("Planet", true); p.Hidden = o.Strings("Hidden"); p.W = o.D("W", 1240); p.H = o.D("H", 800); p.Lang = o.S("Lang", "auto"); p.Silent = o.B("Silent"); p.SilentGame = o.B("SilentGame", true); p.CriticalAlways = o.B("CriticalAlways", true); p.SoundKind = Math.Max(0, Math.Min(4, o.I("SoundKind"))); p.SoundVolume = Math.Max(0, Math.Min(100, o.D("SoundVolume", 70))); p.Muted = o.Strings("Muted"); } catch { } return p; }
        public void Save() { try { Directory.CreateDirectory(Path.GetDirectoryName(F)); File.WriteAllText(F, Json.To(this)); } catch { } }
    }

    public static class Kit
    {
        public static ResourceDictionary Res; public static Prefs P = Prefs.Load();
        public static void Load() { using (var s = typeof(Kit).Assembly.GetManifestResourceStream("Theme.xaml")) Res = (ResourceDictionary)XamlReader.Load(s); Application.Current.Resources.MergedDictionaries.Add(Res); Apply(); }
        public static void Apply() { byte a = (byte)(255 * Math.Max(.2, Math.Min(1, P.Opacity))); Application.Current.Resources["Card"] = new SolidColorBrush(Color.FromArgb(a, 20, 20, 20)); Application.Current.Resources["Nav"] = new SolidColorBrush(Color.FromArgb(a, 0, 0, 0)); }
        public static Brush B(string k) { return (Brush)Application.Current.Resources[k]; }
        public static TextBlock Text(string t, double size = 13.5, bool dim = false, bool bold = false) { return new TextBlock { Text = Lang.T(t), FontSize = size, TextWrapping = TextWrapping.Wrap, FontFamily = (FontFamily)Res["UiFont"], Foreground = B(dim ? "Dim" : "Fg"), FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal }; }
        static Brush grad; /// <summary>Dégradé des grands titres : blanc, lavande, turquoise.</summary>
        public static Brush TitleGradient { get { if (grad == null) { var g = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 0.4) }; g.GradientStops.Add(new GradientStop(Color.FromRgb(0xFF, 0xFF, 0xFF), 0)); g.GradientStops.Add(new GradientStop(Color.FromRgb(0xC7, 0xD2, 0xFE), 0.55)); g.GradientStops.Add(new GradientStop(Color.FromRgb(0x99, 0xF6, 0xE4), 1)); g.Freeze(); grad = g; } return grad; } }
        public static TextBlock Title(string t, double s = 26) { return new TextBlock { Text = Lang.T(t), FontSize = s, TextWrapping = TextWrapping.Wrap, FontFamily = (FontFamily)Res["TitleFont"], FontWeight = FontWeights.SemiBold, Foreground = s >= 24 ? TitleGradient : B("Fg") }; }
        public static TextBlock Icon(string g, double s = 16) { return new TextBlock { Text = g, Style = (Style)Res["Icon"], FontSize = s }; }
        public static Button Btn(string t, Action a, bool primary = false, string icon = null) { var p = new StackPanel { Orientation = Orientation.Horizontal }; var fg = primary ? Brushes.Black : B("Fg"); if (icon != null) { var i = Icon(icon, 14); i.Foreground = fg; i.Margin = new Thickness(0, 0, 8, 0); p.Children.Add(i); } t = Lang.T(t); p.Children.Add(new TextBlock { Text = t, Foreground = fg, FontWeight = primary ? FontWeights.SemiBold : FontWeights.Normal, TextWrapping = TextWrapping.NoWrap }); var b = new Button { Content = p, Margin = new Thickness(0, 0, 8, 8), HorizontalAlignment = HorizontalAlignment.Left }; System.Windows.Automation.AutomationProperties.SetName(b, t); if (primary) b.Style = (Style)Res["Primary"]; b.Click += (s, e) => a(); return b; }
        public static Border Card(UIElement c, double pad = 20) { var e = new SolidColorBrush(Color.FromArgb(34, 255, 255, 255)); var b = new Border { Child = c, CornerRadius = new CornerRadius(14), Padding = new Thickness(pad), Margin = new Thickness(0, 0, 14, 14), BorderBrush = e, BorderThickness = new Thickness(1) }; b.SetResourceReference(Border.BackgroundProperty, "Card"); Action<byte, double> glow = (a, s) => e.BeginAnimation(SolidColorBrush.ColorProperty, new ColorAnimation(Color.FromArgb(a, 255, 255, 255), Dur(s))); b.MouseEnter += (s, x) => glow(78, .15); b.MouseLeave += (s, x) => glow(34, .3); return b; }
        /// Carte cliquable ou compteur : se soulève un peu sous la souris.
        public static Border Lift(Border b) { var t = new TranslateTransform(); b.RenderTransform = t; Action<double> go = y => { if (P.Animate) t.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(y, Dur(.16)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } }); }; b.MouseEnter += (s, e) => go(-3); b.MouseLeave += (s, e) => go(0); return b; }
        // Compteur qui glisse jusqu'à la nouvelle valeur réelle.
        static readonly DependencyProperty CountProperty = DependencyProperty.RegisterAttached("Count", typeof(double), typeof(Kit), new PropertyMetadata(0.0, (d, e) => ((TextBlock)d).Text = Num((long)Math.Round((double)e.NewValue))));
        public static void Count(TextBlock t, long v) { if (!P.Animate) { t.Text = Num(v); return; } if (t.Tag is long && (long)t.Tag == v) return; bool first = !(t.Tag is long); t.Tag = v; if (first) t.Text = Num(v); t.BeginAnimation(CountProperty, new DoubleAnimation(v, first ? Dur(.01) : Dur(.5)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } }); if (v == 0) t.Text = "0"; }
        public static WrapPanel Wrap(string[] names, int sel, Action<int> pick) { var p = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) }; var grp = Guid.NewGuid().ToString(); for (int i = 0; i < names.Length; i++) { int k = i; var r = new RadioButton { Content = Lang.T(names[i]), GroupName = grp, Style = (Style)Res["Tab"], IsChecked = i == sel, Margin = new Thickness(0, 0, 6, 6) }; r.Checked += (s, e) => pick(k); p.Children.Add(r); } return p; }
        public static Border Tile(TextBlock v, string label, double w = 168) { var c = Lift(Card(V(v, Text(label, 12.5, true)), 16)); c.Width = w; c.MinHeight = 84; return c; }
        /// Les blocs d'une page arrivent l'un après l'autre.
        static void Stagger(FrameworkElement e) { var sv = e as ScrollViewer; var p = sv == null ? null : sv.Content as Panel; if (p == null) return; int i = 0; foreach (FrameworkElement c in p.Children.OfType<FrameworkElement>().Take(10)) { if (c is TextBlock) continue; var o = c; o.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, Dur(.3)) { BeginTime = TimeSpan.FromSeconds(.04 * i++ / P.Speed), FillBehavior = FillBehavior.HoldEnd }); } }
        public static StackPanel V(params UIElement[] c) { var p = new StackPanel(); foreach (var x in c) if (x != null) p.Children.Add(x); return p; }
        public static WrapPanel H(params UIElement[] c) { var p = new WrapPanel(); foreach (var x in c) if (x != null) p.Children.Add(x); return p; }
        public static T M<T>(T e, double l, double t = 0, double r = 0, double b = 0) where T : FrameworkElement { e.Margin = new Thickness(l, t, r, b); return e; }
        public static string Size(double b) { string[] u = Lang.Code == "fr" ? new[] { "o", "Ko", "Mo", "Go", "To" } : new[] { "B", "KB", "MB", "GB", "TB" }; int i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++; } return (i == 0 ? b.ToString("0") : b.ToString("0.0")) + " " + u[i]; }
        public static string When(long ms) { if (ms <= 0) return Lang.T("jamais"); var d = Util.FromMs(ms); var s = DateTime.Now - d; if (s.TotalSeconds < 60) return Lang.T("à l'instant"); if (s.TotalMinutes < 60) return Lang.T("il y a") + " " + (int)s.TotalMinutes + " min"; return d.Date == DateTime.Today ? Lang.T("aujourd'hui") + " " + d.ToString("HH:mm") : d.ToString("dd/MM/yyyy HH:mm"); }
        public static string Num(long n) { return n.ToString("#,0", new System.Globalization.CultureInfo("fr-FR")); }
        public static Duration Dur(double s) { return TimeSpan.FromSeconds(P.Animate ? s / P.Speed : 0.001); }
        public static void Enter(FrameworkElement e)
        {
            if (!P.Animate) { e.Opacity = 1; return; } Stagger(e); var ez = new CubicEase { EasingMode = EasingMode.EaseOut }; e.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, Dur(.28))); if (P.Animation == "fondu") return;
            if (P.Animation == "zoom") { var s = new ScaleTransform(1, 1); e.RenderTransformOrigin = new Point(.5, .3); e.RenderTransform = s; foreach (var p in new[] { ScaleTransform.ScaleXProperty, ScaleTransform.ScaleYProperty }) s.BeginAnimation(p, new DoubleAnimation(.965, 1, Dur(.32)) { EasingFunction = ez }); }
            else { var t = new TranslateTransform(); e.RenderTransform = t; t.BeginAnimation(P.Animation == "lateral" ? TranslateTransform.XProperty : TranslateTransform.YProperty, new DoubleAnimation(P.Animation == "lateral" ? 34 : 18, 0, Dur(.34)) { EasingFunction = ez }); }
        }
        public static FrameworkElement Switch(string title, string sub, bool on, Action<bool, CheckBox> change) { var c = new CheckBox { IsChecked = on, VerticalAlignment = VerticalAlignment.Center }; System.Windows.Automation.AutomationProperties.SetName(c, title); bool self = false; RoutedEventHandler h = (s, e) => { if (self) return; change(c.IsChecked == true, c); }; c.Click += h; var g = new DockPanel { Margin = new Thickness(0, 9, 0, 9), LastChildFill = true }; DockPanel.SetDock(c, Dock.Right); g.Children.Add(c); g.Children.Add(M(V(Text(title, 14), sub == null ? null : Text(sub, 12.5, true)), 0, 0, 18)); return g; }
        public static FrameworkElement Slide(string title, double min, double max, double v, string unit, Action<double> change, bool whole = true) { var l = Text("", 13, true); var s = new Slider { Minimum = min, Maximum = max, Value = v, Width = 220, IsMoveToPointEnabled = true }; System.Windows.Automation.AutomationProperties.SetName(s, title); Action show = () => l.Text = s.Value.ToString(whole ? "0" : "0.0") + unit; show(); s.ValueChanged += (a, e) => show(); System.Windows.Threading.DispatcherTimer t = null; s.ValueChanged += (a, e) => { if (t != null) t.Stop(); t = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) }; t.Tick += (x, y) => { t.Stop(); change(s.Value); }; t.Start(); }; var g = new DockPanel { Margin = new Thickness(0, 9, 0, 9) }; var r = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center }; l.Width = 64; l.TextAlignment = TextAlignment.Right; r.Children.Add(s); r.Children.Add(l); DockPanel.SetDock(r, Dock.Right); g.Children.Add(r); g.Children.Add(Text(title, 14)); return g; }
        public static StackPanel Tabs(string[] names, int sel, Action<int> pick) { var p = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 14) }; var grp = Guid.NewGuid().ToString(); for (int i = 0; i < names.Length; i++) { int k = i; var r = new RadioButton { Content = Lang.T(names[i]), GroupName = grp, Style = (Style)Res["Tab"], IsChecked = i == sel }; r.Checked += (s, e) => pick(k); p.Children.Add(r); } return p; }
        public static string Level(int l) { return Lang.T(Util.LevelName((Verdict)l)); }
    }

    public class Row : System.ComponentModel.INotifyPropertyChanged { public event System.ComponentModel.PropertyChangedEventHandler PropertyChanged; void Ch(string n) { var h = PropertyChanged; if (h != null) h(this, new System.ComponentModel.PropertyChangedEventArgs(n)); } public string Ic { get; set; } public ImageSource Img { get { return Icons.Get(Ic, () => Ch("Img")); } } public int Depth; public string Parent = ""; public Thickness Pad { get { return new Thickness(Depth * 18, 0, 0, 0); } } public string Arrow { get; set; } public string[] C { get; set; } public Brush Fg { get; set; } public object Tag { get; set; } public string Tip { get; set; } public string Key { get; set; } }

    /// <summary>Tableau triable et filtrable, virtualisé : il reste fluide avec des milliers de lignes.</summary>
    public class Table : DockPanel
    {
        public readonly ListView L = new ListView(); readonly List<Row> all = new List<Row>(); string filter = ""; int sort = -1; bool desc; readonly TextBlock empty = Kit.Text("Rien à afficher pour l'instant.", 13.5, true); readonly Spin wait = new Spin(34); public Action<Row> Open; public Func<Row, ContextMenu> Menu; public static Func<Row, ContextMenu> DefaultMenu; public bool Tree; readonly HashSet<string> shut = new HashSet<string>();
        public Table(string[] heads, double[] widths, bool search = true, int icon = -1)
        {
            if (search) { var tb = new TextBox { Width = 280, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 10) }; System.Windows.Automation.AutomationProperties.SetName(tb, "Rechercher"); var hint = Kit.Text("Rechercher…", 13.5, true); hint.IsHitTestVisible = false; hint.Margin = new Thickness(13, 8, 0, 0); tb.TextChanged += (s, e) => { filter = tb.Text; hint.Visibility = tb.Text == "" ? Visibility.Visible : Visibility.Collapsed; Show(); }; var g = new Grid(); g.Children.Add(tb); g.Children.Add(hint); SetDock(g, Dock.Top); Children.Add(g); }
            var gv = new GridView(); for (int i = 0; i < heads.Length; i++)
            {
                int k = i; var f = new FrameworkElementFactory(typeof(TextBlock)); f.SetBinding(TextBlock.TextProperty, new Binding("C[" + i + "]")); var mb = new MultiBinding { Converter = new NetFg() }; mb.Bindings.Add(new Binding("C[" + i + "]")); mb.Bindings.Add(new Binding("Fg")); f.SetBinding(TextBlock.ForegroundProperty, mb); Net.Decorate(f); f.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap); f.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis); f.SetValue(TextBlock.FontSizeProperty, 13.0); f.SetBinding(FrameworkElement.ToolTipProperty, new Binding("Tip"));
                if (i == icon) f = IconCell(f); else f = FlagCell(f, i); var h = new GridViewColumnHeader { Content = Lang.T(heads[i]) }; h.Click += (s, e) => { desc = sort == k ? !desc : false; sort = k; Show(); }; gv.Columns.Add(new GridViewColumn { Header = h, Width = widths[i], CellTemplate = new DataTemplate { VisualTree = f } });
            }
            L.View = gv; L.Loaded += (s, e) => Corner(L); ScrollViewer.SetHorizontalScrollBarVisibility(L, ScrollBarVisibility.Auto); L.MouseDoubleClick += (s, e) => { if (Open != null && L.SelectedItem != null) Open((Row)L.SelectedItem); }; L.KeyDown += (s, e) => { if (e.Key == Key.Enter && Open != null && L.SelectedItem != null) Open((Row)L.SelectedItem); }; var gr = new Grid(); empty.HorizontalAlignment = HorizontalAlignment.Center; empty.VerticalAlignment = VerticalAlignment.Center; empty.Margin = new Thickness(0, 40, 0, 30); empty.Visibility = Visibility.Collapsed; gr.Children.Add(L); gr.Children.Add(empty); gr.Children.Add(wait); Children.Add(gr); L.PreviewMouseRightButtonDown += (s, e) => { var d = e.OriginalSource as DependencyObject; while (d != null && !(d is ListViewItem)) d = d is Visual || d is System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d); var it = d as ListViewItem; if (it != null) it.IsSelected = true; }; L.MouseRightButtonUp += (s, e) => { var r = L.SelectedItem as Row; var mk = Menu ?? DefaultMenu; if (mk == null || r == null) return; var m = mk(r); if (m == null) return; m.PlacementTarget = L; m.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint; m.IsOpen = true; e.Handled = true; }; L.PreviewMouseLeftButtonDown += (s, e) => { var x = e.OriginalSource as TextBlock; if (x != null && x.Name == "arrow" && Tree) { var r = x.DataContext as Row; if (r == null) return; if (!shut.Remove(r.Key)) shut.Add(r.Key); Show(); e.Handled = true; } };
        }
        /// Case texte précédée du drapeau du pays quand c'est une adresse IP publique.
        static FrameworkElementFactory FlagCell(FrameworkElementFactory text, int i)
        {
            var d = new FrameworkElementFactory(typeof(DockPanel)); var fl = new FrameworkElementFactory(typeof(FlagView)); fl.SetBinding(FlagView.ValueProperty, new Binding("C[" + i + "]")); fl.SetValue(DockPanel.DockProperty, Dock.Left); d.AppendChild(fl); text.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center); d.AppendChild(text); return d;
        }
        /// Case avec logo, et flèche pour plier une branche de l'arbre.
        static FrameworkElementFactory IconCell(FrameworkElementFactory text)
        {
            var d = new FrameworkElementFactory(typeof(DockPanel)); d.SetBinding(FrameworkElement.MarginProperty, new Binding("Pad")); var a = new FrameworkElementFactory(typeof(TextBlock)); a.SetValue(FrameworkElement.NameProperty, "arrow"); a.SetBinding(TextBlock.TextProperty, new Binding("Arrow")); a.SetValue(TextBlock.FontFamilyProperty, Kit.Res["IconFont"]); a.SetValue(TextBlock.FontSizeProperty, 10.0); a.SetValue(TextBlock.PaddingProperty, new Thickness(0, 5, 6, 5)); a.SetValue(FrameworkElement.CursorProperty, Cursors.Hand); a.SetValue(TextBlock.ForegroundProperty, Kit.B("Dim")); a.SetValue(TextBlock.BackgroundProperty, Brushes.Transparent); d.AppendChild(a);
            var i = new FrameworkElementFactory(typeof(Image)); i.SetBinding(Image.SourceProperty, new Binding("Img")); i.SetValue(FrameworkElement.WidthProperty, 20.0); i.SetValue(FrameworkElement.HeightProperty, 20.0); i.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 10, 0)); i.SetValue(RenderOptions.BitmapScalingModeProperty, BitmapScalingMode.HighQuality); d.AppendChild(i); text.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center); d.AppendChild(text); return d;
        }
        /// Le modèle Windows des tableaux dessine deux traits blancs fixes dans le coin : on les efface.
        static void Corner(DependencyObject d) { for (int i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++) { var c = VisualTreeHelper.GetChild(d, i); var x = c as Rectangle; if (x != null && (x.Width == 1 || x.Height == 1)) x.Visibility = Visibility.Collapsed; if (!(c is ListViewItem)) Corner(c); } }
        public Row Sel { get { return L.SelectedItem as Row; } }
        public void Set(IEnumerable<Row> r) { all.Clear(); all.AddRange(r); foreach (var x in all) { if (x.Fg == null) x.Fg = Kit.B("Fg"); if (x.Tip == null) x.Tip = string.Join("  ·  ", x.C.Where(c => !string.IsNullOrEmpty(c))); } Show(); }
        static double? N(string s) { double d; var m = System.Text.RegularExpressions.Regex.Match(s ?? "", @"^([\d\s  ]+([,\.]\d+)?)\s*(Ko|Mo|Go|To|o)?"); if (!m.Success) return null; var t = m.Groups[1].Value.Replace(" ", "").Replace(" ", "").Replace(" ", "").Replace(",", "."); if (!double.TryParse(t, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out d)) return null; switch (m.Groups[3].Value) { case "Ko": d *= 1024; break; case "Mo": d *= 1048576; break; case "Go": d *= 1073741824; break; case "To": d *= 1099511627776; break; } return d; }
        void Show()
        {
            wait.Visibility = Visibility.Collapsed; IEnumerable<Row> r = all; if (Tree && filter == "" && sort < 0) r = Branches(); else foreach (var x in all) { x.Depth = 0; x.Arrow = null; } if (filter != "") r = r.Where(x => x.C.Any(c => c != null && c.IndexOf(filter, StringComparison.CurrentCultureIgnoreCase) >= 0)); if (sort >= 0) { r = desc ? r.OrderByDescending(x => N(x.C[sort]) ?? double.MinValue).ThenByDescending(x => x.C[sort]) : r.OrderBy(x => N(x.C[sort]) ?? double.MinValue).ThenBy(x => x.C[sort]); }
            var key = Sel == null ? null : Sel.Key; var l = r.ToList(); var sv = Find(L); double off = sv == null ? 0 : sv.VerticalOffset; L.ItemsSource = l; if (key != null) L.SelectedItem = l.FirstOrDefault(x => x.Key == key); if (sv != null) sv.ScrollToVerticalOffset(off); empty.Visibility = l.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        List<Row> Branches() { var kids = all.Where(x => x.Parent != "").GroupBy(x => x.Parent).ToDictionary(g => g.Key, g => g.ToList()); var keys = new HashSet<string>(all.Select(x => x.Key)); var o = new List<Row>(); var seen = new HashSet<string>(); Action<Row, int> add = null; add = (x, n) => { if (!seen.Add(x.Key)) return; x.Depth = n; List<Row> k; bool has = kids.TryGetValue(x.Key, out k); x.Arrow = !has ? "   " : shut.Contains(x.Key) ? "\uE76C" : "\uE70D"; o.Add(x); if (has && !shut.Contains(x.Key) && n < 12) foreach (var c in k) add(c, n + 1); }; foreach (var x in all.Where(x => x.Parent == "" || !keys.Contains(x.Parent))) add(x, 0); if (shut.Count == 0) foreach (var x in all) add(x, 0); return o; }
        static ScrollViewer Find(DependencyObject d) { for (int i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++) { var c = VisualTreeHelper.GetChild(d, i); var s = c as ScrollViewer ?? Find(c); if (s != null) return s; } return null; }
    }

    /// <summary>Courbe en temps réel : une ou deux séries, échelle automatique.</summary>
    public class Chart : FrameworkElement
    {
        double[][] s = new double[0][]; public string[] Names = { }; public Func<double, string> Fmt = v => v.ToString("0"); public double MinMax = 1; static readonly Pen P1 = Fz(new Pen(Brushes.White, 1.8) { LineJoin = PenLineJoin.Round }), P2 = Fz(new Pen(new SolidColorBrush(Color.FromRgb(140, 140, 140)), 1.6) { LineJoin = PenLineJoin.Round, DashStyle = new DashStyle(new double[] { 3, 2 }, 0) }), Gr = Fz(new Pen(new SolidColorBrush(Color.FromArgb(24, 255, 255, 255)), 1)); static readonly Brush Fill = Fb();
        public Chart() { FlowDirection = FlowDirection.LeftToRight; }
        static Pen Fz(Pen p) { p.Freeze(); return p; }
        static Brush Fb() { var b = new LinearGradientBrush(Color.FromArgb(58, 255, 255, 255), Color.FromArgb(0, 255, 255, 255), 90); b.Freeze(); return b; }
        public void Set(params double[][] x) { s = x; InvalidateVisual(); }
        protected override void OnRender(DrawingContext d)
        {
            double w = ActualWidth, h = ActualHeight - 22; if (w < 20 || h < 20) return; double max = Math.Max(MinMax, s.Length == 0 ? 0 : s.Max(a => a.Length == 0 ? 0 : a.Max())) * 1.12; for (int i = 0; i <= 3; i++) { double y = Math.Round(h * i / 3) + .5; d.DrawLine(Gr, new Point(0, y), new Point(w, y)); }
            for (int k = s.Length - 1; k >= 0; k--) { var a = s[k]; if (a.Length < 2) continue; var pts = a.Select((v, i) => new Point(w * i / (a.Length - 1), h - h * Math.Max(0, v) / max)).ToList(); var g = new StreamGeometry(); using (var c = g.Open()) { c.BeginFigure(pts[0], false, false); c.PolyLineTo(pts.Skip(1).ToList(), true, true); } g.Freeze(); if (k == 0) { var f = new StreamGeometry(); using (var c = f.Open()) { c.BeginFigure(new Point(0, h), true, true); c.PolyLineTo(pts, false, false); c.LineTo(new Point(w, h), false, false); } f.Freeze(); d.DrawGeometry(Fill, null, f); } d.DrawGeometry(null, k == 0 ? P1 : P2, g); }
            double x = 0; for (int k = 0; k < s.Length && k < Names.Length; k++) { var t = T(Lang.T(Names[k]) + "  " + Fmt(s[k].Length == 0 ? 0 : s[k].Last()), k == 0 ? Brushes.White : P2.Brush); d.DrawLine(k == 0 ? P1 : P2, new Point(x, h + 14), new Point(x + 16, h + 14)); d.DrawText(t, new Point(x + 22, h + 5)); x += t.Width + 44; }
            d.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h)); var mt = T(Fmt(max), Kit.B("Dim")); d.DrawText(mt, new Point(w - mt.Width, 2)); Cursor(d, w, h, max);
        }
        public static FormattedText T(string t, Brush b, double size = 12, bool bold = false) { return new FormattedText(t, System.Globalization.CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface((FontFamily)Kit.Res["UiFont"], FontStyles.Normal, bold ? FontWeights.SemiBold : FontWeights.Normal, FontStretches.Normal), size, b, 1.25); }
        // Valeur exacte sous la souris.
        double mx = -1; protected override void OnMouseMove(MouseEventArgs e) { mx = e.GetPosition(this).X; InvalidateVisual(); } protected override void OnMouseLeave(MouseEventArgs e) { mx = -1; InvalidateVisual(); }
        void Cursor(DrawingContext d, double w, double h, double max) { if (mx < 0 || s.Length == 0 || s[0].Length < 2) return; int n = s[0].Length, i = Math.Max(0, Math.Min(n - 1, (int)Math.Round(mx / w * (n - 1)))); double x = w * i / (n - 1); d.DrawLine(Gr, new Point(x, 0), new Point(x, h)); for (int k = 0; k < s.Length; k++) if (i < s[k].Length) d.DrawEllipse(k == 0 ? Brushes.White : P2.Brush, null, new Point(x, h - h * Math.Max(0, s[k][i]) / max), 3.5, 3.5); var t = T(string.Join("   ", s.Select((a, k) => i < a.Length ? Fmt(a[i]) : "")), Brushes.White); double tx = Math.Min(w - t.Width - 12, Math.Max(0, x + 8)); d.DrawRoundedRectangle(new SolidColorBrush(Color.FromArgb(230, 20, 20, 20)), null, new Rect(tx - 4, 4, t.Width + 12, t.Height + 6), 5, 5); d.DrawText(t, new Point(tx + 2, 7)); }
    }

    /// <summary>Anneau d'état : tourne doucement quand la protection est active, se fige sinon.</summary>
    public class Ring : Grid
    {
        readonly RotateTransform rot = new RotateTransform(); readonly Ellipse arc, halo; readonly Grid mid = new Grid(); string state = "";
        public Ring(double s) { Width = Height = s; halo = new Ellipse { Stroke = new SolidColorBrush(Color.FromArgb(34, 255, 255, 255)), StrokeThickness = 3 }; arc = new Ellipse { Stroke = Brushes.White, StrokeThickness = 3, StrokeDashArray = new DoubleCollection { s * .16, s * .05, s * .05, s * .05 }, StrokeDashCap = PenLineCap.Round, RenderTransformOrigin = new Point(.5, .5), RenderTransform = rot }; mid.HorizontalAlignment = HorizontalAlignment.Center; mid.VerticalAlignment = VerticalAlignment.Center; Children.Add(halo); Children.Add(arc); Children.Add(mid); }
        public void State(string st)
        {
            if (st == state) return; state = st; mid.Children.Clear(); bool ok = st == "protege" || st == "partiel"; arc.Stroke = st == "menace" || st == "inactif" || st == "absent" ? Kit.B("Danger") : st == "maintenance" ? Kit.B("Dim") : Brushes.White; if (ok) { var l = new Logo(Width * .5); mid.Children.Add(l); if (Kit.P.Animate) l.Draw(.9 / Kit.P.Speed); } else { var i = Kit.Icon(st == "maintenance" ? "" : "", Width * .28); i.Foreground = arc.Stroke; mid.Children.Add(i); }
            // Menace : le cercle pulse, pour qu'elle se voie d'un coup d'œil.
            halo.Stroke = st == "menace" ? Kit.B("Danger") : new SolidColorBrush(Color.FromArgb(34, 255, 255, 255)); halo.BeginAnimation(UIElement.OpacityProperty, st == "menace" && Kit.P.Animate ? new DoubleAnimation(.15, .9, TimeSpan.FromSeconds(.9 / Kit.P.Speed)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever } : null);
            rot.BeginAnimation(RotateTransform.AngleProperty, ok && Kit.P.Animate ? new DoubleAnimation(0, 360, TimeSpan.FromSeconds(14 / Kit.P.Speed)) { RepeatBehavior = RepeatBehavior.Forever } : null);
        }
    }
}
