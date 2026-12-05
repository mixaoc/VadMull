using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using VadMull.Core;
using Path = System.IO.Path;

namespace VadMull.UI
{
    /// <summary>Logos réels des programmes : lus dans l'exe ou dans l'application du Store, une seule fois, hors du fil d'affichage.</summary>
    public static class Icons
    {
        static readonly ConcurrentDictionary<string, ImageSource> cache = new ConcurrentDictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase); static readonly ConcurrentDictionary<string, List<Action>> wait = new ConcurrentDictionary<string, List<Action>>(StringComparer.OrdinalIgnoreCase); static readonly BlockingCollection<string> todo = new BlockingCollection<string>(); static volatile KeyValuePair<string, string>[] store = new KeyValuePair<string, string>[0]; static ImageSource none; static int started;
        /// Les applications du Store ont leur logo dans un fichier image, pas dans l'exe.
        public static void Store(IEnumerable<Obj> apps) { store = apps.Where(a => a.S("source") == "Store" && a.S("dir") != "" && a.S("icon") != "").Select(a => new KeyValuePair<string, string>(a.S("dir").TrimEnd('\\') + "\\", a.S("icon"))).ToArray(); foreach (var k in cache.Keys.Where(k => store.Any(s => k.StartsWith(s.Key, StringComparison.OrdinalIgnoreCase))).ToList()) { ImageSource x; cache.TryRemove(k, out x); } }
        public static ImageSource None { get { if (none == null) none = Glyph("\uE756"); return none; } }
        static ImageSource Glyph(string g) { var t = new FormattedText(g, System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface((FontFamily)Kit.Res["IconFont"], FontStyles.Normal, FontWeights.Normal, FontStretches.Normal), 20, Kit.B("Dim"), 1.25); var d = new DrawingGroup(); using (var c = d.Open()) { c.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, 26, 26)); c.DrawText(t, new Point((26 - t.Width) / 2, (26 - t.Height) / 2)); } var i = new DrawingImage(d); i.Freeze(); return i; }
        public static ImageSource Get(string path, Action ready)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 4) return None; ImageSource s; if (cache.TryGetValue(path, out s)) return s ?? None; if (Interlocked.Exchange(ref started, 1) == 0) new Thread(Work) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "Logos" }.Start(); bool fresh = false; var l = wait.GetOrAdd(path, _ => { fresh = true; return new List<Action>(); }); lock (l) if (l.Count < 200 && ready != null) l.Add(ready); if (fresh) todo.Add(path); return None;
        }
        static void Work()
        {
            foreach (var p in todo.GetConsumingEnumerable()) { ImageSource s = null; try { s = Load(p); } catch { } if (cache.Count > 3000) cache.Clear(); cache[p] = s; List<Action> l; if (wait.TryRemove(p, out l) && Application.Current != null) { Action[] a; lock (l) a = l.ToArray(); Application.Current.Dispatcher.BeginInvoke(new Action(() => { foreach (var x in a) try { x(); } catch { } }), System.Windows.Threading.DispatcherPriority.Background); } }
        }
        static ImageSource Load(string p)
        {
            foreach (var kv in store) if (p.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase) && File.Exists(kv.Value)) { var i = Img(kv.Value); if (i != null) return i; }
            if (p.StartsWith("\\\\") || !File.Exists(p)) return null; var e = Path.GetExtension(p).ToLowerInvariant(); if (e == ".png" || e == ".ico" || e == ".jpg") return Img(p); if (e == ".dll" || e == ".sys") return null;
            using (var ic = System.Drawing.Icon.ExtractAssociatedIcon(p)) { if (ic == null) return null; var b = Imaging.CreateBitmapSourceFromHIcon(ic.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions()); b.Freeze(); return b; }
        }
        static ImageSource Img(string p) { try { if (new FileInfo(p).Length > 4 << 20) return null; var b = new BitmapImage(); b.BeginInit(); b.CacheOption = BitmapCacheOption.OnLoad; b.DecodePixelWidth = 48; b.UriSource = new Uri(p); b.EndInit(); b.Freeze(); return b; } catch { return null; } }
        public static Image View(string path, double size) { var i = new Image { Width = size, Height = size, VerticalAlignment = VerticalAlignment.Center, Stretch = Stretch.Uniform }; RenderOptions.SetBitmapScalingMode(i, BitmapScalingMode.HighQuality); Action set = null; set = () => i.Source = Get(path, set); i.Source = Get(path, () => i.Source = Get(path, null)); return i; }
    }

    /// <summary>Jauge ronde : avance jusqu'à la vraie valeur.</summary>
    public class Gauge : FrameworkElement
    {
        public static readonly DependencyProperty VProperty = DependencyProperty.Register("V", typeof(double), typeof(Gauge), new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender)); public double V { get { return (double)GetValue(VProperty); } set { SetValue(VProperty, value); } } public string Label = "", Unit = " %"; double goal = -1;
        public Gauge(double s) { Width = Height = s; FlowDirection = FlowDirection.LeftToRight; }
        public void To(double v) { v = Math.Max(0, Math.Min(100, v)); if (Math.Abs(v - goal) < .05) return; goal = v; BeginAnimation(VProperty, new DoubleAnimation(v, Kit.Dur(.6)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } }); }
        protected override void OnRender(DrawingContext d)
        {
            double r = ActualWidth / 2 - 7; var c = new Point(ActualWidth / 2, ActualHeight / 2); d.DrawEllipse(null, new Pen(Kit.B("Line"), 8), c, r, r); double a = Math.Max(.001, Math.Min(.9999, V / 100)) * 2 * Math.PI; var p0 = new Point(c.X, c.Y - r); var p1 = new Point(c.X + r * Math.Sin(a), c.Y - r * Math.Cos(a)); var g = new StreamGeometry(); using (var x = g.Open()) { x.BeginFigure(p0, false, false); x.ArcTo(p1, new Size(r, r), 0, a > Math.PI, SweepDirection.Clockwise, true, true); } g.Freeze(); d.DrawGeometry(null, new Pen(V >= 90 ? Kit.B("Danger") : Brushes.White, 8) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round }, g);
            var t = Chart.T(V.ToString("0") + Unit, Brushes.White, ActualWidth * .2, true); d.DrawText(t, new Point(c.X - t.Width / 2, c.Y - t.Height / 2 - (Label == "" ? 0 : 6))); if (Label != "") { var l = Chart.T(Lang.T(Label), Kit.B("Dim"), 12); d.DrawText(l, new Point(c.X - l.Width / 2, c.Y + t.Height / 2 - 6)); }
        }
    }

    /// <summary>Barre découpée en parts, avec légende. Les largeurs sont les vraies proportions.</summary>
    public class Parts : StackPanel
    {
        readonly Grid bar = new Grid { Height = 14 }; readonly WrapPanel leg = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) }; public Parts() { Children.Add(new Border { CornerRadius = new CornerRadius(7), ClipToBounds = true, Child = bar }); Children.Add(leg); }
        public void Set(IEnumerable<Tuple<string, double, string, byte>> p) { bar.Children.Clear(); bar.ColumnDefinitions.Clear(); leg.Children.Clear(); int i = 0; foreach (var x in p.Where(x => x.Item2 > 0)) { bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(x.Item2, GridUnitType.Star) }); var f = new SolidColorBrush(Color.FromArgb(x.Item4, 255, 255, 255)); var r = new Rectangle { Fill = f, Margin = new Thickness(0, 0, 1, 0), ToolTip = Lang.T(x.Item1) + "  " + x.Item3 }; Grid.SetColumn(r, i++); bar.Children.Add(r); var s = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 20, 4) }; s.Children.Add(new Rectangle { Width = 10, Height = 10, RadiusX = 3, RadiusY = 3, Fill = f, Margin = new Thickness(0, 0, 8, 0) }); s.Children.Add(Kit.Text(Lang.T(x.Item1) + "  " + x.Item3, 12.5)); leg.Children.Add(s); } }
    }

    /// <summary>Frise : chaque trait est un événement réel, placé à son heure.</summary>
    public class Timeline : FrameworkElement
    {
        public class Ev { public long T; public string Kind, Text; public int Lane; } List<Ev> l = new List<Ev>(); string[] lanes = { }; int over = -1; readonly ToolTip tip = new ToolTip();
        public Timeline() { FlowDirection = FlowDirection.LeftToRight; tip.PlacementTarget = this; tip.Placement = System.Windows.Controls.Primitives.PlacementMode.Mouse; }
        public void Set(IEnumerable<Ev> e, string[] names) { l = e.OrderBy(x => x.T).ToList(); lanes = names; Height = 26 + 26 * names.Length; InvalidateVisual(); }
        long A { get { return l.Count == 0 ? Util.Now - 3600000 : Math.Min(l[0].T, Util.Now - 3600000); } }
        double X(long t) { double w = ActualWidth - 130; long a = A; return 110 + w * (t - a) / Math.Max(1.0, Util.Now - a); }
        protected override void OnRender(DrawingContext d)
        {
            if (ActualWidth < 200) return; d.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, ActualWidth, ActualHeight)); for (int i = 0; i < lanes.Length; i++) { double y = 13 + i * 26; d.DrawText(Chart.T(Lang.T(lanes[i]), Kit.B("Dim"), 12), new Point(0, y - 8)); d.DrawLine(new Pen(Kit.B("Line"), 1), new Point(110, y), new Point(ActualWidth - 16, y)); } for (int k = 0; k < l.Count; k++) { var e = l[k]; if (e.Lane < 0 || e.Lane >= lanes.Length) continue; double y = 13 + e.Lane * 26; d.DrawEllipse(e.Lane == lanes.Length - 1 ? Kit.B("Danger") : Brushes.White, null, new Point(X(e.T), y), k == over ? 6 : 3.5, k == over ? 6 : 3.5); }
            double by = 13 + lanes.Length * 26 - 6; var a = Chart.T(Util.FromMs(A).ToString("dd/MM HH:mm"), Kit.B("Dim"), 11); d.DrawText(a, new Point(110, by)); var b = Chart.T(Lang.T("maintenant"), Kit.B("Dim"), 11); d.DrawText(b, new Point(ActualWidth - 16 - b.Width, by));
        }
        protected override void OnMouseMove(System.Windows.Input.MouseEventArgs e) { var p = e.GetPosition(this); int best = -1; double bd = 100; for (int k = 0; k < l.Count; k++) { double dx = X(l[k].T) - p.X, dy = 13 + l[k].Lane * 26 - p.Y; double q = dx * dx + dy * dy; if (q < bd) { bd = q; best = k; } } if (best == over) return; over = best; tip.IsOpen = false; if (best >= 0) { tip.Content = new TextBlock { Text = Util.FromMs(l[best].T).ToString("dd/MM/yyyy HH:mm:ss") + "\n" + Lang.T(l[best].Kind) + " : " + l[best].Text, TextWrapping = TextWrapping.Wrap, MaxWidth = 460 }; tip.IsOpen = true; } InvalidateVisual(); }
        protected override void OnMouseLeave(System.Windows.Input.MouseEventArgs e) { over = -1; tip.IsOpen = false; InvalidateVisual(); }
    }

    /// <summary>Arc qui tourne pendant une vraie attente.</summary>
    public class Spin : Grid
    {
        public Spin(double s) { Width = Height = s; HorizontalAlignment = HorizontalAlignment.Center; VerticalAlignment = VerticalAlignment.Center; var r = new RotateTransform(); Children.Add(new Ellipse { Stroke = Brushes.White, StrokeThickness = 2.4, StrokeDashArray = new DoubleCollection { s * .62, s }, StrokeDashCap = PenLineCap.Round, RenderTransformOrigin = new Point(.5, .5), RenderTransform = r, Opacity = .8 }); IsVisibleChanged += (o, e) => r.BeginAnimation(RotateTransform.AngleProperty, IsVisible && Kit.P.Animate ? new DoubleAnimation(0, 360, TimeSpan.FromSeconds(.9 / Kit.P.Speed)) { RepeatBehavior = RepeatBehavior.Forever } : null); }
    }
}