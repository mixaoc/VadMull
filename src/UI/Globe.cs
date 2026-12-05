using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using VadMull.Core;

namespace VadMull.UI
{
    public class GlobePoint { public string Ip, Label; public double Lat, Lon; public bool Danger; public double Weight; }

    /// <summary>Globe en points. Les continents viennent de la base de localisation du PC : aucune carte n'est téléchargée.</summary>
    public class Globe : FrameworkElement
    {
        double[][] land = new double[0][]; List<GlobePoint> pts = new List<GlobePoint>(); double yaw = -10, pitch = 22, zoom = 1, vy; Point last; bool drag, moved; WriteableBitmap bmp; uint[] buf; readonly DispatcherTimer t = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(40) }; double phase; public string Selected = ""; public Action<string> Pick; double tyaw = double.NaN, tpitch;
        public double HomeLat = double.NaN, HomeLon;
        public Globe() { ClipToBounds = true; Cursor = Cursors.Hand; FlowDirection = FlowDirection.LeftToRight; t.Tick += (s, e) => { if (!IsVisible) return; phase += .02; if (!double.IsNaN(tyaw)) { double d = ((tyaw - yaw + 540) % 360) - 180; yaw += d * .16; pitch += (tpitch - pitch) * .16; if (Math.Abs(d) < .3 && Math.Abs(tpitch - pitch) < .3) tyaw = double.NaN; } else if (!drag && Selected == "" && Kit.P.Animate) yaw += .10 * Kit.P.Speed; else if (!drag && Math.Abs(vy) > .02) { yaw += vy; vy *= .92; } InvalidateVisual(); }; Loaded += (s, e) => t.Start(); Unloaded += (s, e) => t.Stop(); }
        public void Land(IEnumerable<double[]> d) { land = d.Select(x => new[] { x[0] * Math.PI / 180, x[1] * Math.PI / 180 }).Select(x => new[] { Math.Cos(x[0]) * Math.Sin(x[1]), Math.Sin(x[0]), Math.Cos(x[0]) * Math.Cos(x[1]) }).ToArray(); InvalidateVisual(); }
        public void Points(List<GlobePoint> p) { pts = p; InvalidateVisual(); }
        public void Focus(double lat, double lon) { if (Kit.P.Animate) { tyaw = -lon; tpitch = lat; } else { yaw = -lon; pitch = lat; } InvalidateVisual(); }
        double R { get { return Math.Max(40, Math.Min(ActualWidth, ActualHeight) / 2 - 18) * zoom; } }
        bool Proj(double lat, double lon, double h, out Point p) { lat *= Math.PI / 180; lon *= Math.PI / 180; return Turn(Math.Cos(lat) * Math.Sin(lon) * h, Math.Sin(lat) * h, Math.Cos(lat) * Math.Cos(lon) * h, out p); }
        bool Turn(double x, double y, double z, out Point p) { double a = yaw * Math.PI / 180, b = pitch * Math.PI / 180, x1 = x * Math.Cos(a) + z * Math.Sin(a), z1 = -x * Math.Sin(a) + z * Math.Cos(a), y2 = y * Math.Cos(b) - z1 * Math.Sin(b), z2 = y * Math.Sin(b) + z1 * Math.Cos(b); p = new Point(ActualWidth / 2 + x1 * R, ActualHeight / 2 - y2 * R); return z2 > 0 || x1 * x1 + y2 * y2 > 1; }
        static readonly Pen Edge = Fz(new Pen(new SolidColorBrush(Color.FromArgb(48, 255, 255, 255)), 1)), Arc = Fz(new Pen(new SolidColorBrush(Color.FromArgb(110, 255, 255, 255)), 1)), Bad = Fz(new Pen(new SolidColorBrush(Color.FromRgb(255, 90, 82)), 1.4)), Hot = Fz(new Pen(Brushes.White, 1.8)); static readonly Brush Sea = Fb(); static Pen Fz(Pen p) { p.Freeze(); return p; }
        static Brush Fb() { var b = new RadialGradientBrush(Color.FromRgb(24, 24, 24), Color.FromRgb(9, 9, 9)) { GradientOrigin = new Point(.38, .32) }; b.Freeze(); return b; }
        protected override void OnRender(DrawingContext d)
        {
            double w = ActualWidth, h = ActualHeight; d.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h)); if (w < 60 || h < 60) return; var c = new Point(w / 2, h / 2); d.DrawEllipse(Sea, Edge, c, R, R); int bw = (int)w, bh = (int)h; if (bmp == null || bmp.PixelWidth != bw || bmp.PixelHeight != bh) { bmp = new WriteableBitmap(bw, bh, 96, 96, PixelFormats.Pbgra32, null); buf = new uint[bw * bh]; } Array.Clear(buf, 0, buf.Length);
            double a = yaw * Math.PI / 180, b = pitch * Math.PI / 180, ca = Math.Cos(a), sa = Math.Sin(a), cb = Math.Cos(b), sb = Math.Sin(b), r = R; foreach (var p in land) { double x1 = p[0] * ca + p[2] * sa, z1 = -p[0] * sa + p[2] * ca, y2 = p[1] * cb - z1 * sb, z2 = p[1] * sb + z1 * cb; if (z2 < .02) continue; int x = (int)(w / 2 + x1 * r), y = (int)(h / 2 - y2 * r); if (x < 0 || y < 0 || x >= bw - 1 || y >= bh - 1) continue; uint v = (uint)(50 + 110 * z2), px = v << 24 | v << 16 | v << 8 | v; buf[y * bw + x] = px; if (r > 170) { buf[y * bw + x + 1] = px; buf[(y + 1) * bw + x] = px; buf[(y + 1) * bw + x + 1] = px; } }
            bmp.WritePixels(new Int32Rect(0, 0, bw, bh), buf, bw * 4, 0); d.DrawImage(bmp, new Rect(0, 0, bw, bh)); Point q;
            if (!double.IsNaN(HomeLat)) { foreach (var p in pts.Take(80)) DrawArc(d, p); if (Proj(HomeLat, HomeLon, 1, out q)) d.DrawEllipse(null, Hot, q, 5, 5); }
            foreach (var p in pts) { if (!Proj(p.Lat, p.Lon, 1, out q)) continue; bool sel = p.Ip == Selected; double s = 2.6 + p.Weight * 3; if (sel) { double k = (phase * 3) % 1; d.DrawEllipse(null, Hot, q, s + 4 + 8 * k, s + 4 + 8 * k); } d.DrawEllipse(p.Danger ? Bad.Brush : Brushes.White, null, q, s, s); if (sel) { var f = new FormattedText(p.Label, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface((FontFamily)Kit.Res["UiFont"], FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal), 12.5, Brushes.Black, 1.25); var o = new Point(Math.Min(q.X + 12, w - f.Width - 14), q.Y - 10); d.DrawRoundedRectangle(Brushes.White, null, new Rect(o.X - 7, o.Y - 3, f.Width + 14, f.Height + 6), 8, 8); d.DrawText(f, o); } }
        }
        void DrawArc(DrawingContext d, GlobePoint p)
        {
            double la = HomeLat * Math.PI / 180, lo = HomeLon * Math.PI / 180, lb = p.Lat * Math.PI / 180, lq = p.Lon * Math.PI / 180; double[] A = { Math.Cos(la) * Math.Sin(lo), Math.Sin(la), Math.Cos(la) * Math.Cos(lo) }, B = { Math.Cos(lb) * Math.Sin(lq), Math.Sin(lb), Math.Cos(lb) * Math.Cos(lq) }; double dot = Math.Max(-1, Math.Min(1, A[0] * B[0] + A[1] * B[1] + A[2] * B[2])), om = Math.Acos(dot); if (om < .02) return; Point? prev = null; var pen = p.Danger ? Bad : p.Ip == Selected ? Hot : Arc; double beat = (phase * .6 + (p.Ip.GetHashCode() & 255) / 255.0) % 1; for (int i = 0; i <= 36; i++) { double t = i / 36.0, k1 = Math.Sin((1 - t) * om) / Math.Sin(om), k2 = Math.Sin(t * om) / Math.Sin(om), H = 1 + Math.Sin(t * Math.PI) * Math.Min(.32, om * .16); Point q; bool vis = Turn((A[0] * k1 + B[0] * k2) * H, (A[1] * k1 + B[1] * k2) * H, (A[2] * k1 + B[2] * k2) * H, out q); if (vis && prev != null) d.DrawLine(pen, prev.Value, q); if (vis && Kit.P.Animate && Math.Abs(t - beat) < .014) d.DrawEllipse(pen.Brush, null, q, 2.2, 2.2); prev = vis ? q : (Point?)null; }
        }
        protected override void OnMouseDown(MouseButtonEventArgs e) { drag = true; moved = false; last = e.GetPosition(this); tyaw = double.NaN; vy = 0; CaptureMouse(); }
        protected override void OnMouseMove(MouseEventArgs e) { if (!drag) return; var p = e.GetPosition(this); if (Math.Abs(p.X - last.X) + Math.Abs(p.Y - last.Y) < 2 && !moved) return; moved = true; vy = (p.X - last.X) * .28 / zoom; yaw += vy; pitch = Math.Max(-80, Math.Min(80, pitch + (p.Y - last.Y) * .28 / zoom)); last = p; InvalidateVisual(); }
        protected override void OnMouseUp(MouseButtonEventArgs e) { drag = false; ReleaseMouseCapture(); if (moved) return; var m = e.GetPosition(this); string best = ""; double bd = 14; foreach (var p in pts) { Point q; if (!Proj(p.Lat, p.Lon, 1, out q)) continue; var l = (q - m).Length; if (l < bd) { bd = l; best = p.Ip; } } if (Pick != null) Pick(best); }
        protected override void OnMouseWheel(MouseWheelEventArgs e) { zoom = Math.Max(.7, Math.Min(6, zoom * (e.Delta > 0 ? 1.12 : 1 / 1.12))); e.Handled = true; InvalidateVisual(); }
        static readonly Dictionary<string, double[]> Homes = new Dictionary<string, double[]> { { "FR", new[] { 46.6, 2.4 } }, { "BE", new[] { 50.6, 4.6 } }, { "CH", new[] { 46.8, 8.2 } }, { "CA", new[] { 45.5, -73.6 } }, { "US", new[] { 39.8, -98.6 } }, { "GB", new[] { 52.5, -1.5 } }, { "DE", new[] { 51.1, 10.4 } }, { "ES", new[] { 40.2, -3.6 } }, { "IT", new[] { 42.8, 12.8 } }, { "PT", new[] { 39.6, -8.0 } }, { "BR", new[] { -14.2, -51.9 } }, { "NL", new[] { 52.2, 5.3 } }, { "PL", new[] { 52.1, 19.4 } }, { "RU", new[] { 55.7, 37.6 } }, { "TR", new[] { 39.0, 35.2 } }, { "MA", new[] { 31.8, -7.1 } }, { "DZ", new[] { 36.7, 3.1 } }, { "TN", new[] { 34.0, 9.5 } }, { "SA", new[] { 24.0, 45.0 } }, { "CN", new[] { 35.9, 104.2 } }, { "JP", new[] { 36.2, 138.3 } }, { "KR", new[] { 36.5, 127.8 } } };
        public void Home() { try { double[] h; if (Homes.TryGetValue(RegionInfo.CurrentRegion.TwoLetterISORegionName, out h)) { HomeLat = h[0]; HomeLon = h[1]; yaw = -h[1]; } } catch { } }
        const string Fr = "US=États-Unis,FR=France,GB=Royaume-Uni,DE=Allemagne,NL=Pays-Bas,BE=Belgique,CH=Suisse,LU=Luxembourg,ES=Espagne,IT=Italie,PT=Portugal,IE=Irlande,SE=Suède,NO=Norvège,FI=Finlande,DK=Danemark,PL=Pologne,CZ=Tchéquie,AT=Autriche,HU=Hongrie,RO=Roumanie,BG=Bulgarie,GR=Grèce,UA=Ukraine,RU=Russie,TR=Turquie,CA=Canada,BR=Brésil,AR=Argentine,MX=Mexique,CL=Chili,CO=Colombie,AU=Australie,NZ=Nouvelle-Zélande,JP=Japon,KR=Corée du Sud,CN=Chine,HK=Hong Kong,TW=Taïwan,SG=Singapour,IN=Inde,ID=Indonésie,TH=Thaïlande,VN=Viêt Nam,MY=Malaisie,PH=Philippines,IL=Israël,AE=Émirats arabes unis,SA=Arabie saoudite,EG=Égypte,MA=Maroc,DZ=Algérie,TN=Tunisie,ZA=Afrique du Sud,IR=Iran,EE=Estonie,LV=Lettonie,LT=Lituanie,SK=Slovaquie,SI=Slovénie,HR=Croatie,RS=Serbie,IS=Islande,MD=Moldavie,CY=Chypre,SC=Seychelles,PA=Panama"; static readonly Dictionary<string, string> FrNames = Fr.Split(new[] { (char)44 }).Select(x => x.Split((char)61)).ToDictionary(x => x[0], x => x[1]);
        public static string Country(string cc) { if (string.IsNullOrEmpty(cc)) return Lang.T("Pays inconnu"); string fr; if (Lang.Code == "fr" && FrNames.TryGetValue(cc, out fr)) return fr + " (" + cc + ")"; try { var r = new RegionInfo(cc); return (Lang.Code == "fr" ? r.DisplayName : Lang.Code == "en" ? r.EnglishName : r.DisplayName) + " (" + cc + ")"; } catch { return cc; } }
        public static string Flag(string cc) { return string.IsNullOrEmpty(cc) ? "" : cc; }
    }

    /// <summary>Ce que seule la session de l'utilisateur peut voir : plein écran, inactivité, fenêtres posées par-dessus tout.</summary>
    static class Desk
    {
        [StructLayout(LayoutKind.Sequential)] struct RC { public int l, t, r, b; }
        [StructLayout(LayoutKind.Sequential)] struct LI { public int cb, t; }
        [StructLayout(LayoutKind.Sequential)] struct MI { public int cb; public RC m, w; public int f; }
        delegate bool EnumCb(IntPtr h, IntPtr p);
        [DllImport("user32.dll")] static extern bool EnumWindows(EnumCb c, IntPtr p);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RC r);
        [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
        [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow(); [DllImport("user32.dll")] static extern bool IsZoomed(IntPtr h);
        [DllImport("user32.dll")] static extern IntPtr MonitorFromWindow(IntPtr h, int f);
        [DllImport("user32.dll")] static extern bool GetMonitorInfo(IntPtr m, ref MI i);
        [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LI l);
        [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out int a);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
        [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int a, out int v, int n);
        static readonly HashSet<string> Shell = new HashSet<string> { "Progman", "WorkerW", "Shell_TrayWnd", "Windows.UI.Core.CoreWindow", "XamlExplorerHostIslandWindow", "ForegroundStaging", "MultitaskingViewFrame", "EdgeUiInputTopWndClass" };
        static bool Mon(IntPtr h, out RC m) { var i = new MI { cb = Marshal.SizeOf(typeof(MI)) }; bool ok = GetMonitorInfo(MonitorFromWindow(h, 2), ref i); m = i.m; return ok; }
        public static object Read()
        {
            var l = new List<object>(); int me = System.Diagnostics.Process.GetCurrentProcess().Id; EnumWindows((h, p) => { try { if (!IsWindowVisible(h)) return true; int ex = GetWindowLong(h, -20); if ((ex & 8) == 0) return true; RC r, m; if (!GetWindowRect(h, out r) || !Mon(h, out m)) return true; double area = Math.Max(0, Math.Min(r.r, m.r) - Math.Max(r.l, m.l)) * (double)Math.Max(0, Math.Min(r.b, m.b) - Math.Max(r.t, m.t)), cover = 100 * area / Math.Max(1, (double)(m.r - m.l) * (m.b - m.t)); if (cover < 60) return true; int cloak; if (DwmGetWindowAttribute(h, 14, out cloak, 4) == 0 && cloak != 0) return true; int pid; GetWindowThreadProcessId(h, out pid); if (pid == me) return true; var cn = new StringBuilder(128); GetClassName(h, cn, 128); if (Shell.Contains(cn.ToString())) return true; bool layered = (ex & 0x80000) != 0, click = (ex & 0x20) != 0; if (!layered && !click) return true; var tx = new StringBuilder(128); GetWindowText(h, tx, 128); int af; GetWindowDisplayAffinity(h, out af); l.Add(new { pid, title = tx.ToString(), cover = (int)cover, click, hidden = af != 0 }); } catch { } return true; }, IntPtr.Zero);
            var fg = GetForegroundWindow(); int fp = 0; bool full = false; if (fg != IntPtr.Zero) { GetWindowThreadProcessId(fg, out fp); RC r, m; var cn = new StringBuilder(128); GetClassName(fg, cn, 128); if (!IsZoomed(fg) && !Shell.Contains(cn.ToString()) && GetWindowRect(fg, out r) && Mon(fg, out m)) full = r.l <= m.l && r.t <= m.t && r.r >= m.r && r.b >= m.b && (GetWindowLong(fg, -16) & 0xC00000) != 0xC00000; } var li = new LI { cb = 8 }; GetLastInputInfo(ref li); return new { idle = (long)(uint)(Environment.TickCount - li.t), fg = fp, full = full && fp != me, over = l.ToArray() };
        }
    }
}
