using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Media.Media3D;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace VadMull.UI
{
    /// <summary>Fond par défaut : la Terre de nuit qui tourne, villes éclairées. La sphère est dessinée par la carte graphique (3D WPF).
    /// La texture 4096 × 2048 est calculée une fois sur ce PC (contours et villes écrits à la main ci-dessous, rien n'est téléchargé), puis gardée dans %LOCALAPPDATA%\VadMull.</summary>
    public class Planet : Grid
    {
        const int TW = 4096, TH = 2048, CW = 2048, CH = 1024; const string Ver = "3";
        readonly Image stars = new Image { Stretch = Stretch.UniformToFill, IsHitTestVisible = false }, twinkle = new Image { Stretch = Stretch.UniformToFill, IsHitTestVisible = false };
        readonly Canvas stage = new Canvas { ClipToBounds = true, IsHitTestVisible = false };
        readonly Viewport3D vp = new Viewport3D { IsHitTestVisible = false, ClipToBounds = false, Opacity = 0 };
        readonly Ellipse halo = new Ellipse { IsHitTestVisible = false }, limb = new Ellipse { IsHitTestVisible = false }, dawn = new Ellipse { IsHitTestVisible = false };
        readonly AxisAngleRotation3D spin = new AxisAngleRotation3D(new Vector3D(0, 1, 0), -8);
        readonly ImageBrush skin = new ImageBrush(), sky = new ImageBrush(); readonly AxisAngleRotation3D drift = new AxisAngleRotation3D(new Vector3D(0, 1, 0), -8); readonly Rectangle scrim = new Rectangle { IsHitTestVisible = false }; AnimationClock wind;
        AnimationClock turn, blink; bool want = true, ready;
        static BitmapSource made, madeClouds; static readonly List<Action<BitmapSource, BitmapSource>> waiting = new List<Action<BitmapSource, BitmapSource>>(); static bool building;

        public Planet()
        {
            IsHitTestVisible = false; ClipToBounds = true; Focusable = false;
            Background = new LinearGradientBrush(new GradientStopCollection { new GradientStop(Color.FromRgb(2, 3, 9), 0), new GradientStop(Color.FromRgb(0, 0, 0), .55), new GradientStop(Color.FromRgb(1, 2, 6), 1) }, new Point(0, 0), new Point(1, 1));
            stars.Source = Sky(1100, 7, .55, 1.15); stars.CacheMode = new BitmapCache(); twinkle.Source = Sky(70, 11, 1.1, 1.9); twinkle.CacheMode = new BitmapCache(); twinkle.Opacity = .6;
            Children.Add(stars); Children.Add(twinkle); Children.Add(stage);
            halo.Fill = Radial(new[] { 0, .865, .89, .925, 1 }, new[] { C(0, 0, 0, 0), C(0, 0, 0, 0), C(150, 80, 150, 255), C(55, 60, 120, 255), C(0, 40, 90, 255) });
            limb.Fill = Radial(new[] { 0, .8, .95, .988, 1 }, new[] { C(0, 0, 0, 0), C(0, 0, 0, 0), C(34, 50, 110, 255), C(150, 120, 185, 255), C(0, 120, 185, 255) });
            dawn.Fill = new LinearGradientBrush(new GradientStopCollection { new GradientStop(C(70, 80, 140, 255), 0), new GradientStop(C(16, 50, 100, 220), .12), new GradientStop(C(0, 0, 0, 0), .26) }, new Point(0, .2), new Point(1, .75));
            skin.ImageSource = null; skin.Stretch = Stretch.Fill;
            var mat = new MaterialGroup(); mat.Children.Add(new DiffuseMaterial(Brushes.Black)); mat.Children.Add(new EmissiveMaterial(skin));
            var model = new GeometryModel3D(Sphere(128, 64), mat); var tg = new Transform3DGroup(); tg.Children.Add(new RotateTransform3D(spin)); tg.Children.Add(new RotateTransform3D(new AxisAngleRotation3D(new Vector3D(1, 0, 0), 26))); tg.Children.Add(new RotateTransform3D(new AxisAngleRotation3D(new Vector3D(0, 0, 1), -12))); model.Transform = tg;
            // nuages éclairés par la lune : une seconde sphère un peu plus grande, qui tourne un peu plus vite (lumière ajoutée, rien de masqué)
            sky.Stretch = Stretch.Fill; var cm = new GeometryModel3D(Sphere(96, 48), new EmissiveMaterial(sky)); var cg = new Transform3DGroup(); cg.Children.Add(new ScaleTransform3D(1.012, 1.012, 1.012)); cg.Children.Add(new RotateTransform3D(drift)); cg.Children.Add(new RotateTransform3D(new AxisAngleRotation3D(new Vector3D(1, 0, 0), 26))); cg.Children.Add(new RotateTransform3D(new AxisAngleRotation3D(new Vector3D(0, 0, 1), -12))); cm.Transform = cg;
            var all3 = new Model3DGroup(); all3.Children.Add(model); all3.Children.Add(cm); vp.Children.Add(new ModelVisual3D { Content = all3 }); vp.Camera = new OrthographicCamera(new Point3D(0, 0, 6), new Vector3D(0, 0, -1), new Vector3D(0, 1, 0), 2.0);
            stage.Children.Add(halo); stage.Children.Add(vp); stage.Children.Add(dawn); stage.Children.Add(limb); Children.Add(scrim);
            // voile à gauche : le texte de l'interface reste lisible, la planète garde tout son éclat à droite
            scrim.Fill = new LinearGradientBrush(new GradientStopCollection { new GradientStop(C(150, 0, 0, 0), 0), new GradientStop(C(70, 0, 0, 0), .32), new GradientStop(C(0, 0, 0, 0), .62) }, new Point(0, .5), new Point(1, .5));
            SizeChanged += (s, e) => Place(); IsVisibleChanged += (s, e) => { if (IsVisible) Start(); Sync(); };
        }
        bool started;
        /// <summary>La texture n'est préparée que si la planète est vraiment affichée.</summary>
        void Start()
        {
            if (started) return; started = true;
            Texture((b, cl) => { skin.ImageSource = b; sky.ImageSource = cl; ready = true; vp.BeginAnimation(OpacityProperty, Kit.P.Animate ? new DoubleAnimation(0, 1, TimeSpan.FromSeconds(1.6)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } } : null); vp.Opacity = 1; Sync(); });
        }
        static Color C(byte a, byte r, byte g, byte b) { return Color.FromArgb(a, r, g, b); }
        static Brush Radial(double[] at, Color[] c) { var g = new RadialGradientBrush(); for (int i = 0; i < at.Length; i++) g.GradientStops.Add(new GradientStop(c[i], at[i])); g.Freeze(); return g; }
        void Place()
        {
            double w = ActualWidth, h = ActualHeight; if (w < 10 || h < 10) return; double d = Math.Max(h * 1.22, w * .7), cx = w * .74, cy = h * .36 + d / 2;
            Action<FrameworkElement, double> put = (e, s) => { e.Width = e.Height = s; Canvas.SetLeft(e, cx - s / 2); Canvas.SetTop(e, cy - s / 2); };
            put(halo, d * 1.12); put(vp, d); put(limb, d); put(dawn, d);
        }
        /// <summary>Met la rotation en pause quand la fenêtre est cachée ou réduite, ou si les animations sont coupées.</summary>
        public void Run(bool on) { want = on; Sync(); }
        void Sync()
        {
            bool go = want && ready && IsVisible && Kit.P.Animate;
            if (go && turn == null) { var a = new DoubleAnimation(spin.Angle, spin.Angle + 360, TimeSpan.FromSeconds(260)) { RepeatBehavior = RepeatBehavior.Forever }; a.SetValue(System.Windows.Media.Animation.Timeline.DesiredFrameRateProperty, (int?)30); turn = a.CreateClock(); spin.ApplyAnimationClock(AxisAngleRotation3D.AngleProperty, turn); var t = new DoubleAnimation(.25, .9, TimeSpan.FromSeconds(3.4)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() }; t.SetValue(System.Windows.Media.Animation.Timeline.DesiredFrameRateProperty, (int?)15); blink = t.CreateClock(); twinkle.ApplyAnimationClock(OpacityProperty, blink); return; }
            if (go && wind == null && turn != null) { var a2 = new DoubleAnimation(drift.Angle, drift.Angle + 360, TimeSpan.FromSeconds(205)) { RepeatBehavior = RepeatBehavior.Forever }; a2.SetValue(System.Windows.Media.Animation.Timeline.DesiredFrameRateProperty, (int?)30); wind = a2.CreateClock(); drift.ApplyAnimationClock(AxisAngleRotation3D.AngleProperty, wind); }
            if (turn == null) return; if (go) { if (turn.IsPaused) { turn.Controller.Resume(); blink.Controller.Resume(); } if (wind != null && wind.IsPaused) wind.Controller.Resume(); } else if (!turn.IsPaused) { turn.Controller.Pause(); blink.Controller.Pause(); if (wind != null) wind.Controller.Pause(); }
        }
        public void Stop() { if (turn != null) { turn.Controller.Stop(); blink.Controller.Stop(); } if (wind != null) wind.Controller.Stop(); wind = null; drift.ApplyAnimationClock(AxisAngleRotation3D.AngleProperty, null); turn = blink = null; spin.ApplyAnimationClock(AxisAngleRotation3D.AngleProperty, null); twinkle.ApplyAnimationClock(OpacityProperty, null); }

        static MeshGeometry3D Sphere(int slices, int stacks)
        {
            var m = new MeshGeometry3D(); var pos = new Point3DCollection(); var nor = new Vector3DCollection(); var tex = new PointCollection(); var idx = new Int32Collection();
            for (int i = 0; i <= stacks; i++) { double lat = Math.PI / 2 - Math.PI * i / stacks; for (int j = 0; j <= slices; j++) { double lon = -Math.PI + 2 * Math.PI * j / slices; var p = new Point3D(Math.Cos(lat) * Math.Sin(lon), Math.Sin(lat), Math.Cos(lat) * Math.Cos(lon)); pos.Add(p); nor.Add((Vector3D)p); tex.Add(new Point((double)j / slices, (double)i / stacks)); } }
            for (int i = 0; i < stacks; i++) for (int j = 0; j < slices; j++) { int a = i * (slices + 1) + j, b = a + slices + 1; idx.Add(a); idx.Add(b); idx.Add(a + 1); idx.Add(a + 1); idx.Add(b); idx.Add(b + 1); }
            m.Positions = pos; m.Normals = nor; m.TextureCoordinates = tex; m.TriangleIndices = idx; m.Freeze(); return m;
        }
        /// <summary>Ciel étoilé vectoriel : net à toutes les tailles d'écran, mis en cache par la carte graphique.</summary>
        static ImageSource Sky(int n, int seed, double min, double max)
        {
            var r = new Random(seed); var g = new DrawingGroup(); using (var d = g.Open())
            {
                d.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, 1920, 1080));
                var neb = new RadialGradientBrush(C(26, 70, 80, 170), C(0, 0, 0, 0)) { Center = new Point(.22, .3), GradientOrigin = new Point(.22, .3), RadiusX = .5, RadiusY = .6 }; if (seed == 7) d.DrawRectangle(neb, null, new Rect(0, 0, 1920, 1080));
                for (int i = 0; i < n; i++) { double s = min + Math.Pow(r.NextDouble(), 4) * (max - min) * 1.6, x = r.NextDouble() * 1920, y = r.NextDouble() * 1080; int t = r.Next(10); var c = t < 2 ? C(255, 200, 215, 255) : t < 3 ? C(255, 255, 228, 190) : C(255, 255, 255, 255); byte a = (byte)(70 + r.Next(185)); var b = new SolidColorBrush(Color.FromArgb(a, c.R, c.G, c.B)); b.Freeze(); d.DrawEllipse(b, null, new Point(x, y), s * .5, s * .5); if (s > max * .9) { var gl = new RadialGradientBrush(Color.FromArgb((byte)(a / 3), c.R, c.G, c.B), C(0, c.R, c.G, c.B)); gl.Freeze(); d.DrawEllipse(gl, null, new Point(x, y), s * 2.4, s * 2.4); } }
            }
            g.Freeze(); var img = new DrawingImage(g); img.Freeze(); return img;
        }

        // ---------- texture ----------
        static string Cache { get { return System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VadMull", "planete-" + Ver + ".png"); } }
        static string CloudCache { get { return System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VadMull", "nuages-" + Ver + ".png"); } }
        static void Texture(Action<BitmapSource, BitmapSource> done)
        {
            if (made != null) { done(made, madeClouds); return; } waiting.Add(done); if (building) return; building = true; var disp = Dispatcher.CurrentDispatcher;
            var t = new Thread(() => { BitmapSource b = null, cl = null; try { b = Load(Cache, TW) ?? Make(); } catch (Exception e) { Program.Log(e); } try { cl = Load(CloudCache, CW) ?? MakeClouds(); } catch (Exception e) { Program.Log(e); } disp.BeginInvoke(new Action(() => { building = false; if (b == null) return; made = b; madeClouds = cl; foreach (var w in waiting) w(b, cl); waiting.Clear(); })); }) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "Planète" };
            t.SetApartmentState(ApartmentState.STA); t.Start();
        }
        static BitmapSource Load(string Cache, int width)
        {
            try { if (!File.Exists(Cache)) return null; var b = new BitmapImage(); b.BeginInit(); b.CacheOption = BitmapCacheOption.OnLoad; b.CreateOptions = BitmapCreateOptions.IgnoreColorProfile; b.UriSource = new Uri(Cache); b.EndInit(); b.Freeze(); return b.PixelWidth == width ? b : null; } catch { return null; }
        }
        static Point P(double lon, double lat) { return new Point((lon + 180) / 360 * TW, (90 - lat) / 180 * TH); }
        static StreamGeometry Shapes(string s)
        {
            var g = new StreamGeometry { FillRule = FillRule.Nonzero }; using (var c = g.Open()) foreach (var poly in s.Split(new[] { '|' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    var pts = poly.Split(new[] { ' ', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Split(',')).Where(x => x.Length == 2).Select(x => P(double.Parse(x[0], CultureInfo.InvariantCulture), double.Parse(x[1], CultureInfo.InvariantCulture))).ToList(); if (pts.Count < 3) continue;
                    c.BeginFigure(pts[0], true, true); c.PolyLineTo(pts.Skip(1).ToList(), true, true);
                }
            g.Freeze(); return g;
        }
        /// <summary>Calcule la Terre de nuit : terres très sombres, villes en lumière chaude, petites villes semées autour, halo de lumière.</summary>
        static BitmapSource Make()
        {
            int n = TW * TH; var px = new int[n];
            var dv = new DrawingVisual(); using (var g = dv.RenderOpen())
            {
                var sea = new SolidColorBrush(Color.FromRgb(0, 1, 4)); g.DrawRectangle(sea, null, new Rect(0, 0, TW, TH));
                g.DrawGeometry(new SolidColorBrush(Color.FromRgb(5, 10, 20)), new Pen(new SolidColorBrush(Color.FromRgb(11, 21, 38)), 1.8), Shapes(Land));
                g.DrawGeometry(sea, new Pen(new SolidColorBrush(Color.FromRgb(11, 21, 38)), 1.2), Shapes(Lakes));
            }
            var rtb = new RenderTargetBitmap(TW, TH, 96, 96, PixelFormats.Pbgra32); rtb.Render(dv); rtb.CopyPixels(px, TW * 4, 0); rtb = null;
            Func<double, double, bool> land = (lon, lat) => { int x = (int)((lon + 180) / 360 * TW), y = (int)((90 - lat) / 180 * TH); if (y < 0 || y >= TH) return false; x = ((x % TW) + TW) % TW; return ((px[y * TW + x] >> 8) & 255) >= 8; };
            var L = new float[n]; var r = new Random(42);
            Action<double, double, double, double> splat = (lon, lat, amp, rad) => { double cx = (lon + 180) / 360 * TW, cy = (90 - lat) / 180 * TH; int k = (int)Math.Ceiling(rad * 2.6), y0 = Math.Max(0, (int)cy - k), y1 = Math.Min(TH - 1, (int)cy + k); double inv = 1 / (rad * rad); for (int y = y0; y <= y1; y++) { double dy = y + .5 - cy; for (int x = (int)cx - k; x <= (int)cx + k; x++) { double dx = x + .5 - cx, d2 = (dx * dx + dy * dy) * inv; if (d2 > 6.7) continue; int xx = ((x % TW) + TW) % TW; L[y * TW + xx] += (float)(amp * Math.Exp(-d2)); } } };
            Func<double> gauss = () => Math.Sqrt(-2 * Math.Log(1 - r.NextDouble())) * Math.Cos(2 * Math.PI * r.NextDouble());
            var cities = Cities.Split(';').Select(x => x.Split(',')).Where(x => x.Length == 3).Select(x => x.Select(v => double.Parse(v, CultureInfo.InvariantCulture)).ToArray()).ToList();
            foreach (var c in cities)
            {
                double lat = c[0], lon = c[1], pop = c[2], sg = .1 + .14 * Math.Sqrt(pop), cl = Math.Max(.2, Math.Cos(lat * Math.PI / 180)); int cnt = (int)(10 + 62 * Math.Sqrt(pop));
                splat(lon, lat, .55 + .32 * Math.Sqrt(pop), Math.Max(1.4, sg * 11.4 * .42));
                for (int i = 0; i < cnt; i++) { double gx = gauss(), gy = gauss(), d = Math.Sqrt(gx * gx + gy * gy), la = lat + gy * sg, lo = lon + gx * sg / cl; if (!land(lo, la) && r.NextDouble() < .8) continue; splat(lo, la, (.22 + r.NextDouble() * .55) * (.45 + .9 * Math.Exp(-d * d / 2)), .75 + r.NextDouble() * 1.1); }
            }
            // routes : fins chapelets de lumière entre chaque ville et ses trois voisines (comme les autoroutes vues de nuit)
            var done = new HashSet<long>(); for (int i = 0; i < cities.Count; i++)
            {
                var a = cities[i]; if (a[2] < .35) continue; double ca = Math.Cos(a[0] * Math.PI / 180);
                foreach (var j in Enumerable.Range(0, cities.Count).Where(j => j != i).Select(j => new { j, d = Math.Sqrt(Math.Pow(cities[j][0] - a[0], 2) + Math.Pow((cities[j][1] - a[1]) * ca, 2)) }).Where(x => x.d < 8.5 && x.d > .4).OrderBy(x => x.d).Take(3))
                {
                    long key = Math.Min(i, j.j) * 10000L + Math.Max(i, j.j); if (!done.Add(key)) continue; var b = cities[j.j]; int steps = (int)(j.d * 16); double bend = gauss() * .12;
                    for (int k = 1; k < steps; k++) { double u = (double)k / steps, la = a[0] + (b[0] - a[0]) * u + Math.Sin(u * Math.PI) * bend * j.d + gauss() * .05, lo = a[1] + (b[1] - a[1]) * u + gauss() * .05; if (!land(lo, la)) continue; splat(lo, la, (.07 + r.NextDouble() * .13) * (r.NextDouble() < .12 ? 2.6 : 1), .55 + r.NextDouble() * .4); }
                }
            }
            // petites villes : densité lissée autour des grandes, seulement sur la terre
            var dens = new double[180, 360]; double sum = 0;
            for (int a = 0; a < 180; a++) { double lat = 89.5 - a; if (lat < -48 || lat > 71) continue; double cl = Math.Max(.15, Math.Cos(lat * Math.PI / 180)); for (int b = 0; b < 360; b++) { double lon = b - 179.5; if (!land(lon, lat)) continue; double v = .004; foreach (var c in cities) { double dla = c[0] - lat; if (dla > 9 || dla < -9) continue; double dlo = Math.Abs(c[1] - lon); if (dlo > 180) dlo = 360 - dlo; dlo *= cl; if (dlo > 9) continue; v += c[2] * Math.Exp(-(dla * dla + dlo * dlo) / (2 * 3.2 * 3.2)); } dens[a, b] = v; sum += v; } }
            double kf = 70000 / Math.Max(1, sum);
            for (int a = 0; a < 180; a++) for (int b = 0; b < 360; b++) { double v = dens[a, b]; if (v <= 0) continue; double want = Math.Min(60, v * kf); int m = (int)want + (r.NextDouble() < want - (int)want ? 1 : 0); for (int i = 0; i < m; i++) { double la = 90 - a - r.NextDouble(), lo = b - 180 + r.NextDouble(); if (!land(lo, la)) continue; splat(lo, la, .12 + r.NextDouble() * .34, .7 + r.NextDouble() * .7); } }
            // halo de lumière : version floue au quart de la taille
            int qw = TW / 4, qh = TH / 4; var q = new float[qw * qh]; for (int y = 0; y < TH; y++) for (int x = 0; x < TW; x++) q[(y >> 2) * qw + (x >> 2)] += L[y * TW + x] * (1f / 16);
            for (int pass = 0; pass < 3; pass++) q = Blur(q, qw, qh, 3);
            // relief : bruit fractal sur la sphère (sans couture), au quart de la taille ; déserts un peu plus clairs sous la lune
            var rel = new float[qw * qh]; var des = new float[qw * qh]; System.Threading.Tasks.Parallel.For(0, qh, y => { double lat = (90 - (y + .5) * 180.0 / qh) * Math.PI / 180; for (int x = 0; x < qw; x++) { double lon = ((x + .5) * 360.0 / qw - 180) * Math.PI / 180, sx = Math.Cos(lat) * Math.Cos(lon), sy = Math.Sin(lat), sz = Math.Cos(lat) * Math.Sin(lon); rel[y * qw + x] = (float)Fbm(sx * 5 + 3, sy * 5, sz * 5, 5); double la = Math.Abs(lat * 180 / Math.PI); des[y * qw + x] = (float)(Math.Exp(-Math.Pow((la - 24) / 9, 2)) * Smooth(.45, .7, Fbm(sx * 2.2, sy * 2.2 + 7, sz * 2.2, 3))); } });
            for (int y = 0; y < TH; y++)
            {
                int qy = Math.Min(qh - 1, y >> 2);
                for (int x = 0; x < TW; x++)
                {
                    int i = y * TW + x, qi = qy * qw + (x >> 2); double l = L[i], gl = q[qi] * 1.8, c = 1 - Math.Exp(-l * 1.35), h = 1 - Math.Exp(-gl); int p = px[i]; double br = p >> 16 & 255, bg = p >> 8 & 255, bb = p & 255;
                    if (bg >= 8) { double m = .5 + 1.05 * rel[qi], dz = des[qi]; br = br * m + 12 * dz; bg = bg * m + 9 * dz; bb = bb * (.75 + .5 * rel[qi]) + 3 * dz; } else { double m = rel[qi]; br += 0; bg += 2.2 * m; bb += 5 * m; }
                    double R = br + 255 * c + 120 * h, G = bg + 238 * Math.Pow(c, 1.22) * .86 + 66 * h, B = bb + 230 * Math.Pow(c, 2.3) * .62 + 22 * h;
                    px[i] = 255 << 24 | Math.Min(255, (int)R) << 16 | Math.Min(255, (int)G) << 8 | Math.Min(255, (int)B);
                }
            }
            L = null; var bmp = BitmapSource.Create(TW, TH, 96, 96, PixelFormats.Bgr32, null, px, TW * 4); bmp.Freeze();
            try { Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Cache)); var tmp = Cache + ".tmp"; using (var f = File.Create(tmp)) { var e = new PngBitmapEncoder(); e.Frames.Add(BitmapFrame.Create(bmp)); e.Save(f); } if (File.Exists(Cache)) File.Delete(Cache); File.Move(tmp, Cache); } catch (Exception e) { Program.Log(e); }
            return bmp;
        }
        /// <summary>Nuages vus de nuit : bruit fractal déformé, étiré d'est en ouest, plus nombreux aux latitudes moyennes et à l'équateur. Gris bleuté de lune, transparents ailleurs.</summary>
        static BitmapSource MakeClouds()
        {
            var px = new int[CW * CH]; System.Threading.Tasks.Parallel.For(0, CH, y =>
            {
                double lat = (90 - (y + .5) * 180.0 / CH) * Math.PI / 180, la = Math.Abs(lat * 180 / Math.PI), band = .55 + .3 * Math.Exp(-Math.Pow((la - 52) / 13, 2)) + .22 * Math.Exp(-Math.Pow(la / 7, 2)) - .2 * Math.Exp(-Math.Pow((la - 24) / 8, 2)) - .3 * Smooth(70, 85, la);
                for (int x = 0; x < CW; x++)
                {
                    double lon = ((x + .5) * 360.0 / CW - 180) * Math.PI / 180, sx = Math.Cos(lat) * Math.Cos(lon), sy = Math.Sin(lat) * 1.9, sz = Math.Cos(lat) * Math.Sin(lon);
                    double w = Fbm(sx * 1.6 + 11, sy * 1.6, sz * 1.6, 3), v = Fbm(sx * 3.2 + w * 1.7, sy * 3.2 - w * 1.2, sz * 3.2 + w, 6), t = v + (band - .6) * .3, cov = Smooth(.5, .76, t), fine = Fbm(sx * 14, sy * 14, sz * 14, 3);
                    if (cov < .004) continue; double b = cov * (.32 + .36 * fine); int A = (int)(cov * 175), R = Math.Min(A, (int)(150 * b)), G = Math.Min(A, (int)(166 * b)), B = Math.Min(A, (int)(196 * b)); px[y * CW + x] = A << 24 | R << 16 | G << 8 | B;
                }
            });
            var bmp = BitmapSource.Create(CW, CH, 96, 96, PixelFormats.Pbgra32, null, px, CW * 4); bmp.Freeze();
            try { Directory.CreateDirectory(System.IO.Path.GetDirectoryName(CloudCache)); var tmp = CloudCache + ".tmp"; using (var f = File.Create(tmp)) { var e = new PngBitmapEncoder(); e.Frames.Add(BitmapFrame.Create(bmp)); e.Save(f); } if (File.Exists(CloudCache)) File.Delete(CloudCache); File.Move(tmp, CloudCache); } catch (Exception e) { Program.Log(e); }
            return bmp;
        }
        static double Smooth(double a, double b, double x) { double t = Math.Max(0, Math.Min(1, (x - a) / (b - a))); return t * t * (3 - 2 * t); }
        static double Lattice(int x, int y, int z) { unchecked { int h = x * 374761393 + y * 668265263 + z * 1274126177; h = (h ^ (h >> 13)) * 1274126177; h ^= h >> 16; return (h & 0xFFFF) / 65535.0; } }
        static double Noise(double x, double y, double z)
        {
            int xi = (int)Math.Floor(x), yi = (int)Math.Floor(y), zi = (int)Math.Floor(z); double fx = x - xi, fy = y - yi, fz = z - zi; fx = fx * fx * (3 - 2 * fx); fy = fy * fy * (3 - 2 * fy); fz = fz * fz * (3 - 2 * fz);
            Func<int, int, int, double> v = (a, b, c) => Lattice(xi + a, yi + b, zi + c); double x00 = v(0, 0, 0) + (v(1, 0, 0) - v(0, 0, 0)) * fx, x10 = v(0, 1, 0) + (v(1, 1, 0) - v(0, 1, 0)) * fx, x01 = v(0, 0, 1) + (v(1, 0, 1) - v(0, 0, 1)) * fx, x11 = v(0, 1, 1) + (v(1, 1, 1) - v(0, 1, 1)) * fx;
            double y0 = x00 + (x10 - x00) * fy, y1 = x01 + (x11 - x01) * fy; return y0 + (y1 - y0) * fz;
        }
        static double Fbm(double x, double y, double z, int oct) { double s = 0, a = .5, n = 0; for (int i = 0; i < oct; i++) { s += a * Noise(x, y, z); n += a; a *= .5; x = x * 2.03 + 1.7; y = y * 2.03 - 3.1; z = z * 2.03 + .9; } return s / n; }
        static float[] Blur(float[] s, int w, int h, int k)
        {
            var t = new float[s.Length]; var o = new float[s.Length]; float inv = 1f / (2 * k + 1);
            for (int y = 0; y < h; y++) { float acc = 0; for (int x = -k; x <= k; x++) acc += s[y * w + ((x + w) % w)]; for (int x = 0; x < w; x++) { t[y * w + x] = acc * inv; acc += s[y * w + (x + k + 1) % w] - s[y * w + ((x - k) % w + w) % w]; } }
            for (int x = 0; x < w; x++) { for (int y = 0; y < h; y++) { float acc = 0; int c = 0; for (int d = -k; d <= k; d++) { int yy = y + d; if (yy < 0 || yy >= h) continue; acc += t[yy * w + x]; c++; } o[y * w + x] = acc / c; } }
            return o;
        }

        // Contours approximatifs (longitude,latitude), tracés à la main. Les villes donnent la forme ; les terres restent presque noires.
        const string Land =
            "-165,68 -163,70 -156,71.3 -148,70.3 -141,69.7 -130,70 -122,69.5 -115,68.5 -105,68.5 -95,68 -92,69.5 -85,69.8 -82,67 -87,64.5 -93,61 -94.5,58.8 -92.5,57 -87,55.5 -82.3,55 -82,52.5 -79.5,51.5 -79,54.5 -77,57.5 -78,60.5 -73,62.3 -69,61 -64.5,60.3 -61.5,56 -56.5,52 -59,47.6 -64.5,48.5 -66,45 -70,43.7 -70,41.7 -74,40.5 -75.5,38 -76,35 -78,33.8 -81,31.5 -80.5,28 -80,25.3 -81.5,25.5 -82.7,28 -84,30 -89,30.3 -90,29 -94,29.6 -97.3,27.5 -97.5,24 -97.5,21.5 -96.3,19.2 -94.5,18.2 -91.5,18.5 -90.4,21 -87,21.5 -87.5,18.5 -88.3,16 -84,15.8 -83.3,12 -83.7,10.5 -81.5,8.8 -79.5,9.5 -77.4,8.6 -78,7.3 -80.3,7.4 -82.5,8.2 -85.7,10 -85.8,11.2 -87.5,13 -91.5,13.9 -94,16 -96.5,15.7 -101,17.5 -105.5,20.5 -105.5,22.8 -108.5,25.5 -111,27.8 -112.7,30 -114.8,31.7 -114.3,30 -112.8,28.3 -111.3,26 -110.3,24.2 -109.6,23 -110.1,22.9 -112.1,24.7 -114,26.8 -115.1,27.9 -115.8,30.3 -116.6,31.8 -117.1,32.5 -118.5,34 -120.6,34.6 -122.5,37.5 -124.2,40.5 -124.5,43 -124,46.5 -124.7,48.4 -123,49 -125.5,50.3 -130,54.5 -133,57.5 -137.5,58.7 -141,60 -146,60.6 -151.5,59.2 -154,57.5 -158,56.6 -163,54.8 -160.3,58.8 -162.5,60 -165.4,61.5 -164.5,63.2 -161,64.5 -166,65.3|" +
            "-80,73.7 -72,71 -68,70.5 -64,67 -62,66.5 -66,62.5 -71,62.8 -74,64.5 -78,64.5 -73,67.5 -77,69.5 -82,70 -87,70.5 -89,72.5 -85,73.8|-118,69 -104,68.5 -101,69.7 -104,73 -113,73.5 -119,72|-90,76.5 -75,78 -62,82 -70,83 -90,81.5 -95,78|-125,71.8 -120,71.5 -115,73.5 -120,74.5 -125,74|" +
            "-73,78 -66,76 -58,75.5 -55,71 -53,68 -52,65 -49,61.5 -45,60 -42.5,60.5 -41,63 -38,65.5 -32,68 -25,70 -22,72 -20,75 -19,77.5 -18,80 -12,81.5 -20,82.5 -32,83.6 -45,82.5 -60,82 -70,79.5|" +
            "-85,21.8 -82,23.1 -80,23.2 -77,22 -74.2,20.2 -77.5,19.8 -78.5,21.5 -81,21.6 -83,21.8|-74.4,18.5 -72.8,19.9 -69.9,19.7 -68.4,18.6 -70,18.2 -71.5,17.6 -74.4,18.4|-78.3,18.3 -76.3,18.2 -76.8,17.9 -78,18.1|-67.2,18.5 -65.6,18.4 -65.8,18 -67.2,18|-59.3,47.6 -56,49.5 -55.5,51.6 -53,49.5 -52.7,47.5 -53.5,46.7 -56,47.6|-128.3,50.8 -125,50 -123.4,48.4 -125,48.9 -127.5,50|-155.9,19.9 -155,19.7 -155.6,18.9 -156,19.6|-158.3,21.6 -157.7,21.3 -158.1,21.3|" +
            "-77.3,8.4 -76.8,8.6 -75.6,9.4 -75.5,10.5 -74,11.3 -72.2,11.9 -71.2,11.3 -70.2,11.6 -69.8,12.1 -68.3,10.8 -64,10.6 -61.5,10.7 -60.5,8.5 -57,6 -54,5.7 -51.5,4.2 -50,1.8 -49,0 -47.5,-0.7 -44.5,-2.5 -40,-2.8 -37,-4.8 -35.2,-5.5 -34.8,-7.5 -35.3,-9.5 -37,-11 -38.5,-13 -39,-17.5 -39.7,-19.5 -41,-22 -43,-23 -45,-23.6 -48,-25.5 -48.6,-28 -50,-30 -52,-32.2 -53.5,-34 -55,-34.9 -57,-34.5 -58.4,-34 -57.6,-36.3 -57.5,-38.3 -62,-39 -62.3,-40.6 -65,-41 -64.5,-42.5 -65.5,-45 -67.5,-46.5 -66,-48 -68.5,-50.2 -69,-52.2 -68.3,-53.5 -66.5,-55 -70,-55 -74,-52.5 -75.5,-48.5 -74,-44 -73.5,-41.5 -73.6,-37.5 -71.5,-32 -71.5,-28 -70.5,-24 -70.2,-18.5 -72,-17 -75.5,-15 -76.3,-13.5 -79,-8 -81.2,-6 -81,-4 -80.2,-3 -80.9,-1 -80,1 -79,1.5 -77.5,3.8 -77.3,6.5 -77.8,7.5|" +
            "-8.9,37 -8.8,38 -9.5,38.7 -9.3,39.5 -8.8,42 -9.3,43 -8,43.7 -4.5,43.4 -1.8,43.4 -1.2,44.7 -1.2,46 -2.2,47.1 -4.6,47.9 -4.7,48.6 -3,48.8 -1.6,48.7 -1.9,49.7 -1.2,49.4 0.2,49.5 1.5,50.2 1.6,50.9 2.5,51.1 3.6,51.5 4.5,52.4 4.8,53 6.8,53.5 8.6,53.8 8.6,55 8.1,56.6 9.6,57.3 10.6,57.7 10.3,56.5 10.9,56.1 9.8,55 10.9,54.4 12.2,54.2 14.2,53.9 16.5,54.5 18.5,54.8 19.6,54.4 21.2,55.2 21,56.5 21.6,57.4 22.6,57.7 23.6,57 24.4,57.2 24.3,58.3 23.5,58.9 25.5,59.6 28,59.5 30.2,59.9 28.8,60.5 26.5,60.4 23,59.9 21.4,60.8 21.4,62.5 22.5,63.8 25,65 25.5,65.6 24.5,65.8 22,65.6 21,64.6 19,63.5 17.5,62.4 17.3,61 18.5,60.2 18.9,59.4 17.5,58.7 16.6,57.6 16.4,56.2 14.4,55.4 12.8,55.6 12.6,56.6 11.8,58 11.2,59.1 10.5,59 9.5,59 8,58.1 6.5,58.1 5.5,58.8 5,60.5 5,62 6.5,62.7 8.5,63.5 10.5,64.5 12.5,66 14,67.5 15.5,68.5 18,69.6 21,70.2 23.5,70.7 26,71 28.5,70.9 31,70.3 33,69.4 36.5,69.1 40.5,67.7 41,66.3 44,66.2 44,68.4 53,68.8 55,68.2 58,68.8 60,69.6 64,69.3 66,69.3 67.5,68.5 69,68.9 68,71.5 69.5,72.9 72.8,72.8 75,72.3 77.5,72.4 80,73.5 86.5,74 87,75.2 92,75.8 98,76.2 104,77.7 108,76.7 112,76.4 113.5,75.6 113,73.7 118,73.5 123,73.1 127,73.5 129,72.2 132,71.2 136,71.5 140,72.5 146,72.3 150,71.5 152,70.9 158,70.9 160,69.7 167,69.6 170,70 176,69.8 180,69 180,65 178.5,64.6 177,62.5 173,61.7 170.5,60 166,60.2 164,59.9 162.5,58.5 163.3,56.5 162,55 160,53.2 158.6,52.9 156.5,51.2 155.8,53.5 155.8,57 158,58 160.5,60.6 159,61.7 155,59.3 152,59.1 148,59.4 144,59.4 141,58.5 138,56.5 136,54.6 137.5,53.8 140.5,53.2 141.3,52.2 140.5,50.5 140,48.5 138,46.5 135.5,43.8 133,42.8 131,42.6 129.7,40.8 128,39.8 127.4,39.2 129.4,37 129.3,35.5 128.5,34.9 127,34.6 126.3,34.7 126.6,36 126.8,37.5 125.4,37.7 125,39.5 124.2,39.9 122,39.1 121.4,40.9 119.5,39.9 117.8,39 118.8,37.4 119.8,37.1 120.7,37.8 122.5,37.4 122.3,36.9 120.5,36 119.3,35 120.3,34.3 120.9,32.6 121.9,31.7 121.9,30.9 121.3,30.3 122,29.8 121.5,28.5 120.6,27.5 119.7,26 118.8,24.8 117.5,23.7 116.4,22.9 114.2,22.3 113.5,22.2 112,21.7 110.5,21.2 110.2,20.3 109.7,21.5 108.5,21.6 106.7,20.7 105.8,19.2 106.5,18 108,16.2 109.2,13.3 109.2,11.6 107.5,10.5 106.6,9.6 105,8.6 104.8,10.2 103.5,10.6 102.8,12.2 100.9,13.4 100,13.5 99.9,12 99.2,10.2 99.9,9.3 100.4,7.2 101.3,6.9 102.2,6.1 103.4,4.5 103.4,3.1 104.2,1.4 103.5,1.3 101.3,2.8 100.4,4.5 100.3,5.8 98.3,8 98.6,9.9 98.6,12.5 97.6,16.5 97.2,17 95.4,15.8 94.3,16.2 94.3,18.5 92.4,20.7 91.8,22.3 90.6,22 89,21.8 88.1,21.7 86.9,21 86.4,20 85,19.3 83.9,18.2 82.3,16.6 80.3,15.8 80.2,13.6 79.9,11.3 79.3,10.3 78.2,8.9 77.5,8.1 76.5,9 75.7,11.5 74.6,14.7 73.4,16.4 72.8,19.2 72.8,21.1 70.9,20.8 69.1,22.3 68.6,23.6 67.4,24 66.7,25.4 64.5,25.2 61.6,25.2 58.8,25.5 57.3,25.8 56.5,27.1 54.8,26.5 53.5,26.8 51.4,27.9 50.4,29.3 49.6,30 48.8,30.1 48,29.9 47.8,29 48.5,28 49.3,27 50.1,26.2 50.6,25 51.2,26.1 51.6,25.3 51.6,24.6 52,24 54,24.1 55.5,25.4 56.3,26.3 56.4,24.9 57.2,23.9 58.8,23.5 59.8,22.4 58.6,20.6 57.8,19 56.3,17.9 55.2,17.6 52.2,15.6 49,14.1 45,12.8 43.5,12.7 43.2,13.3 42.8,15 42.6,16.6 41.2,19 39.6,21 39,22.5 38.2,24.2 37.2,25.7 35.2,28.1 34.9,29.5 34.3,27.8 32.7,29.9 32.3,31.2 34.2,31.3 34.5,31.6 35,33 35.6,34.5 35.9,35.8 36.2,36.6 34.6,36.8 33,36.1 32,36.5 30.6,36.7 29.5,36.2 28,36.7 27.3,37.4 26.4,38.4 26.7,39.4 26.2,40 26.6,40.6 25,40.9 23.8,40.7 22.8,40.5 23.3,39.9 22.6,39.3 23.2,38.3 24,38 22.9,37.5 23.1,36.5 22.4,36.4 21.7,36.9 21.2,37.8 21.6,38.4 20.7,38.9 20,39.7 19.4,40.3 19.5,41.8 18.5,42.5 17,43.2 15.9,43.7 15.1,44.4 14,44.9 13.6,45.6 12.4,45.4 12.4,44.2 13.6,43.5 14.2,42.4 15.9,41.9 18,40.6 18.5,40.1 17,40.5 16.6,39.8 17.1,39 16.1,38 15.7,38 15.8,39.6 14.9,40.2 14,40.8 12.9,41.3 11.6,42.3 10.5,42.9 10.2,43.9 8.8,44.4 7.6,43.8 6.5,43.1 4.8,43.4 3.2,43.1 3.2,41.9 1,41 0.2,40 -0.3,39.4 0.2,38.7 -0.7,37.6 -2.1,36.7 -4.4,36.7 -5.6,36 -6.3,36.8 -7.4,37.2|" +
            "12.4,37.9 13.3,38.2 15.6,38.3 15.1,37.3 15.2,36.7 14.3,37 12.6,37.6|8.2,40.9 9.2,41.2 9.8,40.5 9.6,39.1 8.5,38.9 8.4,39.9|8.6,41.4 9.4,41.4 9.5,42.9 8.7,42.6|23.5,35.3 26.3,35.3 26.1,35 23.6,35.2|32.3,34.7 34,34.9 34.6,35.7 32.9,35.3|2.4,39.6 3.5,39.9 3.2,39.3|10.9,55.7 12.1,56.1 12.6,55.7 12.1,55 11.2,55.2|" +
            "-5.7,50 -3.5,50.4 -1,50.7 1.4,51.2 1.6,52.6 0.3,53.2 0.1,53.6 -0.5,54.5 -1.6,55.6 -2,56 -2.5,56.5 -1.8,57.5 -3.3,58.6 -5,58.6 -5.5,57.5 -6,56.6 -5.5,55.4 -4.9,54.8 -3.2,54.9 -3.4,54.3 -3,53.4 -4.6,53.3 -4.2,52.3 -5.2,51.7 -3,51.5 -4.2,51.2|-6,52.2 -6.2,53.9 -5.6,54.6 -6.3,55.2 -7.5,55.3 -8.4,54.6 -10,54.2 -9.4,53.3 -9.9,52 -10.3,51.6 -8,51.6 -6.4,52.2|-22.5,63.9 -24,65.5 -22,66.4 -18,66.1 -15,66.4 -13.5,65.2 -14.5,64.3 -18,63.4 -21,63.8|11,78.5 16,77 22,77.5 27,79.5 20,80.5 11,79.8|52,71.2 57,70.6 62,74 69,76.8 60,77 55,74.5|" +
            "130.9,34.2 132.5,35.4 135.2,35.7 136,36 137.3,36.8 139,37.9 140,39.8 139.9,41 141.4,41.4 142,39.5 141,38.3 140.9,36.8 140.6,35.6 139.8,35 138.8,34.6 137,34.6 136,33.5 135.1,34.3 133.5,34.4 132,33.8 131,34|140,41.5 141,41.8 143.3,42 145.6,43.3 144.8,44.2 141.9,45.5 141.6,44.4 141.3,43.2 140.2,42.6|129.8,33.3 130.9,34 131.7,33.4 131.6,31.6 130.6,31 130.2,31.9 129.9,32.7|132.6,33.9 134,34.4 134.7,34.2 134.3,33.3 133,32.8 132.5,33.3|142,46 143.5,46.5 143.2,49.2 144.5,49 143.2,52 142.8,54.3 142.2,53.5 141.7,51.5 142.1,48.5 141.9,46.6|120.1,23 121,25.2 122,25 121.5,23.3 120.8,21.9 120.2,22.6|108.6,19.2 110.2,20.1 111,19.6 110,18.4 108.7,18.5|79.8,6.2 79.8,9 80.6,9.8 81.9,7.5 81.3,6.2 80.5,5.9|" +
            "120.6,18.5 122.2,18.5 122.1,16.2 121.6,15.5 122,14 124,13.8 124.2,12.6 123.2,13 121.8,13.8 120.7,13.8 120.6,14.8 119.8,16.3 120.4,17|122,7 123.5,8.6 125.2,9.8 126.6,7.5 126,6.1 125.4,5.6 124,6.6 123.5,7.7 122.2,6.9|122,11.8 124,12.5 125.7,11 125.2,10 123.2,9 122.4,10.6|" +
            "95.3,5.6 97.5,5.2 100.3,2 103.7,-1 106,-3.2 105.8,-5.8 104.5,-5.9 102.3,-4 100.4,-1 98.7,1.7 96.1,3.9|105.2,-6.8 106.8,-6 108.3,-6.3 110.4,-6.9 112.6,-6.9 114.5,-7.8 114.4,-8.7 112,-8.3 108.7,-7.8 106.4,-7.4|114.6,-8.2 115.7,-8.4 116.7,-8.2 116.4,-8.9 115.2,-8.8|109,1.5 109.6,2 111,1.6 113,3.2 115,4.9 116.7,7 119.2,5.4 118,4.4 117.8,1 117.5,0.5 116.6,-1.5 116.3,-3.7 114.7,-4.1 113,-3.2 111.8,-3.5 110.1,-2 109.6,-0.2|118.8,-2.6 119.4,-5.6 120.4,-5.5 120.6,-2.7 121.1,-4.5 122.8,-4.8 121.4,-1.9 123.3,-0.8 120.2,0.5 124.9,1.6 124.3,0.4 120.2,0.3 119.8,-0.5|" +
            "131,-1.4 134,-0.9 135.2,-3.3 138,-1.6 141,-2.6 144.5,-3.8 146,-5.5 147.9,-6.1 147.3,-7.6 150.2,-10.3 147.3,-10.1 146,-8.1 144,-7.7 143.3,-9 141,-9.1 139,-8.1 138,-8.4 137.6,-5.2 134.3,-4 132.8,-4.2 132,-2.8|124,-10 125.2,-8.5 127.3,-8.4 125,-9.6|" +
            "113.5,-22 114.2,-26 115,-29.5 115.7,-31.8 115,-33.6 116,-35 118,-35.1 121.9,-33.8 124,-33 126,-32.3 129,-31.6 131.2,-31.5 134.2,-32.8 135.6,-34.8 137.5,-33 137.8,-35.6 138.6,-34.6 139.6,-37 140.6,-38 143.5,-38.8 144.9,-37.9 146.3,-39.1 148,-37.8 150,-37.5 150.9,-34.5 152.5,-32.4 153.6,-28.6 153.1,-26 150.8,-22.6 149,-20.8 146.2,-18.8 145.3,-15 143.6,-14 142.5,-10.7 141.6,-13 141.5,-16.9 140.8,-17.5 139.3,-17.4 137.2,-15.9 135.4,-15 136.8,-12.2 135.5,-12 132.6,-11.5 131,-12.2 129.5,-14.9 128,-15 126,-14.2 124,-16.3 122.2,-18 121.2,-19.5 118.8,-20.4 116.7,-20.6 114.6,-21.8|144.6,-40.7 148.3,-40.9 148.2,-42.2 147,-43.6 145.2,-42.5|172.7,-34.4 174.3,-35.3 175.9,-37.4 178.5,-37.7 177,-39.3 176.2,-41 174.8,-41.4 174.6,-39.9 173.8,-39.2 174.6,-37.6|172.6,-40.5 174.3,-41.7 173,-43.6 171,-44.9 169,-46.6 166.5,-46 167,-44.6 168.3,-44 170.5,-42.9 172.1,-41.4|" +
            "49.3,-12 50.4,-15.4 49.5,-17.5 48,-22 47.1,-24.9 45.2,-25.5 43.7,-23.4 43.3,-21.8 44.4,-19.9 44.1,-17 46.3,-15.8 48,-13.6|" +
            "-17.1,21 -16,23.7 -14.8,25.9 -13.2,27.6 -11.5,28.2 -9.8,29.6 -9.6,31 -8.6,33.2 -6.8,34.1 -5.9,35.8 -5.3,35.9 -3,35.4 -1.2,35.3 1,36.5 3,36.8 6.3,37.1 8.6,36.9 10.2,37.3 11.1,36.9 10.4,36 11.1,35.2 10,34.2 11.2,33.2 12.5,32.8 15.2,32.3 15.7,31.4 18.9,30.3 20.1,30.9 19.9,31.8 20.6,32.6 22.1,32.9 24.9,31.9 27.9,31.1 29.6,31.1 32.3,31.3 32.6,29.9 33.6,27.5 34.5,25.8 35.6,23.9 36.9,21.6 37.3,18.8 38.6,17.9 39.7,15.5 41.2,14.5 43.3,12.5 44.2,10.4 46.7,10.8 51.2,11.8 51,10.4 50,8.2 48,4.5 46,2 43.5,-0.5 41.6,-1.8 40,-3.5 39.2,-5 39.6,-7.2 39.3,-8.5 40.5,-10.5 40.6,-15 39.4,-16.8 37,-17.8 35,-20.8 35.6,-23.8 32.9,-25.9 32.6,-28.7 31.2,-29.9 30.1,-31.4 27.8,-33.3 25.6,-34 22.6,-33.9 20,-34.8 18.4,-34.2 18.3,-32.5 17.2,-29.8 15.3,-27.2 14.5,-22.9 13.2,-20.2 11.8,-17.6 11.8,-15.7 12.6,-13.2 13.8,-10.8 13,-8.6 12.2,-6 11.8,-4.8 10,-2.8 9,-0.8 9.3,1 9.8,3 9,4 8.5,4.5 6.3,4.3 4.5,6.3 2,6.3 -0.5,5.6 -2.5,4.9 -4.6,5.2 -7.5,4.4 -9.3,5.6 -11.4,6.9 -13.2,8.6 -13.7,9.6 -15,11 -16.7,12.4 -16.8,13.8 -17.5,14.7 -16.5,16.2 -16,18.5 -16.5,19.7|" +
            "-180,-84 -180,-78 -160,-78 -150,-76.5 -135,-74.5 -120,-73.8 -100,-73 -80,-73 -70,-70 -62,-65 -57,-63.5 -60,-68 -62,-72 -62,-75 -50,-78 -35,-78 -20,-74 -10,-71 0,-70 15,-70 30,-69.5 40,-69 50,-67 60,-67 70,-68 75,-69.5 80,-67 90,-66.5 100,-66 110,-66 120,-66.8 135,-66 145,-67 155,-69 165,-71 170,-72 167,-76 160,-78 180,-78 180,-90 -180,-90";
        const string Lakes =
            "27.5,42.5 28,43.5 28.7,44.3 29.7,45.3 30.8,46.5 31.8,46.6 33.5,46 32.5,45.4 33.6,44.5 35.3,44.8 35.5,45.3 37,46.6 39.2,47.2 38.2,46 37.6,45.3 38.3,44.4 39.7,43.5 41.5,42 41.5,41.5 39.6,41 37,41.2 35,42 33.3,42 31.3,41.1 29.1,41.2 28,41.6|" +
            "47.6,45.7 49.3,46.6 51.3,47 53.1,46.8 53,45.3 51.3,44.5 52.6,42.6 53.9,40.6 52.8,39.6 53.9,37.3 51.6,36.8 49.5,37.5 48.9,38.5 49.4,40.2 50.3,40.4 49.5,40.8 48.6,41.8 47.5,43 47.4,44 46.7,44.6|" +
            "-92,48.5 -84.5,46.5 -88,46.9 -92,46.7|-87.8,46 -87.5,41.7 -86.5,42.2 -86,44.5 -85,45.8|-84.5,46 -81.5,46 -80,44.6 -82.5,43.1 -83.5,44|-83.4,42 -79,42.9 -79,42.5 -82.5,41.5|-79.8,43.3 -76.2,44.2 -76.3,43.5 -79.2,43.2|32,-1 34,-1 34,-3 32,-2.7";

        // Villes : latitude, longitude, habitants de l'agglomération en millions (ordre de grandeur).
        const string Cities =
            "40.7,-74,20;34.05,-118.25,13;41.88,-87.63,9.5;29.76,-95.37,7;32.78,-96.8,7.5;38.9,-77.04,6.3;39.95,-75.17,6.2;25.76,-80.19,6.1;33.75,-84.39,6;42.36,-71.06,4.9;33.45,-112.07,4.9;37.77,-122.42,4.7;47.6,-122.33,4;42.33,-83.05,4.3;44.98,-93.27,3.6;32.72,-117.16,3.3;27.95,-82.46,3.1;39.74,-104.99,2.9;38.63,-90.2,2.8;39.29,-76.61,2.8;28.54,-81.38,2.6;35.23,-80.84,2.6;29.42,-98.49,2.5;45.52,-122.68,2.5;38.58,-121.49,2.3;40.44,-79.99,2.3;36.17,-115.14,2.2;30.27,-97.74,2.2;39.1,-84.51,2.2;39.1,-94.58,2.1;39.96,-83,2.1;39.77,-86.16,2;41.5,-81.69,2;36.16,-86.78,1.9;40.76,-111.89,1.2;35.78,-78.64,1.4;30.33,-81.66,1.6;35.15,-90.05,1.3;35.47,-97.52,1.4;38.25,-85.76,1.3;29.95,-90.07,1.3;43.04,-87.91,1.6;35.08,-106.65,0.9;32.22,-110.97,1;31.76,-106.49,0.9;41.26,-95.93,1;42.89,-78.88,1.1;37.54,-77.44,1.3;33.52,-86.8,1.1;43.62,-116.2,0.7;47.66,-117.43,0.6;45.78,-108.5,0.2;46.88,-96.79,0.25;41.59,-93.62,0.7;34.75,-92.29,0.7;32.3,-90.18,0.6;32.78,-79.93,0.8;41.76,-72.68,1.2;42.65,-73.75,0.9;61.22,-149.9,0.4;21.31,-157.86,1;" +
            "43.65,-79.38,6.2;45.5,-73.57,4.3;49.28,-123.12,2.6;51.05,-114.07,1.5;53.55,-113.49,1.4;45.42,-75.7,1.4;49.9,-97.14,0.8;46.81,-71.21,0.8;44.65,-63.57,0.45;52.13,-106.67,0.3;50.45,-104.6,0.25;" +
            "19.43,-99.13,21.8;20.67,-103.35,5.2;25.69,-100.32,5.3;19.04,-98.2,3;32.51,-117.04,2.2;21.12,-101.68,1.9;31.69,-106.42,1.5;20.97,-89.62,1.3;21.16,-86.85,0.9;28.63,-106.07,0.95;29.07,-110.96,0.9;24.8,-107.39,1;16.85,-99.82,0.9;19.17,-96.13,0.8;17.07,-96.72,0.6;14.63,-90.51,3;13.69,-89.22,1.8;14.07,-87.19,1.3;12.11,-86.24,1.1;9.93,-84.08,1.4;8.98,-79.52,1.9;23.11,-82.37,2.1;18.49,-69.93,3.5;18.59,-72.31,2.8;18.47,-66.11,2.4;18,-76.79,1.2;" +
            "-23.55,-46.63,22;-22.91,-43.17,13.5;-34.6,-58.38,15.5;-12.05,-77.04,11;4.71,-74.07,11;-33.45,-70.67,7;-19.92,-43.94,6;10.49,-66.88,3;-15.79,-47.88,4.7;-30.03,-51.23,4.3;-8.05,-34.88,4;-3.73,-38.52,4;-12.97,-38.5,3.9;-25.43,-49.27,3.6;6.24,-75.58,4;3.45,-76.53,2.8;-2.17,-79.92,3;-0.18,-78.47,2.8;-22.9,-47.06,3.2;-16.68,-49.25,2.6;-1.46,-48.5,2.5;-3.12,-60.02,2.2;10.64,-71.64,2.2;10.96,-74.8,2.2;-17.78,-63.18,2;-16.5,-68.15,1.9;-25.26,-57.58,2.3;-34.9,-56.16,1.8;-31.42,-64.18,1.6;-32.95,-60.65,1.4;-32.89,-68.84,1.1;10.16,-68,1.8;-27.6,-48.55,1.2;-5.79,-35.21,1.4;-2.53,-44.3,1.4;-5.09,-42.8,1.2;-15.6,-56.1,0.9;-20.44,-54.65,0.9;-16.4,-71.54,1.1;-33.05,-71.62,1;-36.83,-73.05,1;-8.11,-79.03,1;-20.32,-40.34,2;-21.18,-47.81,1.2;-23.31,-51.16,0.8;" +
            "51.51,-0.13,14;48.86,2.35,12.5;40.42,-3.7,6.7;41.39,2.17,5.6;52.52,13.4,6;41.9,12.5,4.3;45.46,9.19,5.1;51.46,7.01,5.5;50.94,6.96,3.5;50.11,8.68,2.7;48.14,11.58,2.9;53.55,9.99,3.3;48.78,9.18,2.8;52.37,4.9,2.5;51.92,4.48,2.3;50.85,4.35,2.6;51.22,4.4,1.1;48.21,16.37,2.9;47.38,8.54,1.4;46.2,6.14,0.6;45.76,4.84,2.3;43.3,5.37,1.9;50.63,3.06,1.2;43.6,1.44,1.4;44.84,-0.58,1.3;43.7,7.27,1;47.22,-1.55,1;48.57,7.75,0.8;48.11,-1.68,0.7;43.61,3.88,0.8;38.72,-9.14,2.9;41.15,-8.61,1.7;37.39,-5.98,1.5;39.47,-0.38,1.6;43.26,-2.93,1;36.72,-4.42,1;41.65,-0.89,0.7;40.85,14.27,3.1;45.07,7.69,1.8;38.12,13.36,1;44.49,11.34,1;43.77,11.26,1;45.44,12.32,0.9;44.41,8.93,0.8;41.12,16.87,0.8;37.5,15.09,0.8;37.98,23.73,3.6;40.64,22.94,1;41.01,28.98,15.5;39.93,32.86,5.5;38.42,27.14,3;40.19,29.06,2;36.9,30.7,1.3;37,35.32,1.8;37.07,37.38,1.8;37.87,32.48,1.3;" +
            "52.23,21.01,3.1;50.06,19.94,1.5;50.26,19.02,2.2;51.76,19.46,1;51.11,17.03,0.9;52.41,16.93,0.9;54.35,18.65,1.1;50.08,14.44,2.2;47.5,19.04,3;44.43,26.1,2.2;46.77,23.6,0.4;42.7,23.32,1.6;44.79,20.45,1.7;45.81,15.98,1.1;55.68,12.57,2.1;59.33,18.07,2.4;57.71,11.97,1;59.91,10.75,1.6;60.17,24.94,1.5;53.35,-6.26,2;53.48,-2.24,2.8;52.49,-1.89,2.9;53.8,-1.55,1.9;55.86,-4.25,1.8;53.41,-2.98,1.4;54.98,-1.61,1.1;55.95,-3.19,0.9;51.45,-2.59,0.7;54.6,-5.93,0.7;55.76,37.62,17;59.93,30.36,5.5;50.45,30.52,3.5;49.99,36.23,1.4;46.48,30.72,1;48.46,35.05,1;53.9,27.56,2;56.95,24.11,0.9;54.69,25.28,0.7;59.44,24.75,0.6;56.33,44,1.3;55.79,49.12,1.3;53.2,50.15,1.2;47.23,39.72,1.1;48.71,44.51,1;51.67,39.18,1;56.84,60.6,1.5;55.16,61.4,1.2;54.73,55.96,1.1;58.01,56.25,1;54.99,73.37,1.1;55.03,82.92,1.6;56.01,92.89,1.1;52.29,104.3,0.6;43.12,131.89,0.6;48.48,135.08,0.6;45.04,38.98,1;51.53,46.03,0.8;57.15,65.53,0.8;53.35,83.78,0.6;62.03,129.73,0.3;47.01,28.86,0.7;48.15,17.11,0.6;46.06,14.51,0.3;43.86,18.41,0.4;41.99,21.43,0.5;41.33,19.82,0.6;64.15,-21.94,0.2;49.61,6.13,0.3;60.39,5.32,0.3;63.43,10.4,0.2;61.5,23.76,0.3;55.6,13,0.7;56.16,10.2,0.35;51.23,6.78,1.5;52.38,9.73,1.1;51.34,12.37,1;51.05,13.74,0.8;49.45,11.08,1.2;53.08,8.8,0.9;47.56,7.59,0.5;46.95,7.45,0.4;47.07,15.44,0.4;49.84,24.03,0.7;" +
            "30.04,31.24,21;31.2,29.92,5.4;6.52,3.38,15;-4.44,15.27,15;-26.2,28.05,10;-8.84,13.23,8.5;-6.79,39.21,7;15.5,32.56,6;-1.29,36.82,5;5.36,-4,5.5;9.03,38.74,5;5.6,-0.19,2.6;6.69,-1.62,3.4;33.57,-7.59,3.8;34.02,-6.84,1.9;34.03,-5,1.2;31.63,-8,1.1;35.76,-5.83,1.1;36.75,3.06,3;35.7,-0.63,1.6;36.36,6.61,0.9;36.81,10.18,2.4;32.89,13.19,1.2;32.12,20.07,0.8;14.72,-17.47,3.3;12.64,-8,2.8;12.37,-1.52,2.8;13.51,2.11,1.4;12,8.52,4.1;9.08,7.4,3.5;7.38,3.94,3.6;4.82,7.03,3.2;4.05,9.7,3.8;3.87,11.52,4;0.35,32.58,3.6;-1.95,30.06,1.3;-15.39,28.32,3;-17.83,31.05,2.2;-25.97,32.57,1.8;-29.86,31.03,3.2;-33.92,18.42,4.8;-25.75,28.19,2.6;-33.96,25.6,1.2;-29.12,26.21,0.6;-18.88,47.51,3.4;-4.04,39.67,1.3;-11.66,27.48,2.5;9.64,-13.58,2;8.48,-13.23,1.2;6.3,-10.8,1.5;6.13,1.22,1.9;6.37,2.43,1.4;12.13,15.06,1.5;-4.27,15.28,2.4;0.42,9.47,0.8;-22.56,17.08,0.45;-24.63,25.92,0.3;2.05,45.32,2.6;15.32,38.93,0.9;11.59,43.15,0.6;19.62,37.22,0.5;24.09,32.9,0.3;25.69,32.64,0.5;27.18,31.18,0.5;30.79,31,1.5;31.04,31.38,1;30.59,31.5,0.8;28.1,30.75,0.6;26.56,31.69,0.5;26.16,32.72,0.4;29.07,31.1,0.4;" +
            "35.69,51.39,15;33.31,44.36,8;24.71,46.68,7.5;21.49,39.19,4.7;21.39,39.86,2;24.47,39.61,1.5;26.43,50.1,2.2;25.2,55.27,3.5;24.45,54.38,1.5;25.29,51.53,2;29.38,47.99,3;26.23,50.59,0.7;23.59,58.41,1.5;15.37,44.19,3;12.79,45.03,1;31.95,35.93,4;33.51,36.29,2.5;36.2,37.13,2;33.89,35.5,2.4;32.09,34.78,4;31.77,35.21,1.2;31.5,34.47,0.8;36.34,43.13,1.5;30.51,47.78,1.3;36.19,44.01,0.9;36.3,59.6,3.3;32.65,51.67,2.2;29.59,52.58,1.9;38.08,46.29,1.7;35.84,50.94,1.9;31.32,48.67,1.3;34.64,50.88,1.2;34.31,47.07,0.9;40.41,49.87,2.3;41.72,44.79,1.2;40.18,44.51,1.1;" +
            "24.86,67,16;31.55,74.34,13;31.42,73.08,3.5;33.6,73.05,4;30.16,71.52,2;25.4,68.37,1.8;34.01,71.58,2.3;30.18,66.98,1.1;32.16,74.19,2.2;34.53,69.17,4.4;41.3,69.24,2.6;43.24,76.89,2;51.17,71.45,1.2;42.87,74.59,1.1;38.56,68.79,0.9;37.95,58.38,0.9;39.65,66.96,0.6;" +
            "28.61,77.21,32;19.08,72.88,21;22.57,88.36,15;12.97,77.59,13;13.08,80.27,11.5;17.39,78.49,10.5;23.02,72.57,8.5;18.52,73.86,7;21.17,72.83,7;26.91,75.79,4;26.85,80.95,3.8;26.45,80.33,3.2;21.15,79.09,3;22.72,75.86,3.2;25.59,85.14,2.5;23.26,77.41,2.4;22.31,73.18,2.2;30.9,75.85,2;27.18,78.01,2;19.99,73.79,2;25.32,82.97,1.7;11.02,76.96,2.5;9.93,76.27,2.2;8.52,76.94,1.7;11.26,75.78,2;9.93,78.12,1.6;17.69,83.22,2.1;16.51,80.65,1.7;20.3,85.82,1.2;21.25,81.63,1.3;23.34,85.31,1.4;26.14,91.74,1.1;34.08,74.8,1.3;31.63,74.87,1.3;30.73,76.78,1.2;26.24,73.02,1.2;22.3,70.8,1.6;25.44,81.85,1.5;26.22,78.18,1.2;23.18,79.95,1.3;19.88,75.34,1.3;12.3,76.64,1.1;12.91,74.86,0.8;15.36,75.12,1;23.8,86.43,1.3;28.98,77.71,1.6;30.32,78.03,0.8;15.5,73.83,0.6;26.73,88.4,0.8;26.76,83.37,0.9;28.37,79.43,1;27.88,78.08,1;24.59,73.71,0.6;28.02,73.31,0.7;10.8,78.69,1;11.66,78.15,1;11.93,79.83,0.7;27.72,85.32,1.5;23.81,90.41,22;22.36,91.78,5;22.85,89.54,1;24.37,88.6,0.9;24.89,91.87,0.7;6.93,79.86,2.3;7.29,80.63,0.2;" +
            "35.68,139.69,37;34.69,135.5,19;35.18,136.91,9;33.59,130.4,2.6;43.06,141.35,2.6;38.27,140.87,1.6;34.39,132.46,1.4;33.88,130.88,1.3;37.92,139.04,0.8;34.98,138.38,1.5;34.66,133.92,0.7;32.8,130.7,0.7;31.6,130.56,0.6;26.21,127.68,0.8;37.57,126.98,25;35.18,129.08,3.4;35.87,128.6,2.4;35.16,126.85,1.5;36.35,127.38,1.5;39.04,125.76,0.4;" +
            "31.23,121.47,29;39.9,116.4,22;23.13,113.26,19;22.54,114.06,17.5;29.56,106.55,9;39.34,117.36,14;30.66,104.07,16;30.59,114.31,11;34.34,108.94,9;30.27,120.16,10;32.06,118.8,9;41.8,123.43,7.5;45.8,126.53,6;28.23,112.94,6;34.75,113.63,8;36.65,117.12,6;36.07,120.38,6;38.91,121.6,5;31.3,120.58,8;31.82,117.23,6;25.04,102.71,5;26.07,119.3,4.5;24.48,118.09,4;22.82,108.37,4;26.65,106.63,4;43.82,125.32,4.5;38.04,114.51,5;37.87,112.55,4;28.68,115.86,4;43.83,87.62,3.5;36.06,103.83,3.5;40.84,111.75,2.5;40.66,109.84,2;38.49,106.23,1.8;36.62,101.78,1.5;29.65,91.17,0.4;23.02,113.75,10;23.02,113.12,9;31.57,120.3,5;29.87,121.54,5;28,120.67,4;39.63,118.18,3.5;34.26,117.18,3.5;34.62,112.45,2.5;36.6,114.49,2.5;35.1,118.36,3;36.71,119.16,2.5;37.46,121.45,2.5;36.81,118.05,2.5;38.87,115.46,3;31.98,120.89,3;31.81,119.97,3.5;23.35,116.68,3.5;20.04,110.34,2;18.25,109.51,0.8;24.33,109.41,2;25.83,114.93,1.5;30.69,111.29,1.5;32.01,112.14,1.5;27.73,106.93,1.2;31.47,104.68,1.2;30.8,106.08,1;46.59,125.1,1.5;43.84,126.55,1.5;47.35,123.92,1;41.11,122.99,1.5;40.08,113.3,1.5;22.32,114.17,7.5;22.2,113.54,0.7;25.03,121.57,7;24.15,120.67,2.8;22.63,120.3,2.7;23,120.2,1.9;47.89,106.91,1.6;" +
            "14.6,120.98,24;10.32,123.89,3;7.19,125.46,2;13.76,100.5,17;18.79,98.98,1;10.82,106.63,13;21.03,105.85,8;16.05,108.2,1.2;20.86,106.68,2;3.14,101.69,8.5;5.41,100.33,2.5;1.49,103.74,2;1.35,103.82,6;-6.2,106.85,33;-7.25,112.75,10;-6.92,107.62,8.5;3.6,98.67,4.5;-6.97,110.42,6;-7.8,110.36,4;-2.98,104.75,2.5;-5.15,119.43,2;-8.65,115.22,2.5;-7.98,112.63,2.5;0.51,101.45,1.5;-0.95,100.35,1.2;-3.32,114.59,1;-1.24,116.83,0.8;-0.03,109.33,0.8;1.47,124.84,0.6;16.87,96.2,5.5;21.96,96.09,1.5;11.56,104.92,2.3;17.97,102.6,0.8;1.55,110.34,0.6;5.98,116.07,0.5;4.9,114.94,0.3;-9.44,147.18,0.4;-8.56,125.57,0.3;" +
            "-33.87,151.21,5.3;-37.81,144.96,5.1;-27.47,153.03,2.6;-31.95,115.86,2.2;-34.93,138.6,1.4;-28.02,153.4,0.7;-35.28,149.13,0.45;-32.93,151.78,0.5;-42.88,147.33,0.25;-12.46,130.84,0.15;-19.26,146.82,0.2;-16.92,145.77,0.15;-36.85,174.76,1.7;-41.29,174.78,0.4;-43.53,172.64,0.4;-18.14,178.44,0.2;-22.27,166.45,0.2";
    }
}
