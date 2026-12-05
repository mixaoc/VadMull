using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using System.Windows.Threading;
using VadMull.Core;
using WF = System.Windows.Forms;

namespace VadMull.UI
{
    static class Program
    {
        public const string Repo = "https://github.com/mixaoc/VadMull", Author = "mixaoc";
        /// <summary>Rapport en lecture seule du moteur en service (état, essais des moteurs, IA, Centre de sécurité Windows) écrit dans un fichier JSON. Ne change rien.</summary>
        static int Report(string file, string scan)
        {
            var res = new Dictionary<string, object>(); res["t"] = DateTime.Now.ToString("o");
            foreach (var c in new[] { new object[] { "status", null, 15000 }, new object[] { "wsc", null, 15000 }, new object[] { "engines", null, 30000 }, new object[] { "engine.tests", null, 300000 }, new object[] { "brain", null, 20000 }, new object[] { "ai.cases", new { level = 2 }, 20000 }, new object[] { "ai.runs", null, 20000 }, new object[] { "perf.detail", null, 20000 }, new object[] { "alerts", new { n = 25 }, 20000 }, new object[] { "quarantine", null, 20000 } })
                try { using (var ipc = new IpcClient()) res[(string)c[0]] = ipc.Call((string)c[0], c[1], (int)c[2]); } catch (Exception e) { res[(string)c[0]] = "ERREUR : " + e.Message; }
            if (!string.IsNullOrEmpty(scan)) try { using (var ipc = new IpcClient()) res["scan"] = ipc.Call("engine.scan", new { path = scan }, 600000); } catch (Exception e) { res["scan"] = "ERREUR : " + e.Message; }
            File.WriteAllText(file, Json.To(res), new System.Text.UTF8Encoding(false)); return 0;
        }
        [STAThread]
        static int Main(string[] a)
        {
            var rep = a.FirstOrDefault(x => x.StartsWith("--report=")); if (rep != null) { var sc = a.FirstOrDefault(x => x.StartsWith("--scan=")); return Report(rep.Substring(9), sc == null ? null : sc.Substring(7)); }
            bool first; using (var mx = new Mutex(true, "Local\\VadMull.UI" + (a.Contains("--enroll") ? ".enroll" : a.Contains("--stop-engine") || a.Contains("--uninstall") ? ".gate" : a.Any(x => x.StartsWith("--shots=") || x.StartsWith("--readme=")) ? ".shots" : ""), out first))
            using (var show = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\VadMull.UI.Show"))
            {
                var freq = a.FirstOrDefault(x => x.StartsWith("--file=")); if (freq != null) try { Directory.CreateDirectory(Path.GetDirectoryName(Shell.RequestFile)); File.WriteAllText(Shell.RequestFile, freq.Substring(7)); } catch { }
                if (!first) { if (!a.Contains("--tray")) show.Set(); return 0; }
                var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown }; app.DispatcherUnhandledException += (s, e) => { Log(e.Exception); e.Handled = true; }; var lo = a.FirstOrDefault(x => x.StartsWith("--lang=")); Lang.Load(lo != null ? lo.Substring(7) : Kit.P.Lang); Lang.Record = a.Any(x => x.StartsWith("--shots=") || x.StartsWith("--readme=")); Kit.Load();
                if (a.Contains("--stop-engine") || a.Contains("--uninstall")) { var g = new GateWindow(a.Contains("--uninstall")); g.Closed += (s, e) => app.Shutdown(g.Done ? 0 : 2); g.Show(); return app.Run(); }
                if (a.Contains("--enroll")) { var w = new EnrollWindow(); w.Closed += (s, e) => app.Shutdown(); w.Show(); return app.Run(); }
                var m = new Shell(a); Table.DefaultMenu = m.RowMenu; Countries.Ask = (ips, cb) => m.Do("ip.cc", new { ips = ips }, r => cb(r as IDictionary<string, object>), _ => cb(null)); Net.Click = v => { m.Reveal(); m.NetCard(v); }; Action req = () => { try { var f = Shell.RequestFile; if (!File.Exists(f)) return; var q = File.ReadAllText(f); File.Delete(f); m.FileRequest(q); } catch { } }; ThreadPool.RegisterWaitForSingleObject(show, (s, t) => app.Dispatcher.BeginInvoke(new Action(() => { m.Reveal(); req(); })), null, -1, false); if (freq != null) m.Loaded += (s, e) => app.Dispatcher.BeginInvoke(new Action(req), System.Windows.Threading.DispatcherPriority.ApplicationIdle);
                if (!a.Contains("--tray")) { if (Kit.P.Splash && Kit.P.Animate && !a.Any(x => x.StartsWith("--shots=") || x.StartsWith("--readme="))) new Splash(m.Reveal).Show(); else m.Reveal(); }
                return app.Run();
            }
        }
        public static void Log(Exception e) { try { var d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VadMull"); Directory.CreateDirectory(d); File.AppendAllText(Path.Combine(d, "ui.log"), DateTime.Now + " " + e + "\r\n"); } catch { } }
        public static ImageSource AppIcon() { using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("vadmull.ico")) { var d = new IconBitmapDecoder(s, BitmapCreateOptions.None, BitmapCacheOption.OnLoad); return d.Frames.OrderByDescending(f => f.PixelWidth).First(); } }
    }

    class Splash : Window
    {
        public Splash(Action done)
        {
            WindowStyle = WindowStyle.None; AllowsTransparency = true; Background = Brushes.Transparent; Width = 420; Height = 300; WindowStartupLocation = WindowStartupLocation.CenterScreen; ShowInTaskbar = false; Topmost = true; var logo = new Logo(120) { HorizontalAlignment = HorizontalAlignment.Center }; var t = Kit.Title("VadMull", 30); t.HorizontalAlignment = HorizontalAlignment.Center; t.Margin = new Thickness(0, 14, 0, 0); t.Opacity = 0; var sub = Kit.Text("Connexion au moteur", 13, true); sub.HorizontalAlignment = HorizontalAlignment.Center; sub.Opacity = 0; var p = Kit.V(logo, t, sub); p.VerticalAlignment = VerticalAlignment.Center; Content = new Border { Background = new SolidColorBrush(Color.FromRgb(6, 6, 6)), CornerRadius = new CornerRadius(22), BorderBrush = Kit.B("Line"), BorderThickness = new Thickness(1), Child = p };
            Loaded += (s, e) => { double k = 1 / Kit.P.Speed; logo.Draw(1.1 * k); foreach (var x in new[] { t, sub }) x.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromSeconds(.4 * k)) { BeginTime = TimeSpan.FromSeconds(.7 * k) }); var tm = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.7 * k) }; tm.Tick += (a, b) => { tm.Stop(); done(); var f = new DoubleAnimation(0, TimeSpan.FromSeconds(.25 * k)); f.Completed += (c, d) => Close(); BeginAnimation(OpacityProperty, f); }; tm.Start(); };
        }
    }

    /// <summary>Fenêtre principale. Elle n'invente rien : tout vient du moteur par le canal sécurisé.</summary>
    public partial class Shell : Window
    {
        readonly IpcClient ipc = new IpcClient(), ipc2 = new IpcClient(); public Obj St = new Obj(null); public bool Online; string offline = ""; readonly Border host = new Border(); readonly Grid root = new Grid(), overlay = new Grid { Visibility = Visibility.Collapsed }; readonly StackPanel nav = new StackPanel(); readonly Image wall = new Image { Stretch = Stretch.UniformToFill }; readonly Planet planet = new Planet(); readonly ColumnDefinition navCol = new ColumnDefinition { Width = new GridLength(224) }; readonly TextBlock navState = Kit.Text("", 12, true); readonly List<TextBlock> navLabels = new List<TextBlock>(); readonly WF.NotifyIcon tray; string page = "accueil"; Action tick = () => { }; Action slow = () => { }; long lastAlert = -1; bool quitting; readonly string[] args; string lastState = ""; readonly Dictionary<string, RadioButton> navBtn = new Dictionary<string, RadioButton>(); readonly Border toast = new Border { Visibility = Visibility.Collapsed };
        static readonly string[][] Pages = { new[] { "accueil", "", "Accueil" }, new[] { "analyse", "", "Analyse" }, new[] { "alertes", "", "Alertes" }, new[] { "quarantaine", "", "Quarantaine" }, new[] { "programmes", "", "Programmes" }, new[] { "reseau", "", "Réseau" }, new[] { "acces", "", "Accès sensibles" }, new[] { "ia", "", "IA et règles" }, new[] { "journal", "", "Journal" }, new[] { "securite", "", "Sécurité" }, new[] { "reglages", "", "Réglages" },
            // ajouts de la version 2, à la suite
            new[] { "globe", "\uE774", "Globe" }, new[] { "controle", "\uE9D9", "Contrôle du PC" }, new[] { "incidents", "\uE81C", "Incidents" }, new[] { "materiel", "\uE950", "Matériel" }, new[] { "assistant", "\uE8BD", "Assistant" }, new[] { "outils", "\uE90F", "Outils" },
            // ajouts de la version 3, à la suite
            new[] { "applications", "\uECAA", "Applications" }, new[] { "windows", "\uE782", "Sécurité de Windows" }, new[] { "memoire", "\uE964", "Mémoire" }, new[] { "donnees", "\uE72E", "Mes données" }, new[] { "renseignement", "\uE928", "Renseignement" }, new[] { "enquetes", "\uE721", "Enquêtes" }, new[] { "evenements", "\uE8FD", "Événements" }, new[] { "sauvegardes", "\uE777", "Sauvegardes" }, new[] { "diagnostic", "\uE95E", "Diagnostic" }, new[] { "vadai", "\uE99A", "VadMull AI" }, new[] { "moteurs", "\uE950", "Moteurs" } };
        /// <summary>Menu court : 9 sections. Chaque section regroupe des pages proches, montr\u00E9es en onglets en haut de la page.</summary>
        static readonly string[][] Groups = {
            new[] { "accueil", "Accueil", "accueil|Accueil" },
            new[] { "analyse", "Analyse", "analyse|Analyse", "quarantaine|Quarantaine", "moteurs|Moteurs" },
            new[] { "alertes", "Alertes", "alertes|Alertes", "incidents|Incidents", "enquetes|Enqu\u00EAtes", "evenements|\u00C9v\u00E9nements", "journal|Journal" },
            new[] { "programmes", "Programmes", "programmes|En cours", "applications|Install\u00E9es", "controle|Contr\u00F4le du PC", "memoire|M\u00E9moire", "materiel|Mat\u00E9riel" },
            new[] { "reseau", "R\u00E9seau", "reseau|Connexions", "globe|Carte du monde" },
            new[] { "protection", "Protection", "windows|Windows", "securite|Mot de passe et code", "donnees|Mes donn\u00E9es", "acces|Acc\u00E8s sensibles", "sauvegardes|Sauvegardes" },
            new[] { "vadai", "VadMull AI", "vadai|VadMull AI", "assistant|Assistant", "ia|R\u00E8gles", "renseignement|Renseignement" },
            new[] { "outils", "Outils", "outils|Outils", "diagnostic|Diagnostic" },
            new[] { "reglages", "R\u00E9glages", "reglages|R\u00E9glages" } };
        static string GroupOf(string id) { foreach (var g in Groups) for (int i = 2; i < g.Length; i++) if (g[i].Split('|')[0] == id) return g[0]; return "accueil"; }
        static string IconOf(string id) { var p = Pages.FirstOrDefault(x => x[0] == id); return p != null ? p[1] : ""; }
        readonly Dictionary<string, string> lastSub = new Dictionary<string, string>(); Border navBorder;
        public Shell(string[] a)
        {
            args = a; Title = "VadMull"; Icon = Program.AppIcon(); Width = Math.Max(760, Kit.P.W); Height = Math.Max(520, Kit.P.H); MinWidth = 720; MinHeight = 500; WindowStartupLocation = WindowStartupLocation.CenterScreen; Background = Kit.B("Bg"); WindowStyle = WindowStyle.None; WindowChrome.SetWindowChrome(this, new WindowChrome { CaptionHeight = 38, ResizeBorderThickness = new Thickness(6), GlassFrameThickness = new Thickness(0, 0, 0, 1), CornerRadius = new CornerRadius(0), UseAeroCaptionButtons = false });
            root.ColumnDefinitions.Add(navCol); root.ColumnDefinitions.Add(new ColumnDefinition()); Grid.SetColumnSpan(planet, 2); root.Children.Add(planet); Grid.SetColumnSpan(wall, 2); RenderOptions.SetBitmapScalingMode(wall, BitmapScalingMode.HighQuality); root.Children.Add(wall); BuildNav(); var right = new DockPanel(); Grid.SetColumn(right, 1); root.Children.Add(right); var bar = new DockPanel { Height = 38, LastChildFill = false }; DockPanel.SetDock(bar, Dock.Top); right.Children.Add(bar); foreach (var b in new[] { Tuple.Create("", "Fermer", new Action(Close)), Tuple.Create("", "Agrandir", new Action(() => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized)), Tuple.Create("", "Réduire", new Action(() => WindowState = WindowState.Minimized)) }) { var x = new Button { Content = b.Item1, Style = (Style)Kit.Res["Chrome"], ToolTip = b.Item2 }; System.Windows.Automation.AutomationProperties.SetName(x, b.Item2); x.Click += (s, e) => b.Item3(); WindowChrome.SetIsHitTestVisibleInChrome(x, true); DockPanel.SetDock(x, Dock.Right); bar.Children.Add(x); }
            right.Children.Add(host); Grid.SetColumnSpan(overlay, 2); overlay.Background = new SolidColorBrush(Color.FromArgb(190, 0, 0, 0)); root.Children.Add(overlay); toast.HorizontalAlignment = HorizontalAlignment.Center; toast.VerticalAlignment = VerticalAlignment.Bottom; toast.Margin = new Thickness(0, 0, 0, 26); toast.Padding = new Thickness(20, 11, 20, 11); toast.CornerRadius = new CornerRadius(22); toast.Background = Brushes.White; Grid.SetColumnSpan(toast, 2); root.Children.Add(toast); Content = root;
            StateChanged += (s, e) => { root.Margin = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0); planet.Run(WindowState != WindowState.Minimized); }; SizeChanged += (s, e) => Fit(); Closing += (s, e) => { if (WindowState == WindowState.Normal && tray.Visible) { Kit.P.W = Width; Kit.P.H = Height; Kit.P.Save(); } if (!quitting) { e.Cancel = true; Hide(); } }; PreviewKeyDown += (s, e) => { if (e.Key == Key.Escape && overlay.Visibility == Visibility.Visible) CloseOverlay(); };
            tray = new WF.NotifyIcon { Text = "VadMull", Visible = !a.Any(x => x.StartsWith("--shots=") || x.StartsWith("--readme=")) }; using (var st = Assembly.GetExecutingAssembly().GetManifestResourceStream("vadmull.ico")) tray.Icon = new System.Drawing.Icon(st, 32, 32); var mn = new WF.ContextMenuStrip(); mn.Items.Add(Lang.T("Ouvrir VadMull"), null, (s, e) => Reveal()); mn.Items.Add(Lang.T("Analyse rapide"), null, (s, e) => { Reveal(); Go("analyse"); Do("scan", new { kind = "rapide", path = "" }, _ => { }); }); mn.Items.Add("Fermer l'interface (la protection continue)", null, (s, e) => { quitting = true; tray.Visible = false; Application.Current.Shutdown(); }); tray.ContextMenuStrip = mn; tray.DoubleClick += (s, e) => Reveal(); tray.BalloonTipClicked += (s, e) => { Reveal(); Go("alertes"); };
            FlowDirection = Lang.Rtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight; Wall(); Go("accueil"); Task.Run(() => { for (int i = 0; i < 20; i++) { Thread.Sleep(3000); try { using (var own = new IpcClient()) { var l = Rows(own.Call("apps", null, 4000)); Icons.Store(l); return; } } catch { } } }); var t = new Thread(Poll) { IsBackground = true }; t.Start();
        }
        void Fit() { bool small = ActualWidth < 980; navCol.Width = new GridLength(small ? 62 : 224); foreach (var l in navLabels) l.Visibility = small ? Visibility.Collapsed : Visibility.Visible; navState.Visibility = small ? Visibility.Collapsed : Visibility.Visible; if (navByline != null) navByline.Visibility = navState.Visibility; } StackPanel navByline;
        /// <summary>Fond choisi, gardé à sa vraie résolution (réduit seulement s'il dépasse le plus grand écran, et jamais sous 4K). Sans image : la planète de nuit.</summary>
        public void Wall()
        {
            wall.Source = null; try { var f = Kit.P.Wallpaper; if (f != "" && File.Exists(f)) { int cap = 3840, nat = 0; try { foreach (var s in WF.Screen.AllScreens) cap = Math.Max(cap, Math.Max(s.Bounds.Width, s.Bounds.Height)); } catch { } try { using (var fs = File.OpenRead(f)) nat = BitmapFrame.Create(fs, BitmapCreateOptions.DelayCreation, BitmapCacheOption.None).PixelWidth; } catch { } var b = new BitmapImage(); b.BeginInit(); b.CacheOption = BitmapCacheOption.OnLoad; if (nat > cap) b.DecodePixelWidth = cap; b.UriSource = new Uri(f); b.EndInit(); b.Freeze(); wall.Source = b; } } catch (Exception e) { Program.Log(e); Toast("Image illisible"); }
            WallFade();
        }
        public void WallFade() { wall.Opacity = Kit.P.WallOpacity; planet.Visibility = wall.Source == null && Kit.P.Planet ? Visibility.Visible : Visibility.Collapsed; planet.Opacity = Math.Min(1, .3 + Kit.P.WallOpacity * 1.2); }
        public void Reveal() { Show(); if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal; Activate(); var s = args.FirstOrDefault(x => x.StartsWith("--shots=")); if (s != null) Shots(s.Substring(8)); var rd = args.FirstOrDefault(x => x.StartsWith("--readme=")); if (rd != null) Readme(rd.Substring(9)); }
        void BuildNav()
        {
            var b = new Border { BorderBrush = Kit.B("Line"), BorderThickness = new Thickness(0, 0, 1, 0) }; b.SetResourceReference(Border.BackgroundProperty, "Nav"); var d = new DockPanel(); var top = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(16, 18, 0, 20) }; top.Children.Add(new Logo(30)); var n = Kit.Title("VadMull", 19); n.Margin = new Thickness(10, 0, 0, 0); n.VerticalAlignment = VerticalAlignment.Center; navLabels.Add(n); top.Children.Add(n); DockPanel.SetDock(top, Dock.Top); d.Children.Add(top); navState.Margin = new Thickness(20, 8, 10, 16); DockPanel.SetDock(navState, Dock.Bottom); d.Children.Add(navState);
            var by = new StackPanel { Margin = new Thickness(20, 0, 10, 4) }; var link = Kit.Text("github.com/mixaoc/VadMull", 11.5, true); link.Cursor = System.Windows.Input.Cursors.Hand; link.TextDecorations = TextDecorations.Underline; link.MouseLeftButtonUp += (s, e) => Run(Program.Repo); link.ToolTip = Program.Repo; by.Children.Add(Kit.Text(Lang.T("Développé par") + " mixaoc", 11.5, true)); by.Children.Add(link); navLabels.Add(link); DockPanel.SetDock(by, Dock.Bottom); d.Children.Add(by); navByline = by;
            foreach (var g in Groups) { var p = new[] { g[0], IconOf(g[0] == "protection" ? "securite" : g[2].Split('|')[0]), g[1] }; var sp = new StackPanel { Orientation = Orientation.Horizontal }; sp.Children.Add(Kit.Icon(p[1])); var l = Kit.Text(p[2], 13.5); p = new[] { p[0], p[1], Lang.T(p[2]) }; l.Margin = new Thickness(13, 0, 0, 0); l.VerticalAlignment = VerticalAlignment.Center; navLabels.Add(l); sp.Children.Add(l); var r = new RadioButton { Content = sp, GroupName = "nav", Style = (Style)Kit.Res["NavItem"], ToolTip = p[2] }; System.Windows.Automation.AutomationProperties.SetName(r, p[2]); var id = p[0]; r.Click += (s, e) => { string last; Go(lastSub.TryGetValue(id, out last) ? last : Groups.First(x => x[0] == id)[2].Split('|')[0]); }; navBtn[id] = r; nav.Children.Add(r); }
            d.Children.Add(new ScrollViewer { Content = nav, VerticalScrollBarVisibility = ScrollBarVisibility.Auto }); b.Child = d; navBorder = b; root.Children.Add(b);
        }
        /// Change de langue sans redémarrer : seul le menu est redessiné.
        void Relang() { int at = root.Children.IndexOf(navBorder); root.Children.Remove(navBorder); navLabels.Clear(); navBtn.Clear(); nav.Children.Clear(); var sv = nav.Parent as ScrollViewer; if (sv != null) sv.Content = null; var old = navState.Parent as Panel; if (old != null) old.Children.Remove(navState); BuildNav(); root.Children.Remove(navBorder); root.Children.Insert(Math.Max(0, at), navBorder); lastState = ""; FlowDirection = Lang.Rtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight; Fit(); }
        /// <summary>Onglets de la section en haut de la page (rien si la section n'a qu'une page).</summary>
        FrameworkElement Subs(string grp, string id, FrameworkElement c)
        {
            var g = Groups.First(x => x[0] == grp); if (g.Length <= 3) return c; var bar = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(30, 2, 16, 6) }; for (int i = 2; i < g.Length; i++) { var s = g[i].Split('|'); var sid = s[0]; var sp = new StackPanel { Orientation = Orientation.Horizontal }; var ic = new TextBlock { Text = IconOf(sid), FontSize = 13, FontFamily = Kit.Icon("").FontFamily }; ic.Margin = new Thickness(0, 0, 7, 0); ic.VerticalAlignment = VerticalAlignment.Center; sp.Children.Add(ic); sp.Children.Add(new TextBlock { Text = Lang.T(s[1]), VerticalAlignment = VerticalAlignment.Center }); var r = new RadioButton { Content = sp, GroupName = "sub" + grp, Style = (Style)Kit.Res["Tab"], IsChecked = sid == id, Margin = new Thickness(0, 0, 6, 0) }; r.Click += (o, e) => { if (page != sid) Go(sid); }; bar.Children.Add(r); }
            var d = new DockPanel(); DockPanel.SetDock(bar, Dock.Top); d.Children.Add(new ScrollViewer { Content = bar, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Margin = new Thickness(0, 0, 0, 4) }); DockPanel.SetDock(d.Children[0], Dock.Top); d.Children.Add(c); return d;
        }
        public void Go(string id)
        {
            page = id; var grp = GroupOf(id); lastSub[grp] = id; navBtn[grp].IsChecked = true; tick = () => { }; slow = () => { }; FrameworkElement c; switch (id) { case "analyse": c = PageScan(); break; case "alertes": c = PageAlerts(); break; case "quarantaine": c = PageQuarantine(); break; case "programmes": c = PageProcs(); break; case "reseau": c = PageNet(); break; case "acces": c = PageAccess(); break; case "ia": c = PageAi(); break; case "journal": c = PageLog(); break; case "securite": c = PageSecurity(); break; case "reglages": c = PageSettings(); break; default: c = Page2(id) ?? PageHome(); break; }
            host.Child = Subs(grp, id, c); Kit.Enter(c); try { tick(); slow(); } catch (Exception e) { Program.Log(e); }
        }
        // ---------------------------------------------------------------- échanges avec le moteur
        void Poll()
        {
            int n = 0; while (true)
            {
                try { var s = new Obj(ipc2.Call("status", null, 1200)); List<Obj> news = null; if (lastAlert < 0) lastAlert = ((System.Collections.IEnumerable)ipc2.Call("alerts", new { n = 1 })).Cast<object>().Select(x => new Obj(x).L("id")).FirstOrDefault(); else news = ((System.Collections.IEnumerable)ipc2.Call("alerts.since", new { id = lastAlert })).Cast<object>().Select(x => new Obj(x)).ToList(); int k = n; if (n % 2 == 0) ipc2.Call("session", Desk.Read(), 1200); Dispatcher.BeginInvoke(new Action(() => { St = s; Online = true; Update(news, k); })); }
                catch (Exception e) { var m = e.Message; Dispatcher.BeginInvoke(new Action(() => { Online = false; offline = m; St = new Obj(null); Update(null, 0); })); }
                n++; Thread.Sleep(IsShown ? 1000 : 4000);
            }
        }
        volatile bool IsShown; void Update(List<Obj> news, int n)
        {
            IsShown = IsVisible && WindowState != WindowState.Minimized; var st = State; if (st != lastState) { tray.Text = "VadMull : " + Word(st); lastState = st; } navState.Text = Word(st); navState.Foreground = st == "protege" || st == "partiel" ? Kit.B("Dim") : Kit.B("Danger"); if (news != null) foreach (var a in news) { lastAlert = Math.Max(lastAlert, a.L("id")); bool may = Kit.P.Notify && (a.I("level") >= 2 || Kit.P.NotifyInfo) && Notes.Allowed(a.S("category"), a.I("level"), St.B("gaming")); Notes.Add(a.S("category"), a.S("title"), may); if (may) { try { AlertPop(a); } catch { tray.ShowBalloonTip(6000, "VadMull : " + Kit.Level(a.I("level")), a.S("title") + "\n" + a.S("action"), a.I("level") >= 3 ? WF.ToolTipIcon.Warning : WF.ToolTipIcon.Info); } } }
            if (IsShown) try { tick(); if (n % 3 == 0 && Online) slow(); } catch (Exception e) { Program.Log(e); }
        }
        public string State { get { return Online ? St.S("state", "absent") : "absent"; } }
        public static string Word(string s) { return Lang.T(Word0(s)); } static string Word0(string s) { switch (s) { case "protege": return "Tu es protégé"; case "partiel": return "Protection partielle"; case "menace": return "Menace à traiter"; case "maintenance": return "Mode maintenance"; case "inactif": return "Protection coupée"; default: return "Moteur arrêté"; } }
        /// <summary>Appel au moteur hors du fil d'affichage. « AUTH » ouvre la double authentification puis réessaie.</summary>
        public void Do(string cmd, object a, Action<object> ok, Action<string> bad = null)
        {
            Task.Run(() => { try { object r; if (Slow.Contains(cmd)) using (var own = new IpcClient { Token = ipc.Token }) r = own.Call(cmd, a, 4000); else r = ipc.Call(cmd, a); Dispatcher.BeginInvoke(new Action(() => { try { ok(r); } catch (Exception e) { Program.Log(e); } })); } catch (Exception e) { var m = e.Message; Dispatcher.BeginInvoke(new Action(() => { if (m == "AUTH") Login(() => Do(cmd, a, ok, bad), () => { if (bad != null) bad("Action annulée"); }); else if (bad != null) bad(m); else Toast(m); })); } });
        }
        static readonly HashSet<string> Slow = new HashSet<string> { "explain", "ip.whois", "ask", "hooks", "modules", "file.card", "globe.dots", "apps", "app.card", "posture", "driverlist", "exposed", "ram", "ram.clean", "mem.report", "intel.import", "intel.taxii", "supply", "sbom", "sbom.read", "manifest.save", "manifest.check", "correlate", "dossier", "dossier.export", "respond", "backup.make", "backup.check", "backup.restore", "diagnose", "repair", "tests", "perf.detail", "radio", "logs", "proctree", "flows", "flowhist", "sites", "fix", "engines", "engine.log", "engine.update", "engine.tests", "engine.scan", "sighits", "velo", "inv", "inv.list", "mem.full", "brain", "velo.list", "mem.status", "ai.cases", "ai.case", "ai.runs", "ai.learning", "ai.feedback", "ai.investigate" };
        /// Rafraîchissement sans empilement : on n'envoie pas deux fois la même demande.
        public Action Poller(string cmd, Func<object> a, Action<object> ok) { bool busy = false; return () => { if (busy) return; busy = true; Do(cmd, a == null ? null : a(), r => { busy = false; ok(r); }, _ => busy = false); }; }
        public void List(string cmd, object a, Action<List<Obj>> ok) { Do(cmd, a, r => ok(((System.Collections.IEnumerable)r).Cast<object>().Select(x => new Obj(x)).ToList()), _ => { }); }
        // ---------------------------------------------------------------- messages
        public void Toast(string t) { toast.Child = new TextBlock { Text = Lang.T(t), Foreground = Brushes.Black, FontSize = 13.5, FontWeight = FontWeights.SemiBold, MaxWidth = 520, TextWrapping = TextWrapping.Wrap, FontFamily = (FontFamily)Kit.Res["UiFont"] }; toast.Visibility = Visibility.Visible; toast.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, Kit.Dur(.18))); var up = new TranslateTransform(); toast.RenderTransform = up; up.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(24, 0, Kit.Dur(.26)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } }); var tm = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3.6) }; var me = toast.Child; tm.Tick += (s, e) => { tm.Stop(); if (toast.Child == me) toast.Visibility = Visibility.Collapsed; }; tm.Start(); }
        Action onClose; public void Overlay(FrameworkElement c, double width = 440, Action closed = null) { onClose = closed; var b = Kit.Card(new ScrollViewer { Content = c, VerticalScrollBarVisibility = ScrollBarVisibility.Auto }, 26); b.Background = new SolidColorBrush(Color.FromRgb(16, 16, 16)); b.Width = width; b.Margin = new Thickness(20); b.HorizontalAlignment = HorizontalAlignment.Center; b.VerticalAlignment = VerticalAlignment.Center; overlay.Children.Clear(); overlay.Children.Add(b); overlay.Visibility = Visibility.Visible; overlay.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, Kit.Dur(.16))); Kit.Enter(b); KeyboardNavigation.SetTabNavigation(overlay, KeyboardNavigationMode.Cycle); }
        public void CloseOverlay() { var c = onClose; onClose = null; overlay.Visibility = Visibility.Collapsed; overlay.Children.Clear(); if (c != null) c(); }
        public void Confirm(string title, string text, string yes, Action go) { Overlay(Kit.V(Kit.Title(title, 20), Kit.M(Kit.Text(text, 13.5, true), 0, 10, 0, 20), Kit.H(Kit.Btn(yes, () => { onClose = null; CloseOverlay(); go(); }, true), Kit.Btn("Annuler", CloseOverlay)))); }
        void Login(Action ok, Action cancel)
        {
            var pw = new PasswordBox(); var code = new TextBox { MaxLength = 7 }; System.Windows.Automation.AutomationProperties.SetName(pw, "Mot de passe"); System.Windows.Automation.AutomationProperties.SetName(code, "Code à 6 chiffres"); var err = Kit.Text("", 13); err.Foreground = Kit.B("Danger"); Action go = () => { err.Text = Lang.T("Vérification…"); Do("auth.login", new { password = pw.Password, code = code.Text }, t => { ipc.Token = Convert.ToString(t); onClose = null; CloseOverlay(); ok(); }, m => { err.Text = m; pw.Clear(); code.Clear(); }); }; code.KeyDown += (s, e) => { if (e.Key == Key.Enter) go(); };
            Overlay(Kit.V(Kit.Title("Accès administrateur", 20), Kit.M(Kit.Text("Ton mot de passe et le code de ton application d'authentification. L'accès dure 5 minutes.", 13, true), 0, 8, 0, 16), Kit.Text("Mot de passe", 12.5, true), Kit.M(pw, 0, 4, 0, 12), Kit.Text("Code à 6 chiffres", 12.5, true), Kit.M(code, 0, 4, 0, 10), err, Kit.M(Kit.H(Kit.Btn("Continuer", go, true), Kit.Btn("Annuler", CloseOverlay), Kit.Btn("Code perdu", () => { onClose = null; Recover(ok, cancel); })), 0, 8)), 440, cancel); pw.Focus();
        }
        void Recover(Action ok, Action cancel) { var k = new PasswordBox(); var err = Kit.Text("", 13); err.Foreground = Kit.B("Danger"); Overlay(Kit.V(Kit.Title("Clé de récupération", 20), Kit.M(Kit.Text("Colle ta clé. Elle reste sur cet écran : seule une signature est envoyée au moteur.", 13, true), 0, 8, 0, 14), k, Kit.M(err, 0, 8), Kit.M(Kit.H(Kit.Btn("Récupérer l'accès", () => Do("auth.challenge", null, c => { try { var sig = Convert.ToBase64String(Recovery.Sign(k.Password, Convert.FromBase64String(Convert.ToString(c)))); k.Clear(); Do("auth.recover", new { sig }, t => { ipc.Token = Convert.ToString(t); onClose = null; CloseOverlay(); ok(); }, m => err.Text = m); } catch { err.Text = Lang.T("Clé invalide"); } }), true), Kit.Btn("Annuler", CloseOverlay)), 0, 8)), 440, cancel); }
        // ---------------------------------------------------------------- captures pour vérifier l'interface
        async void Shots(string dir)
        {
            Directory.CreateDirectory(dir); await Task.Delay(4000); foreach (var p in Pages) { Go(p[0]); await Task.Delay(2600); Snap(Path.Combine(dir, p[0] + ".png")); } Go("reglages"); Login(() => { }, () => { }); await Task.Delay(700); Snap(Path.Combine(dir, "connexion.png")); CloseOverlay(); ((RadioButton)((StackPanel)((StackPanel)((ScrollViewer)host.Child).Content).Children[2]).Children[1]).IsChecked = true; await Task.Delay(900); Snap(Path.Combine(dir, "apparence.png")); Go("alertes"); List("alerts", new { n = 1 }, l => { if (l.Count > 0) ShowAlert(l[0].L("id")); }); await Task.Delay(1500); Snap(Path.Combine(dir, "alerte.png")); CloseOverlay(); Width = 760; await Task.Delay(400); Go("accueil"); await Task.Delay(1800); Snap(Path.Combine(dir, "petit.png")); Go("globe"); await Task.Delay(2500); Snap(Path.Combine(dir, "petit-globe.png")); Width = 1240; Go("reglages"); await Task.Delay(900); foreach (int k in new[] { 2, 3 }) { ((RadioButton)((StackPanel)((StackPanel)((ScrollViewer)host.Child).Content).Children[2]).Children[k]).IsChecked = true; await Task.Delay(900); Snap(Path.Combine(dir, "reglages" + k + ".png")); } FileCard(@"C:\Windows\System32\notepad.exe"); await Task.Delay(2000); Snap(Path.Combine(dir, "fiche.png")); CloseOverlay(); Go("globe"); await Task.Delay(3500); var old = Kit.P.Lang; foreach (var lg in new[] { "en", "de", "ar", "ja" }) { Kit.P.Lang = lg; Lang.Load(lg); Relang(); Go(lg == "ar" ? "accueil" : lg == "de" ? "reglages" : lg == "ja" ? "globe" : "analyse"); await Task.Delay(2200); Snap(Path.Combine(dir, "langue-" + lg + ".png")); } Kit.P.Lang = old; Lang.Load(old); File.WriteAllLines(Path.Combine(dir, "textes.txt"), Lang.Seen.OrderBy(x => x)); quitting = true; Application.Current.Shutdown();
        }
        /// <summary>Captures pour la page du projet : une page par section, puis la liste des textes encore sans traduction.</summary>
        async void Readme(string dir)
        {
            Directory.CreateDirectory(dir); Width = 1440; Height = 900; navState.Opacity = 0; await Task.Delay(5000); foreach (var id in new[] { "accueil", "analyse", "moteurs", "alertes", "programmes", "applications", "reseau", "globe", "windows", "donnees", "vadai", "outils", "reglages" }) { Go(id); await Task.Delay(3200); Snap(Path.Combine(dir, id + ".png")); }
            try { ((RadioButton)((StackPanel)((StackPanel)((ScrollViewer)host.Child).Content).Children[2]).Children[1]).IsChecked = true; await Task.Delay(1200); Snap(Path.Combine(dir, "apparence.png")); } catch (Exception e) { Program.Log(e); }
            FileCard(System.IO.Path.Combine(Environment.SystemDirectory, "notepad.exe")); await Task.Delay(2500); Snap(Path.Combine(dir, "fiche.png")); CloseOverlay();
            try { File.WriteAllLines(Path.Combine(dir, "missing.txt"), Lang.Missing(), new System.Text.UTF8Encoding(false)); } catch { } quitting = true; tray.Visible = false; Application.Current.Shutdown();
        }
        void Snap(string f) { var b = new RenderTargetBitmap((int)root.ActualWidth, (int)root.ActualHeight, 96, 96, PixelFormats.Pbgra32); var dv = new DrawingVisual(); using (var dc = dv.RenderOpen()) { dc.DrawRectangle(Kit.B("Bg"), null, new Rect(0, 0, root.ActualWidth, root.ActualHeight)); if (FlowDirection == FlowDirection.RightToLeft) dc.PushTransform(new ScaleTransform(-1, 1, root.ActualWidth / 2, 0)); dc.DrawRectangle(new VisualBrush(root), null, new Rect(0, 0, root.ActualWidth, root.ActualHeight)); } b.Render(dv); var e = new PngBitmapEncoder(); e.Frames.Add(BitmapFrame.Create(b)); using (var s = File.Create(f)) e.Save(s); }
    }

    /// <summary>Configuration de la double authentification. Fenêtre lancée avec les droits administrateur.</summary>
    public class EnrollWindow : Window
    {
        readonly IpcClient ipc = new IpcClient(); string priv, pub, pw; readonly StackPanel body = new StackPanel();
        public EnrollWindow() { Title = "VadMull : double authentification"; Icon = Program.AppIcon(); Width = 560; Height = 720; WindowStartupLocation = WindowStartupLocation.CenterScreen; Background = Kit.B("Bg"); Content = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = new Border { Padding = new Thickness(34), Child = body } }; Closing += (s, e) => { priv = null; pw = null; }; Loaded += (s, e) => Step0(); }
        // Déjà configurée : il faut prouver qui on est avant de changer de mot de passe ou de téléphone.
        void Step0() { bool done; try { done = new Obj(ipc.Call("status", null, 4000)).B("enrolled"); } catch (Exception x) { Set(Kit.Title("Moteur injoignable"), Kit.M(Kit.Text(x.Message, 14, true), 0, 12, 0, 16), Kit.Btn("Réessayer", Step0, true)); return; } if (!done) Step1(); else Set(Kit.Title("Changer tes accès"), Kit.M(Kit.Text("Prouve d'abord que c'est toi. L'ancien téléphone et l'ancienne clé ne marcheront plus.", 13.5, true), 0, 10, 0, 18), GateForm.Make(ipc, "Continuer", Step1)); }
        void Set(params UIElement[] c) { body.Children.Clear(); foreach (var x in c) body.Children.Add(x); Kit.Enter(body); }
        TextBlock Err() { var t = Kit.Text("", 13); t.Foreground = Kit.B("Danger"); t.Margin = new Thickness(0, 8, 0, 8); return t; }
        void Step1()
        {
            var a = new PasswordBox(); var b = new PasswordBox(); var e = Err(); Set(Kit.Text("Étape 1 sur 3", 12.5, true), Kit.Title("Choisis un mot de passe"), Kit.M(Kit.Text("Il protège les actions sensibles : couper la protection, restaurer un fichier… Au moins 10 caractères.", 13.5, true), 0, 10, 0, 18), Kit.Text("Mot de passe", 12.5, true), Kit.M(a, 0, 4, 0, 12), Kit.Text("Encore une fois", 12.5, true), Kit.M(b, 0, 4), e, Kit.H(Kit.Btn("Continuer", () => { var p = Auth.PasswordProblem(a.Password); if (p != null) e.Text = p; else if (a.Password != b.Password) e.Text = Lang.T("Les deux mots de passe sont différents"); else { pw = a.Password; Step2(); } }, true)));
        }
        void Step2()
        {
            string uri; try { uri = Convert.ToString(ipc.Call("auth.begin")); } catch (Exception x) { Set(Kit.Title("Impossible de continuer"), Kit.M(Kit.Text(x.Message == "AUTH" ? "La double authentification est déjà configurée." : x.Message, 14, true), 0, 12)); return; }
            var q = Qr.Make(uri); int n = q.GetLength(0); var dv = new DrawingVisual(); using (var dc = dv.RenderOpen()) { dc.DrawRectangle(Brushes.White, null, new Rect(0, 0, (n + 8) * 8, (n + 8) * 8)); for (int y = 0; y < n; y++) for (int x = 0; x < n; x++) if (q[y, x]) dc.DrawRectangle(Brushes.Black, null, new Rect((x + 4) * 8, (y + 4) * 8, 8, 8)); } var bmp = new RenderTargetBitmap((n + 8) * 8, (n + 8) * 8, 96, 96, PixelFormats.Pbgra32); bmp.Render(dv); var img = new Image { Source = bmp, Width = 250, Height = 250, HorizontalAlignment = HorizontalAlignment.Left }; RenderOptions.SetBitmapScalingMode(img, BitmapScalingMode.NearestNeighbor);
            var sec = System.Text.RegularExpressions.Regex.Match(uri, "secret=([A-Z2-7]+)").Groups[1].Value; var man = new TextBox { Text = string.Join(" ", Enumerable.Range(0, (sec.Length + 3) / 4).Select(i => sec.Substring(i * 4, Math.Min(4, sec.Length - i * 4)))), IsReadOnly = true, FontFamily = new FontFamily("Consolas") }; var code = new TextBox { MaxLength = 7 }; var e = Err();
            Set(Kit.Text("Étape 2 sur 3", 12.5, true), Kit.Title("Scanne ce code"), Kit.M(Kit.Text("Avec Aegis, Google Authenticator ou une autre application. Ce code ne sera plus jamais affiché.", 13.5, true), 0, 10, 0, 14), img, Kit.M(Kit.Text("Ou tape cette clé à la main", 12.5, true), 0, 12), Kit.M(man, 0, 4, 0, 12), Kit.Text("Code à 6 chiffres affiché par l'application", 12.5, true), Kit.M(code, 0, 4), e, Kit.H(Kit.Btn("Vérifier", () => { if (Totp.Verify(Crypto.UnBase32(sec), code.Text, 0, DateTime.UtcNow) < 0) { e.Text = Lang.T("Code incorrect. Vérifie l'heure du téléphone."); return; } var c = code.Text; Step3(c); }, true)));
        }
        void Step3(string code)
        {
            priv = Recovery.Generate(out pub); try { ipc.Call("auth.confirm", new { password = pw, code, recovery = pub }); } catch (Exception x) { Set(Kit.Title("Échec"), Kit.M(Kit.Text(x.Message, 14, true), 0, 12, 0, 12), Kit.Btn("Recommencer", Step1, true)); return; }
            pw = null; var box = new TextBox { Text = priv, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, FontFamily = new FontFamily("Consolas"), FontSize = 12.5 }; var e = Err(); Set(Kit.Text("Étape 3 sur 3", 12.5, true), Kit.Title("Garde ta clé de récupération"), Kit.M(Kit.Text("C'est le seul secours si tu perds ton téléphone ou ton mot de passe. VadMull n'en garde aucune copie. Mets-la sur une clé USB ou sur papier.", 13.5, true), 0, 10, 0, 14), box, e, Kit.H(Kit.Btn("Enregistrer dans un fichier…", () => { var d = new Microsoft.Win32.SaveFileDialog { FileName = "vadmull-recuperation.txt", Filter = "Texte|*.txt" }; if (d.ShowDialog(this) == true) try { File.WriteAllText(d.FileName, priv); e.Text = Lang.T("Enregistré."); } catch (Exception x) { e.Text = x.Message; } }), Kit.Btn("C'est noté, terminer", () => { box.Clear(); Close(); }, true)));
        }
    }
}
