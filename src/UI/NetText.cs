using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using VadMull.Core;

namespace VadMull.UI
{
    /// <summary>Reconnaît une adresse IP, une URL ou un nom de site dans un texte de tableau, pour les montrer chacun avec sa couleur.</summary>
    public static class Net
    {
        static readonly Regex Ip4 = new Regex(@"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(:\d{1,5})?$"), Ip6 = new Regex(@"^\[?([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\]?(:\d{1,5})?$", RegexOptions.IgnoreCase), Url = new Regex(@"^(https?|ftp|wss?)://\S+$", RegexOptions.IgnoreCase), Dom = new Regex(@"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})(:\d{1,5})?$", RegexOptions.IgnoreCase);
        static readonly HashSet<string> Tld = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "com", "net", "org", "fr", "io", "de", "ru", "cn", "info", "xyz", "top", "dev", "app", "co", "uk", "us", "eu", "gov", "edu", "me", "tv", "gg", "ai", "be", "ch", "it", "es", "nl", "pl", "br", "jp", "kr", "ca", "au", "in", "online", "site", "shop", "cloud", "live", "link", "club", "biz", "ms", "tk", "ga", "ml", "cf", "pw", "cc", "su", "ua", "ir", "tr", "vn", "id", "pro", "store", "tech", "space", "website", "fun", "icu", "sh", "so", "ly", "to", "gl", "im", "is", "lu", "at", "se", "no", "dk", "fi", "cz", "pt", "gr", "ro", "hu", "sk", "bg", "mx", "ar", "cl", "za", "nz", "sg", "hk", "tw", "il", "ae", "sa", "local", "lan", "arpa", "onion", "zip", "mov" };
        public static readonly Brush IpBrush = Frozen(0x5E, 0xEA, 0xD4), IpLocal = Frozen(0x8F, 0xB8, 0xB2), UrlBrush = Frozen(0xA5, 0xB4, 0xFC);
        static Brush Frozen(byte r, byte g, byte b) { var x = new SolidColorBrush(Color.FromRgb(r, g, b)); x.Freeze(); return x; }
        /// <returns>ip, ip-local, url, domain, ou vide</returns>
        public static string Kind(string t)
        {
            if (string.IsNullOrEmpty(t) || t.Length > 300 || t.IndexOf(' ') >= 0) return ""; t = t.Trim();
            var m = Ip4.Match(t); if (m.Success) { var p = Enumerable.Range(1, 4).Select(i => int.Parse(m.Groups[i].Value)).ToArray(); if (p.Any(x => x > 255)) return ""; bool local = p[0] == 10 || p[0] == 127 || p[0] == 0 || p[0] == 192 && p[1] == 168 || p[0] == 172 && p[1] >= 16 && p[1] <= 31 || p[0] == 169 && p[1] == 254 || p[0] >= 224; return local ? "ip-local" : "ip"; }
            if (t.IndexOf(':') >= 0 && t.Count(c => c == ':') >= 2 && Ip6.IsMatch(t)) { var l = t.TrimStart('[').ToLowerInvariant(); return l.StartsWith("fe80") || l.StartsWith("::1") || l.StartsWith("fc") || l.StartsWith("fd") || l == "::" ? "ip-local" : "ip"; }
            if (Url.IsMatch(t)) return "url";
            var d = Dom.Match(t); return d.Success && Tld.Contains(d.Groups[4].Value) ? "domain" : "";
        }
        public static Brush For(string kind) { return kind == "ip" ? IpBrush : kind == "ip-local" ? IpLocal : kind == "url" ? UrlBrush : kind == "domain" ? DomBrush : null; }
        /// <summary>Couleur selon le texte : IP publique (turquoise), IP locale (gris-vert), lien https (indigo), lien http non chiffré (ambre), autre protocole (rose), nom de site (bleu ciel), extension de nom souvent abusée (orange).</summary>
        public static Brush BrushOf(string t)
        {
            var k = Kind(t); if (k == "" || k.StartsWith("ip")) return For(k); t = t.Trim(); string host = t; Uri u; if (k == "url" && Uri.TryCreate(t, UriKind.Absolute, out u)) host = u.Host; host = Regex.Replace(host, @":\d{1,5}$", "");
            var tld = host.Substring(host.LastIndexOf('.') + 1).ToLowerInvariant(); if (Risky.Contains(tld)) return RiskBrush;
            if (k == "domain") return DomBrush; var s = t.ToLowerInvariant(); return s.StartsWith("https://") ? UrlBrush : s.StartsWith("http://") ? HttpBrush : OtherBrush;
        }
        static readonly HashSet<string> Risky = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "pw", "su", "onion", "click", "cam", "rest", "work", "buzz", "monster" };
        public static readonly Brush DomBrush = Frozen(0x7D, 0xD3, 0xFC), HttpBrush = Frozen(0xFC, 0xD3, 0x4D), OtherBrush = Frozen(0xF0, 0xAB, 0xFC), RiskBrush = Frozen(0xFB, 0x92, 0x3C);
        /// <summary>Clic sur une adresse dans un tableau.</summary>
        public static Action<string> Click;
        /// <summary>Couleur, soulignement au survol et clic sur une cellule de tableau.</summary>
        public static void Decorate(FrameworkElementFactory f)
        {
            f.AddHandler(UIElement.MouseEnterEvent, new MouseEventHandler((s, e) => { var tb = s as TextBlock; if (tb != null && Kind(tb.Text) != "") { tb.TextDecorations = TextDecorations.Underline; tb.Cursor = Cursors.Hand; } }));
            f.AddHandler(UIElement.MouseLeaveEvent, new MouseEventHandler((s, e) => { var tb = s as TextBlock; if (tb != null) tb.TextDecorations = null; }));
            f.AddHandler(UIElement.MouseLeftButtonUpEvent, new MouseButtonEventHandler((s, e) => { var tb = s as TextBlock; if (tb == null || Click == null || Kind(tb.Text) == "") return; Click(tb.Text.Trim()); }));
        }
    }
    /// <summary>Couleur d'une cellule : celle de la ligne si elle en a une (danger), sinon selon le type (IP, URL, texte).</summary>
    public class NetFg : IMultiValueConverter
    {
        public object Convert(object[] v, Type t, object p, CultureInfo c) { var fg = v.Length > 1 ? v[1] as Brush : null; if (fg != null) return fg; return Net.BrushOf(v[0] as string) ?? Kit.B("Fg"); }
        public object[] ConvertBack(object v, Type[] t, object p, CultureInfo c) { throw new NotSupportedException(); }
    }

    public partial class Shell
    {
        /// <summary>Fiche d'une adresse : type, réputation connue sur ce PC (listes importées, flux, blocages), propriétaire sur demande, blocage.</summary>
        public void NetCard(string v)
        {
            var k = Net.Kind(v); var host = v; if (k == "url") { Uri u; if (Uri.TryCreate(v, UriKind.Absolute, out u)) host = u.Host; } host = Regex.Replace(host, @":\d{1,5}$", "").Trim('[', ']'); var ip = k.StartsWith("ip");
            var body = new StackPanel(); var who = Kit.Text("", 13); var title = Kit.Title(v, 18); title.Foreground = Net.BrushOf(v) ?? Kit.B("Fg"); title.TextWrapping = TextWrapping.Wrap;
            Overlay(Kit.V(Kit.Text(k == "ip" ? "Adresse IP publique" : k == "ip-local" ? "Adresse IP locale (ton réseau ou ce PC)" : k == "url" ? "Adresse web (URL)" : "Nom de site", 12.5, true), title, Kit.M(body, 0, 12, 0, 6), who,
                Kit.M(Kit.H(Kit.Btn("Copier", () => { try { Clipboard.SetText(v); Toast("Copié"); } catch { } }, true), k == "ip" ? Kit.M(Kit.Btn("Propriétaire de l'adresse", () => { who.Text = Lang.T("Recherche…"); Do("ip.whois", new { ip = host }, r => who.Text = string.Join("\n", new Obj(r).Keys.Select(x => Lang.T(x) + " : " + new Obj(r).S(x)).Take(10)), m => who.Text = m); }), 8, 0, 0, 0) : null, k == "ip" ? Kit.M(Kit.Btn("Bloquer cette adresse", () => Confirm("Bloquer " + host + " ?", Lang.T("Plus aucun programme de ce PC ne pourra joindre cette adresse. Tu pourras la débloquer."), "Bloquer", () => Do("ip.block", new { ip = host, block = true, why = "bloquée à la main" }, _ => Toast("Adresse bloquée"), Toast))), 8, 0, 0, 0) : null, Kit.M(Kit.Btn("Fermer", CloseOverlay), 8, 0, 0, 0)), 0, 12)), 620);
            Do("net.rep", new { v = host }, r =>
            {
                var o = new Obj(r); Func<string, string, Brush, UIElement> line = (a, b, fg) => { var d = new DockPanel { Margin = new Thickness(0, 3, 0, 3) }; var l = Kit.Text(a, 12.5, true); l.Width = 150; DockPanel.SetDock(l, Dock.Left); d.Children.Add(l); var x = Kit.Text(b, 13); if (fg != null) x.Foreground = fg; d.Children.Add(x); return d; };
                var risk = o.S("risk"); var rb = risk == "dangereux" ? Kit.B("Danger") : risk == "à surveiller" ? (Brush)new SolidColorBrush(Color.FromRgb(0xFB, 0xBF, 0x24)) : risk == "aucun signalement" ? new SolidColorBrush(Color.FromRgb(0x4A, 0xDE, 0x80)) : null;
                body.Children.Add(line("Risque", Lang.T(risk), rb));
                if (k == "ip") Do("ip.cc", new { ips = new[] { host } }, c => { var cc = new Obj(c).S(host); var d = new DockPanel { Margin = new Thickness(0, 3, 0, 3) }; var l = Kit.Text("Pays", 12.5, true); l.Width = 150; DockPanel.SetDock(l, Dock.Left); d.Children.Add(l); if (cc != "") { var fl = new Image { Source = new DrawingImage(Flags.Of(cc)), Width = 24, Height = 16, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center }; DockPanel.SetDock(fl, Dock.Left); d.Children.Add(fl); } d.Children.Add(Kit.Text(cc == "" ? "Inconnu (base de localisation absente ou adresse non répertoriée)" : Globe.Country(cc), 13)); body.Children.Insert(Math.Min(1, body.Children.Count), d); }, _ => { }); foreach (var x in o.A("facts")) body.Children.Add(line(x.S("k"), x.S("v"), null));
                body.Children.Add(Kit.M(Kit.Text("Réputation lue dans les listes gardées sur ce PC (flux abuse.ch, listes importées, blocages). Aucun signalement ne prouve pas qu'une adresse est sûre.", 12, true), 0, 8, 0, 0));
            }, m => body.Children.Add(Kit.Text(m, 13)));
        }
    }
}
