using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace VadMull.UI
{
    /// <summary>Petits drapeaux dessinés en vecteur (Windows n'affiche pas les drapeaux emoji). Les drapeaux compliqués sont simplifiés ; un pays inconnu montre son code.</summary>
    public static class Flags
    {
        // v = bandes verticales, h = bandes horizontales
        const string Simple = "FR:v:002395,FFFFFF,ED2939;IT:v:009246,FFFFFF,CE2B37;IE:v:169B62,FFFFFF,FF883E;BE:v:000000,FDDA24,EF3340;RO:v:002B7F,FCD116,CE1126;TD:v:002664,FECB00,C60C30;ML:v:14B53A,FCD116,CE1126;NG:v:008751,FFFFFF,008751;CI:v:F77F00,FFFFFF,009E60;GN:v:CE1126,FCD116,009460;PE:v:D91023,FFFFFF,D91023;MX:v:006847,FFFFFF,CE1126;GT:v:4997D0,FFFFFF,4997D0;MD:v:0046AE,FFD200,CC092F;" +
            "DE:h:000000,DD0000,FFCE00;NL:h:AE1C28,FFFFFF,21468B;RU:h:FFFFFF,0039A6,D52B1E;LU:h:ED2939,FFFFFF,00A1DE;AT:h:ED2939,FFFFFF,ED2939;HU:h:CE2939,FFFFFF,477050;BG:h:FFFFFF,00966E,D62612;EE:h:0072CE,000000,FFFFFF;LT:h:FDB913,006A44,C1272D;LV:h:9E3039,9E3039,FFFFFF,9E3039,9E3039;UA:h:0057B7,FFD700;PL:h:FFFFFF,DC143C;ID:h:FF0000,FFFFFF;MC:h:CE1126,FFFFFF;YE:h:CE1126,FFFFFF,000000;EG:h:CE1126,FFFFFF,000000;SY:h:CE1126,FFFFFF,000000;IQ:h:CE1126,FFFFFF,000000;AM:h:D90012,0033A0,F2A800;AZ:h:00B5E2,EF3340,509E2F;" +
            "CO:h:FCD116,FCD116,003893,CE1126;VE:h:FFCC00,00247D,CF142B;GA:h:009E60,FCD116,3A75C4;SL:h:1EB53A,FFFFFF,0072C6;BO:h:D52B1E,F9E300,007934;GH:h:CE1126,FCD116,006B3F;ET:h:078930,FCDD09,DA121A;IR:h:239F40,FFFFFF,DA0000;RS:h:C6363C,0C4076,FFFFFF;HR:h:FF0000,FFFFFF,171796;SK:h:FFFFFF,0B4EA2,EE1C25;SI:h:FFFFFF,005DA4,ED1C24;TH:h:A51931,F4F5F8,2D2A4A,2D2A4A,F4F5F8,A51931;AR:h:74ACDF,FFFFFF,74ACDF;NI:h:0067C6,FFFFFF,0067C6;HN:h:0073CF,FFFFFF,0073CF;SV:h:0047AB,FFFFFF,0047AB;" +
            "ES:h:AA151B,F1BF00,F1BF00,AA151B;KE:h:000000,BB0000,006600;BY:h:C8313E,C8313E,4AA657;LB:h:ED1C24,FFFFFF,FFFFFF,ED1C24;IN:h:FF9933,FFFFFF,138808;GE:h:FFFFFF,FFFFFF;UZ:h:0099B5,FFFFFF,1EB53A;TJ:h:CC0000,FFFFFF,006600;MM:h:FECB00,34B233,EA2839;LA:h:CE1126,002868,002868,CE1126;KH:h:032EA1,E00025,E00025,032EA1;MG:h:FFFFFF,FC3D32,007E3A;SN:v:00853F,FDEF42,E31B23;CM:v:007A5E,CE1126,FCD116;NE:h:E05206,FFFFFF,0DB02B;CR:h:002B7F,FFFFFF,CE1126,CE1126,FFFFFF,002B7F;EC:h:FFDD00,FFDD00,034EA2,ED1C24;PY:h:D52B1E,FFFFFF,0038A8;UY:h:FFFFFF,0038A8,FFFFFF,0038A8,FFFFFF;";
        static readonly Dictionary<string, Drawing> cache = new Dictionary<string, Drawing>();
        const double W = 18, H = 12;
        static Brush Hex(string h) { var b = new SolidColorBrush(Color.FromRgb(Convert.ToByte(h.Substring(0, 2), 16), Convert.ToByte(h.Substring(2, 2), 16), Convert.ToByte(h.Substring(4, 2), 16))); b.Freeze(); return b; }
        static readonly Lazy<Dictionary<string, string[]>> Table = new Lazy<Dictionary<string, string[]>>(() => Simple.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Split(':')).ToDictionary(x => x[0], x => new[] { x[1], x[2] }));

        /// <summary>Drapeau 18 × 12, arrondi, avec un léger reflet.</summary>
        public static Drawing Of(string cc)
        {
            cc = (cc ?? "").ToUpperInvariant(); Drawing d; lock (cache) if (cache.TryGetValue(cc, out d)) return d;
            var g = new DrawingGroup(); using (var c = g.Open())
            {
                var clip = new RectangleGeometry(new Rect(0, 0, W, H), 2, 2); c.PushClip(clip); Paint(c, cc); c.Pop();
                var gloss = new LinearGradientBrush(Color.FromArgb(70, 255, 255, 255), Color.FromArgb(0, 255, 255, 255), 90); gloss.Freeze(); c.DrawRoundedRectangle(gloss, null, new Rect(0, 0, W, H / 2), 2, 2);
                var edge = new Pen(new SolidColorBrush(Color.FromArgb(70, 255, 255, 255)), .6); edge.Freeze(); c.DrawRoundedRectangle(null, edge, new Rect(.3, .3, W - .6, H - .6), 2, 2);
            }
            g.Freeze(); lock (cache) cache[cc] = g; return g;
        }
        static void Bands(DrawingContext c, string kind, string[] cols, Rect r)
        {
            for (int i = 0; i < cols.Length; i++) { var b = Hex(cols[i]); if (kind == "v") c.DrawRectangle(b, null, new Rect(r.X + r.Width * i / cols.Length, r.Y, r.Width / cols.Length + .3, r.Height)); else c.DrawRectangle(b, null, new Rect(r.X, r.Y + r.Height * i / cols.Length, r.Width, r.Height / cols.Length + .3)); }
        }
        static Geometry Star(double cx, double cy, double r) { var g = new StreamGeometry(); using (var s = g.Open()) { for (int i = 0; i < 10; i++) { double a = -Math.PI / 2 + i * Math.PI / 5, rr = i % 2 == 0 ? r : r * .4; var p = new Point(cx + rr * Math.Cos(a), cy + rr * Math.Sin(a)); if (i == 0) s.BeginFigure(p, true, true); else s.LineTo(p, true, false); } } g.Freeze(); return g; }
        static void Cross(DrawingContext c, string bg, string fg, string inner)
        {
            c.DrawRectangle(Hex(bg), null, new Rect(0, 0, W, H)); c.DrawRectangle(Hex(fg), null, new Rect(5, 0, 3.2, H)); c.DrawRectangle(Hex(fg), null, new Rect(0, 4.4, W, 3.2));
            if (inner != null) { c.DrawRectangle(Hex(inner), null, new Rect(5.8, 0, 1.6, H)); c.DrawRectangle(Hex(inner), null, new Rect(0, 5.2, W, 1.6)); }
        }
        static void Union(DrawingContext c, Rect r)
        {
            c.PushClip(new RectangleGeometry(r)); c.DrawRectangle(Hex("012169"), null, r); var w = new Pen(Brushes.White, r.Height * .2); var red = new Pen(Hex("C8102E"), r.Height * .08);
            c.DrawLine(w, r.TopLeft, r.BottomRight); c.DrawLine(w, r.BottomLeft, r.TopRight); c.DrawLine(red, r.TopLeft, r.BottomRight); c.DrawLine(red, r.BottomLeft, r.TopRight);
            c.DrawRectangle(Brushes.White, null, new Rect(r.X + r.Width * .4, r.Y, r.Width * .2, r.Height)); c.DrawRectangle(Brushes.White, null, new Rect(r.X, r.Y + r.Height * .35, r.Width, r.Height * .3));
            c.DrawRectangle(Hex("C8102E"), null, new Rect(r.X + r.Width * .44, r.Y, r.Width * .12, r.Height)); c.DrawRectangle(Hex("C8102E"), null, new Rect(r.X, r.Y + r.Height * .4, r.Width, r.Height * .2)); c.Pop();
        }
        static void Paint(DrawingContext c, string cc)
        {
            string[] s; var all = new Rect(0, 0, W, H); var white = Brushes.White;
            if (Table.Value.TryGetValue(cc, out s)) { Bands(c, s[0], s[1].Split(','), all); if (cc == "IN") c.DrawEllipse(null, new Pen(Hex("000080"), .7), new Point(9, 6), 1.6, 1.6); if (cc == "GE") { c.DrawRectangle(Hex("FF0000"), null, new Rect(7.8, 0, 2.4, H)); c.DrawRectangle(Hex("FF0000"), null, new Rect(0, 4.8, W, 2.4)); } return; }
            switch (cc)
            {
                case "US": for (int i = 0; i < 13; i++) c.DrawRectangle(i % 2 == 0 ? Hex("B22234") : white, null, new Rect(0, H * i / 13, W, H / 13 + .2)); c.DrawRectangle(Hex("3C3B6E"), null, new Rect(0, 0, 7.6, 6.5)); for (int y = 0; y < 4; y++) for (int x = 0; x < 5; x++) c.DrawEllipse(white, null, new Point(1 + x * 1.4 + (y % 2) * .7, 1 + y * 1.45), .32, .32); return;
                case "GB": Union(c, all); return;
                case "AU": case "NZ": c.DrawRectangle(Hex("012169"), null, all); Union(c, new Rect(0, 0, 9, 6)); foreach (var p in cc == "AU" ? new[] { new Point(4.5, 9.2), new Point(13.5, 3), new Point(15.5, 6), new Point(13.5, 10), new Point(11.5, 6.5) } : new[] { new Point(13.5, 2.8), new Point(15.6, 5.5), new Point(12, 6.4), new Point(13.5, 9.6) }) c.DrawGeometry(cc == "AU" ? white : Hex("C8102E"), cc == "NZ" ? new Pen(white, .3) : null, Star(p.X, p.Y, cc == "AU" && p.Y > 9 ? 1.6 : 1)); return;
                case "CA": c.DrawRectangle(Hex("D80621"), null, all); c.DrawRectangle(white, null, new Rect(4.5, 0, 9, H)); c.DrawGeometry(Hex("D80621"), null, Geometry.Parse("M9,2.2 L10,4.2 11.6,3.6 11,6.6 12.8,5.6 12.4,7.2 10,8.4 9.3,8.4 9.3,10.2 8.7,10.2 8.7,8.4 8,8.4 5.6,7.2 5.2,5.6 7,6.6 6.4,3.6 8,4.2 Z")); return;
                case "CH": c.DrawRectangle(Hex("DA291C"), null, all); c.DrawRectangle(white, null, new Rect(7.8, 2.2, 2.4, 7.6)); c.DrawRectangle(white, null, new Rect(5.2, 4.8, 7.6, 2.4)); return;
                case "DK": Cross(c, "C8102E", "FFFFFF", null); return;
                case "SE": Cross(c, "006AA7", "FECC00", null); return;
                case "NO": Cross(c, "BA0C2F", "FFFFFF", "00205B"); return;
                case "FI": Cross(c, "FFFFFF", "002F6C", null); return;
                case "IS": Cross(c, "02529C", "FFFFFF", "DC1E35"); return;
                case "JP": c.DrawRectangle(white, null, all); c.DrawEllipse(Hex("BC002D"), null, new Point(9, 6), 3.6, 3.6); return;
                case "BD": c.DrawRectangle(Hex("006A4E"), null, all); c.DrawEllipse(Hex("F42A41"), null, new Point(8, 6), 3.6, 3.6); return;
                case "KR": c.DrawRectangle(white, null, all); c.PushClip(new EllipseGeometry(new Point(9, 6), 3, 3)); c.DrawRectangle(Hex("CD2E3A"), null, new Rect(0, 0, W, 6)); c.DrawRectangle(Hex("0047A0"), null, new Rect(0, 6, W, 6)); c.Pop(); var k = new Pen(Brushes.Black, .6); foreach (var p in new[] { new Point(3.2, 2.4), new Point(14.8, 2.4), new Point(3.2, 9.6), new Point(14.8, 9.6) }) c.DrawLine(k, new Point(p.X - 1.2, p.Y - .8), new Point(p.X + 1.2, p.Y + .8)); return;
                case "CN": c.DrawRectangle(Hex("EE1C25"), null, all); c.DrawGeometry(Hex("FFFF00"), null, Star(3.5, 3.4, 2.1)); foreach (var p in new[] { new Point(6.8, 1.4), new Point(8, 2.8), new Point(8, 4.6), new Point(6.8, 5.8) }) c.DrawGeometry(Hex("FFFF00"), null, Star(p.X, p.Y, .6)); return;
                case "VN": c.DrawRectangle(Hex("DA251D"), null, all); c.DrawGeometry(Hex("FFFF00"), null, Star(9, 6.3, 3.6)); return;
                case "HK": c.DrawRectangle(Hex("DE2910"), null, all); c.DrawGeometry(white, null, Star(9, 6, 3.4)); return;
                case "TW": c.DrawRectangle(Hex("FE0000"), null, all); c.DrawRectangle(Hex("000095"), null, new Rect(0, 0, 9, 6)); c.DrawEllipse(white, null, new Point(4.5, 3), 1.6, 1.6); return;
                case "TR": case "TN": c.DrawRectangle(Hex("E30A17"), null, all); if (cc == "TN") c.DrawEllipse(white, null, new Point(9, 6), 3.6, 3.6); c.DrawEllipse(cc == "TN" ? Hex("E30A17") : white, null, new Point(cc == "TN" ? 9 : 6.8, 6), 3, 3); c.DrawEllipse(cc == "TN" ? white : Hex("E30A17"), null, new Point(cc == "TN" ? 9.8 : 7.6, 6), 2.4, 2.4); if (cc == "TR") c.DrawGeometry(white, null, Star(11, 6, 1.4)); return;
                case "DZ": c.DrawRectangle(Hex("006233"), null, new Rect(0, 0, 9, H)); c.DrawRectangle(white, null, new Rect(9, 0, 9, H)); c.DrawEllipse(Hex("D21034"), null, new Point(9, 6), 3, 3); c.DrawEllipse(white, null, new Point(9.8, 6), 2.4, 2.4); c.DrawGeometry(Hex("D21034"), null, Star(10.6, 6, 1.2)); return;
                case "PK": c.DrawRectangle(white, null, new Rect(0, 0, 4.5, H)); c.DrawRectangle(Hex("01411C"), null, new Rect(4.5, 0, 13.5, H)); c.DrawEllipse(white, null, new Point(11, 6), 3.2, 3.2); c.DrawEllipse(Hex("01411C"), null, new Point(12, 5.3), 2.8, 2.8); return;
                case "MA": c.DrawRectangle(Hex("C1272D"), null, all); c.DrawGeometry(null, new Pen(Hex("006233"), .8), Star(9, 6.3, 3.2)); return;
                case "BR": c.DrawRectangle(Hex("009C3B"), null, all); c.DrawGeometry(Hex("FFDF00"), null, Geometry.Parse("M9,1.4 L16.4,6 9,10.6 1.6,6 Z")); c.DrawEllipse(Hex("002776"), null, new Point(9, 6), 2.9, 2.9); return;
                case "IL": c.DrawRectangle(white, null, all); c.DrawRectangle(Hex("0038B8"), null, new Rect(0, 1.2, W, 1.6)); c.DrawRectangle(Hex("0038B8"), null, new Rect(0, 9.2, W, 1.6)); c.DrawGeometry(null, new Pen(Hex("0038B8"), .6), Geometry.Parse("M9,3.6 L11,7.1 7,7.1 Z M9,8.4 L7,4.9 11,4.9 Z")); return;
                case "GR": for (int i = 0; i < 9; i++) c.DrawRectangle(i % 2 == 0 ? Hex("0D5EAF") : white, null, new Rect(0, H * i / 9, W, H / 9 + .2)); c.DrawRectangle(Hex("0D5EAF"), null, new Rect(0, 0, 6.7, 6.7)); c.DrawRectangle(white, null, new Rect(2.6, 0, 1.4, 6.7)); c.DrawRectangle(white, null, new Rect(0, 2.6, 6.7, 1.4)); return;
                case "PT": c.DrawRectangle(Hex("006600"), null, new Rect(0, 0, 7.2, H)); c.DrawRectangle(Hex("FF0000"), null, new Rect(7.2, 0, 10.8, H)); c.DrawEllipse(Hex("FFCC00"), null, new Point(7.2, 6), 2.6, 2.6); c.DrawEllipse(white, new Pen(Hex("FF0000"), .5), new Point(7.2, 6), 1.4, 1.6); return;
                case "SA": c.DrawRectangle(Hex("006C35"), null, all); c.DrawRectangle(white, null, new Rect(4, 4.6, 10, .9)); c.DrawRectangle(white, null, new Rect(5, 8, 8, .5)); return;
                case "AE": Bands(c, "h", new[] { "00732F", "FFFFFF", "000000" }, all); c.DrawRectangle(Hex("FF0000"), null, new Rect(0, 0, 4.5, H)); return;
                case "KW": Bands(c, "h", new[] { "007A3D", "FFFFFF", "CE1126" }, all); c.DrawGeometry(Brushes.Black, null, Geometry.Parse("M0,0 L4.5,4 4.5,8 0,12 Z")); return;
                case "JO": case "PS": case "SD": Bands(c, "h", cc == "SD" ? new[] { "D21034", "FFFFFF", "000000" } : new[] { "000000", "FFFFFF", "007A3D" }, all); c.DrawGeometry(Hex(cc == "SD" ? "007229" : "CE1126"), null, Geometry.Parse("M0,0 L7,6 0,12 Z")); return;
                case "QA": c.DrawRectangle(Hex("8A1538"), null, all); c.DrawGeometry(white, null, Geometry.Parse("M0,0 L5,0 6.4,0.7 5,1.3 6.4,2 5,2.7 6.4,3.3 5,4 6.4,4.7 5,5.3 6.4,6 5,6.7 6.4,7.3 5,8 6.4,8.7 5,9.3 6.4,10 5,10.7 6.4,11.3 5,12 0,12 Z")); return;
                case "CZ": c.DrawRectangle(white, null, new Rect(0, 0, W, 6)); c.DrawRectangle(Hex("D7141A"), null, new Rect(0, 6, W, 6)); c.DrawGeometry(Hex("11457E"), null, Geometry.Parse("M0,0 L9,6 0,12 Z")); return;
                case "PH": c.DrawRectangle(Hex("0038A8"), null, new Rect(0, 0, W, 6)); c.DrawRectangle(Hex("CE1126"), null, new Rect(0, 6, W, 6)); c.DrawGeometry(white, null, Geometry.Parse("M0,0 L10.4,6 0,12 Z")); c.DrawEllipse(Hex("FCD116"), null, new Point(3.4, 6), 1.3, 1.3); return;
                case "CU": case "PR": for (int i = 0; i < 5; i++) c.DrawRectangle(i % 2 == 0 ? (cc == "CU" ? Hex("002A8F") : Hex("ED0000")) : white, null, new Rect(0, H * i / 5, W, H / 5 + .2)); c.DrawGeometry(cc == "CU" ? Hex("CF142B") : Hex("0050F0"), null, Geometry.Parse("M0,0 L10.4,6 0,12 Z")); c.DrawGeometry(white, null, Star(3.4, 6, 1.6)); return;
                case "CL": c.DrawRectangle(white, null, new Rect(0, 0, W, 6)); c.DrawRectangle(Hex("D52B1E"), null, new Rect(0, 6, W, 6)); c.DrawRectangle(Hex("0039A6"), null, new Rect(0, 0, 6, 6)); c.DrawGeometry(white, null, Star(3, 3, 1.6)); return;
                case "SG": c.DrawRectangle(Hex("EF3340"), null, new Rect(0, 0, W, 6)); c.DrawRectangle(white, null, new Rect(0, 6, W, 6)); c.DrawEllipse(white, null, new Point(3.6, 3), 2, 2); c.DrawEllipse(Hex("EF3340"), null, new Point(4.4, 3), 1.8, 1.8); return;
                case "MY": for (int i = 0; i < 14; i++) c.DrawRectangle(i % 2 == 0 ? Hex("CC0001") : white, null, new Rect(0, H * i / 14, W, H / 14 + .2)); c.DrawRectangle(Hex("010066"), null, new Rect(0, 0, 9, 6.9)); c.DrawEllipse(Hex("FFCC00"), null, new Point(3.4, 3.4), 2.2, 2.2); c.DrawEllipse(Hex("010066"), null, new Point(4.1, 3.4), 1.9, 1.9); c.DrawGeometry(Hex("FFCC00"), null, Star(6.6, 3.4, 1.3)); return;
                case "KZ": c.DrawRectangle(Hex("00AFCA"), null, all); c.DrawEllipse(Hex("FEC50C"), null, new Point(9, 5.4), 2.2, 2.2); return;
                case "ZA": c.DrawRectangle(Hex("E03C31"), null, new Rect(0, 0, W, 6)); c.DrawRectangle(Hex("001489"), null, new Rect(0, 6, W, 6)); c.DrawGeometry(Hex("007749"), new Pen(white, .9), Geometry.Parse("M0,0 L1.6,0 7.6,4.7 18,4.7 18,7.3 7.6,7.3 1.6,12 0,12 Z")); c.DrawGeometry(Brushes.Black, new Pen(Hex("FFB81C"), .6), Geometry.Parse("M0,1.6 L5.6,6 0,10.4 Z")); return;
                case "AF": case "MN": case "NP": break;
            }
            c.DrawRectangle(new SolidColorBrush(Color.FromRgb(0x33, 0x3A, 0x4A)), null, all);
            if (cc.Length == 2) { var ft = new FormattedText(cc, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal), 7, Brushes.White, 1.25); c.DrawText(ft, new Point((W - ft.Width) / 2, (H - ft.Height) / 2)); }
        }
    }

    /// <summary>Le pays de chaque adresse IP, demandé au moteur par paquets (base de localisation locale, rien n'est envoyé sur Internet).</summary>
    public static class Countries
    {
        static readonly Dictionary<string, string> known = new Dictionary<string, string>(); static readonly HashSet<string> asked = new HashSet<string>(), queue = new HashSet<string>(); static DispatcherTimer t;
        /// <summary>Envoie un paquet d'adresses et reçoit pays par adresse.</summary>
        public static Action<string[], Action<IDictionary<string, object>>> Ask;
        public static event Action Changed;
        static readonly Regex Port = new Regex(@"^(\d{1,3}(\.\d{1,3}){3}):\d{1,5}$"), Br = new Regex(@"^\[(.+)\](:\d{1,5})?$");
        public static string Host(string v) { v = (v ?? "").Trim(); var m = Port.Match(v); if (m.Success) return m.Groups[1].Value; m = Br.Match(v); return m.Success ? m.Groups[1].Value : v; }
        /// <returns>code pays, "" si inconnu, null si pas encore demandé (la réponse déclenche Changed)</returns>
        public static string Of(string ip)
        {
            ip = Host(ip); if (ip == "") return ""; string cc; if (known.TryGetValue(ip, out cc)) return cc; if (Ask == null || asked.Contains(ip)) return null;
            queue.Add(ip); if (t == null) { t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(160) }; t.Tick += (s, e) => Flush(); } if (!t.IsEnabled) t.Start(); return null;
        }
        static void Flush()
        {
            t.Stop(); if (queue.Count == 0) return; var l = queue.Take(300).ToArray(); foreach (var x in l) { queue.Remove(x); asked.Add(x); } if (queue.Count > 0) t.Start();
            Ask(l, r => { foreach (var x in l) { object v; known[x] = r != null && r.TryGetValue(x, out v) ? Convert.ToString(v) : ""; } if (known.Count > 20000) { known.Clear(); asked.Clear(); } var h = Changed; if (h != null) h(); });
        }
    }

    /// <summary>Drapeau posé devant une adresse IP publique dans un tableau. Ne prend aucune place tant que le pays n'est pas connu.</summary>
    public class FlagView : FrameworkElement
    {
        public static readonly DependencyProperty ValueProperty = DependencyProperty.Register("Value", typeof(string), typeof(FlagView), new FrameworkPropertyMetadata("", FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender, (d, e) => ((FlagView)d).Update()));
        public string Value { get { return (string)GetValue(ValueProperty); } set { SetValue(ValueProperty, value); } }
        string cc = ""; bool hooked;
        public FlagView() { VerticalAlignment = VerticalAlignment.Center; Loaded += (s, e) => { if (!hooked) { Countries.Changed += Update; hooked = true; } Update(); }; Unloaded += (s, e) => { if (hooked) { Countries.Changed -= Update; hooked = false; } }; }
        void Update()
        {
            var v = Value ?? ""; string n = ""; if (Net.Kind(v) == "ip") n = Countries.Of(v) ?? ""; if (n == cc) return; bool was = cc != ""; cc = n;
            ToolTip = cc == "" ? null : Globe.Country(cc); InvalidateMeasure(); InvalidateVisual();
            if (cc != "" && !was && Kit.P.Animate && IsLoaded) BeginAnimation(OpacityProperty, new System.Windows.Media.Animation.DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(260)));
        }
        protected override Size MeasureOverride(Size s) { return cc == "" ? new Size(0, 0) : new Size(25, 14); }
        protected override void OnRender(DrawingContext d) { if (cc == "") return; d.PushTransform(new TranslateTransform(0, (ActualHeight - 13) / 2)); d.PushTransform(new ScaleTransform(19.5 / 18, 13 / 12.0)); d.DrawDrawing(Flags.Of(cc)); d.Pop(); d.Pop(); }
    }
}
