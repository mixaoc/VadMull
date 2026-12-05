using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

/// <summary>Dessine l'icône VadMull : un V qui forme un bouclier, et un point de veille entre ses bras.</summary>
static class Icon
{
    public static Bitmap Draw(int s)
    {
        var b = new Bitmap(s, s, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(b))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias; g.PixelOffsetMode = PixelOffsetMode.HighQuality; float k = s / 64f;
            using (var p = Round(1 * k, 1 * k, 62 * k, 62 * k, 15 * k)) { using (var br = new SolidBrush(Color.FromArgb(10, 10, 10))) g.FillPath(br, p); using (var pn = new Pen(Color.FromArgb(70, 70, 70), Math.Max(1, k))) g.DrawPath(pn, p); }
            using (var pn = new Pen(Color.White, 7.5f * k) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round }) g.DrawLines(pn, new[] { new PointF(14 * k, 18 * k), new PointF(32 * k, 49 * k), new PointF(50 * k, 18 * k) });
            g.FillEllipse(Brushes.White, 27.2f * k, 15.2f * k, 9.6f * k, 9.6f * k);
        }
        return b;
    }
    static GraphicsPath Round(float x, float y, float w, float h, float r) { var p = new GraphicsPath(); float d = r * 2; p.AddArc(x, y, d, d, 180, 90); p.AddArc(x + w - d, y, d, d, 270, 90); p.AddArc(x + w - d, y + h - d, d, d, 0, 90); p.AddArc(x, y + h - d, d, d, 90, 90); p.CloseFigure(); return p; }
    static void Main(string[] a)
    {
        var sizes = new[] { 16, 20, 24, 32, 40, 48, 64, 128, 256 }; var png = new List<byte[]>(); foreach (var s in sizes) using (var b = Draw(s)) using (var m = new MemoryStream()) { b.Save(m, ImageFormat.Png); png.Add(m.ToArray()); }
        using (var w = new BinaryWriter(File.Create(a[0]))) { w.Write((short)0); w.Write((short)1); w.Write((short)sizes.Length); int o = 6 + 16 * sizes.Length; for (int i = 0; i < sizes.Length; i++) { w.Write((byte)(sizes[i] == 256 ? 0 : sizes[i])); w.Write((byte)(sizes[i] == 256 ? 0 : sizes[i])); w.Write((short)0); w.Write((short)1); w.Write((short)32); w.Write(png[i].Length); w.Write(o); o += png[i].Length; } foreach (var p in png) w.Write(p); }
        File.WriteAllBytes(a[1], png[png.Count - 1]);
    }
}
