using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;

namespace VadMull.UI
{
    /// <summary>Logo VadMull : le V se trace, puis le point de veille apparaît.</summary>
    public class Logo : Grid
    {
        readonly Path v; readonly Ellipse dot;
        public Logo(double size)
        {
            Width = Height = size; var c = new Canvas { Width = 64, Height = 64 };
            v = new Path { Data = Geometry.Parse("M14,18 L32,49 L50,18"), Stroke = Brushes.White, StrokeThickness = 7.5, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round };
            dot = new Ellipse { Width = 9.6, Height = 9.6, Fill = Brushes.White, RenderTransformOrigin = new Point(.5, .5), RenderTransform = new ScaleTransform(1, 1) }; Canvas.SetLeft(dot, 27.2); Canvas.SetTop(dot, 15.2);
            c.Children.Add(v); c.Children.Add(dot); Children.Add(new Viewbox { Child = c });
        }
        public void Draw(double sec)
        {
            v.StrokeDashArray = new DoubleCollection { 10, 20 }; v.StrokeDashOffset = 10; v.BeginAnimation(Shape.StrokeDashOffsetProperty, new DoubleAnimation(10, 0, TimeSpan.FromSeconds(sec * .7)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseInOut } });
            foreach (var p in new[] { ScaleTransform.ScaleXProperty, ScaleTransform.ScaleYProperty }) { ((ScaleTransform)dot.RenderTransform).BeginAnimation(p, new DoubleAnimation(0, 1, TimeSpan.FromSeconds(sec * .35)) { BeginTime = TimeSpan.FromSeconds(sec * .62), EasingFunction = new BackEase { Amplitude = .6 }, FillBehavior = FillBehavior.HoldEnd }); }
            dot.RenderTransform.SetValue(ScaleTransform.ScaleXProperty, 0.0); dot.RenderTransform.SetValue(ScaleTransform.ScaleYProperty, 0.0);
        }
    }
}
