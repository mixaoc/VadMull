using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using VadMull.Core;

namespace VadMull.UI
{
    /// <summary>Formulaire commun : mot de passe + code, ou clé de récupération. La clé ne quitte jamais cette fenêtre.</summary>
    public static class GateForm
    {
        public static FrameworkElement Make(IpcClient ipc, string button, Action ok)
        {
            var pw = new PasswordBox(); var code = new TextBox { MaxLength = 7 }; var key = new PasswordBox(); var err = Kit.Text("", 13); err.Foreground = Kit.B("Danger");
            System.Windows.Automation.AutomationProperties.SetName(pw, "Mot de passe"); System.Windows.Automation.AutomationProperties.SetName(code, "Code à 6 chiffres"); System.Windows.Automation.AutomationProperties.SetName(key, "Clé de récupération");
            Action<Func<object>> run = f => { err.Text = "Vérification…"; Task.Run(() => { try { var t = Convert.ToString(f()); Application.Current.Dispatcher.BeginInvoke(new Action(() => { ipc.Token = t; pw.Clear(); code.Clear(); key.Clear(); err.Text = ""; ok(); })); } catch (Exception x) { Application.Current.Dispatcher.BeginInvoke(new Action(() => { err.Text = x is FormatException || x is System.Security.Cryptography.CryptographicException ? "Clé invalide" : x.Message; code.Clear(); })); } }); };
            var a = Kit.V(Kit.Text("Mot de passe", 12.5, true), Kit.M(pw, 0, 4, 0, 12), Kit.Text("Code à 6 chiffres", 12.5, true), Kit.M(code, 0, 4, 0, 14), Kit.Btn(button, () => { var p = pw.Password; var c = code.Text; run(() => ipc.Call("auth.login", new { password = p, code = c })); }, true));
            var b = Kit.V(Kit.Text("Clé de récupération", 12.5, true), Kit.M(key, 0, 4, 0, 14), Kit.Btn(button, () => { var k = key.Password; run(() => { var c = Convert.FromBase64String(Convert.ToString(ipc.Call("auth.challenge"))); return ipc.Call("auth.recover", new { sig = Convert.ToBase64String(Recovery.Sign(k, c)) }); }); }, true));
            var box = new Grid(); box.Children.Add(a); return Kit.V(Kit.Tabs(new[] { "Mot de passe et code", "Clé de récupération" }, 0, i => { box.Children.Clear(); box.Children.Add(i == 0 ? a : b); err.Text = ""; }), box, err);
        }
    }

    /// <summary>Arrêt autorisé du moteur, pour une mise à jour ou une désinstallation. Lancée avec les droits administrateur.</summary>
    public class GateWindow : Window
    {
        readonly IpcClient ipc = new IpcClient(); readonly bool uninstall; readonly StackPanel body = new StackPanel(); public bool Done;
        public GateWindow(bool un)
        {
            uninstall = un; Title = "VadMull"; Icon = Program.AppIcon(); Width = 520; Height = 500; ResizeMode = ResizeMode.NoResize; WindowStartupLocation = WindowStartupLocation.CenterScreen; Background = Kit.B("Bg"); Content = new Border { Padding = new Thickness(34), Child = body }; Loaded += (s, e) => Begin();
        }
        void Set(params UIElement[] c) { body.Children.Clear(); foreach (var x in c) if (x != null) body.Children.Add(x); Kit.Enter(body); }
        void Begin()
        {
            bool on, enrolled = false; try { enrolled = new Obj(ipc.Call("status", null, 2500)).B("enrolled"); on = true; } catch { on = false; }
            var t = uninstall ? "Désinstaller VadMull ?" : "Arrêter le moteur ?"; var s = uninstall ? "La protection s'arrête et le programme est retiré de ce PC." : "Nécessaire pour installer la nouvelle version. Il redémarrera ensuite.";
            if (on && enrolled) Set(Kit.Title(t), Kit.M(Kit.Text(s, 13.5, true), 0, 8, 0, 20), GateForm.Make(ipc, uninstall ? "Désinstaller" : "Continuer", Stop));
            else Set(Kit.Title(t), Kit.M(Kit.Text(s + (on ? "" : "\n\nLe moteur ne répond pas : il est déjà arrêté."), 13.5, true), 0, 8, 0, 20), Kit.H(Kit.Btn(uninstall ? "Désinstaller" : "Continuer", () => { if (on) Stop(); else Finish(); }, true), Kit.Btn("Annuler", Close)));
        }
        void Stop() { try { ipc.Call("admin.stop"); Finish(); } catch (Exception e) { Set(Kit.Title("Arrêt refusé"), Kit.M(Kit.Text(e.Message, 14, true), 0, 12, 0, 16), Kit.Btn("Fermer", Close)); } }
        void Finish()
        {
            if (uninstall)
            {
                // L'installateur termine depuis un dossier réservé aux administrateurs : un programme ne peut pas s'effacer lui-même.
                var src = Path.Combine(Paths.Install, "VadMull-Setup.exe"); try { Process.Start(new ProcessStartInfo(src, "/cleanup") { UseShellExecute = true, Verb = "runas" }); Done = true; } catch (Exception e) { Set(Kit.Title("Désinstallation impossible"), Kit.M(Kit.Text(e.Message, 14, true), 0, 12, 0, 16), Kit.Btn("Fermer", Close)); return; }
            }
            Done = true; Close();
        }
    }
}
