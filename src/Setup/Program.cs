using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using VadMull.UI;

/// <summary>Installateur et désinstallateur VadMull. VadMull lui-même est dans ce fichier ; les moteurs et l'IA, facultatifs, sont téléchargés depuis leurs sources officielles et vérifiés.</summary>
static class Setup
{
    public const string Svc = "VadMullService", Ver = "3.2.0", Author = "mixaoc", Repo = "https://github.com/mixaoc/VadMull";
    /// <summary>Langue de l'installateur : celle de Windows (français, sinon anglais).</summary>
    public static readonly bool Fr = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "fr";
    public static string L(string fr, string en) { return Fr ? fr : en; }
    /// <summary>Dossier par défaut, ou celui de la version déjà installée.</summary>
    public static readonly string Default = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VadMull");
    public static string Dir = Installed() ?? Default;
    public static readonly string Data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VadMull");
    /// <summary>Menu « VadMull » du clic droit de l'Explorateur (fichiers et dossiers). Sous Windows 11 il est dans « Afficher plus d'options » : le menu court est réservé aux applications empaquetées.</summary>
        static void Explorer(bool on) { foreach (var root in new[] { @"SOFTWARE\Classes\*\shell\VadMull", @"SOFTWARE\Classes\Directory\shell\VadMull" }) { try { Registry.LocalMachine.DeleteSubKeyTree(root, false); } catch { } if (!on) continue; bool dir = root.Contains("Directory"); var exe = Path.Combine(Dir, "VadMull.exe"); using (var k = Registry.LocalMachine.CreateSubKey(root)) { k.SetValue("MUIVerb", "VadMull"); k.SetValue("Icon", "\"" + exe + "\",0"); k.SetValue("SubCommands", ""); } var items = dir ? new[] { new[] { "1scan", "Analyser le dossier", "dir", "" } } : new[] { new[] { "1scan", "Analyser", "scan" }, new[] { "2all", "Analyser avec tous les moteurs et l'IA", "all" }, new[] { "3info", "Voir les informations", "info" }, new[] { "4sha", "Vérifier le SHA-256", "sha" }, new[] { "5quar", "Mettre en quarantaine", "quarantine" } }; foreach (var it in items) using (var k = Registry.LocalMachine.CreateSubKey(root + @"\shell\" + it[0])) { k.SetValue("MUIVerb", it[1]); if (it[0] == "5quar") k.SetValue("CommandFlags", 0x20, RegistryValueKind.DWord); using (var c = k.CreateSubKey("command")) c.SetValue("", "\"" + exe + "\" \"--file=" + it[2] + "|%1\""); } } }
        static readonly string Run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", Un = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VadMull", Menu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "VadMull.lnk");
    public static string Installed() { try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VadMull")) { var d = k == null ? null : k.GetValue("InstallLocation") as string; if (!string.IsNullOrEmpty(d) && File.Exists(Path.Combine(d, "VadMull.Service.exe"))) return d.TrimEnd('\\'); } } catch { } try { var me = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location); if (File.Exists(Path.Combine(me, "VadMull.Service.exe"))) return me; } catch { } return null; }
    /// <summary>Un dossier choisi reçoit toujours son propre sous-dossier « VadMull » : ses droits sont verrouillés, jamais ceux du dossier choisi.</summary>
    public static string Target(string chosen) { var d = Path.GetFullPath(chosen.Trim().Trim('"')).TrimEnd('\\'); if (!Path.GetFileName(d).Equals("VadMull", StringComparison.OrdinalIgnoreCase)) d = Path.Combine(d, "VadMull"); var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows); if (d.StartsWith(win + "\\", StringComparison.OrdinalIgnoreCase)) throw new Exception(L("Choisis un dossier hors de Windows.", "Pick a folder outside of Windows.")); if (!d.StartsWith(@"\\") && new DriveInfo(Path.GetPathRoot(d)).DriveType == DriveType.Network) throw new Exception(L("Choisis un disque de ce PC.", "Pick a drive of this PC.")); if (d.StartsWith(@"\\")) throw new Exception(L("Choisis un disque de ce PC.", "Pick a drive of this PC.")); return d; }
    /// <summary>La version 32 bits ne doit pas tourner sur un Windows 64 bits : elle ne pourrait pas lire les programmes 64 bits.</summary>
    public static bool WrongBits { get { return Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess; } }
    static readonly string LogFile = Path.Combine(Path.GetTempPath(), "VadMull-Setup.log");
    public static void Log(string s) { try { File.AppendAllText(LogFile, DateTime.Now.ToString("s") + " " + s + "\r\n"); } catch { } }

    [STAThread]
    static int Main(string[] a)
    {
        if (a.Contains("/cleanup")) return Cleanup(a);
        if (WrongBits) { if (!a.Contains("/silent")) MessageBox.Show(L("Ce Windows est en 64 bits : installe VadMull-Setup-x64.exe.", "This Windows is 64-bit: install VadMull-Setup-x64.exe instead."), "VadMull", MessageBoxButton.OK, MessageBoxImage.Information); return 3; }
        var dirArg = a.FirstOrDefault(x => x.StartsWith("/dir=", StringComparison.OrdinalIgnoreCase)); if (dirArg != null && Installed() == null) try { Dir = Target(dirArg.Substring(5)); } catch (Exception e) { Log(e.Message); return 1; }
        if (a.Contains("/silent")) try
            {
                Install(s => Log(s));
                // /engines : moteurs d'analyse ; /model=qwen3.5:4b (ou none, keep) ; /sysmon : licence Sysinternals acceptée par l'administrateur.
                var mod = a.FirstOrDefault(x => x.StartsWith("/model=", StringComparison.OrdinalIgnoreCase)); var plan = new Plan { Engines = a.Contains("/engines"), Sysmon = a.Contains("/sysmon"), Model = mod == null ? "" : mod.Substring(7) };
                if (plan.Model == "none" || plan.Model == "keep") plan.Model = plan.Model == "none" ? null : ""; if (plan.Model != null && plan.Model != "" && !Models.Any(x => x[0] == plan.Model)) { Log("Modèle inconnu : " + plan.Model); return 1; }
                if (plan.Any && Environment.Is64BitOperatingSystem) return RunEngines(plan, s => { }) == 0 ? 0 : 4; return 0;
            }
            catch (Exception e) { Log(e.ToString()); return 1; }
        var app = new Application(); return app.Run(new SetupWindow());
    }

    // ------------------------------------------------------------------ installation
    public static ServiceController Service() { return ServiceController.GetServices().FirstOrDefault(s => s.ServiceName == Svc); }
    public static bool Running() { var s = Service(); return s != null && s.Status != ServiceControllerStatus.Stopped; }
    public static void Install(Action<string> say)
    {
        if (Running())
        {
            say(L("Arrêt de l'ancienne version", "Stopping the previous version")); var old = Path.Combine(Dir, "VadMull.exe"); if (File.Exists(old)) { var p = Process.Start(new ProcessStartInfo(old, "--stop-engine") { UseShellExecute = false }); p.WaitForExit(); if (p.ExitCode != 0) throw new Exception(L("L'arrêt de l'ancienne version a été annulé.", "Stopping the previous version was cancelled.")); }
            for (int i = 0; i < 60 && Running(); i++) Thread.Sleep(500); if (Running()) throw new Exception(L("L'ancienne version ne s'est pas arrêtée.", "The previous version did not stop."));
        }
        CloseUi(); say(L("Copie des fichiers", "Copying files")); Directory.CreateDirectory(Dir); Lock(Dir);
        var me = Assembly.GetExecutingAssembly(); using (var z = new ZipArchive(me.GetManifestResourceStream("payload.zip"))) foreach (var e in z.Entries) { if (e.FullName != Path.GetFileName(e.FullName)) throw new Exception(L("Contenu inattendu", "Unexpected content")); Write(Path.Combine(Dir, e.FullName), e); }
        var copy = Path.Combine(Dir, "VadMull-Setup.exe"); if (!me.Location.Equals(copy, StringComparison.OrdinalIgnoreCase)) File.Copy(me.Location, copy, true);
        say(L("Installation du service", "Installing the service")); if (Service() == null) ScmCreate(Path.Combine(Dir, "VadMull.Service.exe")); else Sc("config " + Svc + " start= auto");
        Sc("description " + Svc + " \"" + L("Moteur de VadMull : surveillance complémentaire à l'antivirus", "VadMull engine: monitoring alongside your antivirus") + "\""); Sc("failure " + Svc + " reset= 86400 actions= restart/5000/restart/10000/restart/30000"); Sc("failureflag " + Svc + " 1");
        say(L("Raccourcis", "Shortcuts")); using (var k = Registry.LocalMachine.CreateSubKey(Run)) k.SetValue("VadMull", "\"" + Path.Combine(Dir, "VadMull.exe") + "\" --tray"); Explorer(true);
        using (var k = Registry.LocalMachine.CreateSubKey(Un)) { k.SetValue("DisplayName", "VadMull"); k.SetValue("DisplayVersion", Ver); k.SetValue("Publisher", Author); k.SetValue("URLInfoAbout", Repo); k.SetValue("HelpLink", Repo); k.SetValue("Comments", L("Outil de sécurité complémentaire", "Complementary security monitor")); k.SetValue("DisplayIcon", Path.Combine(Dir, "VadMull.exe")); k.SetValue("InstallLocation", Dir); k.SetValue("UninstallString", "\"" + Path.Combine(Dir, "VadMull.exe") + "\" --uninstall"); k.SetValue("NoModify", 1, RegistryValueKind.DWord); k.SetValue("NoRepair", 1, RegistryValueKind.DWord); k.SetValue("EstimatedSize", (int)(Directory.GetFiles(Dir).Sum(f => new FileInfo(f).Length) / 1024), RegistryValueKind.DWord); }
        Link(Menu, Path.Combine(Dir, "VadMull.exe")); say(L("Démarrage du moteur", "Starting the engine")); using (var s = Service()) { s.Start(); s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45)); } TrayUi(); Log("Installation terminée");
    }
    /// <summary>Relance l'icône de VadMull près de l'horloge, sans droits administrateur : un raccourci avec « --tray » ouvert par l'Explorateur de l'utilisateur. Sans elle, aucune notification ne peut s'afficher.</summary>
    static void TrayUi() { try { var lnk = Path.Combine(Path.GetTempPath(), "VadMull-tray.lnk"); dynamic sh = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")); dynamic l = sh.CreateShortcut(lnk); l.TargetPath = Path.Combine(Dir, "VadMull.exe"); l.Arguments = "--tray"; l.WorkingDirectory = Dir; l.Save(); Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + lnk + "\""); } catch (Exception e) { Log("Icône : " + e.Message); } }
    static void Write(string path, ZipArchiveEntry e) { for (int i = 0; ; i++) try { using (var i2 = e.Open()) using (var o = File.Create(path)) i2.CopyTo(o); return; } catch (IOException) { if (i > 20) throw; Thread.Sleep(300); } }
    /// <summary>Écriture réservée à SYSTEM et aux administrateurs, lecture pour tous.</summary>
    static void Lock(string d) { var s = new DirectorySecurity(); s.SetAccessRuleProtection(true, false); var inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit; foreach (var w in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid }) s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(w, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow)); s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow)); new DirectoryInfo(d).SetAccessControl(s); }
    static void CloseUi() { var exe = Path.Combine(Dir, "VadMull.exe"); foreach (var p in Process.GetProcessesByName("VadMull")) try { if (p.MainModule.FileName.Equals(exe, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(3000); } } catch { } }
    static int Sc(string args) { var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), args) { CreateNoWindow = true, UseShellExecute = false }); p.WaitForExit(); Log("sc " + args + " -> " + p.ExitCode); return p.ExitCode; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenSCManager(string m, string d, int a);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateService(IntPtr s, string n, string d, int a, int t, int st, int err, string path, string g, IntPtr tag, string dep, string user, string pw);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
    static void ScmCreate(string exe) { var m = OpenSCManager(null, null, 2); if (m == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(); try { var s = CreateService(m, Svc, "VadMull", 0xF01FF, 0x10, 2, 1, "\"" + exe + "\"", null, IntPtr.Zero, null, null, null); if (s == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(); CloseServiceHandle(s); } finally { CloseServiceHandle(m); } }
    static void Link(string lnk, string target) { try { dynamic sh = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")); dynamic l = sh.CreateShortcut(lnk); l.TargetPath = target; l.WorkingDirectory = Path.GetDirectoryName(target); l.Description = "VadMull"; l.Save(); } catch (Exception e) { Log("Raccourci : " + e.Message); } }
    /// <summary>L'installateur est administrateur, l'interface ne doit pas l'être : elle est lancée par l'Explorateur.</summary>
    public static void OpenUi() { Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + Path.Combine(Dir, "VadMull.exe") + "\""); }

    // ------------------------------------------------------------------ désinstallation
    static int Cleanup(string[] a)
    {
        // Voie de secours légitime pour un administrateur : en mode sans échec le moteur ne tourne pas, cette commande retire donc tout.
        for (int i = 0; i < 60 && Running(); i++) Thread.Sleep(500); if (Running()) { if (!a.Contains("/silent")) MessageBox.Show(L("Le moteur VadMull tourne encore.\nDésinstalle depuis les Paramètres Windows, ou relance en mode sans échec.", "The VadMull engine is still running.\nUninstall from Windows Settings, or run this again in Safe Mode."), "VadMull"); return 2; }
        try
        {
            CloseUi(); if (Service() != null) Sc("delete " + Svc); using (var k = Registry.LocalMachine.OpenSubKey(Run, true)) if (k != null) k.DeleteValue("VadMull", false); Registry.LocalMachine.DeleteSubKeyTree(Un, false); Explorer(false); if (File.Exists(Menu)) File.Delete(Menu); Unblock();
            bool keep = true; if (a.Contains("/purge")) keep = false; else if (!a.Contains("/silent")) keep = MessageBox.Show(L("Garder la quarantaine, le journal et les réglages ?\n\nOui : ils restent sur ce PC.\nNon : ils sont supprimés pour toujours, y compris les fichiers en quarantaine.", "Keep the quarantine, the log and the settings?\n\nYes: they stay on this PC.\nNo: they are deleted for good, including quarantined files."), "VadMull", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes) != MessageBoxResult.No;
            if (!keep && Directory.Exists(Data)) Directory.Delete(Data, true); var self = Assembly.GetExecutingAssembly().Location; foreach (var n in new[] { "VadMull.exe", "VadMull.Service.exe", "VadMull.Core.dll", "Install-Engines.ps1", "integrity.json", "integrity.sig" }) { var f = Path.Combine(Dir, n); for (int i = 0; File.Exists(f) && i < 20; i++) try { File.Delete(f); } catch { Thread.Sleep(300); } }
            // Ce fichier est en cours d'exécution : Windows l'effacera au prochain démarrage.
            if (self.StartsWith(Dir + "\\", StringComparison.OrdinalIgnoreCase)) { MoveFileEx(self, null, 4); MoveFileEx(Dir, null, 4); } else try { var c = Path.Combine(Dir, "VadMull-Setup.exe"); if (File.Exists(c)) File.Delete(c); if (Directory.Exists(Dir) && Directory.GetFileSystemEntries(Dir).Length == 0) Directory.Delete(Dir); } catch { }
            Log("Désinstallation terminée"); if (!a.Contains("/silent")) MessageBox.Show(L("VadMull est désinstallé.", "VadMull has been uninstalled."), "VadMull"); return 0;
        }
        catch (Exception e) { Log(e.ToString()); if (!a.Contains("/silent")) MessageBox.Show(L("Désinstallation incomplète : ", "Uninstall incomplete: ") + e.Message, "VadMull"); return 1; }
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool MoveFileEx(string a, string b, int f);

    // ------------------------------------------------------------------ moteurs et IA
    /// <summary>Ce que l'utilisateur a choisi. Model : null = pas d'IA, "" = garder celle déjà installée.</summary>
    public class Plan { public bool Engines, Sysmon; public string Model; public bool Any { get { return Engines || Sysmon || !string.IsNullOrEmpty(Model); } } }
    public static readonly string[][] Models = { new[] { "qwen3.5:9b", "6,1", "6.1" }, new[] { "qwen3.5:4b", "3,1", "3.1" }, new[] { "qwen3.5:0.8b", "1,2", "1.2" } };
    [StructLayout(LayoutKind.Sequential)] class MemStatus { public uint Length = 64, Load; public ulong Total, Avail, TotalPage, AvailPage, TotalVirtual, AvailVirtual, AvailExt; }
    [DllImport("kernel32.dll")] static extern bool GlobalMemoryStatusEx([In, Out] MemStatus m);
    public static double RamGb() { var m = new MemStatus(); return GlobalMemoryStatusEx(m) ? m.Total / 1073741824.0 : 0; }
    /// <summary>Le modèle conseillé selon la mémoire du PC : un modèle trop gros rend tout le PC lent.</summary>
    public static string Suggested() { var r = RamGb(); return r >= 15 ? "qwen3.5:9b" : r >= 7 ? "qwen3.5:4b" : "qwen3.5:0.8b"; }
    /// <summary>Moteurs déjà installés : leur liste signée engines.json (même dossier que celui que lit le service).</summary>
    public static string EnginesJson() { var dirs = new List<string>(); try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\VadMull")) { var d = k == null ? null : k.GetValue("EnginesDir") as string; if (!string.IsNullOrEmpty(d)) dirs.Add(d); } } catch { } dirs.Add(@"D:\VadMull\Engines"); dirs.Add(Path.Combine(Data, "Engines")); foreach (var d in dirs) { var f = Path.Combine(d, "engines.json"); if (File.Exists(f)) return f; } return null; }
    public static string CurrentModel() { try { var f = EnginesJson(); if (f == null) return null; var m = System.Text.RegularExpressions.Regex.Match(File.ReadAllText(f), "\"model\"\\s*:\\s*\"([^\"]+)\""); return m.Success ? m.Groups[1].Value : null; } catch { return null; } }
    public static bool HasEngines() { try { var f = EnginesJson(); return f != null && File.ReadAllText(f).Contains("\"clamav\""); } catch { return false; } }
    /// <summary>Lance Install-Engines.ps1 (installé et signé avec VadMull) : chaque fichier vient de sa source officielle et est vérifié par son empreinte SHA-256.
    /// line reçoit chaque ligne du script. Renvoie le code de sortie (0 : tout est installé).</summary>
    public static int RunEngines(Plan p, Action<string> line, Action<Process> started = null)
    {
        var ps1 = Path.Combine(Dir, "Install-Engines.ps1"); if (!File.Exists(ps1)) throw new Exception(L("Installateur des moteurs absent", "Engine installer missing"));
        var a = new List<string> { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", "\"" + ps1 + "\"", "-Telecharger" };
        if (!p.Engines) { var only = new List<string>(); if (p.Sysmon) only.Add("Sysmon"); if (!string.IsNullOrEmpty(p.Model)) only.Add("Ollama"); a.Add("-Seulement"); a.Add(string.Join(",", only)); }
        if (string.IsNullOrEmpty(p.Model)) a.Add("-SansIA"); else { a.Add("-Modele"); a.Add(p.Model); }
        if (p.Sysmon) a.Add("-AccepteSysmonEula");
        Log("Moteurs : powershell " + string.Join(" ", a));
        var si = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), string.Join(" ", a)) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8 };
        using (var pr = new Process { StartInfo = si })
        {
            DataReceivedEventHandler h = (s, e) => { if (e.Data == null) return; var t = System.Text.RegularExpressions.Regex.Replace(e.Data, @"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s+", ""); Log("  " + t); line(t); };
            pr.OutputDataReceived += h; pr.ErrorDataReceived += h; pr.Start(); if (started != null) started(pr); pr.BeginOutputReadLine(); pr.BeginErrorReadLine(); pr.WaitForExit(); pr.WaitForExit(); return pr.ExitCode;
        }
    }
    /// <summary>Une ligne du script en clair pour l'assistant (le script écrit en français). null : ligne gardée seulement dans le journal.</summary>
    public static string Friendly(string t)
    {
        if (t.StartsWith("== ")) return t.Contains("ignoré") ? null : L("Installation : ", "Installing: ") + t.Substring(3);
        if (t.StartsWith("Téléchargement du modèle ")) return L(t, "Downloading the model " + t.Substring(25).Replace("(registre Ollama)", "(Ollama registry)"));
        if (t.StartsWith("Téléchargement : ")) return L(t, "Downloading: " + t.Substring(17).Replace(" Mo,", " MB,").Replace("(Microsoft Sysinternals)", "(Microsoft Sysinternals)"));
        var m = System.Text.RegularExpressions.Regex.Match(t, @"^Modèle (\S+) : (\d+) % de ([\d,\.]+) Go"); if (m.Success) return L(t, "Model " + m.Groups[1].Value + ": " + m.Groups[2].Value + " % of " + m.Groups[3].Value.Replace(',', '.') + " GB");
        if (t.StartsWith("freshclam")) return L("ClamAV : téléchargement des signatures (quelques minutes)…", "ClamAV: downloading signatures (a few minutes)…");
        if (t.StartsWith("Règles YARA compilées")) return L(t, "YARA rules compiled");
        if (t.StartsWith("Vérification de chaque morceau")) return L("Vérification du modèle", "Checking the model");
        return null;
    }
    /// <summary>Rétablit Internet pour les programmes isolés par VadMull.</summary>
    static void Unblock() { try { dynamic fw = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")); var l = new List<string>(); foreach (dynamic r in fw.Rules) { string n = r.Name; if (n != null && n.StartsWith("VadMull")) l.Add(n); } foreach (var n in l) fw.Rules.Remove(n); } catch (Exception e) { Log("Pare-feu : " + e.Message); } }
}

/// <summary>Assistant d'installation : présentation, fonctions, confidentialité, dossier, installation.</summary>
class SetupWindow : Window
{
    static string L(string fr, string en) { return Setup.L(fr, en); }
    readonly Grid page = new Grid(); readonly StackPanel steps = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 18) }; readonly DockPanel foot = new DockPanel { LastChildFill = false, Margin = new Thickness(0, 18, 0, 0) };
    static readonly Brush Dim = new SolidColorBrush(Color.FromRgb(160, 168, 184)), Soft = new SolidColorBrush(Color.FromArgb(18, 255, 255, 255)), Edge = new SolidColorBrush(Color.FromArgb(34, 255, 255, 255)), Accent = new SolidColorBrush(Color.FromRgb(94, 234, 212));
    readonly bool update = Setup.Installed() != null; string chosen; bool accepted;
    public SetupWindow()
    {
        Title = L("Installer VadMull", "Install VadMull"); Width = 700; Height = 680; ResizeMode = ResizeMode.CanMinimize; WindowStartupLocation = WindowStartupLocation.CenterScreen; FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI"); Foreground = Brushes.White;
        Background = new LinearGradientBrush(new GradientStopCollection { new GradientStop(Color.FromRgb(6, 8, 14), 0), new GradientStop(Color.FromRgb(3, 4, 7), .6), new GradientStop(Color.FromRgb(8, 14, 26), 1) }, new Point(0, 0), new Point(1, 1));
        using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("vadmull.ico")) Icon = new IconBitmapDecoder(s, BitmapCreateOptions.None, BitmapCacheOption.OnLoad).Frames.OrderByDescending(f => f.PixelWidth).First();
        chosen = Setup.Dir; var root = new DockPanel { Margin = new Thickness(40, 26, 40, 26) }; DockPanel.SetDock(steps, Dock.Top); root.Children.Add(steps); DockPanel.SetDock(foot, Dock.Bottom); root.Children.Add(foot); root.Children.Add(page); Content = root; Welcome();
    }
    // ---------- petits éléments
    static TextBlock T(string t, double s, bool dim = false, bool bold = false, bool center = false) { return new TextBlock { Text = t, FontSize = s, Foreground = dim ? Dim : Brushes.White, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal, TextWrapping = TextWrapping.Wrap, TextAlignment = center ? TextAlignment.Center : TextAlignment.Left, Margin = new Thickness(0, 0, 0, 8), LineHeight = s * 1.45 }; }
    static Button B(string t, bool primary, Action a)
    {
        var f = new FrameworkElementFactory(typeof(Border), "bd"); f.SetValue(Border.CornerRadiusProperty, new CornerRadius(9)); f.SetValue(Border.PaddingProperty, new Thickness(22, 10, 22, 10)); f.SetValue(Border.BackgroundProperty, primary ? (Brush)Brushes.White : Soft); f.SetValue(Border.BorderBrushProperty, primary ? Brushes.Transparent : Edge); f.SetValue(Border.BorderThicknessProperty, new Thickness(1)); var c = new FrameworkElementFactory(typeof(ContentPresenter)); c.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center); f.AppendChild(c);
        var tpl = new ControlTemplate(typeof(Button)) { VisualTree = f }; var hov = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true }; hov.Setters.Add(new Setter(UIElement.OpacityProperty, .86)); tpl.Triggers.Add(hov); var dis = new Trigger { Property = UIElement.IsEnabledProperty, Value = false }; dis.Setters.Add(new Setter(UIElement.OpacityProperty, .35)); tpl.Triggers.Add(dis);
        var b = new Button { Content = t, Foreground = primary ? Brushes.Black : Brushes.White, FontSize = 14, FontWeight = FontWeights.SemiBold, Margin = new Thickness(10, 0, 0, 0), MinWidth = 120, Cursor = System.Windows.Input.Cursors.Hand, Template = tpl }; b.Click += (s, e) => a(); return b;
    }
    static Border Card(UIElement c) { return new Border { Background = Soft, BorderBrush = Edge, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(14), Padding = new Thickness(22, 18, 22, 14), Child = c }; }
    static TextBlock Link(string text, string url) { var l = new TextBlock { Text = text, Foreground = Accent, FontSize = 13, Cursor = System.Windows.Input.Cursors.Hand, TextDecorations = TextDecorations.Underline, HorizontalAlignment = HorizontalAlignment.Center }; l.MouseLeftButtonUp += (s, e) => { try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { } }; return l; }
    void Steps(int at)
    {
        steps.Children.Clear(); var names = new[] { L("Bienvenue", "Welcome"), L("Fonctions", "Features"), L("Confidentialité", "Privacy"), L("Dossier", "Folder"), L("Moteurs et IA", "Engines and AI"), L("Installation", "Install") };
        for (int i = 0; i < names.Length; i++) { var dot = new Border { Width = i == at ? 22 : 8, Height = 8, CornerRadius = new CornerRadius(4), Background = i <= at ? (Brush)Brushes.White : Edge, Margin = new Thickness(0, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center }; steps.Children.Add(dot); }
        steps.Children.Add(new TextBlock { Text = "  " + names[Math.Min(at, names.Length - 1)], Foreground = Dim, FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center });
    }
    void Show(int step, UIElement body, params Button[] buttons)
    {
        Steps(step); page.Children.Clear(); page.Children.Add(body); foot.Children.Clear(); foreach (var b in buttons.Reverse()) { DockPanel.SetDock(b, Dock.Right); foot.Children.Add(b); }
        body.Opacity = 0; var tr = new TranslateTransform(18, 0); body.RenderTransform = tr; var d = new Duration(TimeSpan.FromMilliseconds(260)); body.BeginAnimation(OpacityProperty, new System.Windows.Media.Animation.DoubleAnimation(0, 1, d)); tr.BeginAnimation(TranslateTransform.XProperty, new System.Windows.Media.Animation.DoubleAnimation(18, 0, d) { EasingFunction = new System.Windows.Media.Animation.CubicEase { EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut } });
    }
    static Logo Mark(double s) { var l = new Logo(s) { HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 14) }; l.Draw(1); return l; }
    static ScrollViewer Scroll(UIElement c) { return new ScrollViewer { Content = c, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 8, 0) }; }

    // ---------- 1. bienvenue
    void Welcome()
    {
        var p = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        p.Children.Add(Mark(92)); p.Children.Add(T("VadMull " + Setup.Ver, 30, false, true, true)); p.Children.Add(T(L("Outil de sécurité complémentaire pour Windows · développé par ", "Complementary security monitor for Windows · developed by ") + Setup.Author, 14, true, false, true));
        p.Children.Add(new Border { Height = 16 });
        p.Children.Add(Card(new StackPanel { Children = { T(L("VadMull n'est pas un antivirus de remplacement.", "VadMull is not a replacement antivirus."), 15, false, true), T(L("Il tourne à côté de ton antivirus principal (Microsoft Defender ou un autre), sans le couper. Il regarde en continu ce qui se passe vraiment sur ton PC : fichiers qui arrivent, programmes lancés, connexions réseau, réglages de Windows. Il t'explique ce qu'il voit et te laisse décider.", "It runs next to your main antivirus (Microsoft Defender or another one) and never turns it off. It keeps watching what really happens on your PC: new files, running programs, network connections, Windows settings. It explains what it sees and lets you decide."), 13.5, true) } }));
        p.Children.Add(new Border { Height = 14 }); p.Children.Add(Link(Setup.Repo.Replace("https://", ""), Setup.Repo)); p.Children.Add(T(L("Code source ouvert, licence MIT.", "Open source, MIT license."), 12, true, false, true));
        if (update) p.Children.Add(T(L("Une version est déjà installée dans ", "A version is already installed in ") + Setup.Dir + L(". Elle sera mise à jour, tes réglages sont gardés.", ". It will be updated and your settings kept."), 12.5, true, false, true));
        Show(0, p, B(L("Annuler", "Cancel"), false, Close), B(L("Suivant", "Next"), true, Features));
    }
    // ---------- 2. fonctions
    static readonly string[][] Feats = {
        new[] { "", "Nouveaux fichiers analysés en temps réel", "Real-time analysis of new files", "Téléchargements, bureau, documents, clés USB : chaque nouveau fichier est lu sans être ouvert. Les menaces confirmées vont en quarantaine.", "Downloads, desktop, documents, USB drives: every new file is checked without being opened. Confirmed threats go to quarantine." },
        new[] { "", "Surveillance des programmes", "Program monitoring", "Signature, comportement, programmes cachés, code injecté, démarrages automatiques. Un programme suspect peut être mis en pause.", "Signature, behaviour, hidden programs, injected code, autostart entries. A suspicious program can be paused." },
        new[] { "", "Moteurs open source officiels", "Official open-source engines", "En option : ClamAV, YARA, capa, Sysmon, Hayabusa (règles Sigma), osquery, Velociraptor, Volatility, Fibratus. Chacun vérifié par son empreinte.", "Optional: ClamAV, YARA, capa, Sysmon, Hayabusa (Sigma rules), osquery, Velociraptor, Volatility, Fibratus. Each one checked by its hash." },
        new[] { "", "VadMull AI, locale", "VadMull AI, fully local", "Relie les événements, compare les moteurs, repère les fausses alertes et explique en clair. Elle tourne sur ton PC (Ollama) et ne bloque jamais rien seule.", "Links events together, compares engines, spots false positives and explains in plain words. Runs on your PC (Ollama) and never blocks anything on its own." },
        new[] { "", "Réseau et carte du monde", "Network and world map", "Chaque connexion classée, pays et drapeau de chaque adresse, sites en direct, blocage d'un programme en un clic.", "Every connection classified, country and flag for each address, live sites, block a program in one click." },
        new[] { "", "Tes données", "Your data", "Ouvertures de fichiers en masse, gros envois, clés USB, accès à la webcam et au micro.", "Mass file access, large uploads, USB drives, webcam and microphone access." },
        new[] { "", "Sécurité de Windows", "Windows security", "51 réglages vérifiés tels que Windows les affiche, avec des corrections annulables.", "51 settings checked exactly as Windows reports them, with reversible fixes." },
        new[] { "", "Enquêtes et journaux", "Investigations and logs", "Corrélation sur 14 jours, journaux Windows, dossiers d'enquête exportables (PDF, JSON, texte) et scellés.", "14-day correlation, Windows event logs, sealed investigation reports (PDF, JSON, text)." },
        new[] { "", "Protégé par mot de passe", "Password protected", "Mot de passe et code à 6 chiffres pour les réglages sensibles, sauvegardes chiffrées, journal scellé.", "Password and 6-digit code for sensitive settings, encrypted backups, tamper-evident log." },
        new[] { "", "Clic droit dans l'Explorateur", "Explorer right-click menu", "Analyser un fichier avec tous les moteurs et l'IA, voir son SHA-256, le mettre en quarantaine.", "Scan a file with every engine and the AI, check its SHA-256, quarantine it." },
        new[] { "", "14 langues", "14 languages", "La langue de Windows est choisie toute seule.", "The Windows display language is picked automatically." } };
    void Features()
    {
        var list = new StackPanel(); foreach (var f in Feats)
        {
            var row = new DockPanel { Margin = new Thickness(0, 0, 0, 12) }; var ic = new TextBlock { Text = f[0], FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets"), FontSize = 18, Foreground = Accent, Width = 34, Margin = new Thickness(0, 2, 0, 0), VerticalAlignment = VerticalAlignment.Top }; DockPanel.SetDock(ic, Dock.Left); row.Children.Add(ic);
            var tx = new StackPanel(); var h = T(L(f[1], f[2]), 14, false, true); h.Margin = new Thickness(0, 0, 0, 2); tx.Children.Add(h); var d = T(L(f[3], f[4]), 12.5, true); d.Margin = new Thickness(0); tx.Children.Add(d); row.Children.Add(tx); list.Children.Add(row);
        }
        var p = new DockPanel(); var head = new StackPanel(); head.Children.Add(T(L("Ce que fait VadMull", "What VadMull does"), 24, false, true)); head.Children.Add(T(L("Tout tourne sur ce PC. Rien n'est supprimé sans ton accord, sauf une menace confirmée (mise en quarantaine, restaurable).", "Everything runs on this PC. Nothing is deleted without your consent, except a confirmed threat (quarantined, can be restored)."), 13, true)); DockPanel.SetDock(head, Dock.Top); p.Children.Add(head); p.Children.Add(Card(Scroll(list)));
        Show(1, p, B(L("Retour", "Back"), false, Welcome), B(L("Suivant", "Next"), true, Privacy));
    }
    // ---------- 3. confidentialité
    void Privacy()
    {
        var txt = new StackPanel(); Action<string, string> h = (fr, en) => { var x = T(L(fr, en), 14.5, false, true); x.Margin = new Thickness(0, 6, 0, 4); txt.Children.Add(x); }; Action<string, string> para = (fr, en) => txt.Children.Add(T(L(fr, en), 13, true));
        h("Aucune donnée collectée", "No data collected"); para("VadMull ne collecte aucune donnée. Pas de compte, pas de télémétrie, pas de statistiques d'utilisation, pas de publicité, pas de traceur. Le développeur ne reçoit rien de ton PC.", "VadMull collects no data. No account, no telemetry, no usage statistics, no ads, no trackers. The developer receives nothing from your PC.");
        h("Tout reste sur ce PC", "Everything stays on this PC"); para("Analyses, alertes, journal, quarantaine et réglages sont gardés en local (dossier ProgramData\\VadMull et ton profil Windows). L'IA tourne sur ton PC : tes fichiers ne sont envoyés à aucun service d'IA.", "Scans, alerts, log, quarantine and settings are stored locally (ProgramData\\VadMull and your Windows profile). The AI runs on your PC: your files are never sent to any AI service.");
        h("Ce qui peut utiliser Internet", "What may use the Internet"); para("• Si tu les choisis à l'étape suivante : téléchargement des moteurs et du modèle d'IA depuis leurs sources officielles (GitHub, Microsoft Sysinternals, registre Ollama).\n• Téléchargement de listes publiques de menaces (abuse.ch) et des signatures des moteurs installés (ClamAV, YARA…). Ce sont de simples téléchargements : rien sur toi n'est envoyé, mais ces serveurs voient ton adresse IP comme pour tout téléchargement.\n• Seulement si tu l'actives : vérification en ligne d'un fichier. Seule son empreinte SHA-256 part (CIRCL, MalwareBazaar), jamais le fichier ni son nom.\n• Seulement sur ton clic : le propriétaire d'une adresse IP (whois).", "• If you choose them in the next steps: downloading the engines and the AI model from their official sources (GitHub, Microsoft Sysinternals, Ollama registry).\n• Downloading public threat lists (abuse.ch) and signatures for the installed engines (ClamAV, YARA…). These are plain downloads: nothing about you is sent, but those servers see your IP address like for any download.\n• Only if you turn it on: online file lookup. Only the SHA-256 hash is sent (CIRCL, MalwareBazaar), never the file or its name.\n• Only when you click: the owner of an IP address (whois).");
        h("Tes droits", "Your rights"); para("Rien n'est vendu ni partagé. Le code source est public : tu peux vérifier tout ce qui est écrit ici. À la désinstallation, tu choisis de garder ou d'effacer tes données.", "Nothing is sold or shared. The source code is public, so you can check everything written here. When uninstalling, you choose to keep or erase your data.");
        h("Limites", "Limits"); para("VadMull complète ton antivirus, il ne le remplace pas. Aucun logiciel ne détecte toutes les menaces : garde Windows et ton antivirus à jour.", "VadMull complements your antivirus, it does not replace it. No software catches every threat: keep Windows and your antivirus up to date.");
        var ok = new CheckBox { Content = L("J'ai lu la politique de confidentialité et je l'accepte", "I have read and accept the privacy policy"), Foreground = Brushes.White, FontSize = 13.5, IsChecked = accepted, Margin = new Thickness(0, 12, 0, 0), Cursor = System.Windows.Input.Cursors.Hand };
        var next = B(L("Suivant", "Next"), true, Folder); next.IsEnabled = accepted; ok.Checked += (s, e) => { accepted = true; next.IsEnabled = true; }; ok.Unchecked += (s, e) => { accepted = false; next.IsEnabled = false; };
        var p = new DockPanel(); var head = T(L("Politique de confidentialité", "Privacy policy"), 24, false, true); DockPanel.SetDock(head, Dock.Top); p.Children.Add(head); DockPanel.SetDock(ok, Dock.Bottom); p.Children.Add(ok); p.Children.Add(Card(Scroll(txt)));
        Show(2, p, B(L("Retour", "Back"), false, Features), next);
    }
    // ---------- 4. dossier
    void Folder()
    {
        var p = new StackPanel(); p.Children.Add(T(L("Où installer VadMull ?", "Where should VadMull be installed?"), 24, false, true));
        if (update) { p.Children.Add(Card(new StackPanel { Children = { T(L("Mise à jour de la version installée dans :", "Updating the version installed in:"), 13.5, true), T(Setup.Dir, 14, false, true) } })); Show(3, p, B(L("Retour", "Back"), false, Privacy), B(L("Suivant", "Next"), true, Next)); return; }
        p.Children.Add(T(L("Le dossier est verrouillé : seuls Windows et les administrateurs peuvent y écrire. Il faut environ 3 Mo.", "The folder is locked: only Windows and administrators can write to it. About 3 MB is needed."), 13, true));
        var path = T(chosen, 13.5, false, true); var err = T("", 12.5); err.Foreground = new SolidColorBrush(Color.FromRgb(251, 146, 60));
        var def = new RadioButton { Content = L("Dossier par défaut  ·  ", "Default folder  ·  ") + Setup.Default, Foreground = Brushes.White, FontSize = 13.5, GroupName = "dir", IsChecked = chosen.Equals(Setup.Default, StringComparison.OrdinalIgnoreCase), Margin = new Thickness(0, 8, 0, 10), Cursor = System.Windows.Input.Cursors.Hand };
        var own = new RadioButton { Content = L("Choisir un autre dossier", "Choose another folder"), Foreground = Brushes.White, FontSize = 13.5, GroupName = "dir", IsChecked = def.IsChecked != true, Margin = new Thickness(0, 0, 0, 10), Cursor = System.Windows.Input.Cursors.Hand };
        var browse = B(L("Parcourir…", "Browse…"), false, () => { using (var d = new System.Windows.Forms.FolderBrowserDialog { Description = L("Dossier d'installation (un sous-dossier VadMull y sera créé)", "Install folder (a VadMull subfolder will be created in it)"), SelectedPath = Path.GetDirectoryName(chosen) ?? "" }) if (d.ShowDialog() == System.Windows.Forms.DialogResult.OK) { try { chosen = Setup.Target(d.SelectedPath); path.Text = chosen; err.Text = ""; own.IsChecked = true; } catch (Exception e) { err.Text = e.Message; } } }); browse.HorizontalAlignment = HorizontalAlignment.Left; browse.Margin = new Thickness(26, 0, 0, 8);
        def.Checked += (s, e) => { chosen = Setup.Default; path.Text = chosen; err.Text = ""; }; browse.IsEnabled = own.IsChecked == true; own.Checked += (s, e) => browse.IsEnabled = true; own.Unchecked += (s, e) => browse.IsEnabled = false;
        var box = new StackPanel(); box.Children.Add(def); box.Children.Add(own); box.Children.Add(browse); box.Children.Add(new Border { Height = 1, Background = Edge, Margin = new Thickness(0, 6, 0, 10) }); box.Children.Add(T(L("Installation dans :", "Installing to:"), 12.5, true)); box.Children.Add(path); box.Children.Add(err); p.Children.Add(Card(box));
        Show(3, p, B(L("Retour", "Back"), false, Privacy), B(L("Suivant", "Next"), true, () => { Setup.Dir = chosen; Next(); }));
    }
    // ---------- 5. moteurs et IA
    readonly Setup.Plan plan = new Setup.Plan { Engines = !Setup.HasEngines(), Model = Setup.CurrentModel() != null ? "" : Setup.Suggested() };
    Process running; string doneEngines, failedEngines; int engineCode = -1;
    void Next() { if (Environment.Is64BitOperatingSystem) Engines(); else { plan.Engines = plan.Sysmon = false; plan.Model = null; Go(); } }
    void Engines()
    {
        var p = new StackPanel(); p.Children.Add(T(L("Moteurs d'analyse et IA", "Analysis engines and AI"), 24, false, true));
        p.Children.Add(T(L("Facultatif, mais c'est ce qui rend VadMull vraiment utile. Chaque fichier est téléchargé depuis sa source officielle et vérifié par son empreinte SHA-256 avant d'être installé. Tu pourras relancer cet installateur plus tard pour changer de choix.", "Optional, but this is what makes VadMull really useful. Every file is downloaded from its official source and checked against its SHA-256 hash before being installed. You can run this installer again later to change your choice."), 13, true));
        var total = T("", 13, false, true); total.Margin = new Thickness(0, 10, 0, 0); var cur = Setup.CurrentModel(); bool hasOllama = cur != null;
        Action upd = () => { double gb = (plan.Engines ? .7 : 0) + (plan.Sysmon && !plan.Engines ? .01 : 0); if (!string.IsNullOrEmpty(plan.Model)) { gb += (hasOllama ? 0 : 1.7) + (plan.Model == cur ? 0 : double.Parse(Setup.Models.First(x => x[0] == plan.Model)[2], System.Globalization.CultureInfo.InvariantCulture)); } total.Text = gb < .05 ? L("Rien à télécharger.", "Nothing to download.") : L("À télécharger : environ ", "To download: about ") + gb.ToString("0.0", Setup.Fr ? new System.Globalization.CultureInfo("fr-FR") : System.Globalization.CultureInfo.InvariantCulture) + L(" Go", " GB"); };
        Func<string, bool, CheckBox> chk = (s, on) => new CheckBox { Content = new TextBlock { Text = s, TextWrapping = TextWrapping.Wrap }, Foreground = Brushes.White, FontSize = 13.5, IsChecked = on, Margin = new Thickness(0, 0, 0, 4), Cursor = System.Windows.Input.Cursors.Hand };
        var eng = chk(L("Moteurs d'analyse  ·  environ 0,7 Go", "Analysis engines  ·  about 0.7 GB") + (Setup.HasEngines() ? L("  (déjà installés : coche pour les réinstaller)", "  (already installed: tick to reinstall)") : ""), plan.Engines);
        eng.Checked += (s, e) => { plan.Engines = true; upd(); }; eng.Unchecked += (s, e) => { plan.Engines = false; upd(); };
        var sys = chk(L("Sysmon, le journal détaillé de Windows : j'accepte la licence Microsoft Sysinternals", "Sysmon, Windows' detailed event log: I accept the Microsoft Sysinternals license"), plan.Sysmon); sys.Margin = new Thickness(0, 10, 0, 2);
        sys.Checked += (s, e) => { plan.Sysmon = true; upd(); }; sys.Unchecked += (s, e) => { plan.Sysmon = false; upd(); };
        var lic = Link(L("Lire la licence Sysinternals", "Read the Sysinternals license"), "https://learn.microsoft.com/sysinternals/license-terms"); lic.HorizontalAlignment = HorizontalAlignment.Left; lic.Margin = new Thickness(22, 0, 0, 0);
        var c1 = new StackPanel(); c1.Children.Add(eng); var d1 = T("ClamAV, YARA, capa, Hayabusa (Sigma), osquery, Fibratus, PRX-SD, Velociraptor, Volatility", 12.5, true); d1.Margin = new Thickness(22, 0, 0, 0); c1.Children.Add(d1); c1.Children.Add(sys); c1.Children.Add(lic);
        var c2 = new StackPanel(); c2.Children.Add(T(L("VadMull AI (locale, avec Ollama)", "VadMull AI (local, with Ollama)"), 14.5, false, true));
        Func<string, string, string, RadioButton> rad = (val, head, sub) => { var r = new RadioButton { GroupName = "ai", Foreground = Brushes.White, FontSize = 13.5, Margin = new Thickness(0, 0, 0, 7), Cursor = System.Windows.Input.Cursors.Hand, IsChecked = plan.Model == val }; var sp = new StackPanel(); sp.Children.Add(new TextBlock { Text = head, FontWeight = FontWeights.SemiBold }); sp.Children.Add(new TextBlock { Text = sub, Foreground = Dim, FontSize = 12.5, TextWrapping = TextWrapping.Wrap }); r.Content = sp; r.Checked += (s, e) => { plan.Model = val; upd(); }; return r; };
        if (hasOllama) c2.Children.Add(rad("", L("Garder l'IA actuelle", "Keep the current AI"), cur));
        c2.Children.Add(rad("qwen3.5:9b", L("Complète  ·  Qwen 3.5 9B  ·  6,1 Go", "Full  ·  Qwen 3.5 9B  ·  6.1 GB"), L("La meilleure analyse. Conseillée avec 16 Go de mémoire ou plus.", "The best analysis. Recommended with 16 GB of memory or more.")));
        c2.Children.Add(rad("qwen3.5:4b", L("Équilibrée  ·  Qwen 3.5 4B  ·  3,1 Go", "Balanced  ·  Qwen 3.5 4B  ·  3.1 GB"), L("Bonne analyse, deux fois moins gourmande. Pour 8 Go de mémoire.", "Good analysis at half the cost. For 8 GB of memory.")));
        c2.Children.Add(rad("qwen3.5:0.8b", L("Légère  ·  Qwen 3.5 0.8B  ·  1,2 Go", "Light  ·  Qwen 3.5 0.8B  ·  1.2 GB"), L("Consomme très peu, pour les PC modestes ou portables. Explications plus simples.", "Uses very little, for modest PCs or laptops. Simpler explanations.")));
        c2.Children.Add(rad(null, L("Sans IA", "No AI"), L("Les moteurs et les règles fonctionnent sans elle.", "Engines and rules work without it.")));
        c2.Children.Add(T(L("Ce PC a ", "This PC has ") + Math.Round(Setup.RamGb()) + L(" Go de mémoire. Ollama ajoute 1,7 Go la première fois. L'IA ne travaille que quand il y a quelque chose à expliquer et libère sa mémoire pendant les jeux.", " GB of memory. Ollama adds 1.7 GB the first time. The AI only works when there is something to explain and frees its memory during games."), 12, true));
        p.Children.Add(Card(c1)); p.Children.Add(new Border { Height = 12 }); p.Children.Add(Card(c2)); p.Children.Add(total); upd();
        Show(4, Scroll(p), B(L("Retour", "Back"), false, Folder), B(update ? L("Mettre à jour", "Update") : L("Installer", "Install"), true, Go));
    }
    // ---------- 6. installation
    void Go()
    {
        var say = T(L("Préparation", "Preparing"), 14, true, false, true); var stepTxt = T("", 12, true, false, true); var bar = new Border { Height = 4, Width = 140, CornerRadius = new CornerRadius(2), Background = Accent, HorizontalAlignment = HorizontalAlignment.Left }; var tr = new TranslateTransform(); bar.RenderTransform = tr; var track = new Border { Height = 4, Width = 360, CornerRadius = new CornerRadius(2), Background = Edge, ClipToBounds = true, Child = bar, Margin = new Thickness(0, 10, 0, 0) };
        tr.BeginAnimation(TranslateTransform.XProperty, new System.Windows.Media.Animation.DoubleAnimation(-140, 360, TimeSpan.FromSeconds(1.4)) { RepeatBehavior = System.Windows.Media.Animation.RepeatBehavior.Forever });
        var p = new StackPanel { VerticalAlignment = VerticalAlignment.Center }; p.Children.Add(Mark(84)); p.Children.Add(T(L("Installation", "Installing"), 24, false, true, true)); p.Children.Add(say); p.Children.Add(track); p.Children.Add(stepTxt); p.Children.Add(T(Setup.Dir, 12, true, false, true)); Show(5, p);
        int nSteps = plan.Engines ? 9 + (plan.Sysmon ? 1 : 0) + (string.IsNullOrEmpty(plan.Model) ? 0 : 1) : (plan.Sysmon ? 1 : 0) + (string.IsNullOrEmpty(plan.Model) ? 0 : 1); int at = 0;
        Task.Run(() =>
        {
            try { Setup.Install(s => Dispatcher.BeginInvoke(new Action(() => say.Text = s))); }
            catch (Exception e) { Setup.Log(e.ToString()); Dispatcher.BeginInvoke(new Action(() => { var q = new StackPanel { VerticalAlignment = VerticalAlignment.Center }; q.Children.Add(Mark(72)); q.Children.Add(T(L("Installation impossible", "Installation failed"), 22, false, true, true)); q.Children.Add(T(e.Message, 13.5, true, false, true)); Show(5, q, B(L("Fermer", "Close"), false, Close), B(L("Réessayer", "Retry"), true, Go)); })); return; }
            if (plan.Any) try
                {
                    Dispatcher.BeginInvoke(new Action(() => { say.Text = L("Moteurs et IA : préparation", "Engines and AI: preparing"); stepTxt.Text = L("Ça peut prendre un moment selon ta connexion. Tu peux utiliser ton PC pendant ce temps.", "This can take a while depending on your connection. You can keep using your PC meanwhile."); }));
                    engineCode = Setup.RunEngines(plan, t =>
                    {
                        if (t.StartsWith("Installés : ")) doneEngines = t.Substring(12); if (t.StartsWith("Ratés : ")) failedEngines = t.Substring(8);
                        var f = Setup.Friendly(t); if (f == null) return; if (t.StartsWith("== ")) at++;
                        Dispatcher.BeginInvoke(new Action(() => { say.Text = f; if (at > 0) stepTxt.Text = L("Étape ", "Step ") + at + " / " + Math.Max(nSteps, at); }));
                    }, pr => running = pr);
                }
                catch (Exception e) { Setup.Log(e.ToString()); failedEngines = e.Message; }
            running = null; Dispatcher.BeginInvoke(new Action(End));
        });
    }
    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        var pr = running; if (pr == null) { base.OnClosing(e); return; }
        if (MessageBox.Show(this, L("Les moteurs et l'IA s'installent encore. Arrêter maintenant ?\nVadMull reste installé ; tu pourras relancer cet installateur plus tard.", "The engines and AI are still installing. Stop now?\nVadMull stays installed; you can run this installer again later."), "VadMull", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) { e.Cancel = true; return; }
        try { Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "taskkill.exe"), "/T /F /PID " + pr.Id) { CreateNoWindow = true, UseShellExecute = false }).WaitForExit(10000); } catch { }
        base.OnClosing(e);
    }
    void End()
    {
        var p = new StackPanel { VerticalAlignment = VerticalAlignment.Center }; p.Children.Add(Mark(92)); p.Children.Add(T(L("VadMull est installé", "VadMull is installed"), 26, false, true, true));
        if (plan.Any)
        {
            if (engineCode == 0) p.Children.Add(T(L("Moteurs et IA installés et vérifiés : ", "Engines and AI installed and verified: ") + doneEngines, 13, true, false, true));
            else { if (!string.IsNullOrEmpty(doneEngines)) p.Children.Add(T(L("Installés : ", "Installed: ") + doneEngines, 13, true, false, true)); var w = T(L("Pas installé : ", "Not installed: ") + (failedEngines ?? L("arrêté", "stopped")) + L("\nRelance l'installateur pour réessayer (journal : ", "\nRun the installer again to retry (log: ") + Path.Combine(Path.GetTempPath(), "VadMull-Setup.log") + ")", 12.5, false, false, true); w.Foreground = new SolidColorBrush(Color.FromRgb(251, 146, 60)); p.Children.Add(w); }
        }
        else if (!Environment.Is64BitOperatingSystem) p.Children.Add(T(L("Les moteurs d'analyse et l'IA demandent un Windows 64 bits : VadMull fonctionne ici avec ses propres règles.", "The analysis engines and the AI need 64-bit Windows: VadMull works here with its own rules."), 13, true, false, true));
        p.Children.Add(T(L("Dernière étape : crée ton mot de passe et ton code à 6 chiffres. Sans eux, aucun réglage sensible ne peut être changé.", "Last step: create your password and 6-digit code. Without them, no sensitive setting can be changed."), 13.5, true, false, true));
        p.Children.Add(new Border { Height = 8 }); p.Children.Add(Link(L("Le projet sur GitHub", "The project on GitHub"), Setup.Repo));
        Show(5, p, B(L("Plus tard", "Later"), false, () => { Setup.OpenUi(); Close(); }), B(L("Configurer maintenant", "Set up now"), true, () => { Process.Start(new ProcessStartInfo(Path.Combine(Setup.Dir, "VadMull.exe"), "--enroll") { UseShellExecute = false }); Setup.OpenUi(); Close(); }));
    }
}