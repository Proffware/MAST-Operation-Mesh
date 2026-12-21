using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using Ellipse = System.Windows.Shapes.Ellipse;
using Path = System.IO.Path;

[assembly: AssemblyTitle("Mast Operation Mesh Installer")]
[assembly: AssemblyDescription("Mast Operation Mesh V7.0.0 Setup, Updater & Uninstaller")]
[assembly: AssemblyCompany("Proffware")]
[assembly: AssemblyProduct("Mast Operation Mesh")]
[assembly: AssemblyCopyright("Copyright (c) Proffware — GNU AGPLv3")]
[assembly: AssemblyVersion("7.0.0.0")]
[assembly: AssemblyFileVersion("7.0.0.0")]

namespace MassPortalInstaller
{
    public class App : Application
    {
        [STAThread]
        public static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)3072;

            bool doUninstall = false;
            bool doInstallMaster = false;
            bool doRegisterOnly = false;
            bool quiet = false;
            bool purgeData = false;
            bool autoStart = true;
            bool preferLocal = false;
            string customDir = null;
            string customNodeId = null;
            string customRole = null;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    string a = (args[i] ?? "").Trim();
                    string low = a.ToLowerInvariant();
                    if (low == "--uninstall" || low == "/uninstall")
                    {
                        doUninstall = true;
                    }
                    else if (low == "--install-master" || low == "/install-master")
                    {
                        doInstallMaster = true;
                    }
                    else if (low == "--register-only" || low == "/register-only")
                    {
                        doRegisterOnly = true;
                    }
                    else if (low == "--quiet" || low == "/quiet" || low == "--silent" || low == "/s" || low == "/silent")
                    {
                        quiet = true;
                    }
                    else if (low == "--purge-data")
                    {
                        purgeData = true;
                    }
                    else if (low == "--no-autostart")
                    {
                        autoStart = false;
                    }
                    else if (low == "--prefer-local")
                    {
                        preferLocal = true;
                    }
                    else if (low == "--dir" && i + 1 < args.Length)
                    {
                        customDir = args[++i];
                    }
                    else if (low.StartsWith("--dir="))
                    {
                        customDir = a.Substring(6).Trim('"');
                    }
                    else if (low == "--node-id" && i + 1 < args.Length)
                    {
                        customNodeId = args[++i];
                    }
                    else if (low.StartsWith("--node-id="))
                    {
                        customNodeId = a.Substring(10).Trim('"');
                    }
                    else if (low == "--role" && i + 1 < args.Length)
                    {
                        customRole = args[++i];
                    }
                    else if (low.StartsWith("--role="))
                    {
                        customRole = a.Substring(7).Trim('"');
                    }
                }
            }

            string installDir = string.IsNullOrWhiteSpace(customDir)
                ? MassPortalInstaller.MainWindow.DetectDefaultInstallDir()
                : customDir.Trim().Trim('"');

            if (doRegisterOnly)
            {
                var logLines = new List<string>();
                Action<string> logger = delegate(string msg) { logLines.Add(msg); };
                string ver = MassPortalInstaller.MainWindow.ReadInstalledVersion(installDir);
                string tag = MassPortalInstaller.MainWindow.ReadInstalledTag(installDir);
                bool isMaster = File.Exists(Path.Combine(installDir, @"build\Release\mass_master.exe")) ||
                                File.Exists(Path.Combine(installDir, "mass_state.db"));
                bool ok = WindowsRegistration.RegisterWindowsApp(installDir, ver, tag, isMaster, logger);
                if (!quiet)
                {
                    MessageBox.Show(
                        ok
                            ? ("Mast Operation Mesh registered in Windows Apps & Features and Start Menu.\n\n" + string.Join("\n", logLines.ToArray()))
                            : ("Registration failed.\n\n" + string.Join("\n", logLines.ToArray())),
                        "Mast Operation Mesh",
                        MessageBoxButton.OK,
                        ok ? MessageBoxImage.Information : MessageBoxImage.Error);
                }
                return ok ? 0 : 1;
            }

            if (doUninstall)
            {
                bool ok = WindowsRegistration.RunUninstallCli(installDir, quiet, purgeData);
                return ok ? 0 : 1;
            }

            if (doInstallMaster || quiet)
            {
                string nodeId = string.IsNullOrWhiteSpace(customNodeId) ? Environment.MachineName : customNodeId;
                string role = string.IsNullOrWhiteSpace(customRole) ? "workstation" : customRole;
                bool ok = MassPortalInstaller.MainWindow.RunSilentMasterInstall(installDir, nodeId, role, autoStart, preferLocal);
                return ok ? 0 : 1;
            }

            var app = new App();
            app.Run(new MainWindow());
            return 0;
        }
    }

    internal static class WindowsRegistration
    {
        public const string UninstallRegSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MastOperationMesh";
        public const string UninstallRegSubKeyWow = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\MastOperationMesh";
        private const string StartMenuFolderName = "Mast Operation Mesh";

        public static string ResolveInstallRoot(string installDir)
        {
            if (string.IsNullOrWhiteSpace(installDir))
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    "MAST-Operation-Mesh");
            }
            string full = Path.GetFullPath(installDir.Trim().TrimEnd('\\', '/'));
            string leaf = Path.GetFileName(full);
            if (string.Equals(leaf, "backend", StringComparison.OrdinalIgnoreCase))
            {
                string parent = Path.GetDirectoryName(full);
                if (!string.IsNullOrEmpty(parent)) return parent;
            }
            return full;
        }

        private static int EstimateSizeKb(string rootDir)
        {
            try
            {
                if (!Directory.Exists(rootDir)) return 1024;
                long total = 0;
                foreach (string f in Directory.GetFiles(rootDir, "*", SearchOption.AllDirectories))
                {
                    try { total += new FileInfo(f).Length; } catch { }
                }
                long kb = total / 1024;
                if (kb < 1024) kb = 1024;
                if (kb > int.MaxValue) kb = int.MaxValue;
                return (int)kb;
            }
            catch
            {
                return 1024;
            }
        }

        private static string GetCurrentExePath()
        {
            try
            {
                using (Process proc = Process.GetCurrentProcess())
                {
                    if (proc.MainModule != null && !string.IsNullOrEmpty(proc.MainModule.FileName))
                    {
                        return proc.MainModule.FileName;
                    }
                }
            }
            catch { }
            try
            {
                return Assembly.GetExecutingAssembly().Location;
            }
            catch
            {
                return null;
            }
        }

        private static void CreateShortcut(string lnkPath, string targetPath, string arguments, string workingDir, string description, Action<string> log)
        {
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null)
                {
                    if (log != null) log("[WARN] WScript.Shell COM unavailable; skipped shortcut: " + Path.GetFileName(lnkPath));
                    return;
                }
                object shell = Activator.CreateInstance(shellType);
                object shortcut = shellType.InvokeMember(
                    "CreateShortcut",
                    BindingFlags.InvokeMethod,
                    null,
                    shell,
                    new object[] { lnkPath });
                if (shortcut == null) return;
                Type scType = shortcut.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath });
                if (!string.IsNullOrEmpty(arguments))
                    scType.InvokeMember("Arguments", BindingFlags.SetProperty, null, shortcut, new object[] { arguments });
                if (!string.IsNullOrEmpty(workingDir))
                    scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workingDir });
                if (!string.IsNullOrEmpty(description))
                    scType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { description });
                scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath + ",0" });
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
            }
            catch (Exception ex)
            {
                if (log != null) log("[WARN] Failed to create shortcut '" + Path.GetFileName(lnkPath) + "': " + ex.Message);
            }
        }

        public static bool RegisterWindowsApp(string installDir, string version, string releaseTag, bool isMaster, Action<string> log)
        {
            try
            {
                string installRoot = ResolveInstallRoot(installDir);
                Directory.CreateDirectory(installRoot);

                string uninstallerExe = Path.Combine(installRoot, "Mast-Operation-Mesh-Installer.exe");
                string currentExe = GetCurrentExePath();
                if (!string.IsNullOrEmpty(currentExe) && File.Exists(currentExe))
                {
                    string srcFull = Path.GetFullPath(currentExe);
                    string dstFull = Path.GetFullPath(uninstallerExe);
                    if (!string.Equals(srcFull, dstFull, StringComparison.OrdinalIgnoreCase))
                    {
                        File.Copy(srcFull, dstFull, true);
                    }
                }

                string cleanVer = string.IsNullOrWhiteSpace(version) ? "7.0.0" : version.Trim();
                string cleanTag = string.IsNullOrWhiteSpace(releaseTag) ? ("v" + cleanVer) : releaseTag.Trim();
                int sizeKb = EstimateSizeKb(installRoot);
                string uninstallCmd = string.Format("\"{0}\" --uninstall --dir \"{1}\"", uninstallerExe, installDir);
                string quietUninstallCmd = string.Format("\"{0}\" --uninstall --quiet --dir \"{1}\"", uninstallerExe, installDir);

                using (RegistryKey key = Registry.LocalMachine.CreateSubKey(UninstallRegSubKey))
                {
                    if (key == null)
                    {
                        if (log != null) log("[ERROR] Could not open HKLM Uninstall registry key.");
                        return false;
                    }
                    key.SetValue("DisplayName", "Mast Operation Mesh", RegistryValueKind.String);
                    key.SetValue("DisplayVersion", cleanVer, RegistryValueKind.String);
                    key.SetValue("Publisher", "Proffware", RegistryValueKind.String);
                    key.SetValue("InstallLocation", installRoot, RegistryValueKind.String);
                    key.SetValue("DisplayIcon", uninstallerExe + ",0", RegistryValueKind.String);
                    key.SetValue("UninstallString", uninstallCmd, RegistryValueKind.String);
                    key.SetValue("QuietUninstallString", quietUninstallCmd, RegistryValueKind.String);
                    key.SetValue("URLInfoAbout", "https://github.com/Proffware/MAST-Operation-Mesh", RegistryValueKind.String);
                    key.SetValue("HelpLink", "https://github.com/Proffware/MAST-Operation-Mesh/issues", RegistryValueKind.String);
                    key.SetValue("URLUpdateInfo", "https://github.com/Proffware/MAST-Operation-Mesh/releases", RegistryValueKind.String);
                    key.SetValue("Comments", "Free, open-source (GNU AGPLv3) self-hosted RMM & local AI orchestration platform (" + cleanTag + ")", RegistryValueKind.String);
                    key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
                    key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                    key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    key.SetValue("EstimatedSize", sizeKb, RegistryValueKind.DWord);
                }

                string commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
                if (!string.IsNullOrEmpty(commonPrograms))
                {
                    string smDir = Path.Combine(commonPrograms, StartMenuFolderName);
                    Directory.CreateDirectory(smDir);
                    CreateShortcut(
                        Path.Combine(smDir, "Mast Operation Mesh Manager.lnk"),
                        uninstallerExe,
                        "",
                        installRoot,
                        "Mast Operation Mesh Setup, Updater & Fleet Manager",
                        log);
                    CreateShortcut(
                        Path.Combine(smDir, "Uninstall Mast Operation Mesh.lnk"),
                        uninstallerExe,
                        string.Format("--uninstall --dir \"{0}\"", installDir),
                        installRoot,
                        "Uninstall Mast Operation Mesh",
                        log);
                    if (isMaster)
                    {
                        string urlPath = Path.Combine(smDir, "Mast Operation Mesh WebUI.url");
                        string urlContent =
                            "[InternetShortcut]\r\n" +
                            "URL=http://127.0.0.1:6280\r\n" +
                            "IconFile=" + uninstallerExe + "\r\n" +
                            "IconIndex=0\r\n";
                        File.WriteAllText(urlPath, urlContent, new UTF8Encoding(false));
                    }
                }

                if (log != null) log("[OK] Registered in Windows Apps & Features and Start Menu: " + installRoot);
                return true;
            }
            catch (Exception ex)
            {
                if (log != null) log("[ERROR] Windows registration failed: " + ex.Message);
                return false;
            }
        }

        private static void RunSilentCmd(string exe, string args)
        {
            try
            {
                var psi = new ProcessStartInfo(exe, args)
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p != null) p.WaitForExit(10000);
                }
            }
            catch { }
        }

        public static bool IsRunningInsideDir(string rootDir)
        {
            try
            {
                string currentExe = GetCurrentExePath();
                if (string.IsNullOrEmpty(currentExe) || string.IsNullOrEmpty(rootDir)) return false;
                string exeFull = Path.GetFullPath(currentExe);
                string rootFull = Path.GetFullPath(rootDir).TrimEnd('\\') + "\\";
                return exeFull.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        public static bool RunUninstallCli(string installDir, bool quiet, bool purgeData)
        {
            bool scheduledSelfDelete = false;
            bool ok = PerformUninstall(installDir, quiet, purgeData, delegate(string m) { }, out scheduledSelfDelete);
            if (!quiet && ok)
            {
                MessageBox.Show(
                    "Mast Operation Mesh has been uninstalled.",
                    "Mast Operation Mesh",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            return ok;
        }

        public static bool PerformUninstall(string installDir, bool quiet, bool purgeDataArg, Action<string> log, out bool scheduledSelfDelete)
        {
            scheduledSelfDelete = false;
            string installRoot = ResolveInstallRoot(installDir);
            bool purgeData = purgeDataArg;

            if (!quiet)
            {
                var confirm = MessageBox.Show(
                    "Uninstall Mast Operation Mesh from:\n" + installRoot + "\n\nThis will stop services, remove scheduled tasks, firewall rules, Start Menu shortcuts, and the Apps & Features entry.",
                    "Uninstall Mast Operation Mesh",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);
                if (confirm != MessageBoxResult.Yes) return false;

                if (!purgeData)
                {
                    var purgeAns = MessageBox.Show(
                        "Also delete saved data (database, mTLS certificates, config.json, logs, and SI Mesh memory)?\n\nChoose Yes for a full clean removal, or No to keep your data files.",
                        "Uninstall Mast Operation Mesh",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning);
                    purgeData = (purgeAns == MessageBoxResult.Yes);
                }
            }
            else if (!purgeDataArg)
            {
                // Silent uninstall (e.g. WinGet) defaults to clean full removal.
                purgeData = true;
            }

            try
            {
                if (log != null) log("Stopping Mast Operation Mesh processes...");
                RunSilentCmd("powershell.exe", "-NoProfile -Command \"Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*mast_keepalive.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }\"");
                foreach (string name in new[] { "mass_node", "mass_master", "cloudflared" })
                {
                    foreach (Process p in Process.GetProcessesByName(name))
                    {
                        try { p.Kill(); p.WaitForExit(3000); } catch { }
                    }
                }
                System.Threading.Thread.Sleep(700);

                if (log != null) log("Removing scheduled tasks and Run entries...");
                foreach (string taskName in new[] { "MAST_Operation_Mesh_Autostart", "MAST_Node_Autostart", "MASS_Portal_Autostart", "MASS_Node_Autostart" })
                {
                    RunSilentCmd("schtasks", "/Delete /TN \"" + taskName + "\" /F");
                }
                try
                {
                    using (RegistryKey runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                    {
                        if (runKey != null)
                        {
                            runKey.DeleteValue("MAST_Operation_Mesh_Autostart", false);
                            runKey.DeleteValue("MAST_Operation_Mesh_KeepAlive", false);
                            runKey.DeleteValue("MASS_Portal_Autostart", false);
                        }
                    }
                }
                catch { }

                if (log != null) log("Removing Windows Firewall rules...");
                foreach (string ruleName in new[] { "MAST Operation Mesh 6277", "MAST Discovery UDP 6277", "MAST Master mTLS 8444", "MAST Node mTLS 8445", "MAST Operation Mesh WebUI 6280" })
                {
                    RunSilentCmd("netsh", "advfirewall firewall delete rule name=\"" + ruleName + "\"");
                }

                if (log != null) log("Removing Start Menu shortcuts...");
                foreach (string baseDir in new[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs)
                })
                {
                    if (string.IsNullOrEmpty(baseDir)) continue;
                    string smDir = Path.Combine(baseDir, StartMenuFolderName);
                    try { if (Directory.Exists(smDir)) Directory.Delete(smDir, true); } catch { }
                }

                if (log != null) log("Removing Apps & Features registry entry...");
                try { Registry.LocalMachine.DeleteSubKeyTree(UninstallRegSubKey, false); } catch { }
                try { Registry.LocalMachine.DeleteSubKeyTree(UninstallRegSubKeyWow, false); } catch { }

                string currentExe = GetCurrentExePath();
                string uninstallerInRoot = Path.Combine(installRoot, "Mast-Operation-Mesh-Installer.exe");
                bool selfInRoot = IsRunningInsideDir(installRoot);

                if (Directory.Exists(installRoot))
                {
                    if (purgeData)
                    {
                        if (log != null) log("Removing installation directory: " + installRoot);
                        foreach (string entry in Directory.GetFileSystemEntries(installRoot))
                        {
                            try
                            {
                                string fullEntry = Path.GetFullPath(entry);
                                if (selfInRoot && !string.IsNullOrEmpty(currentExe) &&
                                    string.Equals(fullEntry, Path.GetFullPath(currentExe), StringComparison.OrdinalIgnoreCase))
                                {
                                    continue;
                                }
                                if (Directory.Exists(entry)) Directory.Delete(entry, true);
                                else File.Delete(entry);
                            }
                            catch { }
                        }

                        if (selfInRoot)
                        {
                            scheduledSelfDelete = true;
                            var sdPsi = new ProcessStartInfo("cmd.exe",
                                string.Format("/c ping 127.0.0.1 -n 3 > nul & rd /s /q \"{0}\"", installRoot))
                            {
                                UseShellExecute = false,
                                CreateNoWindow = true,
                                WindowStyle = ProcessWindowStyle.Hidden
                            };
                            Process.Start(sdPsi);
                        }
                        else
                        {
                            try { Directory.Delete(installRoot, true); } catch { }
                        }
                    }
                    else
                    {
                        if (log != null) log("Removing program binaries while keeping data files...");
                        string[] dirsToDelete = new[]
                        {
                            Path.Combine(installDir, "build"),
                            Path.Combine(installDir, "webui")
                        };
                        foreach (string d in dirsToDelete)
                        {
                            try { if (Directory.Exists(d)) Directory.Delete(d, true); } catch { }
                        }
                        string[] filesToDelete = new[]
                        {
                            Path.Combine(installDir, "start_mass_v3.bat"),
                            Path.Combine(installDir, "setup_mass_node_v3.bat"),
                            Path.Combine(installDir, "install_mass_service_win.bat"),
                            Path.Combine(installDir, "VERSION"),
                            Path.Combine(installDir, "RELEASE_TAG")
                        };
                        foreach (string f in filesToDelete)
                        {
                            try { if (File.Exists(f)) File.Delete(f); } catch { }
                        }

                        if (File.Exists(uninstallerInRoot))
                        {
                            if (selfInRoot && !string.IsNullOrEmpty(currentExe) &&
                                string.Equals(Path.GetFullPath(uninstallerInRoot), Path.GetFullPath(currentExe), StringComparison.OrdinalIgnoreCase))
                            {
                                scheduledSelfDelete = true;
                                var sdPsi = new ProcessStartInfo("cmd.exe",
                                    string.Format("/c ping 127.0.0.1 -n 3 > nul & del /f /q \"{0}\"", uninstallerInRoot))
                                {
                                    UseShellExecute = false,
                                    CreateNoWindow = true,
                                    WindowStyle = ProcessWindowStyle.Hidden
                                };
                                Process.Start(sdPsi);
                            }
                            else
                            {
                                try { File.Delete(uninstallerInRoot); } catch { }
                            }
                        }
                    }
                }

                if (log != null) log("[OK] Mast Operation Mesh uninstalled.");
                return true;
            }
            catch (Exception ex)
            {
                if (log != null) log("[ERROR] Uninstall failed: " + ex.Message);
                return false;
            }
        }
    }

    internal struct ProcResult
    {
        public int ExitCode;
        public string Output;
    }

    public class MainWindow : Window
    {
        private const string TargetVersion = "7.0.0";
        private const string FallbackReleaseTag = "EUS-7.0-rc7";
        private const string GithubRepo = "Proffware/MAST-Operation-Mesh";

        internal class ReleaseInfo
        {
            public string Tag = "";
            public string Version = "";
            public string PublishedAt = "";
            public bool IsPrerelease = false;
            public string ZipUrl = "";
            public string SumsUrl = "";
        }

        private ReleaseInfo _latestRelease = null;
        private TextBlock _versionBadgeLbl;

        // Warm Obsidian & Cream palette (matches Master WebUI)
        private static readonly SolidColorBrush BgBrush = HexBrush("#0B0A08");
        private static readonly SolidColorBrush SurfaceBrush = HexBrush("#131210");
        private static readonly SolidColorBrush Surface2Brush = HexBrush("#1B1916");
        private static readonly SolidColorBrush BorderBrushCol = HexBrush("#2E2B25");
        private static readonly SolidColorBrush CreamBrush = HexBrush("#F3EBDA");
        private static readonly SolidColorBrush OnCreamBrush = HexBrush("#0B0A08");
        private static readonly SolidColorBrush Text2Brush = HexBrush("#CFC6B2");
        private static readonly SolidColorBrush Text3Brush = HexBrush("#9A9282");
        private static readonly SolidColorBrush WarnBrush = HexBrush("#E0A83A");
        private static readonly SolidColorBrush DangerBrush = HexBrush("#E5533D");

        private bool _isTr = true;
        private bool _busy = false;

        private Button _langBtn;
        private Button _tabMasterBtn, _tabNodeBtn, _tabManageBtn;
        private Grid _panelMaster, _panelNode, _panelManage;
        private TextBlock _subTitleLbl;

        private TextBox _mDirBox, _mNameBox;
        private ComboBox _mRoleBox;
        private CheckBox _mAutoStartChk, _mPreferLocalChk;
        private Button _mInstallBtn, _mOpenWebUiBtn, _mGenJoinBtn;

        private TextBox _nJoinBox, _nDirBox, _nNameBox;
        private ComboBox _nRoleBox;
        private CheckBox _nAutoStartChk, _nPreferLocalChk;
        private TextBlock _nJoinStatusLbl;
        private Button _nInstallBtn;

        private TextBox _mgDirBox;
        private TextBlock _mgStatusText;
        private Button _mgRefreshBtn, _mgUpdateBtn, _mgWebUiBtn, _mgJoinBtn, _mgPairBtn, _mgRestartBtn, _mgStopBtn, _mgRepairCertBtn, _mgUninstallBtn;

        private ProgressBar _progressBar;
        private TextBlock _statusLine;
        private TextBox _logBox;

        private static SolidColorBrush HexBrush(string hex)
        {
            var c = (Color)ColorConverter.ConvertFromString(hex);
            var b = new SolidColorBrush(c);
            b.Freeze();
            return b;
        }

        public MainWindow()
        {
            Title = "Mast Operation Mesh V" + TargetVersion + " — Setup & Fleet Manager";
            Width = 840;
            Height = 710;
            MinWidth = 760;
            MinHeight = 640;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = BgBrush;
            Foreground = CreamBrush;
            FontFamily = new FontFamily("Segoe UI");

            BuildUi();
            ApplyLanguage();
            SwitchTab(0);
            RefreshManageStatus();
            var _ = CheckLatestReleaseInBackgroundAsync();
        }

        private string T(string tr, string en)
        {
            return _isTr ? tr : en;
        }

        private void BuildUi()
        {
            var root = new Grid { Margin = new Thickness(24, 20, 24, 20) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var header = new Grid { Margin = new Thickness(0, 0, 0, 16) };
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var titleStack = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
            var titleRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            titleRow.Children.Add(new Ellipse
            {
                Width = 10, Height = 10, Fill = CreamBrush, Margin = new Thickness(0, 1, 10, 0), VerticalAlignment = VerticalAlignment.Center
            });
            titleRow.Children.Add(new TextBlock
            {
                Text = "MAST OPERATION MESH",
                FontSize = 19,
                FontWeight = FontWeights.SemiBold,
                Foreground = CreamBrush
            });
            _versionBadgeLbl = new TextBlock { Text = "V" + TargetVersion, FontSize = 11, FontWeight = FontWeights.SemiBold, Foreground = Text2Brush };
            titleRow.Children.Add(new Border
            {
                Background = Surface2Brush,
                BorderBrush = BorderBrushCol,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(10, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _versionBadgeLbl
            });
            titleStack.Children.Add(titleRow);
            _subTitleLbl = new TextBlock
            {
                FontSize = 12.5,
                Foreground = Text3Brush,
                Margin = new Thickness(20, 3, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            titleStack.Children.Add(_subTitleLbl);
            Grid.SetColumn(titleStack, 0);
            header.Children.Add(titleStack);

            _langBtn = MakeButton(_isTr ? "TR" : "EN", false, 54, 30);
            _langBtn.HorizontalAlignment = HorizontalAlignment.Right;
            _langBtn.VerticalAlignment = VerticalAlignment.Top;
            _langBtn.Click += (s, e) => { _isTr = !_isTr; ApplyLanguage(); };
            Grid.SetColumn(_langBtn, 1);
            header.Children.Add(_langBtn);
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            var tabOuter = new Border
            {
                Background = SurfaceBrush,
                BorderBrush = BorderBrushCol,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(4),
                Margin = new Thickness(0, 0, 0, 14)
            };
            var tabGrid = new Grid();
            tabGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tabGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tabGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _tabMasterBtn = MakeTabButton(0);
            _tabNodeBtn = MakeTabButton(1);
            _tabManageBtn = MakeTabButton(2);
            Grid.SetColumn(_tabMasterBtn, 0);
            Grid.SetColumn(_tabNodeBtn, 1);
            Grid.SetColumn(_tabManageBtn, 2);
            tabGrid.Children.Add(_tabMasterBtn);
            tabGrid.Children.Add(_tabNodeBtn);
            tabGrid.Children.Add(_tabManageBtn);
            tabOuter.Child = tabGrid;
            Grid.SetRow(tabOuter, 1);
            root.Children.Add(tabOuter);

            var card = new Border
            {
                Background = SurfaceBrush,
                BorderBrush = BorderBrushCol,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(18, 16, 18, 16),
                Margin = new Thickness(0, 0, 0, 14)
            };
            var cardHost = new Grid();
            _panelMaster = BuildMasterPanel();
            _panelNode = BuildNodePanel();
            _panelManage = BuildManagePanel();
            cardHost.Children.Add(_panelMaster);
            cardHost.Children.Add(_panelNode);
            cardHost.Children.Add(_panelManage);
            card.Child = cardHost;
            Grid.SetRow(card, 2);
            root.Children.Add(card);

            var logCard = new Border
            {
                Background = SurfaceBrush,
                BorderBrush = BorderBrushCol,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(14, 12, 14, 12)
            };
            var logGrid = new Grid();
            logGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            logGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            logGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _statusLine = new TextBlock { FontSize = 12.5, Foreground = Text2Brush, Margin = new Thickness(0, 0, 0, 6) };
            Grid.SetRow(_statusLine, 0);
            logGrid.Children.Add(_statusLine);

            _progressBar = new ProgressBar
            {
                Height = 5,
                Minimum = 0,
                Maximum = 100,
                Value = 0,
                Background = BorderBrushCol,
                Foreground = CreamBrush,
                BorderThickness = new Thickness(0),
                Margin = new Thickness(0, 0, 0, 10)
            };
            Grid.SetRow(_progressBar, 1);
            logGrid.Children.Add(_progressBar);

            _logBox = new TextBox
            {
                IsReadOnly = true,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                TextWrapping = TextWrapping.Wrap,
                Background = BgBrush,
                Foreground = Text2Brush,
                BorderBrush = BorderBrushCol,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontFamily = new FontFamily("Consolas"),
                FontSize = 12
            };
            Grid.SetRow(_logBox, 2);
            logGrid.Children.Add(_logBox);
            logCard.Child = logGrid;
            Grid.SetRow(logCard, 3);
            root.Children.Add(logCard);

            Content = root;
        }

        private Button MakeTabButton(int index)
        {
            var b = new Button
            {
                Height = 36,
                Margin = new Thickness(2),
                BorderThickness = new Thickness(0),
                Cursor = System.Windows.Input.Cursors.Hand,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold
            };
            b.Template = MakeRoundedButtonTemplate(9);
            b.Click += (s, e) => SwitchTab(index);
            return b;
        }

        private ControlTemplate MakeRoundedButtonTemplate(double radius)
        {
            var tpl = new ControlTemplate(typeof(Button));
            var border = new FrameworkElementFactory(typeof(Border));
            border.SetValue(Border.CornerRadiusProperty, new CornerRadius(radius));
            border.SetBinding(Border.BackgroundProperty, new System.Windows.Data.Binding("Background") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            border.SetBinding(Border.BorderBrushProperty, new System.Windows.Data.Binding("BorderBrush") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            border.SetBinding(Border.BorderThicknessProperty, new System.Windows.Data.Binding("BorderThickness") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            border.SetBinding(Border.PaddingProperty, new System.Windows.Data.Binding("Padding") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            var cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(ContentPresenter.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cp.SetValue(ContentPresenter.VerticalAlignmentProperty, VerticalAlignment.Center);
            border.AppendChild(cp);
            tpl.VisualTree = border;
            return tpl;
        }

        private Button MakeButton(string text, bool primary, double width, double height)
        {
            var b = new Button
            {
                Content = text,
                Height = height,
                Padding = new Thickness(14, 0, 14, 0),
                Background = primary ? CreamBrush : Surface2Brush,
                Foreground = primary ? OnCreamBrush : CreamBrush,
                BorderBrush = primary ? CreamBrush : BorderBrushCol,
                BorderThickness = new Thickness(1),
                FontWeight = primary ? FontWeights.SemiBold : FontWeights.Medium,
                FontSize = 13,
                Cursor = System.Windows.Input.Cursors.Hand,
                Template = MakeRoundedButtonTemplate(9)
            };
            if (!double.IsNaN(width)) b.Width = width;
            return b;
        }

        private TextBox MakeInput(string initial)
        {
            return new TextBox
            {
                Text = initial,
                Height = 34,
                Padding = new Thickness(10, 6, 10, 6),
                Background = Surface2Brush,
                Foreground = CreamBrush,
                CaretBrush = CreamBrush,
                BorderBrush = BorderBrushCol,
                BorderThickness = new Thickness(1),
                FontSize = 13,
                VerticalContentAlignment = VerticalAlignment.Center
            };
        }

        private ComboBox MakeRoleCombo(int defaultIdx)
        {
            var cb = new ComboBox
            {
                Height = 34,
                Background = Surface2Brush,
                Foreground = OnCreamBrush,
                BorderBrush = BorderBrushCol,
                FontSize = 13
            };
            cb.Items.Add("server");
            cb.Items.Add("workstation");
            cb.Items.Add("rack");
            cb.Items.Add("nas");
            cb.Items.Add("pc");
            cb.SelectedIndex = defaultIdx;
            return cb;
        }

        private TextBlock MakeFieldLabel(string tag)
        {
            return new TextBlock
            {
                Tag = tag,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = Text3Brush,
                Margin = new Thickness(0, 0, 0, 5)
            };
        }

        private Grid BuildMasterPanel()
        {
            var g = new Grid();
            for (int i = 0; i < 5; i++) g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var desc = new TextBlock { Tag = "m_desc", FontSize = 13, Foreground = Text2Brush, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 14) };
            Grid.SetRow(desc, 0);
            g.Children.Add(desc);

            var dirRow = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            dirRow.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            dirRow.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var dirLbl = MakeFieldLabel("dir_lbl");
            Grid.SetRow(dirLbl, 0); Grid.SetColumnSpan(dirLbl, 2);
            dirRow.Children.Add(dirLbl);
            _mDirBox = MakeInput(DetectDefaultInstallDir());
            Grid.SetRow(_mDirBox, 1); Grid.SetColumn(_mDirBox, 0);
            dirRow.Children.Add(_mDirBox);
            var browseBtn = MakeButton("...", false, 44, 34);
            browseBtn.Margin = new Thickness(8, 0, 0, 0);
            browseBtn.Click += (s, e) => BrowseFolder(_mDirBox);
            Grid.SetRow(browseBtn, 1); Grid.SetColumn(browseBtn, 1);
            dirRow.Children.Add(browseBtn);
            Grid.SetRow(dirRow, 1);
            g.Children.Add(dirRow);

            var idRow = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            idRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            idRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            idRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var leftStack = new StackPanel();
            leftStack.Children.Add(MakeFieldLabel("dev_name"));
            _mNameBox = MakeInput(SanitizeNodeId(Environment.MachineName));
            leftStack.Children.Add(_mNameBox);
            Grid.SetColumn(leftStack, 0);
            idRow.Children.Add(leftStack);

            var rightStack = new StackPanel();
            rightStack.Children.Add(MakeFieldLabel("dev_role"));
            _mRoleBox = MakeRoleCombo(1);
            rightStack.Children.Add(_mRoleBox);
            Grid.SetColumn(rightStack, 2);
            idRow.Children.Add(rightStack);
            Grid.SetRow(idRow, 2);
            g.Children.Add(idRow);

            var chkStack = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 14) };
            _mAutoStartChk = new CheckBox { IsChecked = true, Foreground = Text2Brush, FontSize = 12.5, Margin = new Thickness(0, 0, 22, 0) };
            _mPreferLocalChk = new CheckBox { IsChecked = false, Foreground = Text2Brush, FontSize = 12.5 };
            chkStack.Children.Add(_mAutoStartChk);
            chkStack.Children.Add(_mPreferLocalChk);
            Grid.SetRow(chkStack, 3);
            g.Children.Add(chkStack);

            var btnRow = new StackPanel { Orientation = Orientation.Horizontal };
            _mInstallBtn = MakeButton("", true, double.NaN, 38);
            _mInstallBtn.Click += async (s, e) => await RunMasterInstallAsync();
            _mOpenWebUiBtn = MakeButton("", false, double.NaN, 38);
            _mOpenWebUiBtn.Margin = new Thickness(10, 0, 0, 0);
            _mOpenWebUiBtn.Click += (s, e) => OpenUrl("http://127.0.0.1:6280");
            _mGenJoinBtn = MakeButton("", false, double.NaN, 38);
            _mGenJoinBtn.Margin = new Thickness(10, 0, 0, 0);
            _mGenJoinBtn.Click += async (s, e) => await GenerateAndCopyJoinTokenAsync(_mDirBox.Text.Trim());
            btnRow.Children.Add(_mInstallBtn);
            btnRow.Children.Add(_mOpenWebUiBtn);
            btnRow.Children.Add(_mGenJoinBtn);
            Grid.SetRow(btnRow, 4);
            g.Children.Add(btnRow);

            return g;
        }

        private Grid BuildNodePanel()
        {
            var g = new Grid();
            for (int i = 0; i < 6; i++) g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var desc = new TextBlock { Tag = "n_desc", FontSize = 13, Foreground = Text2Brush, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12) };
            Grid.SetRow(desc, 0);
            g.Children.Add(desc);

            var joinStack = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            joinStack.Children.Add(MakeFieldLabel("join_lbl"));
            _nJoinBox = MakeInput("");
            _nJoinBox.FontFamily = new FontFamily("Consolas");
            _nJoinBox.FontSize = 12;
            _nJoinBox.TextChanged += (s, e) => ValidateJoinUriPreview();
            joinStack.Children.Add(_nJoinBox);
            _nJoinStatusLbl = new TextBlock { FontSize = 11.5, Foreground = Text3Brush, Margin = new Thickness(0, 4, 0, 0) };
            joinStack.Children.Add(_nJoinStatusLbl);
            Grid.SetRow(joinStack, 1);
            g.Children.Add(joinStack);

            var idRow = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            idRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            idRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            idRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var leftStack = new StackPanel();
            leftStack.Children.Add(MakeFieldLabel("dev_name"));
            _nNameBox = MakeInput(SanitizeNodeId(Environment.MachineName));
            leftStack.Children.Add(_nNameBox);
            Grid.SetColumn(leftStack, 0);
            idRow.Children.Add(leftStack);

            var rightStack = new StackPanel();
            rightStack.Children.Add(MakeFieldLabel("dev_role"));
            _nRoleBox = MakeRoleCombo(1);
            rightStack.Children.Add(_nRoleBox);
            Grid.SetColumn(rightStack, 2);
            idRow.Children.Add(rightStack);
            Grid.SetRow(idRow, 2);
            g.Children.Add(idRow);

            var dirRow = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            dirRow.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            dirRow.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var dirLbl = MakeFieldLabel("dir_lbl");
            Grid.SetRow(dirLbl, 0); Grid.SetColumnSpan(dirLbl, 2);
            dirRow.Children.Add(dirLbl);
            _nDirBox = MakeInput(DetectDefaultInstallDir());
            Grid.SetRow(_nDirBox, 1); Grid.SetColumn(_nDirBox, 0);
            dirRow.Children.Add(_nDirBox);
            var browseBtn = MakeButton("...", false, 44, 34);
            browseBtn.Margin = new Thickness(8, 0, 0, 0);
            browseBtn.Click += (s, e) => BrowseFolder(_nDirBox);
            Grid.SetRow(browseBtn, 1); Grid.SetColumn(browseBtn, 1);
            dirRow.Children.Add(browseBtn);
            Grid.SetRow(dirRow, 3);
            g.Children.Add(dirRow);

            var chkStack = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
            _nAutoStartChk = new CheckBox { IsChecked = true, Foreground = Text2Brush, FontSize = 12.5, Margin = new Thickness(0, 0, 22, 0) };
            _nPreferLocalChk = new CheckBox { IsChecked = true, Foreground = Text2Brush, FontSize = 12.5 };
            chkStack.Children.Add(_nAutoStartChk);
            chkStack.Children.Add(_nPreferLocalChk);
            Grid.SetRow(chkStack, 4);
            g.Children.Add(chkStack);

            _nInstallBtn = MakeButton("", true, double.NaN, 38);
            _nInstallBtn.HorizontalAlignment = HorizontalAlignment.Left;
            _nInstallBtn.Click += async (s, e) => await RunNodeJoinInstallAsync();
            Grid.SetRow(_nInstallBtn, 5);
            g.Children.Add(_nInstallBtn);

            return g;
        }

        private Grid BuildManagePanel()
        {
            var g = new Grid();
            for (int i = 0; i < 4; i++) g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var dirRow = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            dirRow.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            dirRow.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var dirLbl = MakeFieldLabel("dir_lbl");
            Grid.SetRow(dirLbl, 0); Grid.SetColumnSpan(dirLbl, 2);
            dirRow.Children.Add(dirLbl);
            _mgDirBox = MakeInput(DetectDefaultInstallDir());
            Grid.SetRow(_mgDirBox, 1); Grid.SetColumn(_mgDirBox, 0);
            dirRow.Children.Add(_mgDirBox);
            _mgRefreshBtn = MakeButton("", false, 110, 34);
            _mgRefreshBtn.Margin = new Thickness(8, 0, 0, 0);
            _mgRefreshBtn.Click += (s, e) => RefreshManageStatus();
            Grid.SetRow(_mgRefreshBtn, 1); Grid.SetColumn(_mgRefreshBtn, 1);
            dirRow.Children.Add(_mgRefreshBtn);
            Grid.SetRow(dirRow, 0);
            g.Children.Add(dirRow);

            var statusBorder = new Border
            {
                Background = BgBrush,
                BorderBrush = BorderBrushCol,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 14)
            };
            _mgStatusText = new TextBlock { FontFamily = new FontFamily("Consolas"), FontSize = 12, Foreground = Text2Brush, TextWrapping = TextWrapping.Wrap };
            statusBorder.Child = _mgStatusText;
            Grid.SetRow(statusBorder, 1);
            g.Children.Add(statusBorder);

            var row1 = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
            _mgUpdateBtn = MakeButton("", true, double.NaN, 36); _mgUpdateBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgUpdateBtn.Click += async (s, e) => await CheckAndApplyUpdateAsync(_mgDirBox.Text.Trim());
            _mgWebUiBtn = MakeButton("", false, double.NaN, 36); _mgWebUiBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgWebUiBtn.Click += (s, e) => OpenUrl("http://127.0.0.1:6280");
            _mgJoinBtn = MakeButton("", false, double.NaN, 36); _mgJoinBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgJoinBtn.Click += async (s, e) => await GenerateAndCopyJoinTokenAsync(_mgDirBox.Text.Trim());
            _mgPairBtn = MakeButton("", false, double.NaN, 36); _mgPairBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgPairBtn.Click += async (s, e) => await GeneratePairCodeAsync(_mgDirBox.Text.Trim());
            _mgRepairCertBtn = MakeButton("", false, double.NaN, 36); _mgRepairCertBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgRepairCertBtn.Click += async (s, e) => await RepairLocalCertsAsync(_mgDirBox.Text.Trim());
            _mgRestartBtn = MakeButton("", false, double.NaN, 36); _mgRestartBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgRestartBtn.Click += async (s, e) => await RestartServicesAsync(_mgDirBox.Text.Trim());
            _mgStopBtn = MakeButton("", false, double.NaN, 36); _mgStopBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgStopBtn.BorderBrush = DangerBrush;
            _mgStopBtn.Foreground = DangerBrush;
            _mgStopBtn.Click += async (s, e) => await StopServicesAsync();
            _mgUninstallBtn = MakeButton("", false, double.NaN, 36); _mgUninstallBtn.Margin = new Thickness(0, 0, 8, 8);
            _mgUninstallBtn.BorderBrush = DangerBrush;
            _mgUninstallBtn.Foreground = DangerBrush;
            _mgUninstallBtn.Click += async (s, e) => await RunGuiUninstallAsync();

            row1.Children.Add(_mgUpdateBtn);
            row1.Children.Add(_mgWebUiBtn);
            row1.Children.Add(_mgJoinBtn);
            row1.Children.Add(_mgPairBtn);
            row1.Children.Add(_mgRepairCertBtn);
            row1.Children.Add(_mgRestartBtn);
            row1.Children.Add(_mgStopBtn);
            row1.Children.Add(_mgUninstallBtn);
            Grid.SetRow(row1, 2);
            g.Children.Add(row1);

            return g;
        }

        private void SwitchTab(int idx)
        {
            _panelMaster.Visibility = idx == 0 ? Visibility.Visible : Visibility.Collapsed;
            _panelNode.Visibility = idx == 1 ? Visibility.Visible : Visibility.Collapsed;
            _panelManage.Visibility = idx == 2 ? Visibility.Visible : Visibility.Collapsed;

            var tabs = new[] { _tabMasterBtn, _tabNodeBtn, _tabManageBtn };
            for (int i = 0; i < tabs.Length; i++)
            {
                bool active = (i == idx);
                tabs[i].Background = active ? CreamBrush : Brushes.Transparent;
                tabs[i].Foreground = active ? OnCreamBrush : Text3Brush;
            }
            if (idx == 2) RefreshManageStatus();
        }

        private void ApplyLanguage()
        {
            _langBtn.Content = _isTr ? "TR" : "EN";
            _langBtn.ToolTip = _isTr ? "Switch language to English (EN)" : "Dili Türkçe yap (TR)";
            _subTitleLbl.Text = T(
                "Tek Tıkla Kurulum, Otomatik mTLS Sertifika Kaydı ve Filo Yönetimi",
                "1-Click Setup, Automatic mTLS Enrollment & Fleet Manager");
            _tabMasterBtn.Content = T("Ana Sunucu (Master + WebUI)", "Main Server (Master + WebUI)");
            _tabNodeBtn.Content = T("Ek Bilgisayar Bağla (Node)", "Join as Worker Node");
            _tabManageBtn.Content = T("Yönetim & Durum", "Manage & Status");

            UpdateTaggedText(_panelMaster, "m_desc", T(
                "Bu bilgisayarı Mast Operation Mesh Master + WebUI (:6280) + Yerel Node olarak kurar veya GitHub'daki en son sürüme yükseltir. Eski süreçleri Yönetici olarak kapatır, TLS/mTLS sertifikalarını (CN + LAN IP) otomatik ayarlar ve güvenlik duvarını açar.",
                "Installs or upgrades this PC to the latest Mast Operation Mesh Master + WebUI (:6280) + Local Node from GitHub Releases. Cleanly stops elevated services, auto-configures/repairs TLS/mTLS certs (CN + LAN IP), and opens firewall ports."));
            UpdateTaggedText(_panelNode, "n_desc", T(
                "Sertifika oluşturma veya dosya kopyalama yok! Master WebUI'dan (+ Add Node) aldığınız tek kullanımlık Join Token'ı yapıştırın; bu bilgisayara özel mTLS sertifikası otomatik alınır ve Master'a bağlanır.",
                "No manual cert generation or file copying! Paste the single-use Join Token from Master WebUI (+ Add Node); a dedicated mTLS certificate is issued and installed automatically."));

            foreach (var panel in new[] { _panelMaster, _panelNode, _panelManage })
            {
                UpdateTaggedText(panel, "dir_lbl", T("KURULUM KLASÖRÜ", "INSTALL DIRECTORY"));
                UpdateTaggedText(panel, "dev_name", T("CİHAZ ADI (NODE ID)", "DEVICE NAME (NODE ID)"));
                UpdateTaggedText(panel, "dev_role", T("ROL", "ROLE"));
                UpdateTaggedText(panel, "join_lbl", T("JOIN TOKEN (mass-join://...)", "JOIN TOKEN (mass-join://...)"));
            }

            _mAutoStartChk.Content = T("Windows ile otomatik başlat (MAST_Operation_Mesh_Autostart)", "Start automatically with Windows (MAST_Operation_Mesh_Autostart)");
            _mPreferLocalChk.Content = T("Yerel derleme varsa onu kullan (yoksa GitHub'dan indir)", "Use local binaries if present (else download from GitHub)");
            _nAutoStartChk.Content = T("Windows ile otomatik başlat (MAST_Node_Autostart)", "Start automatically with Windows (MAST_Node_Autostart)");
            _nPreferLocalChk.Content = T("Yerel derleme varsa onu kullan (yoksa GitHub'dan indir)", "Use local binaries if present (else download from GitHub)");

            _mInstallBtn.Content = T("Master + WebUI Kur / Güncelle", "Install / Upgrade Master");
            _mOpenWebUiBtn.Content = T("WebUI Aç (:6280)", "Open WebUI (:6280)");
            _mGenJoinBtn.Content = T("Node Join Token Üret", "Generate Node Join Token");

            _nInstallBtn.Content = T("Kur ve Master'a Bağlan", "Install & Connect Node");

            _mgRefreshBtn.Content = T("Yenile", "Refresh");
            _mgUpdateBtn.Content = T("En Son Sürüme Güncelle", "Check & Update Latest");
            _mgWebUiBtn.Content = T("WebUI Aç (:6280)", "Open WebUI (:6280)");
            _mgJoinBtn.Content = T("Join Token Üret + Kopyala", "Copy Node Join Token");
            _mgPairBtn.Content = T("Android Eşleştirme Kodu", "Android Pair Code");
            _mgRepairCertBtn.Content = T("Yerel Sertifikaları Onar", "Repair Local Certs");
            _mgRestartBtn.Content = T("Yeniden Başlat", "Restart Services");
            _mgStopBtn.Content = T("Servisleri Durdur", "Stop Services");
            if (_mgUninstallBtn != null) _mgUninstallBtn.Content = T("Uygulamayı Kaldır", "Uninstall");

            if (!_busy)
                _statusLine.Text = T("Hazır. Yönetici yetkisi aktif.", "Ready. Administrator privileges active.");

            ValidateJoinUriPreview();
        }

        private void UpdateTaggedText(DependencyObject parent, string tag, string text)
        {
            int count = VisualTreeHelper.GetChildrenCount(parent);
            for (int i = 0; i < count; i++)
            {
                var child = VisualTreeHelper.GetChild(parent, i);
                var tb = child as TextBlock;
                if (tb != null && (tb.Tag as string) == tag) tb.Text = text;
                UpdateTaggedText(child, tag, text);
            }
        }

        private void Log(string msg)
        {
            if (_silentLog != null)
            {
                _silentLog(msg);
                return;
            }
            if (_logBox == null) return;
            Dispatcher.Invoke(new Action(() =>
            {
                _logBox.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg + Environment.NewLine);
                _logBox.ScrollToEnd();
            }));
        }

        private void SetProgress(int pct, string status)
        {
            Dispatcher.Invoke(new Action(() =>
            {
                _progressBar.Value = Math.Max(0, Math.Min(100, pct));
                _statusLine.Text = status;
            }));
        }

        private void SetBusy(bool busy)
        {
            _busy = busy;
            Dispatcher.Invoke(new Action(() =>
            {
                _mInstallBtn.IsEnabled = !busy;
                _nInstallBtn.IsEnabled = !busy;
                if (_mgUpdateBtn != null) _mgUpdateBtn.IsEnabled = !busy;
                _mgRestartBtn.IsEnabled = !busy;
                _mgStopBtn.IsEnabled = !busy;
                if (_mgUninstallBtn != null) _mgUninstallBtn.IsEnabled = !busy;
                _mgRepairCertBtn.IsEnabled = !busy;
                _mgJoinBtn.IsEnabled = !busy;
                _mgPairBtn.IsEnabled = !busy;
            }));
        }

        private static string SanitizeNodeId(string raw)
        {
            var sb = new StringBuilder();
            foreach (char c in (raw ?? ""))
            {
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')
                    sb.Append(c);
            }
            var s = sb.ToString();
            if (s.Length > 64) s = s.Substring(0, 64);
            return string.IsNullOrEmpty(s) ? "mass-node-01" : s;
        }

        internal static string DetectDefaultInstallDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "MAST-Operation-Mesh",
                "backend");
        }

        internal static string ReadInstalledVersion(string installDir)
        {
            try
            {
                string vp = Path.Combine(installDir, "VERSION");
                if (File.Exists(vp))
                {
                    string v = File.ReadAllText(vp).Trim();
                    if (!string.IsNullOrEmpty(v)) return v;
                }
            }
            catch { }
            return TargetVersion;
        }

        internal static string ReadInstalledTag(string installDir)
        {
            try
            {
                string tp = Path.Combine(installDir, "RELEASE_TAG");
                if (File.Exists(tp))
                {
                    string t = File.ReadAllText(tp).Trim();
                    if (!string.IsNullOrEmpty(t)) return t;
                }
            }
            catch { }
            return FallbackReleaseTag;
        }

        private void BrowseFolder(TextBox target)
        {
            try
            {
                var psi = new ProcessStartInfo("powershell.exe",
                    "-NoProfile -STA -Command \"Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.SelectedPath = $env:MASS_BROWSE_INIT; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.SelectedPath }\"")
                {
                    UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true
                };
                psi.EnvironmentVariables["MASS_BROWSE_INIT"] = target.Text ?? "";
                using (var p = Process.Start(psi))
                {
                    string outPath = p.StandardOutput.ReadToEnd().Trim();
                    p.WaitForExit();
                    if (!string.IsNullOrEmpty(outPath)) target.Text = outPath;
                }
            }
            catch { }
        }

        private bool ParseJoinUri(string raw, out string host, out int port, out string token, out string caSha)
        {
            host = ""; port = 6277; token = ""; caSha = "";
            if (string.IsNullOrWhiteSpace(raw)) return false;
            var m = Regex.Match(raw.Trim().Trim('"', '\''), @"^mass-join://([A-Za-z0-9.\-\[\]:]+)(?::(\d+))?/([A-Za-z0-9_-]+)(?:/([0-9a-fA-F:]+))?$");
            if (!m.Success) return false;
            host = m.Groups[1].Value;
            if (m.Groups[2].Success) int.TryParse(m.Groups[2].Value, out port);
            token = m.Groups[3].Value;
            caSha = m.Groups[4].Success ? m.Groups[4].Value.Replace(":", "").ToLowerInvariant() : "";
            return !string.IsNullOrEmpty(host) && !string.IsNullOrEmpty(token);
        }

        private void ValidateJoinUriPreview()
        {
            if (_nJoinBox == null || _nJoinStatusLbl == null) return;
            string raw = _nJoinBox.Text.Trim();
            if (string.IsNullOrEmpty(raw))
            {
                _nJoinStatusLbl.Foreground = Text3Brush;
                _nJoinStatusLbl.Text = T(
                    "Master WebUI -> Dashboard -> + Add Node butonundan kopyalayın.",
                    "Copy from Master WebUI -> Dashboard -> + Add Node.");
                return;
            }
            string host, tok, sha;
            int port;
            if (ParseJoinUri(raw, out host, out port, out tok, out sha))
            {
                _nJoinStatusLbl.Foreground = CreamBrush;
                string fp = string.IsNullOrEmpty(sha) ? "TOFU" : ("CA " + sha.Substring(0, Math.Min(16, sha.Length)) + "...");
                _nJoinStatusLbl.Text = T(
                    string.Format("Geçerli Join Token: Master {0}:{1} · {2}", host, port, fp),
                    string.Format("Valid Join Token: Master {0}:{1} · {2}", host, port, fp));
            }
            else
            {
                _nJoinStatusLbl.Foreground = WarnBrush;
                _nJoinStatusLbl.Text = T(
                    "Geçersiz format. 'mass-join://<master_ip>:6277/<token>/<ca_sha256>' şeklinde olmalıdır.",
                    "Invalid format. Expected 'mass-join://<master_ip>:6277/<token>/<ca_sha256>'.");
            }
        }

        private static string DetectLanIp()
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var props = ni.GetIPProperties();
                    if (props.GatewayAddresses.Count == 0) continue;
                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = ua.Address.ToString();
                        if (ip.StartsWith("127.") || ip.StartsWith("169.254.") || ip.StartsWith("192.168.56.")) continue;
                        return ip;
                    }
                }
            }
            catch { }
            return "127.0.0.1";
        }

        private static string FindOpenSsl(string installDir)
        {
            string[] candidates = new[]
            {
                Path.Combine(installDir, @"build\Release\openssl.exe"),
                Path.Combine(installDir, @"bin\openssl.exe"),
                @"C:\Program Files\Git\usr\bin\openssl.exe",
                @"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), @"vcpkg\installed\x64-windows\tools\openssl\openssl.exe")
            };
            foreach (var c in candidates) if (File.Exists(c)) return c;
            return "openssl.exe";
        }

        private ProcResult RunProc(string exe, string args, string workDir, Dictionary<string, string> env)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = string.IsNullOrEmpty(workDir) ? Environment.CurrentDirectory : workDir
            };
            if (env != null)
            {
                foreach (var kv in env) psi.EnvironmentVariables[kv.Key] = kv.Value;
            }
            using (var p = Process.Start(psi))
            {
                string so = p.StandardOutput.ReadToEnd();
                string se = p.StandardError.ReadToEnd();
                p.WaitForExit();
                return new ProcResult { ExitCode = p.ExitCode, Output = (so + "\n" + se).Trim() };
            }
        }

        private void StopAllMassProcesses()
        {
            Log(T("Çalışan MASS süreçleri durduruluyor...", "Stopping running MASS processes..."));
            foreach (var name in new[] { "mass_node", "mass_master", "cloudflared" })
            {
                foreach (var p in Process.GetProcessesByName(name))
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                }
            }
            System.Threading.Thread.Sleep(800);
        }

        private string FindLocalSourceBinDir(string installDir)
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] cands = new[]
            {
                Path.Combine(installDir, @"build_v54\Release"),
                Path.Combine(exeDir, @"backend\build_v54\Release"),
                Path.Combine(exeDir, @"backend\build\Release"),
                Path.Combine(exeDir, @"build\Release"),
                Path.Combine(exeDir, @"..\backend\build_v54\Release"),
                Path.Combine(exeDir, @"..\backend\build\Release"),
                Path.Combine(exeDir, @"..\..\backend\build_v54\Release"),
                Path.Combine(exeDir, @"..\..\backend\build\Release"),
            };
            foreach (var c in cands)
            {
                try
                {
                    string full = Path.GetFullPath(c);
                    string mExe = Path.Combine(full, "mass_master.exe");
                    if (File.Exists(mExe) && new FileInfo(mExe).Length > 1500000)
                        return full;
                }
                catch { }
            }
            return null;
        }

        private static int[] ParseVersionKey(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return new[] { 0, 0, 0, 0, 0 };
            var m = Regex.Match(raw, @"(\d+)\.(\d+)(?:\.(\d+))?(?:[-_.]?(?:rc|beta|alpha)[-_.]?(\d+))?", RegexOptions.IgnoreCase);
            if (!m.Success) return new[] { 0, 0, 0, 0, 0 };
            int maj = int.Parse(m.Groups[1].Value);
            int min = int.Parse(m.Groups[2].Value);
            int pat = m.Groups[3].Success ? int.Parse(m.Groups[3].Value) : 0;
            bool isPre = Regex.IsMatch(raw, @"(?i)(rc|alpha|beta|pre)");
            int preNum = m.Groups[4].Success ? int.Parse(m.Groups[4].Value) : 0;
            return new[] { maj, min, pat, isPre ? 0 : 1, preNum };
        }

        private static int CompareVersionKeys(int[] a, int[] b)
        {
            for (int i = 0; i < 5; i++)
            {
                if (a[i] != b[i]) return a[i].CompareTo(b[i]);
            }
            return 0;
        }

        private static string ExtractNormalizedVersion(string tag)
        {
            var m = Regex.Match(tag ?? "", @"(\d+)\.(\d+)(?:\.(\d+))?");
            if (!m.Success) return TargetVersion;
            return m.Groups[1].Value + "." + m.Groups[2].Value + "." + (m.Groups[3].Success ? m.Groups[3].Value : "0");
        }

        private async Task<ReleaseInfo> ResolveLatestReleaseAsync(bool forceRefresh)
        {
            if (_latestRelease != null && !forceRefresh) return _latestRelease;
            try
            {
                string apiUrl = "https://api.github.com/repos/" + GithubRepo + "/releases?per_page=15";
                string json;
                using (var wc = new WebClient())
                {
                    wc.Encoding = Encoding.UTF8;
                    wc.Headers.Add("User-Agent", "MastOperationMesh-Installer/" + TargetVersion);
                    wc.Headers.Add("Accept", "application/vnd.github+json");
                    json = await wc.DownloadStringTaskAsync(new Uri(apiUrl));
                }

                // Match each release tag_name and check whether that exact tag has both required assets in the JSON payload.
                var tagMatches = Regex.Matches(json, @"""tag_name""\s*:\s*""([^""]+)""");
                ReleaseInfo best = null;
                int[] bestKey = null;
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (Match tm in tagMatches)
                {
                    string tag = tm.Groups[1].Value.Trim();
                    if (string.IsNullOrEmpty(tag) || !seen.Add(tag)) continue;

                    // Check draft flag and published_at near this tag_name
                    int startIdx = tm.Index;
                    int sliceLen = Math.Min(900, json.Length - startIdx);
                    string hdrSlice = json.Substring(startIdx, sliceLen);
                    if (Regex.IsMatch(hdrSlice, @"""draft""\s*:\s*true")) continue;
                    bool isPre = Regex.IsMatch(hdrSlice, @"""prerelease""\s*:\s*true") || Regex.IsMatch(tag, @"(?i)(rc|alpha|beta|pre)");
                    var pubM = Regex.Match(hdrSlice, @"""published_at""\s*:\s*""([^""]+)""");
                    string pubAt = pubM.Success ? pubM.Groups[1].Value.Trim() : "";

                    string expectedPrefix = "/releases/download/" + tag + "/";
                    string zipUrl = "https://github.com/" + GithubRepo + expectedPrefix + "mass-backend-windows-x64.zip";
                    string sumsUrl = "https://github.com/" + GithubRepo + expectedPrefix + "SHA256SUMS.txt";

                    bool hasZip = json.IndexOf(expectedPrefix + "mass-backend-windows-x64.zip", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool hasSums = json.IndexOf(expectedPrefix + "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!hasZip || !hasSums) continue;

                    int[] key = ParseVersionKey(tag);
                    bool isBetter = false;
                    if (best == null)
                    {
                        isBetter = true;
                    }
                    else
                    {
                        // Compare (major, minor, patch) first; when equal (e.g. EUS-7.0 vs newer EUS-7.0-rc3),
                        // prefer the newer published_at timestamp so an older build never overrides a newer RC/fix!
                        int baseCmp = 0;
                        for (int i = 0; i < 3; i++)
                        {
                            if (key[i] != bestKey[i]) { baseCmp = key[i].CompareTo(bestKey[i]); break; }
                        }
                        if (baseCmp > 0) isBetter = true;
                        else if (baseCmp == 0 && string.CompareOrdinal(pubAt, best.PublishedAt) > 0) isBetter = true;
                        else if (baseCmp == 0 && string.Equals(pubAt, best.PublishedAt, StringComparison.Ordinal) && CompareVersionKeys(key, bestKey) > 0) isBetter = true;
                    }
                    if (isBetter)
                    {
                        best = new ReleaseInfo
                        {
                            Tag = tag,
                            Version = ExtractNormalizedVersion(tag),
                            PublishedAt = pubAt,
                            IsPrerelease = isPre,
                            ZipUrl = zipUrl,
                            SumsUrl = sumsUrl
                        };
                        bestKey = key;
                    }
                }

                if (best != null)
                {
                    _latestRelease = best;
                    return best;
                }
            }
            catch
            {
                // Fallback below if GitHub API is offline or rate-limited
            }

            string fbBase = string.Format("https://github.com/{0}/releases/download/{1}", GithubRepo, FallbackReleaseTag);
            return new ReleaseInfo
            {
                Tag = FallbackReleaseTag,
                Version = TargetVersion,
                IsPrerelease = FallbackReleaseTag.IndexOf("rc", StringComparison.OrdinalIgnoreCase) >= 0,
                ZipUrl = fbBase + "/mass-backend-windows-x64.zip",
                SumsUrl = fbBase + "/SHA256SUMS.txt"
            };
        }

        private async Task CheckLatestReleaseInBackgroundAsync()
        {
            var rel = await ResolveLatestReleaseAsync(true);
            if (rel == null || string.IsNullOrEmpty(rel.Tag)) return;
            Dispatcher.Invoke(new Action(() =>
            {
                if (_versionBadgeLbl != null)
                {
                    _versionBadgeLbl.Text = "Latest: " + rel.Tag;
                }
                RefreshManageStatus();
            }));
        }

        private async Task<bool> InstallBinariesAsync(string installDir, bool preferLocal)
        {
            Directory.CreateDirectory(installDir);
            string relDir = Path.Combine(installDir, @"build\Release");
            Directory.CreateDirectory(relDir);

            if (preferLocal)
            {
                string localBins = FindLocalSourceBinDir(installDir);
                if (!string.IsNullOrEmpty(localBins))
                {
                    Log(T("Yerel V7 ikilileri kopyalanıyor: ", "Copying local V7 binaries from: ") + localBins);
                    string[] binFiles = new[] { "mass_master.exe", "mass_node.exe", "mass-cli.exe", "libssl-3-x64.dll", "libcrypto-3-x64.dll", "sqlite3.dll", "openssl.exe" };
                    foreach (var f in binFiles)
                    {
                        string sp = Path.Combine(localBins, f);
                        string dp = Path.Combine(relDir, f);
                        if (File.Exists(sp) && !string.Equals(Path.GetFullPath(sp), Path.GetFullPath(dp), StringComparison.OrdinalIgnoreCase))
                        {
                            File.Copy(sp, dp, true);
                        }
                    }
                    string[] webuiCands = new[] { Path.Combine(localBins, @"..\..\webui"), Path.Combine(localBins, "webui"), Path.Combine(installDir, "webui") };
                    foreach (var wc in webuiCands)
                    {
                        if (File.Exists(Path.Combine(wc, "index.html")))
                        {
                            CopyDirectorySafe(wc, Path.Combine(installDir, "webui"));
                            CopyDirectorySafe(wc, Path.Combine(relDir, "webui"));
                            break;
                        }
                    }
                    File.WriteAllText(Path.Combine(installDir, "VERSION"), TargetVersion + "\n", new UTF8Encoding(false));
                    return File.Exists(Path.Combine(relDir, "mass_master.exe")) && File.Exists(Path.Combine(relDir, "mass_node.exe"));
                }
            }

            Log(T("GitHub Releases üzerinden en son sürüm kontrol ediliyor...", "Checking GitHub Releases for the latest version..."));
            var relInfo = await ResolveLatestReleaseAsync(true);
            Log(T("Seçilen en son sürüm: ", "Selected latest release: ") + relInfo.Tag + " (v" + relInfo.Version + ")");

            string tmpDir = Path.Combine(Path.GetTempPath(), "mass_inst_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string sumsPath = Path.Combine(tmpDir, "SHA256SUMS.txt");
                using (var wc = new WebClient())
                {
                    wc.Headers.Add("User-Agent", "MastOperationMesh-Installer/" + TargetVersion);
                    try
                    {
                        await wc.DownloadFileTaskAsync(new Uri(relInfo.SumsUrl), sumsPath);
                    }
                    catch
                    {
                        Log(T("[HATA] GitHub Release (" + relInfo.Tag + ") bulunamadı veya indirilemedi. Sürüm henüz derleniyorsa biraz sonra tekrar deneyin veya 'Yerel derlemeyi kullan' seçeneğini işaretleyin.",
                              "[ERROR] GitHub Release (" + relInfo.Tag + ") could not be reached. If the release is still building, retry shortly or enable 'Use local build'."));
                        return false;
                    }
                    if (!File.Exists(sumsPath) || new FileInfo(sumsPath).Length == 0)
                    {
                        Log(T("[HATA] SHA256SUMS.txt boş veya indirilemedi.", "[ERROR] SHA256SUMS.txt is empty or unreachable."));
                        return false;
                    }
                    string asset = "mass-backend-windows-x64.zip";
                    string expSha = null;
                    foreach (var ln in File.ReadAllLines(sumsPath))
                    {
                        var m = Regex.Match(ln, @"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$");
                        if (m.Success && m.Groups[2].Value == asset) { expSha = m.Groups[1].Value.ToLowerInvariant(); break; }
                    }
                    if (string.IsNullOrEmpty(expSha))
                    {
                        Log(T("[HATA] SHA256SUMS.txt içinde paket bulunamadı.", "[ERROR] Asset not listed in SHA256SUMS.txt."));
                        return false;
                    }
                    string zipPath = Path.Combine(tmpDir, asset);
                    Log(T("İndiriliyor: ", "Downloading: ") + asset + " (" + relInfo.Tag + ")");
                    await wc.DownloadFileTaskAsync(new Uri(relInfo.ZipUrl), zipPath);

                    string gotSha = Sha256File(zipPath);
                    if (!string.Equals(gotSha, expSha, StringComparison.OrdinalIgnoreCase))
                    {
                        Log("[ERROR] SHA-256 mismatch! Expected " + expSha + " got " + gotSha);
                        return false;
                    }
                    Log("[OK] SHA-256 verified: " + expSha);

                    var skipExact = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                    {
                        "mass_state.db", "mass_state.db-wal", "mass_state.db-shm",
                        "webui_token.txt",
                        ".mass_win_config.cmd", ".mass_win_node_config.cmd"
                    };
                    string fullRoot = Path.GetFullPath(installDir).TrimEnd('\\') + "\\";
                    using (var za = ZipFile.OpenRead(zipPath))
                    {
                        foreach (var entry in za.Entries)
                        {
                            if (string.IsNullOrEmpty(entry.Name)) continue;
                            string rel = entry.FullName.Replace('/', '\\').TrimStart('\\');
                            if (rel.Contains("..") || Path.IsPathRooted(rel)) continue;
                            string low = rel.ToLowerInvariant();
                            if (low.StartsWith("certs\\") || low.StartsWith(".eus_backups\\") || low.StartsWith("logs\\") || low.StartsWith("si_memory\\")) continue;
                            if (skipExact.Contains(low) || low.EndsWith(".key") || low.EndsWith(".keystore")) continue;
                            string dst = Path.GetFullPath(Path.Combine(installDir, rel));
                            if (!dst.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase)) continue;
                            Directory.CreateDirectory(Path.GetDirectoryName(dst));
                            entry.ExtractToFile(dst, true);
                        }
                    }
                    File.WriteAllText(Path.Combine(installDir, "VERSION"), relInfo.Version + "\n", new UTF8Encoding(false));
                    File.WriteAllText(Path.Combine(installDir, "RELEASE_TAG"), relInfo.Tag + "\n", new UTF8Encoding(false));
                    return File.Exists(Path.Combine(relDir, "mass_master.exe"));
                }
            }
            catch (Exception ex)
            {
                Log("[ERROR] " + ex.Message);
                return false;
            }
            finally
            {
                try { Directory.Delete(tmpDir, true); } catch { }
            }
        }

        private static void CopyDirectorySafe(string src, string dst)
        {
            if (string.Equals(Path.GetFullPath(src), Path.GetFullPath(dst), StringComparison.OrdinalIgnoreCase)) return;
            Directory.CreateDirectory(dst);
            foreach (var f in Directory.GetFiles(src))
            {
                File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
            }
            foreach (var d in Directory.GetDirectories(src))
            {
                CopyDirectorySafe(d, Path.Combine(dst, Path.GetFileName(d)));
            }
        }

        private static string Sha256File(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(path))
            {
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            }
        }

        private bool EnsureMasterCerts(string installDir, string nodeId, string lanIp)
        {
            string certsDir = Path.Combine(installDir, "certs");
            Directory.CreateDirectory(certsDir);
            string ossl = FindOpenSsl(installDir);
            var env = new Dictionary<string, string> { { "MSYS_NO_PATHCONV", "1" } };

            string caCrt = Path.Combine(certsDir, "ca.crt");
            string caKey = Path.Combine(certsDir, "ca.key");
            string masterCrt = Path.Combine(certsDir, "master.crt");
            string masterKey = Path.Combine(certsDir, "master.key");
            string nodeCrt = Path.Combine(certsDir, "node.crt");
            string nodeKey = Path.Combine(certsDir, "node.key");
            string ideCrt = Path.Combine(certsDir, "ide.crt");
            string ideKey = Path.Combine(certsDir, "ide.key");

            string san = string.Format("DNS:localhost,DNS:mass-master,DNS:mass-node,DNS:{0},IP:127.0.0.1", nodeId);
            if (!string.IsNullOrEmpty(lanIp) && lanIp != "127.0.0.1") san += ",IP:" + lanIp;

            File.WriteAllText(Path.Combine(certsDir, "ca_ext.cnf"),
                "[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n",
                new UTF8Encoding(false));
            File.WriteAllText(Path.Combine(certsDir, "leaf_ext.cnf"),
                string.Format("[v3_leaf]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth,clientAuth\nsubjectAltName = {0}\n", san),
                new UTF8Encoding(false));

            if (!File.Exists(caCrt) || !File.Exists(caKey))
            {
                Log(T("Dahili CA sertifikası oluşturuluyor...", "Generating internal CA certificate..."));
                var r = RunProc(ossl, "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 -nodes -keyout certs/ca.key -out certs/ca.crt -subj \"/CN=MASS-Internal-CA\" -config certs/ca_ext.cnf -extensions v3_ca", installDir, env);
                if (r.ExitCode != 0) { Log("[ERROR] CA gen failed: " + r.Output); return false; }
            }

            Action<string, string, string> ensureLeaf = (name, cn, keyFile) =>
            {
                string csr = string.Format("certs/{0}.csr", name);
                string crt = string.Format("certs/{0}.crt", name);
                string key = string.Format("certs/{0}.key", name);
                if (!File.Exists(keyFile))
                {
                    RunProc(ossl, string.Format("ecparam -name prime256v1 -genkey -noout -out {0}", key), installDir, env);
                }
                RunProc(ossl, string.Format("req -new -key {0} -out {1} -subj \"/CN={2}\"", key, csr, cn), installDir, env);
                RunProc(ossl, string.Format("x509 -req -in {0} -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -out {1} -days 90 -extfile certs/leaf_ext.cnf -extensions v3_leaf", csr, crt), installDir, env);
            };

            bool needMaster = !File.Exists(masterCrt) || !File.Exists(masterKey);
            if (!needMaster && lanIp != "127.0.0.1")
            {
                var chk = RunProc(ossl, "x509 -in certs/master.crt -noout -ext subjectAltName", installDir, env);
                if (!chk.Output.Contains("IP Address:" + lanIp)) needMaster = true;
            }
            if (needMaster)
            {
                Log(T("Master TLS sertifikası güncelleniyor (LAN IP: " + lanIp + ")...", "Issuing Master TLS cert (LAN IP: " + lanIp + ")..."));
                ensureLeaf("master", "mass-master", masterKey);
            }

            bool needNode = !File.Exists(nodeCrt) || !File.Exists(nodeKey);
            if (!needNode)
            {
                var chk = RunProc(ossl, "x509 -in certs/node.crt -noout -subject", installDir, env);
                if (!chk.Output.Contains("CN=" + nodeId) && !chk.Output.Contains("CN = " + nodeId)) needNode = true;
            }
            if (needNode)
            {
                Log(T("Yerel Node sertifikası hizalanıyor (CN=" + nodeId + ")...", "Aligning local Node cert (CN=" + nodeId + ")..."));
                ensureLeaf("node", nodeId, nodeKey);
            }

            if (!File.Exists(ideCrt) || !File.Exists(ideKey))
            {
                ensureLeaf("ide", "mass-ide", ideKey);
            }
            return File.Exists(masterCrt) && File.Exists(nodeCrt);
        }

        private void ConfigureFirewall(bool isMaster)
        {
            if (isMaster)
            {
                RunProc("netsh", "advfirewall firewall delete rule name=\"MAST Operation Mesh 6277\"", null, null);
                RunProc("netsh", "advfirewall firewall delete rule name=\"MAST Discovery UDP 6277\"", null, null);
                RunProc("netsh", "advfirewall firewall delete rule name=\"MAST Master mTLS 8444\"", null, null);
                RunProc("netsh", "advfirewall firewall add rule name=\"MAST Operation Mesh 6277\" dir=in action=allow protocol=TCP localport=6277 profile=private,domain", null, null);
                RunProc("netsh", "advfirewall firewall add rule name=\"MAST Discovery UDP 6277\" dir=in action=allow protocol=UDP localport=6277 profile=private,domain", null, null);
                RunProc("netsh", "advfirewall firewall add rule name=\"MAST Master mTLS 8444\" dir=in action=allow protocol=TCP localport=8444 profile=private,domain", null, null);
            }
            RunProc("netsh", "advfirewall firewall delete rule name=\"MAST Node mTLS 8445\"", null, null);
            RunProc("netsh", "advfirewall firewall add rule name=\"MAST Node mTLS 8445\" dir=in action=allow protocol=TCP localport=8445 profile=private,domain", null, null);
        }

        private void RegisterAutostartTask(string dir, bool isMaster)
        {
            RunProc("schtasks", "/Delete /TN \"MASS_Portal_Autostart\" /F", null, null);
            try
            {
                using (RegistryKey runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (runKey != null) runKey.DeleteValue("MASS_Portal_Autostart", false);
                }
            }
            catch { }

            string vbsPath = Path.Combine(dir, "mast_keepalive.vbs");
            string startBat = Path.Combine(dir, isMaster ? "start_mass_v3.bat" : "setup_mass_node_v3.bat");
            string taskName = isMaster ? "MAST_Operation_Mesh_Autostart" : "MAST_Node_Autostart";
            string exe = "cmd.exe";
            string arg = string.Format("/c \"\\\"{0}\\\" --auto\"", startBat);
            if (isMaster && File.Exists(vbsPath))
            {
                exe = "wscript.exe";
                arg = string.Format("//B //NoLogo \"{0}\"", vbsPath);
            }
            else if (!File.Exists(startBat))
            {
                return;
            }

            string psCmd =
                "$ErrorActionPreference='Stop'; " +
                "$user=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name; " +
                "$a=New-ScheduledTaskAction -Execute $env:MAST_AS_EXE -Argument $env:MAST_AS_ARG -WorkingDirectory $env:MAST_AS_DIR; " +
                "$t=New-ScheduledTaskTrigger -AtLogOn -User $user; " +
                "$p=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; " +
                "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew; " +
                "Register-ScheduledTask -TaskName $env:MAST_AS_NAME -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null";
            var env = new Dictionary<string, string>();
            env["MAST_AS_EXE"] = exe;
            env["MAST_AS_ARG"] = arg;
            env["MAST_AS_DIR"] = dir;
            env["MAST_AS_NAME"] = taskName;
            ProcResult r = RunProc("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -Command \"" + psCmd + "\"", dir, env);
            if (r.ExitCode != 0)
            {
                RunProc("schtasks", string.Format("/Create /TN \"{0}\" /TR \"\\\"{1}\\\" {2}\" /SC ONLOGON /RL HIGHEST /F", taskName, exe, arg), null, null);
            }
        }

        private void StartMasterAndLocalNode(string installDir, string nodeId, string role, string lanIp)
        {
            Directory.CreateDirectory(Path.Combine(installDir, "logs"));
            string sentinel = Path.Combine(installDir, ".mast_user_stopped");
            try { if (File.Exists(sentinel)) File.Delete(sentinel); } catch { }
            string masterExe = Path.Combine(installDir, @"build\Release\mass_master.exe");
            string nodeExe = Path.Combine(installDir, @"build\Release\mass_node.exe");

            // Harden install directory ACLs (SYSTEM + Administrators only) before starting elevated services
            RunProc("icacls", string.Format("\"{0}\" /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\"", installDir), null, null);

            // Free, open source (GNU AGPLv3), no license key, no device limit; device auth uses offline mTLS certs.
            var mPsi = new ProcessStartInfo(masterExe,
                "--db mass_state.db --cert certs\\master.crt --key certs\\master.key --ca certs\\ca.crt --webui-dir webui --enable-discovery --log-file logs\\master.log")
            {
                WorkingDirectory = installDir, UseShellExecute = false, CreateNoWindow = true
            };
            var mProc = Process.Start(mPsi);
            System.Threading.Thread.Sleep(1500);
            if (mProc != null && mProc.HasExited)
            {
                Log(T("[HATA] mass_master.exe beklenmedik şekilde kapandı (kod=" + mProc.ExitCode + "). logs\\master.log inceleniyor...",
                      "[ERROR] mass_master.exe exited unexpectedly (code=" + mProc.ExitCode + "). Checking logs\\master.log..."));
                try
                {
                    string mlog = Path.Combine(installDir, @"logs\master.log");
                    if (File.Exists(mlog))
                    {
                        foreach (var l in File.ReadAllLines(mlog).Reverse().Take(5).Reverse())
                            Log("  [master.log] " + l);
                    }
                }
                catch { }
            }

            var nPsi = new ProcessStartInfo(nodeExe,
                string.Format("--require-cmd-sig --node-id \"{0}\" --role \"{1}\" --master-host 127.0.0.1 --master-port 8444 --port 8445 --ip \"{2}\" --cert certs\\node.crt --key certs\\node.key --ca certs\\ca.crt --log-file logs\\node.log", nodeId, role, lanIp))
            {
                WorkingDirectory = installDir, UseShellExecute = false, CreateNoWindow = true
            };
            Process.Start(nPsi);

            string vbsPath = Path.Combine(installDir, "mast_keepalive.vbs");
            if (File.Exists(vbsPath))
            {
                try
                {
                    Process.Start(new ProcessStartInfo("wscript.exe", string.Format("//B //NoLogo \"{0}\"", vbsPath))
                    {
                        WorkingDirectory = installDir, UseShellExecute = false, CreateNoWindow = true
                    });
                }
                catch { }
            }
        }

        private async Task<bool> ProbePortAsync(int port, int timeoutSec)
        {
            for (int i = 0; i < timeoutSec; i++)
            {
                try
                {
                    using (var tcp = new TcpClient())
                    {
                        var ar = tcp.BeginConnect("127.0.0.1", port, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(700) && tcp.Connected)
                        {
                            tcp.EndConnect(ar);
                            return true;
                        }
                    }
                }
                catch { }
                await Task.Delay(700);
            }
            return false;
        }

        private async Task RunMasterInstallAsync()
        {
            if (_busy) return;
            string dir = _mDirBox.Text.Trim();
            string nodeId = SanitizeNodeId(_mNameBox.Text.Trim());
            string role = (_mRoleBox.SelectedItem as string) ?? "workstation";
            bool autoStart = _mAutoStartChk.IsChecked == true;
            bool preferLocal = _mPreferLocalChk.IsChecked == true;

            SetBusy(true);
            try
            {
                SetProgress(10, T("Eski süreçler durduruluyor...", "Stopping existing services..."));
                await Task.Run(() => StopAllMassProcesses());

                SetProgress(30, T("MASS Portal V" + TargetVersion + " kuruluyor...", "Installing MASS Portal V" + TargetVersion + "..."));
                bool okBin = await InstallBinariesAsync(dir, preferLocal);
                if (!okBin)
                {
                    SetProgress(0, T("Kurulum başarısız — logları kontrol edin.", "Installation failed — check logs."));
                    return;
                }

                string lanIp = DetectLanIp();
                File.WriteAllText(Path.Combine(dir, ".mass_win_config.cmd"),
                    string.Format("set \"SAVED_NODE_ID={0}\"\r\nset \"SAVED_NODE_ROLE={1}\"\r\n", nodeId, role), new UTF8Encoding(false));

                SetProgress(55, T("TLS 1.3 / mTLS sertifikaları doğrulanıyor...", "Configuring TLS 1.3 / mTLS certificates..."));
                bool okCert = await Task.Run(() => EnsureMasterCerts(dir, nodeId, lanIp));
                if (!okCert)
                {
                    SetProgress(0, T("Sertifika oluşturma başarısız.", "Certificate setup failed."));
                    return;
                }

                SetProgress(70, T("Güvenlik duvarı ve yapılandırma ayarlanıyor...", "Configuring firewall & machine binding..."));
                await Task.Run(() =>
                {
                    Log(T("Özgür, açık kaynak (GNU AGPLv3) — lisans anahtarı yok, cihaz sınırı yok.", "Free, open source (GNU AGPLv3) — no license key, no device limit."));
                    ConfigureFirewall(true);
                    if (autoStart)
                    {
                        RegisterAutostartTask(dir, true);
                    }
                });

                SetProgress(85, T("Master + WebUI (:6280) + Yerel Node başlatılıyor...", "Starting Master + WebUI (:6280) + Local Node..."));
                await Task.Run(() => StartMasterAndLocalNode(dir, nodeId, role, lanIp));

                string instVer = ReadInstalledVersion(dir);
                string instTag = ReadInstalledTag(dir);
                await Task.Run(() => WindowsRegistration.RegisterWindowsApp(dir, instVer, instTag, true, Log));

                bool ok6277 = await ProbePortAsync(6277, 15);
                bool ok6280 = await ProbePortAsync(6280, 15);

                if (ok6277 && ok6280)
                {
                    SetProgress(100, T("Tamamlandı! Master WebUI http://127.0.0.1:6280 adresinde aktif.", "Done! Master WebUI is live at http://127.0.0.1:6280"));
                    Log(string.Format("[OK] Master :6277={0}, WebUI :6280={1}, LAN IP={2}, Node={3}", ok6277, ok6280, lanIp, nodeId));
                    _mgDirBox.Text = dir;
                    RefreshManageStatus();
                }
                else
                {
                    SetProgress(100, T("Uyarı: Servis başlatıldı ama :6280 yanıt vermedi (logs\\master.log kontrol edin).", "Warning: Service started but :6280 did not respond (check logs\\master.log)."));
                    Log(string.Format("[WARN] Probe :6277={0}, :6280={1}", ok6277, ok6280));
                }
            }
            catch (Exception ex)
            {
                Log("[ERROR] " + ex.Message);
                SetProgress(0, T("Hata: ", "Error: ") + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task RunNodeJoinInstallAsync()
        {
            if (_busy) return;
            string joinUri = _nJoinBox.Text.Trim();
            string masterIp, token, caSha;
            int portalPort;
            if (!ParseJoinUri(joinUri, out masterIp, out portalPort, out token, out caSha))
            {
                MessageBox.Show(
                    T("Lütfen Master WebUI -> + Add Node ekranından kopyaladığınız geçerli bir 'mass-join://...' token girin.",
                      "Please enter a valid 'mass-join://...' Join Token copied from Master WebUI -> + Add Node."),
                    "MASS Portal Installer", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            string dir = _nDirBox.Text.Trim();
            string nodeId = SanitizeNodeId(_nNameBox.Text.Trim());
            string role = (_nRoleBox.SelectedItem as string) ?? "workstation";
            bool autoStart = _nAutoStartChk.IsChecked == true;
            bool preferLocal = _nPreferLocalChk.IsChecked == true;

            SetBusy(true);
            try
            {
                SetProgress(15, T("Eski süreçler durduruluyor...", "Stopping existing MASS processes..."));
                await Task.Run(() => StopAllMassProcesses());

                SetProgress(35, T("MASS Node V" + TargetVersion + " kuruluyor...", "Installing MASS Node V" + TargetVersion + "..."));
                bool okBin = await InstallBinariesAsync(dir, preferLocal);
                if (!okBin)
                {
                    SetProgress(0, T("Kurulum başarısız — logları kontrol edin.", "Installation failed — check logs."));
                    return;
                }

                string lanIp = DetectLanIp();
                string nodeExe = Path.Combine(dir, @"build\Release\mass_node.exe");

                SetProgress(60, T("Master'dan özel mTLS sertifikası otomatik alınıyor...", "Auto-enrolling dedicated mTLS certificate from Master..."));
                var enrollRes = await Task.Run(() => RunProc(
                    nodeExe,
                    string.Format("--enroll \"{0}\" --enroll-only --node-id \"{1}\" --role \"{2}\" --ip \"{3}\" --cert certs\\node.crt --key certs\\node.key --ca certs\\ca.crt", joinUri, nodeId, role, lanIp),
                    dir, null));
                Log(enrollRes.Output);
                if (enrollRes.ExitCode != 0)
                {
                    SetProgress(0, T("Otomatik sertifika kaydı reddedildi. Token süresi dolmuş olabilir.", "Automatic enrollment failed. Token may be expired or Master unreachable."));
                    return;
                }

                File.WriteAllText(Path.Combine(dir, ".mass_win_node_config.cmd"),
                    string.Format("set \"SAVED_N_ID={0}\"\r\nset \"SAVED_N_ROLE={1}\"\r\nset \"SAVED_MASTER_IP={2}\"\r\n", nodeId, role, masterIp),
                    new UTF8Encoding(false));

                SetProgress(80, T("Güvenlik duvarı ve otomatik başlatma ayarlanıyor...", "Configuring firewall & autostart..."));
                await Task.Run(() =>
                {
                    ConfigureFirewall(false);
                    if (autoStart)
                    {
                        string setupNodeBat = Path.Combine(dir, "setup_mass_node_v3.bat");
                        if (File.Exists(setupNodeBat))
                        {
                            RunProc("schtasks", "/Delete /TN \"MASS_Node_Autostart\" /F", null, null);
                            RunProc("schtasks", string.Format("/Create /TN \"MAST_Node_Autostart\" /TR \"cmd.exe /c \\\"\\\"{0}\\\" --auto\\\"\" /SC ONLOGON /RL HIGHEST /F", setupNodeBat), null, null);
                        }
                    }
                    Directory.CreateDirectory(Path.Combine(dir, "logs"));
                    var nPsi = new ProcessStartInfo(nodeExe,
                        string.Format("--require-cmd-sig --node-id \"{0}\" --role \"{1}\" --master-host \"{2}\" --master-port 8444 --port 8445 --ip \"{3}\" --cert certs\\node.crt --key certs\\node.key --ca certs\\ca.crt --log-file logs\\node.log", nodeId, role, masterIp, lanIp))
                    {
                        WorkingDirectory = dir, UseShellExecute = false, CreateNoWindow = true
                    };
                    Process.Start(nPsi);
                });

                string instVer = ReadInstalledVersion(dir);
                string instTag = ReadInstalledTag(dir);
                await Task.Run(() => WindowsRegistration.RegisterWindowsApp(dir, instVer, instTag, false, Log));

                bool ok8445 = await ProbePortAsync(8445, 10);
                SetProgress(100, ok8445
                    ? T(string.Format("Bağlandı! '{0}' şimdi Master ({1}) panelinde çevrimiçi.", nodeId, masterIp),
                        string.Format("Connected! '{0}' is now online on Master ({1}).", nodeId, masterIp))
                    : T("Node başlatıldı; bağlantı durumu için logs\\node.log kontrol edin.", "Node started; check logs\\node.log for status."));
                Log(string.Format("[OK] Node '{0}' enrolled & started (Master={1}, local :8445={2})", nodeId, masterIp, ok8445));
            }
            catch (Exception ex)
            {
                Log("[ERROR] " + ex.Message);
                SetProgress(0, T("Hata: ", "Error: ") + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task GenerateAndCopyJoinTokenAsync(string dir)
        {
            string cli = Path.Combine(dir, @"build\Release\mass-cli.exe");
            if (!File.Exists(cli))
            {
                Log(T("[HATA] mass-cli.exe bulunamadı: ", "[ERROR] mass-cli.exe not found: ") + cli);
                return;
            }
            string ip = DetectLanIp();
            var r = await Task.Run(() => RunProc(cli, string.Format("--db mass_state.db node join-token --ip {0} --ca certs\\ca.crt", ip), dir, null));
            Log(r.Output);
            var m = Regex.Match(r.Output, @"mass-join://[^\s]+");
            if (m.Success)
            {
                Clipboard.SetText(m.Value);
                SetProgress(100, T("Join Token panoya kopyalandı! (10 dk geçerli)", "Join Token copied to clipboard! (Valid 10 min)"));
            }
        }

        private async Task GeneratePairCodeAsync(string dir)
        {
            string cli = Path.Combine(dir, @"build\Release\mass-cli.exe");
            if (!File.Exists(cli)) { Log("[ERROR] mass-cli.exe not found"); return; }
            var r = await Task.Run(() => RunProc(cli, "--db mass_state.db device pair-code --ca certs\\ca.crt", dir, null));
            Log(r.Output);
            SetProgress(100, T("Android eşleştirme kodu üretildi (logda görüntüleniyor).", "Android pair code generated (see log)."));
        }

        private async Task RepairLocalCertsAsync(string dir)
        {
            SetBusy(true);
            try
            {
                string nodeId = SanitizeNodeId(_mNameBox.Text.Trim());
                string lanIp = DetectLanIp();
                await Task.Run(() =>
                {
                    StopAllMassProcesses();
                    EnsureMasterCerts(dir, nodeId, lanIp);
                    StartMasterAndLocalNode(dir, nodeId, (_mRoleBox.SelectedItem as string) ?? "workstation", lanIp);
                });
                bool ok6280 = await ProbePortAsync(6280, 12);
                Log(string.Format("[OK] Local certs repaired for CN={0}, LAN={1}. WebUI :6280={2}", nodeId, lanIp, ok6280));
                SetProgress(100, T("Yerel sertifikalar onarıldı ve servisler başlatıldı.", "Local certificates repaired and services restarted."));
                RefreshManageStatus();
            }
            finally { SetBusy(false); }
        }

        private async Task RestartServicesAsync(string dir)
        {
            SetBusy(true);
            try
            {
                string nodeId = SanitizeNodeId(_mNameBox.Text.Trim());
                string role = (_mRoleBox.SelectedItem as string) ?? "workstation";
                string lanIp = DetectLanIp();
                await Task.Run(() =>
                {
                    StopAllMassProcesses();
                    StartMasterAndLocalNode(dir, nodeId, role, lanIp);
                });
                bool ok6280 = await ProbePortAsync(6280, 12);
                Log(string.Format("[OK] Restarted. WebUI :6280={0}", ok6280));
                SetProgress(100, ok6280 ? T("Servisler yeniden başlatıldı (:6280 aktif).", "Services restarted (:6280 active).") : T("Servisler başlatıldı.", "Services started."));
                RefreshManageStatus();
            }
            finally { SetBusy(false); }
        }

        private async Task StopServicesAsync()
        {
            SetBusy(true);
            try
            {
                string dir = _mgDirBox != null ? _mgDirBox.Text.Trim() : DetectDefaultInstallDir();
                try
                {
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                    {
                        File.WriteAllText(Path.Combine(dir, ".mast_user_stopped"), "stopped\n", new UTF8Encoding(false));
                    }
                }
                catch { }
                await Task.Run(() => StopAllMassProcesses());
                SetProgress(0, T("Tüm MASS süreçleri durduruldu.", "All MASS processes stopped."));
                RefreshManageStatus();
            }
            finally { SetBusy(false); }
        }

        private async Task RunGuiUninstallAsync()
        {
            if (_busy) return;
            string dir = _mgDirBox != null ? _mgDirBox.Text.Trim() : DetectDefaultInstallDir();
            if (string.IsNullOrEmpty(dir)) dir = DetectDefaultInstallDir();

            SetBusy(true);
            try
            {
                bool selfDelete = false;
                bool ok = await Task.Run(() =>
                {
                    bool sd = false;
                    bool res = false;
                    Dispatcher.Invoke(new Action(() =>
                    {
                        res = WindowsRegistration.PerformUninstall(dir, false, false, Log, out sd);
                    }));
                    selfDelete = sd;
                    return res;
                });

                if (ok)
                {
                    SetProgress(0, T("Mast Operation Mesh kaldırıldı.", "Mast Operation Mesh uninstalled."));
                    RefreshManageStatus();
                    if (selfDelete)
                    {
                        Close();
                    }
                }
            }
            finally
            {
                SetBusy(false);
            }
        }

        internal static bool RunSilentMasterInstall(string dir, string rawNodeId, string role, bool autoStart, bool preferLocal)
        {
            string logPath = null;
            Action<string> fileLog = delegate(string msg)
            {
                try
                {
                    if (string.IsNullOrEmpty(logPath)) return;
                    Directory.CreateDirectory(Path.GetDirectoryName(logPath));
                    File.AppendAllText(logPath, "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + msg + Environment.NewLine, new UTF8Encoding(false));
                }
                catch { }
            };

            try
            {
                Directory.CreateDirectory(dir);
                logPath = Path.Combine(dir, @"logs\installer.log");
                fileLog("Starting silent Master installation into: " + dir);

                var mw = new MainWindow(true);
                string nodeId = SanitizeNodeId(rawNodeId);
                string safeRole = string.IsNullOrWhiteSpace(role) ? "workstation" : role.Trim();

                mw._silentLog = fileLog;
                mw.StopAllMassProcesses();
                bool okBin = mw.InstallBinariesAsync(dir, preferLocal).GetAwaiter().GetResult();
                if (!okBin)
                {
                    fileLog("[ERROR] Binary installation failed.");
                    return false;
                }

                string lanIp = DetectLanIp();
                File.WriteAllText(Path.Combine(dir, ".mass_win_config.cmd"),
                    string.Format("set \"SAVED_NODE_ID={0}\"\r\nset \"SAVED_NODE_ROLE={1}\"\r\n", nodeId, safeRole), new UTF8Encoding(false));

                if (!mw.EnsureMasterCerts(dir, nodeId, lanIp))
                {
                    fileLog("[ERROR] Certificate generation failed.");
                    return false;
                }

                mw.ConfigureFirewall(true);
                if (autoStart)
                {
                    mw.RegisterAutostartTask(dir, true);
                }

                mw.StartMasterAndLocalNode(dir, nodeId, safeRole, lanIp);

                string instVer = ReadInstalledVersion(dir);
                string instTag = ReadInstalledTag(dir);
                WindowsRegistration.RegisterWindowsApp(dir, instVer, instTag, true, fileLog);

                bool ok6280 = mw.ProbePortAsync(6280, 15).GetAwaiter().GetResult();
                fileLog("[OK] Silent install finished. WebUI :6280 listening=" + ok6280);
                return true;
            }
            catch (Exception ex)
            {
                fileLog("[ERROR] Silent install exception: " + ex.Message);
                return false;
            }
        }

        private Action<string> _silentLog = null;

        private MainWindow(bool silentMode)
        {
            // Headless helper instance used by RunSilentMasterInstall; avoids constructing WPF controls.
        }

        private async Task CheckAndApplyUpdateAsync(string dir)
        {
            if (string.IsNullOrEmpty(dir))
            {
                Log(T("[HATA] Kurulum klasörü boş.", "[ERROR] Install directory is empty."));
                return;
            }
            SetBusy(true);
            try
            {
                SetProgress(10, T("GitHub Releases üzerinden en son sürüm sorgulanıyor...", "Checking GitHub Releases for latest version..."));
                var rel = await ResolveLatestReleaseAsync(true);
                string instVer = File.Exists(Path.Combine(dir, "VERSION")) ? File.ReadAllText(Path.Combine(dir, "VERSION")).Trim() : "0.0.0";
                string instTag = File.Exists(Path.Combine(dir, "RELEASE_TAG")) ? File.ReadAllText(Path.Combine(dir, "RELEASE_TAG")).Trim() : instVer;
                int cmp = CompareVersionKeys(ParseVersionKey(rel.Tag), ParseVersionKey(instTag));
                if (cmp == 0 && !string.Equals(rel.Tag, instTag, StringComparison.OrdinalIgnoreCase)) cmp = 1;

                Log(string.Format("Installed: {0} (v{1}) | Latest GitHub: {2} (v{3})", instTag, instVer, rel.Tag, rel.Version));
                if (cmp <= 0)
                {
                    var ans = MessageBox.Show(
                        T("Kurulu sürüm zaten güncel (" + instTag + "). Yine de " + rel.Tag + " paketini yeniden indirip dosyaları yenilemek ister misiniz?",
                          "Your installation is already up to date (" + instTag + "). Re-download and refresh binaries from " + rel.Tag + " anyway?"),
                        "Mast Operation Mesh",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Information);
                    if (ans != MessageBoxResult.Yes)
                    {
                        SetProgress(100, T("Sistem güncel: " + instTag, "Up to date: " + instTag));
                        RefreshManageStatus();
                        return;
                    }
                }

                bool wasMasterRunning = Process.GetProcessesByName("mass_master").Length > 0;
                bool wasNodeRunning = Process.GetProcessesByName("mass_node").Length > 0;

                SetProgress(25, T("Eski servisler durduruluyor...", "Stopping running services..."));
                await Task.Run(() => StopAllMassProcesses());

                SetProgress(50, T("En son sürüm indiriliyor ve doğrulanıyor (" + rel.Tag + ")...", "Downloading and verifying " + rel.Tag + "..."));
                bool ok = await InstallBinariesAsync(dir, false);
                if (!ok)
                {
                    SetProgress(0, T("Güncelleme indirilemedi. Logu kontrol edin.", "Update download failed. See log."));
                    return;
                }

                if (wasMasterRunning || File.Exists(Path.Combine(dir, "mass_state.db")))
                {
                    SetProgress(80, T("Master + WebUI yeniden başlatılıyor...", "Restarting Master + WebUI..."));
                    string nodeId = SanitizeNodeId(_mNameBox.Text.Trim());
                    string role = (_mRoleBox.SelectedItem as string) ?? "workstation";
                    string lanIp = DetectLanIp();
                    await Task.Run(() => StartMasterAndLocalNode(dir, nodeId, role, lanIp));
                    bool ok6280 = await ProbePortAsync(6280, 12);
                    Log(string.Format("[OK] Updated to {0}. WebUI :6280={1}", rel.Tag, ok6280));
                }
                else if (wasNodeRunning)
                {
                    Log(T("[OK] Node ikilileri " + rel.Tag + " sürümüne güncellendi.", "[OK] Node binaries updated to " + rel.Tag + "."));
                }

                if (_versionBadgeLbl != null) _versionBadgeLbl.Text = "Latest: " + rel.Tag;
                bool isMasterInst = File.Exists(Path.Combine(dir, @"build\Release\mass_master.exe")) ||
                                    File.Exists(Path.Combine(dir, "mass_state.db"));
                await Task.Run(() => WindowsRegistration.RegisterWindowsApp(dir, rel.Version, rel.Tag, isMasterInst, Log));
                SetProgress(100, T("Başarıyla güncellendi: " + rel.Tag, "Successfully updated to: " + rel.Tag));
                RefreshManageStatus();
            }
            catch (Exception ex)
            {
                Log("[ERROR] " + ex.Message);
                SetProgress(0, T("Güncelleme hatası.", "Update error."));
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void RefreshManageStatus()
        {
            if (_mgStatusText == null) return;
            var masters = Process.GetProcessesByName("mass_master");
            var nodes = Process.GetProcessesByName("mass_node");
            bool p6277 = IsPortListening(6277);
            bool p6280 = IsPortListening(6280);
            bool p8444 = IsPortListening(8444);
            bool p8445 = IsPortListening(8445);
            string dir = _mgDirBox != null ? _mgDirBox.Text.Trim() : "";
            string ver = File.Exists(Path.Combine(dir, "VERSION")) ? File.ReadAllText(Path.Combine(dir, "VERSION")).Trim() : "N/A";
            string tag = File.Exists(Path.Combine(dir, "RELEASE_TAG")) ? File.ReadAllText(Path.Combine(dir, "RELEASE_TAG")).Trim() : ("v" + ver);
            string latestLine = "Checking GitHub...";
            if (_latestRelease != null && !string.IsNullOrEmpty(_latestRelease.Tag))
            {
                bool sameTag = string.Equals(_latestRelease.Tag, tag, StringComparison.OrdinalIgnoreCase);
                if (!sameTag || ver == "N/A")
                    latestLine = _latestRelease.Tag + "  [UPDATE AVAILABLE]";
                else
                    latestLine = _latestRelease.Tag + "  [Up to date]";
            }
            _mgStatusText.Text =
                string.Format("Installed    : {0} (v{1})   |   LAN IP: {2}\n", tag, ver, DetectLanIp()) +
                string.Format("Latest GitHub: {0}\n", latestLine) +
                string.Format("mass_master  : {0}\n", masters.Length > 0 ? "RUNNING (PID " + string.Join(",", masters.Select(p => p.Id.ToString()).ToArray()) + ")" : "STOPPED") +
                string.Format("mass_node    : {0}\n", nodes.Length > 0 ? "RUNNING (PID " + string.Join(",", nodes.Select(p => p.Id.ToString()).ToArray()) + ")" : "STOPPED") +
                string.Format("Ports        : :6277 Portal={0}   :6280 WebUI={1}   :8444 mTLS={2}   :8445 Node={3}",
                    p6277 ? "ON" : "OFF", p6280 ? "ON" : "OFF", p8444 ? "ON" : "OFF", p8445 ? "ON" : "OFF");
        }

        private static bool IsPortListening(int port)
        {
            try
            {
                return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(ep => ep.Port == port);
            }
            catch { return false; }
        }

        private void OpenUrl(string url)
        {
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception ex) { Log("[ERROR] " + ex.Message); }
        }
    }
}
