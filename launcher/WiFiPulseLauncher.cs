using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("WiFi Pulse")]
[assembly: AssemblyDescription("WiFi Pulse - Live Router & Network Monitor")]
[assembly: AssemblyProduct("WiFi Pulse")]
[assembly: AssemblyCompany("WiFi Pulse")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace WiFiPulseLauncher
{
    internal static class Program
    {
        private static string QuoteArg(string arg)
        {
            if (string.IsNullOrEmpty(arg))
            {
                return "\"\"";
            }
            if (arg.IndexOfAny(new[] { ' ', '\t', '"' }) < 0)
            {
                return arg;
            }
            var sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            foreach (char c in arg)
            {
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(c);
                }
            }
            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }
            sb.Append('"');
            return sb.ToString();
        }

        private static string FindPythonExecutable()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string[] candidates =
            {
                @"C:\Python313\pythonw.exe",
                Path.Combine(localAppData, @"Programs\Python\Python313\pythonw.exe"),
                @"C:\Python312\pythonw.exe",
                Path.Combine(localAppData, @"Programs\Python\Python312\pythonw.exe"),
            };

            foreach (string path in candidates)
            {
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    return path;
                }
            }

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            string[] names = { "pythonw.exe", "pyw.exe", "python.exe" };
            foreach (string exeName in names)
            {
                foreach (string dir in pathEnv.Split(Path.PathSeparator))
                {
                    if (string.IsNullOrWhiteSpace(dir))
                    {
                        continue;
                    }
                    try
                    {
                        string full = Path.Combine(dir.Trim(), exeName);
                        if (File.Exists(full))
                        {
                            return full;
                        }
                    }
                    catch
                    {
                        // Ignore malformed PATH entries
                    }
                }
            }

            return null;
        }

        [STAThread]
        private static int Main(string[] args)
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(
                Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar
            );
            string trayScript = Path.Combine(baseDir, "tray_app.py");
            if (!File.Exists(trayScript))
            {
                MessageBox.Show(
                    "Could not find tray_app.py in:\n" + baseDir,
                    "WiFi Pulse",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }

            string pythonExe = FindPythonExecutable();
            if (string.IsNullOrEmpty(pythonExe))
            {
                MessageBox.Show(
                    "Could not locate pythonw.exe on this PC. Please install Python 3 or add it to PATH.",
                    "WiFi Pulse",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }

            var argBuilder = new StringBuilder();
            argBuilder.Append(QuoteArg(trayScript));
            if (args != null)
            {
                foreach (string a in args)
                {
                    argBuilder.Append(' ');
                    argBuilder.Append(QuoteArg(a));
                }
            }

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = pythonExe,
                    Arguments = argBuilder.ToString(),
                    WorkingDirectory = baseDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                Process.Start(psi);
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "Failed to start WiFi Pulse:\n" + ex.Message,
                    "WiFi Pulse",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }
        }
    }
}
