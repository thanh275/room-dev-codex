using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class PdxLabTokenLauncher
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public ushort Show, Reserved2;
        public IntPtr ReservedPointer, StdIn, StdOut, StdErr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        public IntPtr Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUser(string user, string domain, string password,
        uint kind, uint provider, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessWithTokenW(IntPtr token, uint logonFlags,
        string application, StringBuilder commandLine, uint flags, IntPtr environment,
        string directory, ref StartupInfo info, out ProcessInfo process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr handle, out uint code);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    public static int Run(string user, string domain, string password,
        string shell, string script, string workingDirectory, uint timeout, bool remoteSigned)
    {
        IntPtr token;
        if (!LogonUser(user, domain, password, 2, 0, out token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var startup = new StartupInfo();
            startup.Size = Marshal.SizeOf(typeof(StartupInfo));
            ProcessInfo process;
            const string cmd = @"C:\Windows\System32\cmd.exe";
            var arguments = new StringBuilder(cmd + " /d /c " + shell + " -NoProfile -NonInteractive");
            if (remoteSigned)
                arguments.Append(" -ExecutionPolicy RemoteSigned");
            arguments.Append(" -File ").Append(script)
                .Append(" > native.stdout 2> native.stderr");
            if (!CreateProcessWithTokenW(token, 1, cmd, arguments, 0x08000000, IntPtr.Zero,
                workingDirectory, ref startup, out process))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                if (timeout == 0)
                    return checked((int)process.ProcessId);
                uint state = WaitForSingleObject(process.Process, timeout);
                if (state == 258)
                    return -1;
                if (state != 0)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                uint exitCode;
                if (!GetExitCodeProcess(process.Process, out exitCode))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return unchecked((int)exitCode);
            }
            finally
            {
                CloseHandle(process.Thread);
                CloseHandle(process.Process);
            }
        }
        finally
        {
            CloseHandle(token);
        }
    }
}
