using System.ComponentModel;
using System.Runtime.InteropServices;
using Seeker.Core;

namespace Seeker.Desktop;

// WinINet's default LAN connection, scoped to the current Windows user.
internal sealed class WindowsProxyStore : IUserProxySettingsStore
{
    private const int PerConnection = 75;
    private const uint Flags = 1, Server = 2, Bypass = 3, AutoConfig = 4;

    [StructLayout(LayoutKind.Explicit)]
    private struct OptionValue
    {
        [FieldOffset(0)] public uint Number;
        [FieldOffset(0)] public IntPtr Text;
        [FieldOffset(0)] public long FileTime;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Option { public uint Id; public OptionValue Value; }
    [StructLayout(LayoutKind.Sequential)]
    private struct OptionList
    {
        public int Size;
        public IntPtr Connection;
        public int Count;
        public int Error;
        public IntPtr Options;
    }

    [DllImport("wininet.dll", EntryPoint = "InternetQueryOptionW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Query(IntPtr handle, int option, ref OptionList buffer, ref int length);
    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Set(IntPtr handle, int option, ref OptionList buffer, int length);
    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Notify(IntPtr handle, int option, IntPtr buffer, int length);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalFree(IntPtr memory);

    public UserProxySettings Read()
    {
        var options = new[] { new Option { Id = Flags }, new Option { Id = Server },
            new Option { Id = Bypass }, new Option { Id = AutoConfig } };
        return Exchange(options, query: true);
    }

    public void Write(UserProxySettings settings)
    {
        var allocations = new List<IntPtr>();
        IntPtr StringPointer(string? value)
        {
            if (value is null) return IntPtr.Zero;
            var pointer = Marshal.StringToHGlobalUni(value);
            allocations.Add(pointer);
            return pointer;
        }
        try
        {
            var options = new[] {
                new Option { Id = Flags, Value = new() { Number = settings.Flags } },
                new Option { Id = Server, Value = new() { Text = StringPointer(settings.Server) } },
                new Option { Id = Bypass, Value = new() { Text = StringPointer(settings.Bypass) } },
                new Option { Id = AutoConfig, Value = new() { Text = StringPointer(settings.AutoConfigUrl) } } };
            Exchange(options, query: false);
            // Notify applications that cache WinINet settings.
            if (!Notify(IntPtr.Zero, 39, IntPtr.Zero, 0) || !Notify(IntPtr.Zero, 37, IntPtr.Zero, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { foreach (var pointer in allocations) Marshal.FreeHGlobal(pointer); }
    }

    private static UserProxySettings Exchange(Option[] options, bool query)
    {
        int size = Marshal.SizeOf<Option>();
        var memory = Marshal.AllocHGlobal(size * options.Length);
        try
        {
            for (int i = 0; i < options.Length; i++)
                Marshal.StructureToPtr(options[i], memory + i * size, false);
            var list = new OptionList { Size = Marshal.SizeOf<OptionList>(), Count = options.Length, Options = memory };
            int length = list.Size;
            bool success = query ? Query(IntPtr.Zero, PerConnection, ref list, ref length) :
                Set(IntPtr.Zero, PerConnection, ref list, length);
            if (!success) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!query) return new(0, null, null, null);
            for (int i = 0; i < options.Length; i++)
                options[i] = Marshal.PtrToStructure<Option>(memory + i * size);
            string? Take(int i)
            {
                var pointer = options[i].Value.Text;
                if (pointer == IntPtr.Zero) return null;
                try { var value = Marshal.PtrToStringUni(pointer); return string.IsNullOrEmpty(value) ? null : value; }
                finally { GlobalFree(pointer); }
            }
            return new(options[0].Value.Number, Take(1), Take(2), Take(3));
        }
        finally { Marshal.FreeHGlobal(memory); }
    }
}
