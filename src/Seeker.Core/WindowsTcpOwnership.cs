using System.Net;
using System.Runtime.InteropServices;

namespace Seeker.Core;

// Read the IPv4 connection table while the connected socket remains open.
public static class WindowsTcpOwnership
{
    private const uint InsufficientBuffer = 122;
    private const int AfInet = 2, OwnerPidAll = 5, Established = 5, RowSize = 24;
    private const int MaxTableBytes = 16_000_000;

    public static bool OwnsConnection(int processId, IPEndPoint local, IPEndPoint remote)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (processId <= 0 || !local.Address.Equals(IPAddress.Loopback) || !remote.Address.Equals(IPAddress.Loopback))
            return false;
        uint address = BitConverter.ToUInt32(IPAddress.Loopback.GetAddressBytes());
        uint size = 0;
        uint status = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, OwnerPidAll, 0);
        if (status != InsufficientBuffer || size < 4 || size > MaxTableBytes)
            throw new IOException("Cannot read Windows TCP ownership table.");
        for (int attempt = 0; attempt < 4; attempt++)
        {
            int capacity = checked((int)size);
            var buffer = Marshal.AllocHGlobal(capacity);
            try
            {
                status = GetExtendedTcpTable(buffer, ref size, false, AfInet, OwnerPidAll, 0);
                if (status == InsufficientBuffer)
                {
                    if (size > MaxTableBytes || size < 4) break;
                    continue;
                }
                if (status != 0 || size > capacity) break;
                int count = Marshal.ReadInt32(buffer);
                if (count < 0 || count > (capacity - 4) / RowSize) break;
                for (int i = 0; i < count; i++)
                {
                    int offset = 4 + i * RowSize;
                    uint state = unchecked((uint)Marshal.ReadInt32(buffer, offset));
                    uint localAddress = unchecked((uint)Marshal.ReadInt32(buffer, offset + 4));
                    uint localPort = unchecked((uint)Marshal.ReadInt32(buffer, offset + 8));
                    uint remoteAddress = unchecked((uint)Marshal.ReadInt32(buffer, offset + 12));
                    uint remotePort = unchecked((uint)Marshal.ReadInt32(buffer, offset + 16));
                    uint owner = unchecked((uint)Marshal.ReadInt32(buffer, offset + 20));
                    if (state == Established && owner == processId && localAddress == address && remoteAddress == address &&
                        HostPort(localPort) == local.Port && HostPort(remotePort) == remote.Port) return true;
                }
                return false;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new IOException("Cannot read Windows TCP ownership table.");
    }

    private static ushort HostPort(uint port) => unchecked((ushort)IPAddress.NetworkToHostOrder((short)(port & 0xffff)));

    [DllImport("iphlpapi.dll", SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool sort, int addressFamily, int tableClass, uint reserved);
}
