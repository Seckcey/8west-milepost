using System;
using System.Runtime.InteropServices;

namespace EightWest.Agent
{
    internal enum FronteraDisplayState { Unknown, Off, On, Dimmed }

    // Whether the PC's display is on, as Windows itself reports it. Also from a service, and while nobody has signed in.
    internal sealed class FronteraDisplayWatch : IDisposable
    {
        private static readonly Guid ConsoleDisplayState = new Guid("6fe69556-704a-47a0-8f24-c28d936fda47");
        private readonly Callback _callback; // Windows calls it as long as this is registered.
        private readonly Action _changed;
        private IntPtr _registration;
        private volatile FronteraDisplayState _state = FronteraDisplayState.Unknown;

        internal FronteraDisplayState State => _state;

        /// <param name="changed">Called on a thread of Windows. It has to return at once.</param>
        internal FronteraDisplayWatch(Action changed)
        {
            _changed = changed;
            _callback = Heard;
            var parameters = new Parameters { Callback = _callback };
            if (PowerSettingRegisterNotification(ConsoleDisplayState, 2, ref parameters, out _registration) != 0) _registration = IntPtr.Zero; // Then it stays unknown.
        }

        private uint Heard(IntPtr context, uint type, IntPtr setting)
        {
            try
            {
                // POWERBROADCAST_SETTING: which one, how many bytes, and the value.
                if (type != 0x8013 || setting == IntPtr.Zero || Marshal.ReadInt32(setting, 16) != 4) return 0;
                var value = Marshal.ReadInt32(setting, 20);
                _state = value == 0 ? FronteraDisplayState.Off : value == 1 ? FronteraDisplayState.On : value == 2 ? FronteraDisplayState.Dimmed : FronteraDisplayState.Unknown;
                _changed();
            }
            catch (Exception) { /* Never into Windows. */ }
            return 0;
        }

        public void Dispose()
        {
            var registration = _registration;
            _registration = IntPtr.Zero;
            if (registration != IntPtr.Zero) PowerSettingUnregisterNotification(registration);
            GC.KeepAlive(_callback);
        }

        private delegate uint Callback(IntPtr context, uint type, IntPtr setting);
        [StructLayout(LayoutKind.Sequential)] private struct Parameters { internal Callback Callback; internal IntPtr Context; }
        [DllImport("powrprof.dll")] private static extern uint PowerSettingRegisterNotification([MarshalAs(UnmanagedType.LPStruct)] Guid setting, uint flags, ref Parameters recipient, out IntPtr registration);
        [DllImport("powrprof.dll")] private static extern uint PowerSettingUnregisterNotification(IntPtr registration);
    }
}
