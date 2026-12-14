using System.Reflection;
using System.Runtime.Versioning;
using Crestron.SimplSharp;
using Crestron.SimplSharpPro;

[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: TargetFramework(".NETFramework,Version=v4.7.2", FrameworkDisplayName = ".NET Framework 4.7.2")]

namespace ExamplePro
{
    public sealed class ControlSystem : CrestronControlSystem
    {
        private CTimer heartbeat;
        private int beats;

        public ControlSystem() : base() { }

        public override void InitializeSystem()
        {
            CrestronConsole.PrintLine("EXAMPLE-PRO started");
            ErrorLog.Notice("EXAMPLE-PRO started");
            heartbeat = new CTimer(Beat, null, 5000, 5000);
        }

        private void Beat(object unused)
        {
            beats++;
            CrestronConsole.PrintLine("EXAMPLE-PRO heartbeat {0}", beats);
        }
    }
}
