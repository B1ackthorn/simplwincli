using System.Reflection;
using Crestron.SimplSharpPro;
[assembly: AssemblyVersion("1.0.0.0")]
namespace Example
{
    public sealed class ControlSystem : CrestronControlSystem
    {
        public ControlSystem() : base() { }
        public override void InitializeSystem() { }
    }
}
