using System.Reflection;
[assembly: AssemblyVersion("1.0.0.0")]
namespace Example
{
    public class ExampleMath
    {
        public ExampleMath() { }
        public ushort Add(ushort a, ushort b) { return (ushort)(a + b); }
    }
}
