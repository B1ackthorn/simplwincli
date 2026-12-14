using Crestron.RAD.Common.Enums;
using Crestron.RAD.Common.Interfaces;
using Crestron.RAD.Common.Interfaces.ExtensionDevice;
using Crestron.RAD.DeviceTypes.ExtensionDevice;

namespace ExampleHome
{
    public class ExampleHomeDriver : AExtensionDevice, ICloudConnected
    {
        private const string StatusKey = "status";
        private const string CountKey = "count";
        private const string RefreshCommand = "Refresh";

        private PropertyValue<string> _status;
        private PropertyValue<int> _count;

        public void Initialize()
        {
            _status = CreateProperty<string>(new PropertyDefinition(StatusKey, null, DevicePropertyType.String));
            _count = CreateProperty<int>(new PropertyDefinition(CountKey, null, DevicePropertyType.Int32));
            _status.Value = "Ready";
            _count.Value = 0;
            Commit();
            Connected = true;
        }

        public override void Connect()
        {
            Connected = true;
        }

        public override void Disconnect()
        {
            Connected = false;
        }

        protected override IOperationResult DoCommand(string command, string[] parameters)
        {
            if (command != RefreshCommand)
            {
                return new OperationResult(OperationResultCode.Error, "unknown command");
            }
            _count.Value = _count.Value + 1;
            _status.Value = "Refreshed";
            Commit();
            return new OperationResult(OperationResultCode.Success);
        }

        protected override IOperationResult SetDriverPropertyValue<T>(string propertyKey, T value)
        {
            return new OperationResult(OperationResultCode.Error, "read-only");
        }

        protected override IOperationResult SetDriverPropertyValue<T>(string objectId, string propertyKey, T value)
        {
            return new OperationResult(OperationResultCode.Error, "read-only");
        }
    }
}
