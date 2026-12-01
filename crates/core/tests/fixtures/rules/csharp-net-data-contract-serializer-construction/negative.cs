using System.Runtime.Serialization;
using /* application serializer alias */ NetDataContractSerializer = Local.CustomSerializer;

namespace Local
{
    class CustomSerializer {}
}

class SerializerFactory
{
    public object Create() => new NetDataContractSerializer();
}
