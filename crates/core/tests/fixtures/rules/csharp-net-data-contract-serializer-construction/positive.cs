using /* platform serializer */ System.Runtime.Serialization;

class SerializerFactory
{
    public object Create() => new NetDataContractSerializer();
}
