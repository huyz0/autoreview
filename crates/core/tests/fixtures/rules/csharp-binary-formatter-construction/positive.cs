using /* platform serializer */ System.Runtime.Serialization.Formatters.Binary;

class SerializerFactory
{
    public object Create() => new BinaryFormatter();
}
