using System.Runtime.Serialization.Formatters.Binary;
using /* application serializer alias */ BinaryFormatter = Local.CustomSerializer;

namespace Local
{
    class CustomSerializer {}
}

class SerializerFactory
{
    public object Create() => new BinaryFormatter();
}
