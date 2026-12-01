using /* platform serializer */ System.Web.UI;

class SerializerFactory
{
    public object Create() => new LosFormatter();
}
