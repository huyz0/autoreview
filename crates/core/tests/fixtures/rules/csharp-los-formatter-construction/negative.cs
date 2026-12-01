using System.Web.UI;
using /* application serializer alias */ LosFormatter = Local.CustomSerializer;

namespace Local
{
    class CustomSerializer {}
}

class SerializerFactory
{
    public object Create() => new LosFormatter();
}
