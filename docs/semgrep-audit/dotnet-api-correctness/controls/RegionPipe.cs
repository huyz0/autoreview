using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Threading.Tasks;

namespace Audit.Controls;

public static class RegionPipe
{
    public static void SendAnonymousCulture()
    {
        RegionInfo region = new RegionInfo("US");
        using (AnonymousPipeServerStream transport = new AnonymousPipeServerStream(PipeDirection.Out))
        using (StreamWriter writer = new StreamWriter(transport))
        {
            writer.WriteLine(region); // baseline-region
        }
    }

    public static void SendNamedCulture()
    {
        RegionInfo region = new RegionInfo("US");
        using (NamedPipeClientStream transport = new NamedPipeClientStream(".", "culture-contract", PipeDirection.Out))
        {
            transport.Connect(1000);
            using (StreamWriter writer = new StreamWriter(transport))
            {
                writer.Write(region); // proposed-region
            }
        }
    }

    public static async Task SendCultureAndRegionAsStrings()
    {
        CultureInfo culture = CultureInfo.GetCultureInfo("en-US");
        RegionInfo region = new RegionInfo(culture.Name);
        using (NamedPipeClientStream transport = new NamedPipeClientStream(".", "culture-contract", PipeDirection.Out))
        {
            transport.Connect(1000);
            using (StreamWriter writer = new StreamWriter(transport))
            {
                await writer.WriteLineAsync(culture.Name);
                await writer.WriteLineAsync(region.TwoLetterISORegionName);
            }
        }
    }

    public static void SendFullConstructorRegion()
    {
        RegionInfo region = new RegionInfo("en-US");
        using (AnonymousPipeServerStream transport = new AnonymousPipeServerStream(PipeDirection.Out))
        using (StreamWriter writer = new StreamWriter(transport))
        {
            writer.WriteLine(region); // documented-runtime-region-output
        }
    }

    public static string RenderWithoutIpc()
    {
        RegionInfo region = new RegionInfo("US");
        using var writer = new StringWriter(CultureInfo.InvariantCulture);
        writer.WriteLine(region);
        return writer.ToString();
    }

    public static void SendExplicitIdentifier(CultureInfo culture)
    {
        var region = new RegionInfo("US");
        using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
        using var writer = new StreamWriter(transport);
        writer.WriteLine(region.Name); // proposed-region
        writer.Write(region.ToString()); // proposed-region
        writer.WriteLine(culture.Name);
        writer.WriteLine(region.TwoLetterISORegionName);
    }
}
