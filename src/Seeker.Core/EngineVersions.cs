namespace Seeker.Core;

public static class EngineVersions
{
    private sealed record Build(EngineKind Kind,string Folder,string Version,string Digest,bool Primary=false);
    private static readonly Build[] Known=[
        new(EngineKind.Xray,"xray","26.12.22","ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb",true),
        new(EngineKind.Xray,"xray","26.11.9","1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185"),
        new(EngineKind.SingBox,"sing-box","1.14.11","221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6",true),
        new(EngineKind.SingBox,"sing-box","1.14.10","60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663"),
        new(EngineKind.Mihomo,"mihomo","1.19.36","2f36ba5c4168001334f949a3017a6baed7a31dafe106a0d5ac3f492eb1cebcad",true),
        new(EngineKind.Mihomo,"mihomo","1.19.35","91252a65f22b21fe9185872f38b58e793c994bd2a3749df2327612c827eef292")
    ];
    public static IEnumerable<EngineDefinition> Installed(string vendor) =>
        Known.Where(b=>b.Primary).Select(b=>new EngineDefinition(b.Kind,Path.Combine(vendor,b.Folder,b.Folder+".exe"),b.Digest))
            .Where(d=>File.Exists(d.Executable));
    public static string Version(EngineDefinition d)=>Known.FirstOrDefault(b=>b.Kind==d.Kind &&
        b.Digest.Equals(d.Sha256,StringComparison.OrdinalIgnoreCase))?.Version ?? "custom";
    public static IEnumerable<EngineDefinition> Options(EngineDefinition primary)
    {
        yield return primary;
        if (!Known.Any(b=>b.Primary && b.Kind==primary.Kind && b.Digest.Equals(primary.Sha256,StringComparison.OrdinalIgnoreCase))) yield break;
        foreach (var b in Known.Where(b=>!b.Primary && b.Kind==primary.Kind))
        {
            string file=Path.Combine(Path.GetDirectoryName(Path.GetFullPath(primary.Executable))!,b.Folder+"-"+b.Version+".exe");
            bool valid;
            try { valid=File.Exists(file) && CoreIntegrity.Verify(file,b.Digest); }
            catch(Exception e) when (e is IOException or UnauthorizedAccessException) { valid=false; }
            if (valid) yield return new(b.Kind,file,b.Digest);
        }
    }
    public static EngineDefinition Resolve(EngineDefinition primary,string? digest)
    {
        if (digest==null || digest==primary.Sha256) return primary;
        return Options(primary).FirstOrDefault(d=>d.Sha256==digest) ?? primary;
    }
    internal static EngineDefinition ForServer(ImportedServer server,EngineDefinition d) =>
        !server.ExplicitEndpoint && ServerTuning.Get(server.Id) is {} p && p.Engine==d.Kind ? Resolve(d,p.BuildHash) : d;
}