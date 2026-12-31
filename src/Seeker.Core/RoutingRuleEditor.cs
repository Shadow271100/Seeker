using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Seeker.Core;

// Edits only explicit host rules. Other routing settings are preserved.
public sealed class RoutingRuleEditor
{
    private const int MaxBytes = 262144;
    private static readonly string[] HostFields = ["proxyHosts", "directHosts", "relatedHosts", "separateHosts"];
    private JsonObject root;
    private RoutingRuleEditor(JsonObject root) => this.root = root;

    public static RoutingRuleEditor Parse(string json)
    {
        if (Encoding.UTF8.GetByteCount(json) > MaxBytes) throw new FormatException("Routing file too large.");
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
        static void CheckDuplicates(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name)) throw new FormatException("Duplicate property.");
                    CheckDuplicates(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
                foreach (var item in element.EnumerateArray()) CheckDuplicates(item);
        }
        CheckDuplicates(document.RootElement);
        var root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 16 }) as JsonObject
            ?? throw new FormatException("Routing object required.");
        Validate(root);
        return new(root);
    }

    public static RoutingRuleEditor Load(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var bytes = new byte[MaxBytes + 1];
        int length = 0, count;
        while (length < bytes.Length && (count = file.Read(bytes, length, bytes.Length - length)) != 0) length += count;
        if (length > MaxBytes) throw new FormatException("Routing file too large.");
        return Parse(new UTF8Encoding(false, true).GetString(bytes, 0, length).TrimStart('\uFEFF'));
    }

    private static JsonArray Array(JsonObject obj, string field) =>
        !obj.ContainsKey(field) ? new JsonArray() :
        obj[field] as JsonArray ?? throw new FormatException("Expected rule array.");

    private static string Host(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var name) && name is not null
            ? RoutingHost.Normalize(name) : throw new FormatException("Expected host.");

    private static (string, string) Pair(string first, string second)
    {
        first = RoutingHost.Normalize(first);
        second = RoutingHost.Normalize(second);
        int order = StringComparer.Ordinal.Compare(first, second);
        if (order == 0) throw new ArgumentException("Distinct hosts required.");
        return order < 0 ? (first, second) : (second, first);
    }

    private static HashSet<string> Hosts(JsonObject obj, string field)
    {
        var array = Array(obj, field);
        if (array.Count > 4096) throw new FormatException("Too many hosts.");
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in array)
            if (!result.Add(Host(item))) throw new FormatException("Duplicate host.");
        return result;
    }

    private static HashSet<(string, string)> Pairs(JsonObject obj, string field)
    {
        var array = Array(obj, field);
        if (array.Count > 1024) throw new FormatException("Too many host pairs.");
        var result = new HashSet<(string, string)>();
        foreach (var item in array)
        {
            if (item is not JsonArray pair || pair.Count != 2 || !result.Add(Pair(Host(pair[0]), Host(pair[1]))))
                throw new FormatException("Invalid or duplicate host pair.");
        }
        return result;
    }

    internal bool IsSeparated(string first,string second)
    {
        static bool Matches(string h,string root)=>h==root || h.EndsWith("."+root,StringComparison.Ordinal);
        return Pairs(root,"separateHosts").Any(p=>Matches(first,p.Item1)&&Matches(second,p.Item2) ||
            Matches(first,p.Item2)&&Matches(second,p.Item1));
    }

    public string[] AutomaticDomains(string host)=>ServiceDomains(host,this);

    internal static string[] ServiceDomains(string host,RoutingRuleEditor? editor)
    {
        if(editor==null)return [];
        static bool Matches(string h,string root)=>h==root || h.EndsWith("."+root,StringComparison.Ordinal);
        var result=new HashSet<string>(StringComparer.Ordinal);
        foreach(var (a,b) in Pairs(editor.root,"relatedHosts"))
        {
            if(Matches(host,a)){result.Add(a);result.Add(b);}
            if(Matches(host,b)){result.Add(a);result.Add(b);}
        }
        foreach(var (a,b) in Pairs(editor.root,"separateHosts"))
        {
            if(Matches(host,a))result.RemoveWhere(x=>Matches(x,b)||Matches(b,x));
            if(Matches(host,b))result.RemoveWhere(x=>Matches(x,a)||Matches(a,x));
        }
        return result.Where(x=>!System.Net.IPAddress.TryParse(x,out _)).ToArray();
    }

    private static void Validate(JsonObject obj)
    {
        if (!obj.ContainsKey("proxyHosts")) throw new FormatException("proxyHosts required.");
        var proxy = Hosts(obj, "proxyHosts");
        var direct = Hosts(obj, "directHosts");
        var related = Pairs(obj, "relatedHosts");
        var separate = Pairs(obj, "separateHosts");
        if (proxy.Overlaps(direct) || related.Overlaps(separate)) throw new FormatException("Conflicting rules.");
        var all = proxy.Concat(direct).Concat(related.Concat(separate).SelectMany(p => new[] { p.Item1, p.Item2 }));
        if (all.Distinct(StringComparer.Ordinal).Count() > 4096) throw new FormatException("Too many hosts.");
    }

    private static JsonArray HostArray(IEnumerable<string> hosts) =>
        new(hosts.Order(StringComparer.Ordinal).Select(h => (JsonNode?)JsonValue.Create(h)).ToArray());
    private static JsonArray PairArray(IEnumerable<(string, string)> pairs) =>
        new(pairs.OrderBy(p => p.Item1, StringComparer.Ordinal).ThenBy(p => p.Item2, StringComparer.Ordinal)
            .Select(p => (JsonNode?)new JsonArray(JsonValue.Create(p.Item1), JsonValue.Create(p.Item2))).ToArray());

    private void Edit(Action<JsonObject> change)
    {
        var copy = root.DeepClone().AsObject();
        change(copy);
        Validate(copy);
        root = copy;
    }

    public void SetOverride(string host, bool? proxy)
    {
        host = RoutingHost.Normalize(host);
        Edit(obj =>
        {
            var proxied = Hosts(obj, "proxyHosts");
            var direct = Hosts(obj, "directHosts");
            proxied.Remove(host);
            direct.Remove(host);
            if (proxy == true) proxied.Add(host);
            if (proxy == false) direct.Add(host);
            obj["proxyHosts"] = HostArray(proxied);
            obj["directHosts"] = HostArray(direct);
        });
    }

    public void SetRelation(string first, string second, bool? related)
    {
        var pair = Pair(first, second);
        Edit(obj =>
        {
            var merged = Pairs(obj, "relatedHosts");
            var separate = Pairs(obj, "separateHosts");
            merged.Remove(pair);
            separate.Remove(pair);
            if (related == true) merged.Add(pair);
            if (related == false) separate.Add(pair);
            obj["relatedHosts"] = PairArray(merged);
            obj["separateHosts"] = PairArray(separate);
        });
    }

    public string ToJson() => root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    public RoutingRules CreateRules()
    {
        var rules = new RoutingRules();
        foreach (var host in Hosts(root, "proxyHosts")) rules.SetOverride(host, true);
        foreach (var host in Hosts(root, "directHosts")) rules.SetOverride(host, false);
        foreach (var (first, second) in Pairs(root, "relatedHosts")) rules.Merge(first, second);
        foreach (var (first, second) in Pairs(root, "separateHosts")) rules.Separate(first, second);
        return rules;
    }

    public string ListJson()
    {
        var result = new JsonObject();
        foreach (var field in HostFields) result[field] = Array(root, field).DeepClone();
        return result.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    public void SaveNew(string path)
    {
        var bytes = new UTF8Encoding(false, true).GetBytes(ToJson());
        if (bytes.Length > MaxBytes) throw new FormatException("Routing file too large.");
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        file.Write(bytes);
        file.Flush(flushToDisk: true);
    }
}
