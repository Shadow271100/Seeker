using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public sealed class CatalogStore(ISecretProtector protector)
{
    private static readonly byte[] Magic = "SEEKER1"u8.ToArray();
    private const int MaxBytes = 16_000_000;

    // Backup and restore use the same validated, encrypted format. Existing files are never replaced.
    public void CopyValidated(string source, string destination)
    {
        string target = Path.GetFullPath(destination);
        string temporary = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
        bool created = false;
        try
        {
            using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                       81920, FileOptions.WriteThrough))
            {
                created = true;
                if (input.Length < Magic.Length || input.Length > MaxBytes) throw new IOException("Invalid catalog size.");
                var buffer = new byte[81920];
                long total = 0;
                int count;
                while ((count = input.Read(buffer)) != 0)
                {
                    total += count;
                    if (total > MaxBytes) throw new IOException("Invalid catalog size.");
                    output.Write(buffer, 0, count);
                }
                output.Flush(true);
            }
            _ = Load(temporary);
            File.Move(temporary, target, overwrite: false);
            created = false;
        }
        finally { if (created && File.Exists(temporary)) File.Delete(temporary); }
    }

    // The caller chooses an existing directory. Replacement occurs in the same directory.
    public void Save(string path, SubscriptionCatalog catalog, bool overwrite = true)
    {
        if (catalog.Servers.Count > 10_000) throw new IOException("Catalog too large.");
        var entries = new JsonArray();
        foreach (var server in catalog.Servers)
        {
            var preference = catalog.GetPreferences(server.Id);
            entries.Add(new JsonObject
            {
                ["name"] = server.Name, ["outbound"] = server.CreateXrayOutbound(),
                ["enabled"] = preference.Enabled, ["priority"] = preference.Priority
            });
        }
        var sources = new JsonArray(catalog.Sources.Select(s => (JsonNode)new JsonObject
        {
            ["id"] = s.Id, ["url"] = s.Url.AbsoluteUri, ["title"]=s.Title
        }).ToArray());
        var sourceProfiles = new JsonObject();
        foreach (var pair in catalog.SourceProfiles)
            sourceProfiles[pair.Key] = new JsonArray(pair.Value.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(new JsonObject
        {
            ["version"] = 1, ["entries"] = entries, ["sources"] = sources,
            ["manualIds"] = new JsonArray(catalog.ManualIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
            ["excludedIds"] = new JsonArray(catalog.ExcludedIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
            ["sourceProfiles"] = sourceProfiles
        });
        byte[] encrypted;
        try
        {
            if (plaintext.Length > MaxBytes - 1024) throw new IOException("Catalog too large.");
            encrypted = protector.Protect(plaintext);
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
        if (encrypted.Length + Magic.Length > MaxBytes) throw new IOException("Catalog too large.");
        string fullPath = Path.GetFullPath(path);
        string temporary = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        bool created = false;
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                       81920, FileOptions.WriteThrough))
            {
                created = true;
                file.Write(Magic);
                file.Write(encrypted);
                file.Flush(true);
            }
            File.Move(temporary, fullPath, overwrite);
            created = false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encrypted);
            if (created && File.Exists(temporary)) File.Delete(temporary);
        }
    }

    public SubscriptionCatalog Load(string path)
    {
        var info = new FileInfo(path);
        if (info.Length < Magic.Length || info.Length > MaxBytes) throw new IOException("Invalid catalog size.");
        var data = File.ReadAllBytes(path);
        if (data.Length < Magic.Length || data.Length > MaxBytes || !data.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new IOException("Invalid catalog header.");
        byte[] plaintext = protector.Unprotect(data[Magic.Length..]);
        try
        {
            var root = JsonNode.Parse(plaintext, documentOptions: new JsonDocumentOptions { MaxDepth = 48 }) as JsonObject
                ?? throw new IOException("Invalid catalog.");
            if (root["version"]?.GetValue<int>() != 1 || root["entries"] is not JsonArray entries ||
                entries.Count > 10_000) throw new IOException("Unsupported catalog.");
            var catalog = new SubscriptionCatalog();
            if (root["sources"] is JsonArray sources)
            {
                if (sources.Count > 100) throw new IOException("Invalid subscription sources.");
                var parsed = new List<SubscriptionSource>();
                foreach (var source in sources)
                {
                    if (source is not JsonObject item || item["id"]?.GetValue<string>() is not { } id ||
                        !Uri.TryCreate(item["url"]?.GetValue<string>(), UriKind.Absolute, out var url))
                        throw new IOException("Invalid subscription source.");
                    parsed.Add(new(id, url){Title=item["title"]?.GetValue<string>()});
                }
                catalog.SetSources(parsed);
            }
            var servers = new List<ImportedServer>();
            var preferences = new Dictionary<string, ServerPreferences>();
            foreach (var entry in entries)
            {
                if (entry is not JsonObject obj || obj["outbound"] is not JsonObject outbound)
                    throw new IOException("Invalid catalog entry.");
                var config = new JsonObject
                {
                    ["remarks"] = obj["name"]?.DeepClone(),
                    ["outbounds"] = new JsonArray(outbound.DeepClone())
                };
                var imported = XraySubscriptionImporter.Parse(config.ToJsonString());
                if (imported.Invalid != 0 || imported.Servers.Count != 1) throw new IOException("Invalid catalog entry.");
                var server = imported.Servers[0];
                servers.Add(server);
                preferences[server.Id] = new(obj["enabled"]?.GetValue<bool>() ?? true,
                    obj["priority"]?.GetValue<int>() ?? 0);
            }
            catalog.Replace(servers);
            foreach (var pair in preferences) catalog.SetPreferences(pair.Key, pair.Value);
            static string[] ReadIds(JsonNode? node)
            {
                if (node is not JsonArray array || array.Count > 10_000) throw new IOException("Invalid catalog edits.");
                return array.Select(n => n?.GetValue<string>() ?? throw new IOException("Invalid catalog edits.")).ToArray();
            }
            if (root["manualIds"] is not null || root["excludedIds"] is not null)
                catalog.SetLocalEdits(ReadIds(root["manualIds"]), ReadIds(root["excludedIds"]));
            else if (catalog.Sources.Count == 0)
                catalog.SetLocalEdits(catalog.Servers.Select(s => s.Id), []);
            if (root["sourceProfiles"] is JsonObject profiles)
                catalog.SetSourceProfiles(profiles.Select(p => new KeyValuePair<string, string[]>(p.Key, ReadIds(p.Value))));
            return catalog;
        }
        catch (JsonException) { throw new IOException("Invalid catalog."); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
}
