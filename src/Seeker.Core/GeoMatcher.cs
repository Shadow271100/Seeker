using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Seeker.Core;

// Read just the selected record from local GeoIP/GeoSite protobuf lists.
internal static class GeoMatcher
{
    static long End(BinaryReader b)
    {
        int count=b.Read7BitEncodedInt();
        var end=b.BaseStream.Position+count;
        if(count<0 || end>b.BaseStream.Length) throw new InvalidDataException();
        return end;
    }
    static string Read(BinaryReader b)
    {
        int n=b.Read7BitEncodedInt();
        if(n<1||n>8192) throw new InvalidDataException();
        return Encoding.UTF8.GetString(b.ReadBytes(n));
    }
    public static JsonArray Load(string? directory,string kind,string code)
    {
        if(directory==null) throw new InvalidDataException();
        using var b = new BinaryReader(File.OpenRead(Path.Combine(directory,kind+".dat")));
        while(b.BaseStream.Position<b.BaseStream.Length)
        {
            if(b.ReadByte()!=10) throw new InvalidDataException();
            var end=End(b);
            if(b.ReadByte()!=10) throw new InvalidDataException();
            if(!Read(b).Equals(code,StringComparison.OrdinalIgnoreCase)) { b.BaseStream.Position=end; continue; }
            var fields = new Dictionary<string,JsonArray>();
            while(b.BaseStream.Position<end)
            {
                if(b.ReadByte()!=18) throw new InvalidDataException();
                var limit=End(b);
                if(limit>end) throw new InvalidDataException();
                string key,value;
                if(kind=="geoip")
                {
                    if(b.ReadByte()!=10) throw new InvalidDataException();
                    int size=b.ReadByte();
                    if(size is not (4 or 16)) throw new InvalidDataException();
                    var address=new IPAddress(b.ReadBytes(size));
                    var prefix=b.BaseStream.Position==limit ? 0 : b.ReadByte()==16 ? b.Read7BitEncodedInt() : throw new InvalidDataException();
                    key="ip_cidr"; value=address+"/"+prefix;
                }
                else
                {
                    int type=0,tag=b.ReadByte();
                    if(tag==8) { type=b.Read7BitEncodedInt();tag=b.ReadByte(); }
                    if(tag!=18) throw new InvalidDataException();
                    value=Read(b);
                    key=type switch { 0=>"domain_keyword",1=>"domain_regex",2=>"domain_suffix",3=>"domain",_=>throw new InvalidDataException() };
                }
                if(b.BaseStream.Position>limit) throw new InvalidDataException();
                b.BaseStream.Position=limit;
                if(!fields.TryGetValue(key,out var items)) fields[key]=items=new JsonArray();
                items.Add(value);
            }
            if(fields.Count==0) throw new InvalidDataException();
            return new JsonArray(fields.Select(p=>(JsonNode)new JsonObject { [p.Key]=p.Value }).ToArray());
        }
        throw new SystemTunException("Категория отсутствует в базе Geo.");
    }
}
