using Seeker.Core;

const string key = @"Software\Seeker\Desktop";
if (args is ["write-index", var index])
{
    PortableRegistry.SetValue(key, "Index" + index, int.Parse(index));
    return 0;
}
if (args is ["check-indexes", var count])
{
    return Enumerable.Range(0, int.Parse(count)).All(i => PortableRegistry.GetValue(key, "Index" + i, null) is int n && n == i) ? 0 : 1;
}
if (args is ["write"])
{
    if (PortableRegistry.GetValue(key, "Check", null) is not null) return 1;
    PortableRegistry.SetValue(key, "Check", 42);
    PortableRegistry.SetValue(key, "Bytes", new byte[] { 1, 2, 3 });
    PortableRegistry.SetValue(key, "Strings", new[] { "a", "b" });
    return 0;
}
if (args is ["read"])
{
    return PortableRegistry.GetValue(key, "Check", null) is 42
        && PortableRegistry.GetValue(key, "Bytes", null) is byte[] b && b.SequenceEqual(new byte[] { 1, 2, 3 })
        && PortableRegistry.GetValue(key, "Strings", null) is string[] s && s.SequenceEqual(new[] { "a", "b" })
        ? 0 : 1;
}
return 2;
