using System.Diagnostics;
using System.Net;

namespace Seeker.Core;

public sealed record DownloadMeasurement(int Bytes, double ElapsedMs, bool Success);
public sealed record UploadMeasurement(int SubmittedBytes, double ElapsedMs, bool Success)
{
    public double? Mbps => Success && ElapsedMs > 0 ? SubmittedBytes * 8.0 / (ElapsedMs * 1000) : null;
}
// Counts application response bytes read and request bytes handed to HttpClient.
// Protocol overhead and bytes buffered by the network stack are outside this measure.
public sealed class ProbePayloadMeter
{
    private long downloadBytes, uploadSubmittedBytes;
    public long DownloadBytes => Interlocked.Read(ref downloadBytes);
    public long UploadSubmittedBytes => Interlocked.Read(ref uploadSubmittedBytes);
    internal void AddDownload(int bytes) => Interlocked.Add(ref downloadBytes, bytes);
    internal void AddUpload(int bytes) => Interlocked.Add(ref uploadSubmittedBytes, bytes);
}
public sealed record MeasurementBatch(IReadOnlyList<double> LatencyMs, int Failures,
    IReadOnlyList<DownloadMeasurement> Downloads)
{
    public int Successes => LatencyMs.Count;
    public double? MedianMs
    {
        get
        {
            if (LatencyMs.Count == 0) return null;
            var sorted = LatencyMs.Order().ToArray();
            return (sorted[(sorted.Length - 1) / 2] + sorted[sorted.Length / 2]) / 2;
        }
    }
    public double? SpreadMs => LatencyMs.Count == 0 ? null : LatencyMs.Max() - LatencyMs.Min();
}

public static class NetworkMeasurements
{
    public const string DefaultPingUrl = "https://www.gstatic.com/generate_204";
    public static readonly Uri DefaultPing = new(DefaultPingUrl);

    // Exclude the first connection setup from the idle HTTPS samples.
    public static async Task<MeasurementBatch> MeasureIdleAsync(HttpClient client, Uri target,
        CancellationToken token = default, Action<MeasurementBatch>? publish = null)
    {
        async Task<MeasurementBatch?> One()
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try { return await MeasureAsync(client, target, [], 1, 1024, timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { return null; }
        }
        await One().ConfigureAwait(false);
        var samples = new List<double>();
        int failures = 0;
        for (int i = 0; i < 5; i++)
        {
            if (i > 0) await Task.Delay(50, token).ConfigureAwait(false);
            var batch = await One().ConfigureAwait(false);
            if (batch is null) failures++;
            else { samples.AddRange(batch.LatencyMs); failures += batch.Failures; }
            publish?.Invoke(new(samples.ToArray(), failures, []));
            if (failures >= 3) break; // Three successes are no longer possible.
        }
        return new(samples, failures, []);
    }

    // Diagnostic samples include connection and response overhead. Sizes are bounded per request.
    public static async Task<IReadOnlyList<DownloadMeasurement>> CalibrateDownloadAsync(HttpClient client,
        Uri target, Uri download, CancellationToken token = default)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(90));
        var samples = new List<DownloadMeasurement>();
        foreach (var size in new[] { 32768, 262144, 1048576 })
        {
            var batch = await MeasureAsync(client, target, [download], 1, size, budget.Token).ConfigureAwait(false);
            samples.Add(batch.Downloads.Single());
        }
        return samples;
    }

    public static async Task<MeasurementBatch> MeasureAsync(HttpClient client, Uri target,
        IReadOnlyList<Uri> downloads, int attempts = 3, int maxBytes = 262144,
        CancellationToken cancellationToken = default, ProbePayloadMeter? meter = null)
    {
        RequireHttps(target);
        foreach (var uri in downloads) RequireHttps(uri);
        if (attempts is < 1 or > 5 || maxBytes is < 1 or > 1048576 || downloads.Count > 3)
            throw new ArgumentOutOfRangeException(nameof(attempts));
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(45));
        var latency = new List<double>();
        var measured = new List<DownloadMeasurement>();
        int failures = 0;
        for (int i = 0; i < attempts; i++)
        {
            var watch = Stopwatch.StartNew();
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Head, target);
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                    budget.Token).ConfigureAwait(false);
                response.EnsureSuccessStatusCode();
                latency.Add(watch.Elapsed.TotalMilliseconds);
            }
            catch (HttpRequestException) { failures++; }
            catch (OperationCanceledException) when (!budget.IsCancellationRequested) { failures++; }
        }
        foreach (var uri in downloads)
        {
            var watch = Stopwatch.StartNew();
            int bytes = 0;
            try
            {
                using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead,
                    budget.Token).ConfigureAwait(false);
                response.EnsureSuccessStatusCode();
                using var stream = await response.Content.ReadAsStreamAsync(budget.Token).ConfigureAwait(false);
                var buffer = new byte[Math.Min(maxBytes, 81920)];
                while (bytes < maxBytes)
                {
                    int count = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, maxBytes - bytes)),
                        budget.Token).ConfigureAwait(false);
                    if (count == 0) break;
                    bytes += count;
                    meter?.AddDownload(count);
                }
                measured.Add(new(bytes, watch.Elapsed.TotalMilliseconds, true));
            }
            catch (HttpRequestException) { measured.Add(new(bytes, watch.Elapsed.TotalMilliseconds, false)); }
            catch (IOException) { measured.Add(new(bytes, watch.Elapsed.TotalMilliseconds, false)); }
            catch (OperationCanceledException) when (!budget.IsCancellationRequested)
            { measured.Add(new(bytes, watch.Elapsed.TotalMilliseconds, false)); }
        }
        return new(latency, failures, measured);
    }

    public static async Task<bool?> CompareExternalIpsAsync(HttpClient client, Uri first, Uri second,
        CancellationToken token = default)
    {
        RequireHttps(first); RequireHttps(second);
        if (first.Host.Equals(second.Host, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Independent services required.");
        var a = await ReadExternalIpAsync(client, first, token).ConfigureAwait(false);
        var b = await ReadExternalIpAsync(client, second, token).ConfigureAwait(false);
        return a is null || b is null ? null : a.Equals(b);
    }

    public static async Task<IPAddress?> ReadExternalIpAsync(HttpClient client, Uri uri, CancellationToken token,
        ProbePayloadMeter? meter = null)
    {
        RequireHttps(uri);
        using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        var buffer = new byte[129];
        int length = 0, read;
        while (length < buffer.Length &&
               (read = await stream.ReadAsync(buffer.AsMemory(length), token).ConfigureAwait(false)) > 0)
        {
            length += read;
            meter?.AddDownload(read);
        }
        return length <= 128 && IPAddress.TryParse(System.Text.Encoding.ASCII.GetString(buffer, 0, length).Trim(),
            out var ip) ? ip : null;
    }

    public static async Task<double> MeasureUploadAsync(HttpClient client, Uri endpoint, int bytes,
        CancellationToken token = default, ProbePayloadMeter? meter = null)
    {
        RequireHttps(endpoint);
        if (bytes is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(bytes));
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new ByteArrayContent(new byte[bytes])
        };
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        var watch = Stopwatch.StartNew();
        meter?.AddUpload(bytes);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return watch.Elapsed.TotalMilliseconds;
    }

    public static async Task<IReadOnlyList<UploadMeasurement>> MeasureUploadsAsync(HttpClient client,
        IReadOnlyList<Uri> endpoints, int bytes, CancellationToken token = default, ProbePayloadMeter? meter = null)
    {
        if (endpoints.Count > 3 || bytes is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(bytes));
        foreach (var endpoint in endpoints) RequireHttps(endpoint);
        var samples = new List<UploadMeasurement>();
        foreach (var endpoint in endpoints)
        {
            token.ThrowIfCancellationRequested();
            var watch = Stopwatch.StartNew();
            try
            {
                double ms = await MeasureUploadAsync(client, endpoint, bytes, token, meter).ConfigureAwait(false);
                samples.Add(new(bytes, ms, true));
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException ||
                (ex is OperationCanceledException && !token.IsCancellationRequested))
            { samples.Add(new(bytes, watch.Elapsed.TotalMilliseconds, false)); }
        }
        return samples;
    }

    public static async Task<IReadOnlyList<UploadMeasurement>> CalibrateUploadAsync(HttpClient client, Uri endpoint,
        CancellationToken token = default, ProbePayloadMeter? meter = null)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(90));
        var samples = new List<UploadMeasurement>();
        foreach (var size in new[] { 4096, 16384, 65536 })
            samples.Add((await MeasureUploadsAsync(client, [endpoint], size, budget.Token, meter)
                .ConfigureAwait(false)).Single());
        return samples;
    }

    private static void RequireHttps(Uri uri)
    {
        if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length != 0)
            throw new ArgumentException("HTTPS endpoint required.");
    }
}
