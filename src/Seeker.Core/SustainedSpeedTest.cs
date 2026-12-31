using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace Seeker.Core;

internal sealed record TransferWindow(int FirstMs,int DurationMs,bool Retry)
{
    internal const string Skipped="Скорость пропущена при пинге выше 200 мс";
    internal static TransferWindow? For(double ms,bool force=false)=>ms switch
    {
        <=50=>new(2000,3000,true),
        <=100=>new(1500,2000,true),
        <=150=>new(1200,1500,false),
        <=200=>new(1000,1000,false),
        _=>force?new(1000,1000,false):null
    };
}

public sealed record SustainedSpeedOptions(int Streams = 4, int Seconds = 5,
    long MaxBytes = 768L * 1024 * 1024, int? MaxMbps = null, int ChunkUnitBytes = 1,int InitialBytes=65536)
{
    internal TransferWindow? Window { get; init; }
    internal double? EarlyDownloadFloor { get; init; }
    public long MaximumDirectionBytes => MaxMbps is int rate
        ? Math.Min(MaxBytes, (long)rate * 1_000_000 * Seconds / 8) : MaxBytes;
}
public sealed record SustainedSpeedResult(long Bytes, TimeSpan Elapsed, bool BudgetLimited, bool Partial = false, double? Variation = null)
{
    public double Mbps => SustainedSpeedTest.MegabitsPerSecond(Bytes, Elapsed);
}
public sealed record SustainedSpeedProgress(bool Upload, long Bytes, TimeSpan Elapsed,
    double? LiveMbps = null, bool Finished = false);

// Samples the last second of application bytes. Call from one sampling loop.
public sealed class RollingSpeedMeter
{
    private readonly Queue<(TimeSpan Time, long Bytes)> samples = new([(TimeSpan.Zero, 0)]);
    public double Sample(long bytes, TimeSpan elapsed)
    {
        if (bytes < 0 || elapsed <= samples.Last().Time || bytes < samples.Last().Bytes)
            throw new ArgumentOutOfRangeException();
        samples.Enqueue((elapsed, bytes));
        var cutoff = elapsed - TimeSpan.FromSeconds(1);
        while (samples.Count > 2 && samples.ElementAt(1).Time <= cutoff) samples.Dequeue();
        var first = samples.Peek();
        return SustainedSpeedTest.MegabitsPerSecond(bytes - first.Bytes, elapsed - first.Time);
    }
}

public static class SustainedSpeedTest
{
    private sealed class CountedContent(byte[] payload, int count, Action<int> onWrite) : HttpContent
    {
        public int Sent { get; private set; }
        protected override bool TryComputeLength(out long length) { length = count; return true; }
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken token)
        {
            while (Sent < count)
            {
                int n = Math.Min(65536, count - Sent);
                await stream.WriteAsync(payload.AsMemory(Sent, n), token).ConfigureAwait(false);
                Sent += n;
                onWrite(n);
            }
        }
    }

    public static double MegabitsPerSecond(long bytes, TimeSpan elapsed)
    {
        if (bytes < 0 || elapsed <= TimeSpan.Zero) throw new ArgumentOutOfRangeException();
        return bytes * 8.0 / elapsed.TotalSeconds / 1_000_000;
    }

    // The byte budget applies to one direction, including requests already in flight.
    // Count confirmed uploads and bytes read from successful downloads at the deadline.
    public static async Task<SustainedSpeedResult> MeasureAsync(HttpClient client, bool upload,
        Func<int, int, Uri> endpoint, SustainedSpeedOptions options,
        IProgress<SustainedSpeedProgress>? progress = null, CancellationToken token = default)
    {
        if (options.Streams is < 1 or > 4 || options.Seconds is < 1 or > 10 ||
            options.MaxBytes is < 65536 or > 768L * 1024 * 1024 ||
            options.MaxMbps is < 1 or > 1000 || options.ChunkUnitBytes is < 1 or > 1048576)
            throw new ArgumentOutOfRangeException(nameof(options));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var window=options.Window;
        int duration=Math.Min(options.Seconds*1000,window?.DurationMs??int.MaxValue);
        stop.CancelAfter(window?.FirstMs??(duration+5000));
        int started=0;
        void Started()
        {
            if(window!=null && Interlocked.Exchange(ref started,1)==0)stop.CancelAfter(duration);
        }
        var clock = Stopwatch.StartNew();
        long reserved = 0, received = 0, liveBytes = 0;
        void CountLive(int count) => Interlocked.Add(ref liveBytes, count);
        int limited = 0;
        int partial = 0;
        object gate = new();
        double nextDue = 0;
        (int Count, TimeSpan Delay) Reserve(int wanted)
        {
            lock (gate)
            {
                long remaining = options.MaximumDirectionBytes - reserved;
                if (remaining <= 0)
                {
                    if (reserved >= options.MaxBytes) limited = 1;
                    return (0, TimeSpan.Zero);
                }
                int count = (int)Math.Min(wanted, remaining);
                double delay = 0;
                if (options.MaxMbps is int rate)
                {
                    double bytesPerSecond = rate * 1_000_000.0 / 8;
                    double now = clock.Elapsed.TotalSeconds;
                    double start = Math.Max(now, nextDue);
                    count = (int)Math.Min(count, Math.Max(0, Math.Floor((options.Seconds - start) * bytesPerSecond)));
                    count -= count % options.ChunkUnitBytes;
                    if (count <= 0) return (0, TimeSpan.Zero);
                    nextDue = start + count / bytesPerSecond;
                    delay = nextDue - now;
                }
                count -= count % options.ChunkUnitBytes;
                if (count == 0) return (0, TimeSpan.Zero);
                reserved += count;
                return (count, TimeSpan.FromSeconds(delay));
            }
        }
        Exception? failure = null;
        int sampled = 0;
        async Task Worker(int stream)
        {
            await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
            int size = Math.Max(Math.Clamp(options.InitialBytes,65536,4194304), options.ChunkUnitBytes);
            int maximum = upload ? 4 * 1024 * 1024 : 8 * 1024 * 1024;
            byte[]? payload = upload ? new byte[maximum] : null;
            if (payload is not null) RandomNumberGenerator.Fill(payload);
            int partialRead = 0;
            byte[] buffer = new byte[81920];
            try
            {
                while (window!=null || clock.Elapsed.TotalSeconds < options.Seconds)
                {
                    stop.Token.ThrowIfCancellationRequested();
                    var (count, delay) = Reserve(size);
                    if (count == 0) break;
                    if (delay > TimeSpan.Zero) await Task.Delay(delay, stop.Token).ConfigureAwait(false);
                    var uri = endpoint(stream, count);
                    if (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback)
                        throw new InvalidOperationException("HTTPS endpoint required.");
                    var sample = Stopwatch.StartNew();
                    using var request = new HttpRequestMessage(upload ? HttpMethod.Post : HttpMethod.Get, uri);
                    CountedContent? content = null;
                    if (upload)
                    {
                        request.Content = content = new CountedContent(payload!, count, CountLive);
                        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                    }
                    using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop.Token)
                        .ConfigureAwait(false);
                    response.EnsureSuccessStatusCode();
                    if (content is not null && content.Sent != count)
                        throw new IOException("Incomplete speed-test upload.");
                    if (!upload)
                    {
                        using var body = await response.Content.ReadAsStreamAsync(stop.Token).ConfigureAwait(false);
                        partialRead = 0;
                        while (partialRead < count)
                        {
                            int n = await body.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, count - partialRead)), stop.Token)
                                .ConfigureAwait(false);
                            if (n == 0) throw new IOException("Incomplete speed-test response.");
                            Started();
                            partialRead += n;
                            CountLive(n);
                        }
                    }
                    partialRead = 0;
                    Interlocked.Add(ref received, count);
                    // Allow a slow first block, then stop outstanding requests at the shared deadline.
                    if(upload)Started();
                    if (window==null && options.MaxMbps == null && Interlocked.Exchange(ref sampled, 1) == 0)
                    {
                        var remaining = TimeSpan.FromSeconds(options.Seconds) - clock.Elapsed;
                        stop.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
                    }
                    if (upload && sample.Elapsed.TotalMilliseconds > 700)
                        size = Math.Max(65536, size / 2);
                    else if (sample.Elapsed.TotalMilliseconds < 500) size = Math.Min(maximum, size * 2);
                    else if (sample.Elapsed.TotalSeconds > 2)
                        size = Math.Max(Math.Max(65536, options.ChunkUnitBytes), size / 2);
                }
            }
            catch (Exception ex) when (!token.IsCancellationRequested &&
                ex is HttpRequestException or IOException or OperationCanceledException or TimeoutException)
            {
                // A deadline can interrupt the first download block. Keep substantial
                // body bytes when the measurement window has elapsed. Uploads
                // still require a successful server response.
                if (ex is OperationCanceledException && stop.IsCancellationRequested && !upload && partialRead > 0 &&
                    (Volatile.Read(ref sampled) != 0 || (clock.Elapsed.TotalMilliseconds >= duration && partialRead >= 65536)))
                {
                    Interlocked.Add(ref received, partialRead);
                    Interlocked.Exchange(ref partial, 1);
                }
                Interlocked.CompareExchange(ref failure, ex, null);
            }
            catch { stop.Cancel(); throw; }
        }
        using var reportStop = new CancellationTokenSource();
        double mean=0, sumSquares=0;
        int variationSamples=0;
        async Task SampleLive()
        {
            int slow=0;
            var meter = new RollingSpeedMeter();
            try
            {
                while (true)
                {
                    await Task.Delay(200, reportStop.Token).ConfigureAwait(false);
                    var elapsed = clock.Elapsed;
                    long bytes = Interlocked.Read(ref liveBytes);
                    double live=meter.Sample(bytes, elapsed);
                    // Compare rolling one-second rates after the initial ramp.
                    if (elapsed.TotalSeconds >= 1 && elapsed.TotalSeconds <= duration / 1000.0)
                    {
                        variationSamples++;
                        double delta=live-mean;
                        mean+=delta/variationSamples;
                        sumSquares+=delta*(live-mean);
                    }
                    progress?.Report(new(upload, bytes, elapsed, live));
                    // Only shorten the first attempt. The confirmation runs the full duration.
                    if(!upload && options.EarlyDownloadFloor is >0 and double floor && sampled!=0 &&
                        elapsed.TotalSeconds>=1.6 && elapsed.TotalSeconds<options.Seconds &&
                        live<floor*.5 && MegabitsPerSecond(bytes,elapsed)<floor*.5)
                    {
                        if(++slow>=3) { stop.Cancel(); return; }
                    }
                    else slow=0;
                }
            }
            catch (OperationCanceledException) when (reportStop.IsCancellationRequested) { }
        }
        var sampling = SampleLive();
        try { await Task.WhenAll(Enumerable.Range(0, options.Streams).Select(Worker)).ConfigureAwait(false); }
        finally
        {
            reportStop.Cancel();
            await sampling.ConfigureAwait(false);
        }
        clock.Stop();
        token.ThrowIfCancellationRequested();
        if (received == 0 && failure != null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
        if (received == 0) throw new IOException("No speed-test data transferred.");
        progress?.Report(new(upload, received, clock.Elapsed,
            MegabitsPerSecond(received, clock.Elapsed), Finished: true));
        double? variation=variationSamples>=3 && mean>0
            ? Math.Sqrt(Math.Max(0,sumSquares/variationSamples))/mean : null;
        return new(received, clock.Elapsed, limited != 0, partial != 0, variation);
    }
}
