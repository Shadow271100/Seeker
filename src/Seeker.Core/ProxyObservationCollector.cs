using System.Net;

namespace Seeker.Core;

public sealed class ProxyObservationCollector(HttpClient direct, HttpClient proxy)
{
    // Both clients must disable redirects. Direct means bypassing Seeker's proxy only.
    public async Task<ProxyObservation> CollectAsync(Uri target, Uri control, CancellationToken token = default)
    {
        RequireHttps(target);
        RequireHttps(control);
        if (target.Host.Equals(control.Host, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Independent control host required.");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(10));
        var directTask = Probe(direct, target, true, budget.Token, token);
        var proxyTask = Probe(proxy, target, false, budget.Token, token);
        var controlTask = Probe(direct, control, false, budget.Token, token);
        await Task.WhenAll(directTask, proxyTask, controlTask).ConfigureAwait(false);
        var directResult = await directTask.ConfigureAwait(false);
        var proxyResult = await proxyTask.ConfigureAwait(false);
        var controlResult = await controlTask.ConfigureAwait(false);
        return new(target.IdnHost, DateTimeOffset.UtcNow, directResult.Reachable, proxyResult.Reachable,
            controlResult.Reachable, directResult, proxyResult, controlResult);
    }

    private static async Task<ProbeEvidence> Probe(HttpClient client, Uri uri, bool directCheck,
        CancellationToken budget, CancellationToken caller)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Head, uri);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget)
                .ConfigureAwait(false);
            // Authentication and application errors still prove a direct HTTP response was received.
            bool reachable = directCheck
                ? response.StatusCode != HttpStatusCode.UnavailableForLegalReasons
                : (int)response.StatusCode is >= 200 and < 400;
            return new(reachable, reachable ? ProbeFailure.None : ProbeFailure.Http, (int)response.StatusCode);
        }
        catch (HttpRequestException ex)
        {
            var failure = ex.HttpRequestError switch
            {
                HttpRequestError.NameResolutionError => ProbeFailure.Dns,
                HttpRequestError.ConnectionError => ProbeFailure.Connection,
                HttpRequestError.SecureConnectionError => ProbeFailure.Tls,
                HttpRequestError.HttpProtocolError or HttpRequestError.InvalidResponse => ProbeFailure.Http,
                _ => ProbeFailure.Other
            };
            return new(false, failure, ex.StatusCode is { } status ? (int)status : null);
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested) { return new(false, ProbeFailure.Timeout); }
    }

    private static void RequireHttps(Uri uri)
    {
        if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length != 0)
            throw new ArgumentException("HTTPS endpoint required.");
    }

    public static HttpClient CreateDirectClient() => new(ConnectionOptimizer.Handler(ConnectionOptimizer.Buffered)) { Timeout = TimeSpan.FromSeconds(8) };

    public static HttpClient CreateProxyClient(int loopbackPort) => new(new SocketsHttpHandler
    {
        UseProxy = true, Proxy = new WebProxy(new Uri($"socks5://127.0.0.1:{loopbackPort}")),
        AllowAutoRedirect = false
    }) { Timeout = TimeSpan.FromSeconds(8) };
}
