using System.Net;
using System.Text;

namespace Seeker.Core;

public sealed class SubscriptionDownloadException(string failure, int? httpStatus = null, int? redirectHop = null)
    : IOException("Subscription download failed.")
{
    public string Failure { get; } = failure;
    public int? HttpStatus { get; } = httpStatus;
    public int? RedirectHop { get; } = redirectHop;
}

public sealed class SubscriptionDownloader(HttpClient client)
{
    public string? Title { get; private set; }
    private const int MaxBytes = 8_000_000;

    // The supplied client must have automatic redirects disabled.
    public async Task<string> DownloadAsync(Uri uri, CancellationToken cancellationToken = default)
    {
        Title=null;
        for (var hop = 0; hop <= 5; hop++)
        {
            if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length != 0)
                throw new IOException("HTTPS subscription required.");
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.UserAgent.ParseAdd("Throne/1.0");
            HttpResponseMessage response;
            try
            {
                response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException ex) { throw new SubscriptionDownloadException(ex.HttpRequestError.ToString(), (int?)ex.StatusCode, hop); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { throw new SubscriptionDownloadException("Timeout", redirectHop: hop); }
            using (response)
            {
                if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Redirect or
                    HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
                {
                    if (response.Headers.Location is null) throw new IOException("Invalid subscription redirect.");
                    uri = new Uri(uri, response.Headers.Location);
                    continue;
                }
                if (!response.IsSuccessStatusCode)
                    throw new SubscriptionDownloadException("HttpStatus", (int)response.StatusCode, hop);
                if (response.Headers.TryGetValues("profile-title",out var values) && values.FirstOrDefault() is {} title)
                {
                    try
                    {
                        if (title.StartsWith("base64:",StringComparison.OrdinalIgnoreCase))
                            title=Encoding.UTF8.GetString(Convert.FromBase64String(title[7..]));
                        title=title.Trim();
                        if (title.Length is >0 and <=96 && !title.Any(char.IsControl) && !title.Contains("://")) Title=title;
                    }
                    catch (FormatException) { }
                }
                if (response.Content.Headers.ContentLength > MaxBytes) throw new IOException("Subscription too large.");
                using var input = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                using var output = new MemoryStream();
                var buffer = new byte[81920];
                int count;
                while ((count = await input.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) != 0)
                {
                    if (output.Length + count > MaxBytes) throw new IOException("Subscription too large.");
                    output.Write(buffer, 0, count);
                }
                return Encoding.UTF8.GetString(output.ToArray());
            }
        }
        throw new IOException("Too many subscription redirects.");
    }

    public static HttpClient CreateClient() => new(ConnectionOptimizer.Handler(ConnectionOptimizer.Buffered, useProxy: true))
    {
        Timeout = TimeSpan.FromSeconds(30)
    };
}
