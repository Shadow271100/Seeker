using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private async Task<bool?> CompareRelayAsync(ImportedServer server, EngineDefinition engine, ServerMeasurement sample, CancellationToken token)
    {
        try
        {
            await using var core = await XrayProcess.StartAsync(engine.Executable, Path.GetDirectoryName(engine.Executable)!,
                server, engine.Sha256, token, engine:engine.Kind,physicalInterface:routeProfile?.Name??throw new IOException("Нет физического маршрута."));
            var result = await ConnectionOptimizer.CompareAsync(
                [sample.MeasuredSite ?? SpeedSite.Cloudflare, SpeedSite.Moscow, SpeedSite.Clouvider],
                (site,i) =>
                {
                    StatusText = $"Локальный прокси, {site}, замер {i+1} из 4";
                    return ConnectionOptimizer.MeasureAsync(i is 1 or 2, token, core.Endpoint, site,
                        sample.PingTarget ?? NetworkMeasurements.DefaultPing);
                }, token);
            return result?.Tuned;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or System.Net.Sockets.SocketException ||
            ex is OperationCanceledException && !token.IsCancellationRequested) { return null; }
    }

}
