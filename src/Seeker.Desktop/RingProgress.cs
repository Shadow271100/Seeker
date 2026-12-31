namespace Seeker.Desktop;

// Time is supplied by the caller so transitions can be tested without waiting.
internal sealed class RingProgress
{
    private float from, target;
    private double started, duration, reverseAt = double.PositiveInfinity;
    private double? lastFollow;
    internal float Value { get; private set; }
    internal bool Finishing { get; private set; }
    internal bool Active => duration > 0 || !double.IsPositiveInfinity(reverseAt);

    internal void Snap(float value)
    {
        Value = from = target = Math.Clamp(value, 0, 1);
        duration = 0;
        lastFollow = null;
        reverseAt = double.PositiveInfinity;
        Finishing = false;
    }

    internal void Set(float value, double now)
    {
        Advance(now);
        lastFollow = null;
        value = Math.Clamp(value, 0, 1);
        if (value == target) return;
        from = Value; target = value; started = now;
        duration = target < from ? 550 : 260;
    }

    internal void Follow(float value, double now)
    {
        Advance(now);
        double dt = lastFollow is double last ? Math.Clamp(now-last, 0, 100) : 16;
        lastFollow = now;
        duration = 0;
        float amount = (float)(1 - Math.Exp(-dt / 380));
        Value += (Math.Clamp(value, 0, 1) - Value) * amount;
        from = target = Value;
    }

    internal void Finish(bool keep, double now, bool fromScan = false)
    {
        Finishing = !keep;
        Set(1, now);
        if (fromScan && duration > 0) duration = Math.Max(260, (1 - Value) * 2100);
        reverseAt = keep ? double.PositiveInfinity : now + duration + 180;
    }

    internal void Clear(double now)
    {
        Finishing = false;
        reverseAt = double.PositiveInfinity;
        Set(0, now);
    }

    internal void Advance(double now)
    {
        if (duration > 0)
        {
            float t = (float)Math.Clamp((now - started) / duration, 0, 1);
            float smooth = t*t*(3-2*t);
            Value = from + (target-from)*smooth;
            if (t >= 1) { Value = target; duration = 0; }
        }
        if (now >= reverseAt)
        {
            reverseAt = double.PositiveInfinity;
            Finishing = false;
            from = Value; target = 0; started = now; duration = 550;
        }
    }
}

internal sealed class ScanRingProgress
{
    internal static double Now => System.Diagnostics.Stopwatch.GetTimestamp() *
        (1000d / System.Diagnostics.Stopwatch.Frequency);
    private double? last;
    private double expected, distance, elapsed, speed, phaseLimit, phaseRate;
    private int speedCount, speedDone;
    private double phaseStart, phaseEnd;
    private int serverCount = 1, concurrency = 1;
    private const double ProbeSeconds = 5;
    private double budget = 600;
    private int passes = 1, pass, phaseOrder = -1;

    internal void Reset(int totalPasses = 1, double? timestamp = null, bool automatic = false, int servers = 1)
    {
        passes = Math.Max(1, totalPasses);
        pass = 0;
        phaseOrder = -1;
        expected = distance = elapsed = 0;
        budget = (automatic ? 300d : 600d) * passes;
        last = timestamp ?? Now;
        speedCount = speedDone = 0;
        serverCount = Math.Max(1, servers);
        concurrency = automatic ? 2 : 1;
        phaseStart = phaseEnd = 0;
        speed = phaseRate = .008 / passes;
        phaseLimit = .12 / passes;
    }

    internal float Report(Seeker.Core.ScanProgress p, double? timestamp = null)
    {
        float current = Sample(timestamp ?? Now);
        int order = p.Phase switch
        {
            "baseline" => 0, "latency" or "pingOnly" => 1,
            "full" => 2, "speed" or "speedOnly" => 3, _ => -1
        };
        if (order < 0) return current;
        int count = Math.Max(1, p.Total);
        int completed = Math.Clamp(p.Completed, 0, count);
        if (order < phaseOrder)
        {
            pass = Math.Min(pass + 1, passes - 1);
            phaseEnd = 0;
        }
        if (order == 1) serverCount = count;
        int candidates = order >= 2 ? count : serverCount;
        // Latency runs sequentially. Full checks may run in parallel, speed
        // tests run sequentially and the scanner selects at most 20 servers.
        double latency = serverCount * 1.1;
        double full = Math.Ceiling((double)candidates / concurrency) * 4;
        double transfer = Math.Min(20, candidates) * (2 * ProbeSeconds + 4);
        double seconds = order switch { 0 => 20, 1 => latency, 2 => full, _ => transfer };
        if (order != phaseOrder)
        {
            bool single = p.Phase is "speedOnly" or "pingOnly";
            phaseStart = phaseEnd;
            if (phaseOrder < 0 && order > 0 && !single)
            {
                double prior = 20 + (order >= 2 ? latency : 0) + (order >= 3 ? full : 0);
                phaseStart = prior / (prior + seconds + (order < 2 ? full : 0) + (order < 3 ? transfer : 0));
            }
            double remaining = seconds + (order == 0 ? latency : 0) +
                (order < 2 ? full : 0) + (order < 3 ? transfer : 0);
            phaseEnd = single || order == 3 ? 1 : phaseStart + (1 - phaseStart) * seconds / remaining;
            phaseOrder = order;
        }
        double start = phaseStart, span = phaseEnd - phaseStart;
        if (order == 3) { speedCount = count; speedDone = completed; }
        // Keep the remaining servers' arcs unavailable until their turn.
        expected = Math.Max(expected, (pass + start + span * completed / count) / passes);
        double lead = order == 3 ? .08 : 1;
        phaseLimit = (pass + start + span * Math.Min(count, completed + lead) / count) / passes;
        phaseRate = span / (seconds * passes);
        return current;
    }

    internal void Transfer(Seeker.Core.SustainedSpeedProgress sample, double? timestamp = null)
    {
        if (phaseOrder != 3 || speedDone >= speedCount) return;
        Sample(timestamp ?? Now);
        double fraction = sample.Finished ? 1 : Math.Clamp(sample.Elapsed.TotalSeconds / ProbeSeconds, 0, 1);
        double completed = (speedDone + ((sample.Upload ? 1 : 0) + fraction) / 2) / speedCount;
        double span = phaseEnd - phaseStart;
        expected = Math.Max(expected, (pass + phaseStart + span * completed) / passes);
        double next = Math.Min(completed + .08 / speedCount, (speedDone + 1d) / speedCount);
        phaseLimit = Math.Max(phaseLimit, (pass + phaseStart + span * next) / passes);
    }

    internal float Sample(double now)
    {
        last ??= now;
        double dt = Math.Max(0, now - last.Value) / 1000;
        last = Math.Max(now, last.Value);
        elapsed += dt;
        double t = elapsed / budget;
        double timed = .30 * Math.Min(t, 1) + .15 * (1 - Math.Exp(-6 * t));
        if (t > 1) timed += .02 * (1 - 1 / Math.Sqrt(1 + 30 * (t - 1)));
        while (dt > 0 && distance < phaseLimit)
        {
            double step = Math.Min(dt, .1);
            double gap = phaseLimit - distance;
            double desired = Math.Min(Math.Min(.04, gap / 1.8),
                Math.Min(phaseRate, gap / 6) + Math.Max(0, expected-distance) / 3);
            double blend = 1 - Math.Exp(-step / .55);
            distance += Math.Min(gap, desired * step + (speed - desired) * .55 * blend);
            speed += (desired - speed) * blend;
            dt -= step;
            if (phaseLimit - distance < 1e-10) { distance = phaseLimit; speed = 0; }
        }
        return (float)(.53 * distance + timed);
    }
}
