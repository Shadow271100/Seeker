using System.Drawing.Imaging;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace Seeker.Desktop;

// The crystal stays fixed. A clockwise mask reveals its original colors.
internal sealed class RingSpectrum : IDisposable
{
    private readonly Bitmap original;
    private readonly int width, height;
    private Bitmap? frame;
    private int frameSize;
    private int[] colored = [], grayPixels = [], output = [], indices = [];
    private float[] angles = [];
    private float lastProgress = -1;

    internal RingSpectrum()
    {
        using var stream = typeof(RingSpectrum).Assembly.GetManifestResourceStream("Seeker.Branding.crystal-ring.png")
            ?? throw new InvalidOperationException("Не найден рисунок кристального кольца.");
        using var loaded = new Bitmap(stream);
        width = loaded.Width; height = loaded.Height;
        original = new Bitmap(width, height, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(original)) g.DrawImageUnscaled(loaded, 0, 0);
        var source = Read(original);
        // Extend the crystal under the face. The face supplies the only inner boundary.
        // The reference bitmap's cutout otherwise shows through at fractional pixel sizes.
        var raw = (int[])source.Clone();
        float cx = width / 2f, cy = height / 2f;
        for (int y = 0; y < height; y++)
            for (int x = 0; x < width; x++)
            {
                float dx = x + .5f - cx, dy = y + .5f - cy;
                float r = MathF.Sqrt(dx*dx + dy*dy);
                if (r < 175 || r > 202) continue;
                int sx = Math.Clamp((int)(cx + dx/r*204), 0, width-1);
                int sy = Math.Clamp((int)(cy + dy/r*204), 0, height-1);
                source[y*width+x] = raw[sy*width+sx];
            }
        Write(original, source);
    }

    internal void Draw(Graphics graphics, RectangleF bounds, float progress)
    {
        progress = Math.Clamp(progress, 0, 1);
        // The largest button is 256 px. Keep a single angle map across resizes.
        EnsureFrame(256);
        if (lastProgress != progress)
        {
            if (progress == 0 || progress == 1)
            {
                Write(frame!, progress == 0 ? grayPixels : colored);
                lastProgress = progress;
                graphics.DrawImage(frame!, bounds);
                return;
            }
            // Feather the advancing edge at the actual display resolution.
            // A hard clip quantizes a slow sweep to whole pixels.
            float feather = Math.Min(.012f, Math.Min(progress, 1-progress));
            for (int j = 0; j < indices.Length; j++)
            {
                int i = indices[j];
                float t = Math.Clamp((progress - angles[j]) / feather, 0, 1);
                t = t*t*(3-2*t);
                int a = grayPixels[i], b = colored[i];
                int r = (int)(((a>>16)&255)*(1-t) + ((b>>16)&255)*t + .5f);
                int g = (int)(((a>>8)&255)*(1-t) + ((b>>8)&255)*t + .5f);
                int blue = (int)((a&255)*(1-t) + (b&255)*t + .5f);
                output[i] = (b & unchecked((int)0xff000000)) | (r<<16) | (g<<8) | blue;
            }
            Write(frame!, output);
            lastProgress = progress;
        }
        graphics.DrawImage(frame!, bounds);
    }

    private void EnsureFrame(int size)
    {
        if (frameSize == size && frame is not null) return;
        frame?.Dispose();
        frameSize = size;
        frame = new Bitmap(size, size, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(frame))
        {
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.DrawImage(original, new Rectangle(0, 0, size, size));
        }
        colored = Read(frame);
        grayPixels = new int[colored.Length];
        output = new int[colored.Length];
        var pixelIndices = new List<int>();
        var pixelAngles = new List<float>();
        for (int y = 0; y < size; y++)
        for (int x = 0; x < size; x++)
        {
            int i = y*size+x, pixel = colored[i], alpha = (int)((uint)pixel >> 24);
            if (alpha == 0) continue;
            int r = (pixel>>16)&255, g = (pixel>>8)&255, b = pixel&255;
            int v = 15 + (((54*r + 183*g + 19*b)>>8)*22 >> 7);
            grayPixels[i] = (alpha<<24) | (v<<16) | ((v+3)<<8) | (v+6);
            double angle = Math.Atan2(x+.5-size/2d, size/2d-y-.5);
            if (angle < 0) angle += 2*Math.PI;
            pixelIndices.Add(i); pixelAngles.Add((float)(angle/(2*Math.PI)));
        }
        indices = pixelIndices.ToArray(); angles = pixelAngles.ToArray(); lastProgress = -1;
    }

    private static int[] Read(Bitmap image)
    {
        var result = new int[image.Width * image.Height];
        var data = image.LockBits(new Rectangle(0, 0, image.Width, image.Height), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            for (int y = 0; y < image.Height; y++)
                Marshal.Copy(IntPtr.Add(data.Scan0, y * data.Stride), result, y * image.Width, image.Width);
        }
        finally { image.UnlockBits(data); }
        return result;
    }

    private static void Write(Bitmap image, int[] pixels)
    {
        var data = image.LockBits(new Rectangle(0, 0, image.Width, image.Height), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
        try
        {
            for (int y = 0; y < image.Height; y++)
                Marshal.Copy(pixels, y * image.Width, IntPtr.Add(data.Scan0, y * data.Stride), image.Width);
        }
        finally { image.UnlockBits(data); }
    }

    public void Dispose() { frame?.Dispose(); original.Dispose(); }
}
