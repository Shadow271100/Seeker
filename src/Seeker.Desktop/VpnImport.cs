using Seeker.Core;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using ZXing;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private static string ReadQr(Image image)
    {
        if ((long)image.Width * image.Height > 24000000) throw new System.FormatException();
        using var bitmap = new Bitmap(image.Width, image.Height, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bitmap))
        {
            g.Clear(Color.White);
            g.DrawImageUnscaled(image, 0, 0);
        }
        var pixels = new byte[bitmap.Width * bitmap.Height * 4];
        var data = bitmap.LockBits(new Rectangle(0, 0, bitmap.Width, bitmap.Height),
            ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try { Marshal.Copy(data.Scan0, pixels, 0, pixels.Length); }
        finally { bitmap.UnlockBits(data); }
        var reader = new BarcodeReaderGeneric { AutoRotate = true };
        reader.Options.PossibleFormats = [BarcodeFormat.QR_CODE];
        reader.Options.TryHarder = true;
        return reader.Decode(pixels, bitmap.Width, bitmap.Height, RGBLuminanceSource.BitmapFormat.BGRA32)?.Text
            ?? throw new System.FormatException();
    }

    private Action ImportPage(Fields body, string label)
    {
        bool link = label == "Ссылка", qr = label == "QR-код";
        body.LabelLine(link ? "Сервер или подписка" : qr ? "Изображение с QR-кодом" : "Файл конфигурации", true);
        var input = body.Field(link ? "Вставьте ссылку на сервер или HTTPS-адрес подписки" :
            qr ? "PNG, JPEG, BMP или GIF до 16 МБ" : "JSON, TXT, CONF или Base64 до 16 МБ", "");
        input.UseSystemPasswordChar = link;
        if (link)
        {
            var show = body.Check("Показать ссылку", false);
            show.CheckedChanged += (_, _) => input.UseSystemPasswordChar = !show.Checked;
        }
        else
        {
            var browse = body.Add(PageButton(qr ? "Выбрать изображение…" : "Выбрать файл…"));
            browse.Click += (_, _) =>
            {
                using var picker = new OpenFileDialog { Title = browse.Text, CheckFileExists = true,
                    Filter = qr ? "Изображение|*.png;*.jpg;*.jpeg;*.bmp;*.gif" : "Конфигурации|*.json;*.txt;*.conf;*.b64|Все файлы|*.*" };
                if (picker.ShowDialog(this) == DialogResult.OK) input.Text = picker.FileName;
            };
        }
        var feedback = body.Add(new Label { ForeColor = DashboardTheme.Teal });
        return () =>
        {
            string value = input.Text.Trim();
            if (value.Length == 0) { input.Focus(); feedback.Text = link ? "Вставьте ссылку." : "Выберите файл."; body.PerformLayout(); return; }
            importing = true;
            body.Enabled = false;
            Run(async () =>
            {
                bool success = false;
                try
                {
                    string text = value;
                    if (!link)
                    {
                        if (new FileInfo(value).Length > 16 * 1024 * 1024) throw new System.FormatException();
                        if (qr) { using var image = Image.FromFile(value); text = ReadQr(image); }
                        else text = await File.ReadAllTextAsync(value, operation!.Token);
                    }
                    success = await ImportVpnAsync(text, link);
                    if (!success) feedback.Text = "Серверы не добавлены. Проверьте источник или дубликаты.";
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    feedback.Text = ex is IOException or UnauthorizedAccessException ? "Не удалось прочитать файл." :
                        "Не удалось добавить серверы. Проверьте формат источника и доступность подписки.";
                }
                finally
                {
                    importing = false;
                    body.Enabled = true;
                    if (success) CloseSettings();
                    else { body.PerformLayout(); body.ScrollControlIntoView(feedback); }
                }
            });
        };
    }

    private async Task<bool> ImportVpnAsync(string text, bool link)
    {
        text = text.Trim();
        if (Uri.TryCreate(text, UriKind.Absolute, out var url) && url.Scheme == "https" && url.UserInfo.Length == 0)
        {
            if (!link && MessageBox.Show(this, $"Добавить подписку с {url.IdnHost}?", "Seeker",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return false;
            using var http = SubscriptionDownloader.CreateClient();
            catalog = await CatalogEditor.AddSourceAsync(catalog, url, RefreshService(http), operation!.Token);
        }
        else
        {
            var copy = CatalogEditor.Copy(catalog);
            if (CatalogEditor.ImportProfiles(copy, text) == 0)
            {
                return false;
            }
            catalog = copy;
        }
        Changed();
        return true;
    }
}
