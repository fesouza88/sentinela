using System.Diagnostics;
using System.Net.Http;
using System.Text.Json;

namespace Sentinela;

/// <summary>Verifica, baixa e instala novas versões publicadas nas Releases do GitHub.</summary>
internal static class Atualizador
{
    /// <summary>Repositório público de onde vêm as versões (owner/repo).</summary>
    public const string Repositorio = "fesouza88/sentinela";

    private static readonly HttpClient Http = CriarHttp();

    private static HttpClient CriarHttp()
    {
        var h = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        h.DefaultRequestHeaders.UserAgent.ParseAdd("Sentinela-Atualizador");
        h.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return h;
    }

    public sealed record Novidade(Version Versao, string Url, long Tamanho, string Notas);

    public static Version Atual
    {
        get
        {
            var v = typeof(Atualizador).Assembly.GetName().Version ?? new Version(1, 0, 0);
            return new Version(v.Major, v.Minor, Math.Max(0, v.Build));
        }
    }

    /// <summary>Devolve a versão nova, ou null se já está na mais recente.</summary>
    public static async Task<Novidade?> VerificarAsync()
    {
        using var resp = await Http.GetAsync($"https://api.github.com/repos/{Repositorio}/releases/latest");
        if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
            throw new InvalidOperationException("repositório de atualizações não encontrado (privado?)");
        resp.EnsureSuccessStatusCode();

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var raiz = doc.RootElement;
        string tag = raiz.GetProperty("tag_name").GetString() ?? "";
        if (!Version.TryParse(tag.TrimStart('v', 'V'), out var versao)) return null;
        versao = new Version(versao.Major, versao.Minor, Math.Max(0, versao.Build));
        if (versao <= Atual) return null;

        foreach (var a in raiz.GetProperty("assets").EnumerateArray())
        {
            string nome = a.GetProperty("name").GetString() ?? "";
            if (!nome.StartsWith("Sentinela-Instalador", StringComparison.OrdinalIgnoreCase) || !nome.EndsWith(".exe")) continue;
            string url = a.GetProperty("browser_download_url").GetString() ?? "";
            if (!url.StartsWith($"https://github.com/{Repositorio}/releases/download/", StringComparison.OrdinalIgnoreCase)) continue;
            return new Novidade(versao, url, a.GetProperty("size").GetInt64(),
                raiz.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "");
        }
        return null;
    }

    public static async Task<string> BaixarAsync(Novidade n, IProgress<int>? progresso = null)
    {
        string destino = Path.Combine(Path.GetTempPath(), $"Sentinela-Instalador-{n.Versao}.exe");
        using var resp = await Http.GetAsync(n.Url, HttpCompletionOption.ResponseHeadersRead);
        resp.EnsureSuccessStatusCode();
        long total = resp.Content.Headers.ContentLength ?? n.Tamanho;
        await using (var origem = await resp.Content.ReadAsStreamAsync())
        await using (var arq = File.Create(destino))
        {
            var buf = new byte[81920];
            long lidos = 0;
            int q;
            while ((q = await origem.ReadAsync(buf)) > 0)
            {
                await arq.WriteAsync(buf.AsMemory(0, q));
                lidos += q;
                if (total > 0) progresso?.Report((int)(lidos * 100 / total));
            }
        }
        if (n.Tamanho > 0 && new FileInfo(destino).Length != n.Tamanho)
            throw new InvalidOperationException("O download veio incompleto. Tente de novo.");
        return destino;
    }

    /// <summary>Roda o instalador em modo silencioso; ele fecha o Sentinela, atualiza e reabre.</summary>
    public static void Instalar(string instalador) =>
        Process.Start(new ProcessStartInfo(instalador, "/SILENT /SUPPRESSMSGBOXES /NORESTART /SP-") { UseShellExecute = true });
}
