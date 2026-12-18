using System.Text.Json;

namespace Sentinela;

public enum Gravidade
{
    Info = 0,
    Atencao = 1,
    Alerta = 2
}

/// <summary>Um sinal encontrado pela varredura.</summary>
public sealed class Achado
{
    public DateTime Horario { get; init; } = DateTime.Now;
    public Gravidade Gravidade { get; init; }
    public string Categoria { get; init; } = "";
    public string Titulo { get; init; } = "";
    public string Detalhe { get; init; } = "";

    /// <summary>Identificação estável, usada para "marcar como confiável".</summary>
    public string Chave { get; init; } = "";

    /// <summary>Muda quando o achado "evolui" (ex.: mais tentativas), para gerar novo aviso.</summary>
    public string Versao { get; init; } = "";

    public int? Pid { get; init; }
    public string? Ip { get; init; }

    public string ChaveAviso => Chave + "|" + Versao;

    public string GravidadeTexto => Gravidade switch
    {
        Gravidade.Alerta => "ALERTA",
        Gravidade.Atencao => "Atenção",
        _ => "Info"
    };

    public override string ToString() =>
        $"[{Horario:dd/MM/yyyy HH:mm:ss}] {GravidadeTexto} | {Categoria} | {Titulo}" +
        (string.IsNullOrWhiteSpace(Detalhe) ? "" : Environment.NewLine + "    " + Detalhe.Replace("\n", "\n    "));
}

public sealed class Config
{
    public bool Monitorar { get; set; } = true;
    public int IntervaloSegundos { get; set; } = 30;
    public int HorasEventos { get; set; } = 24;
    public List<string> Confiaveis { get; set; } = new();

    public static string Pasta
    {
        get
        {
            string p = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Sentinela");
            Directory.CreateDirectory(p);
            return p;
        }
    }

    public static string ArquivoConfig => Path.Combine(Pasta, "config.json");
    public static string ArquivoHistorico => Path.Combine(Pasta, "historico.log");
    public static string ArquivoLinhaBase => Path.Combine(Pasta, "linha-base.json");

    private static readonly JsonSerializerOptions Opcoes = new() { WriteIndented = true };

    public static Config Carregar()
    {
        try
        {
            if (File.Exists(ArquivoConfig))
                return JsonSerializer.Deserialize<Config>(File.ReadAllText(ArquivoConfig)) ?? new Config();
        }
        catch { /* config corrompida: começa do zero */ }
        return new Config();
    }

    public void Salvar()
    {
        try { File.WriteAllText(ArquivoConfig, JsonSerializer.Serialize(this, Opcoes)); }
        catch { /* sem permissão de escrita: ignora */ }
    }

    public bool EhConfiavel(Achado a) =>
        Confiaveis.Any(c => string.Equals(c, a.Chave, StringComparison.OrdinalIgnoreCase));
}
