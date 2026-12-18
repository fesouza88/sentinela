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
    public Gravidade Gravidade { get; set; }
    public string Categoria { get; init; } = "";
    public string Titulo { get; set; } = "";
    public string Detalhe { get; init; } = "";

    /// <summary>Identificação estável, usada para "marcar como confiável".</summary>
    public string Chave { get; init; } = "";

    /// <summary>Muda quando o achado "evolui" (ex.: mais tentativas), para gerar novo aviso.</summary>
    public string Versao { get; init; } = "";

    public int? Pid { get; init; }
    public string? Ip { get; init; }

    /// <summary>Sessão de usuário (RDP) a derrubar se o IP for bloqueado.</summary>
    public int? SessaoId { get; init; }

    /// <summary>O achado é grave o bastante para bloquear o IP sozinho.</summary>
    public bool BloquearAuto { get; init; }

    /// <summary>Acesso por ferramenta remota que precisa de decisão do usuário.</summary>
    public bool PerguntarUsuario { get; init; }

    /// <summary>Nome da ferramenta (AnyDesk, TeamViewer...) quando houver.</summary>
    public string? Ferramenta { get; init; }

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

    // ---------------------------------------------- Bloqueio automático
    public bool BloqueioAutomatico { get; set; } = true;
    public int TentativasParaBloquear { get; set; } = 5;
    public int JanelaMinutos { get; set; } = 10;
    /// <summary>0 = permanente.</summary>
    public int DuracaoBloqueioHoras { get; set; } = 24;
    public List<string> IpsPermitidos { get; set; } = new();
    public List<Bloqueio> Bloqueios { get; set; } = new();

    public bool IpPermitido(string? ip) =>
        ip is not null && IpsPermitidos.Any(p => string.Equals(p, ip, StringComparison.OrdinalIgnoreCase));

    public Bloqueio? BloqueioDe(string? ip) =>
        ip is null ? null : Bloqueios.FirstOrDefault(b => string.Equals(b.Ip, ip, StringComparison.OrdinalIgnoreCase));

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

public sealed class Bloqueio
{
    public string Ip { get; set; } = "";
    public string Motivo { get; set; } = "";
    public DateTime Desde { get; set; } = DateTime.Now;
    /// <summary>null = permanente.</summary>
    public DateTime? Expira { get; set; }
    public bool Automatico { get; set; }

    public string ExpiraTexto => Expira is null ? "nunca (permanente)" : Expira.Value.ToString("dd/MM/yyyy HH:mm");
}
