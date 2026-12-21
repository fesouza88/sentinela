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

    /// <summary>MAC do dispositivo da rede, quando o achado for sobre um aparelho.</summary>
    public string? Mac { get; init; }

    /// <summary>Para alertas do roteador: MAC original e nome do adaptador de rede.</summary>
    public string? MacOriginal { get; init; }
    public string? Interface { get; init; }

    /// <summary>Extensão de navegador: "programa|id" para abrir a página de extensões.</summary>
    public string? Abrir { get; init; }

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

    // ---------------------------------------------- Dispositivos da rede
    public List<Dispositivo> Dispositivos { get; set; } = new();
    public bool AvisarDispositivoNovo { get; set; } = true;
    public bool BloquearDispositivoNovo { get; set; }
    /// <summary>A primeira varredura marca tudo que já existe como conhecido.</summary>
    public bool DispositivosLinhaBaseFeita { get; set; }

    public List<RoteadorConhecido> Roteadores { get; set; } = new();

    // ---------------------------------------------- Autoproteção e atualização
    /// <summary>Iniciar com o Windows + reabrir se fechado. Se alguém remover a tarefa, o Sentinela recria.</summary>
    public bool ProtecaoAtiva { get; set; }
    /// <summary>Senha (PBKDF2) exigida para desativar a proteção. null = sem senha.</summary>
    public string? SenhaHash { get; set; }
    public bool AtualizarAutomaticamente { get; set; }
    /// <summary>Consultar o GitHub periodicamente por versões novas (pode ser desligado — política de privacidade).</summary>
    public bool VerificarAtualizacoes { get; set; } = true;
    /// <summary>Modo "Estou fora" (continua ligado se o PC reiniciar ou o Sentinela for reaberto).</summary>
    public bool ModoFora { get; set; }
    public DateTime? ModoForaDesde { get; set; }
    public bool FotoDoIntruso { get; set; } = true;
    /// <summary>No modo "Estou fora", bloqueia a tela sozinho ao detectar alguém usando o PC.</summary>
    public bool BloquearAoDetectar { get; set; } = true;

    // ---------------------------------------------- Ransomware e atualizações
    public bool IscasAtivas { get; set; } = true;
    /// <summary>Encerra sozinho o programa que mexeu nas iscas quando a evidência é forte e ele não é assinado.</summary>
    public bool EncerrarRansomwareSozinho { get; set; } = true;
    public bool PortasIscaAtivas { get; set; } = true;
    public bool BloquearQuemTocarIsca { get; set; } = true;
    public bool ResumoSemanal { get; set; } = true;
    public DateTime? UltimoResumo { get; set; }
    public string? VersaoJaAvisada { get; set; }

    // ---------------------------------------------- Telegram
    public bool TelegramAtivo { get; set; }
    public string? TelegramTokenProtegido { get; set; }
    public long TelegramChatId { get; set; }
    public bool TelegramAtencao { get; set; }

    /// <summary>Token do bot, guardado criptografado com a conta do Windows (DPAPI).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? TelegramToken
    {
        get
        {
            if (string.IsNullOrEmpty(TelegramTokenProtegido)) return null;
            try
            {
                var b = System.Security.Cryptography.ProtectedData.Unprotect(
                    Convert.FromBase64String(TelegramTokenProtegido), null,
                    System.Security.Cryptography.DataProtectionScope.CurrentUser);
                return System.Text.Encoding.UTF8.GetString(b);
            }
            catch { return null; }
        }
        set
        {
            TelegramTokenProtegido = string.IsNullOrWhiteSpace(value) ? null : Convert.ToBase64String(
                System.Security.Cryptography.ProtectedData.Protect(System.Text.Encoding.UTF8.GetBytes(value.Trim()), null,
                    System.Security.Cryptography.DataProtectionScope.CurrentUser));
        }
    }

    public Dispositivo? DispositivoPorMac(string? mac) =>
        mac is null ? null : Dispositivos.FirstOrDefault(d => string.Equals(d.Mac, mac, StringComparison.OrdinalIgnoreCase));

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

public sealed class RoteadorConhecido
{
    public string Ip { get; set; } = "";
    public string Mac { get; set; } = "";
    public string Interface { get; set; } = "";
    public DateTime Desde { get; set; } = DateTime.Now;
}

public sealed class Dispositivo
{
    public string Mac { get; set; } = "";
    public string Ip { get; set; } = "";
    public string? Apelido { get; set; }
    public string? NomeRede { get; set; }
    public string? Fabricante { get; set; }
    public DateTime PrimeiraVez { get; set; } = DateTime.Now;
    public DateTime UltimaVez { get; set; } = DateTime.Now;
    public bool Conhecido { get; set; }
    public bool Bloqueado { get; set; }
    /// <summary>IP que está na regra do firewall agora (null = regra suspensa).</summary>
    public string? RegraIp { get; set; }

    [System.Text.Json.Serialization.JsonIgnore] public bool Online { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public bool EhRoteador { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public int ConexoesComEstePc { get; set; }

    public string NomeExibicao =>
        !string.IsNullOrWhiteSpace(Apelido) ? Apelido! :
        !string.IsNullOrWhiteSpace(NomeRede) ? NomeRede! :
        !string.IsNullOrWhiteSpace(Fabricante) ? Fabricante! : "Dispositivo sem nome";
}
