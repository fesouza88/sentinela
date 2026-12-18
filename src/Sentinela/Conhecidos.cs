using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace Sentinela;

/// <summary>Listas de ferramentas e portas de acesso remoto conhecidas.</summary>
internal static class Conhecidos
{
    /// <summary>Nome do processo (sem .exe, minúsculo) → ferramenta.</summary>
    public static readonly Dictionary<string, string> Processos = new(StringComparer.OrdinalIgnoreCase)
    {
        ["anydesk"] = "AnyDesk",
        ["teamviewer"] = "TeamViewer",
        ["teamviewer_service"] = "TeamViewer",
        ["tv_w32"] = "TeamViewer",
        ["tv_x64"] = "TeamViewer",
        ["rustdesk"] = "RustDesk",
        ["remoting_host"] = "Chrome Remote Desktop",
        ["remoting_desktop"] = "Chrome Remote Desktop",
        ["quickassist"] = "Assistência Rápida do Windows",
        ["msra"] = "Assistência Remota do Windows",
        ["winvnc"] = "VNC",
        ["winvnc4"] = "VNC",
        ["tvnserver"] = "TightVNC",
        ["uvnc_service"] = "UltraVNC",
        ["vncserver"] = "RealVNC",
        ["vncagent"] = "RealVNC",
        ["screenconnect.clientservice"] = "ScreenConnect / ConnectWise",
        ["screenconnect.windowsclient"] = "ScreenConnect / ConnectWise",
        ["connectwisecontrol.client"] = "ScreenConnect / ConnectWise",
        ["srservice"] = "Splashtop",
        ["srmanager"] = "Splashtop",
        ["srstreamer"] = "Splashtop",
        ["strwinclt"] = "Splashtop",
        ["aa_v3"] = "Ammyy Admin",
        ["ammyy_admin"] = "Ammyy Admin",
        ["supremo"] = "Supremo",
        ["supremoservice"] = "Supremo",
        ["supremohelper"] = "Supremo",
        ["logmein"] = "LogMeIn",
        ["lmiguardiansvc"] = "LogMeIn",
        ["logmeinsystray"] = "LogMeIn",
        ["zaservice"] = "Zoho Assist",
        ["dwagent"] = "DWService",
        ["dwagsvc"] = "DWService",
        ["meshagent"] = "MeshCentral",
        ["ateraagent"] = "Atera",
        ["ultraviewer"] = "UltraViewer",
        ["ultraviewer_service"] = "UltraViewer",
        ["ultraviewer_desktop"] = "UltraViewer",
        ["parsecd"] = "Parsec",
        ["nxservice"] = "NoMachine",
        ["nxserver"] = "NoMachine",
        ["nxnode"] = "NoMachine",
        ["rserver3"] = "Radmin",
        ["remotepcservice"] = "RemotePC",
        ["remotepc"] = "RemotePC",
        ["getscreen"] = "Getscreen.me",
        ["remoto"] = "Remoto (seu app)",
    };

    /// <summary>Processos que só existem enquanto alguém está de fato conectado.</summary>
    public static readonly HashSet<string> SoDuranteSessao = new(StringComparer.OrdinalIgnoreCase)
    {
        "quickassist", "msra", "remoting_desktop"
    };

    /// <summary>Trechos de nome de serviço de ferramentas remotas.</summary>
    public static readonly (string Trecho, string Ferramenta)[] Servicos =
    {
        ("anydesk", "AnyDesk"), ("teamviewer", "TeamViewer"), ("rustdesk", "RustDesk"),
        ("chromoting", "Chrome Remote Desktop"), ("tvnserver", "TightVNC"), ("uvnc", "UltraVNC"),
        ("vncserver", "RealVNC"), ("screenconnect", "ScreenConnect"), ("splashtop", "Splashtop"),
        ("logmein", "LogMeIn"), ("supremo", "Supremo"), ("dwagent", "DWService"),
        ("mesh agent", "MeshCentral"), ("ateraagent", "Atera"), ("ultraviewer", "UltraViewer"),
        ("nomachine", "NoMachine"), ("radmin", "Radmin"), ("remotepc", "RemotePC"),
        ("zoho assist", "Zoho Assist"), ("ammyy", "Ammyy Admin"),
    };

    /// <summary>Portas TCP usadas para receber acesso remoto.</summary>
    public static readonly Dictionary<int, string> Portas = new()
    {
        [3389] = "Área de Trabalho Remota (RDP)",
        [22] = "SSH",
        [23] = "Telnet",
        [5800] = "VNC (web)",
        [5900] = "VNC", [5901] = "VNC", [5902] = "VNC", [5903] = "VNC",
        [5985] = "WinRM (PowerShell remoto)",
        [5986] = "WinRM (HTTPS)",
        [5938] = "TeamViewer",
        [7070] = "AnyDesk (conexão direta)",
        [21115] = "RustDesk", [21116] = "RustDesk", [21117] = "RustDesk", [21118] = "RustDesk", [21119] = "RustDesk",
        [4899] = "Radmin",
        [4000] = "NoMachine",
        [8040] = "ScreenConnect", [8041] = "ScreenConnect",
        [3283] = "Apple Remote Desktop",
    };

    /// <summary>Portas cuja simples abertura já merece atenção (não só informação).</summary>
    public static readonly HashSet<int> PortasSensiveis = new() { 3389, 22, 23, 5900, 5901, 5985, 5986, 4899 };
}

internal static class Rede
{
    /// <summary>Pastas onde programas legítimos raramente ficam (típico de malware).</summary>
    public static readonly string[] PastasIncomuns =
    {
        @"\appdata\local\temp\", @"\windows\temp\", @"\downloads\", @"\users\public\",
        @"\appdata\roaming\", @"\programdata\", @"\$recycle.bin\", @"\perflogs\"
    };

    public static bool EmPastaIncomum(string caminho)
    {
        string min = caminho.ToLowerInvariant();
        return PastasIncomuns.Any(min.Contains);
    }

    public static IPAddress Normalizar(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    public static bool EhLocal(IPAddress ip)
    {
        ip = Normalizar(ip);
        return IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);
    }

    public static bool EhRedeInterna(IPAddress ip)
    {
        ip = Normalizar(ip);
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254);
        }
        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (ip.GetAddressBytes()[0] & 0xFE) == 0xFC;
    }

    public static string Origem(IPAddress ip) => EhRedeInterna(ip) ? "rede local" : "internet";

    /// <summary>Interpreta o IP de um evento do Windows ("-", vazio e loopback viram null).</summary>
    public static IPAddress? IpDeEvento(string? texto)
    {
        if (string.IsNullOrWhiteSpace(texto) || texto == "-") return null;
        if (!IPAddress.TryParse(texto.Trim(), out var ip)) return null;
        ip = Normalizar(ip);
        return EhLocal(ip) ? null : ip;
    }
}

/// <summary>Fotografia do sistema compartilhada entre as varreduras de uma rodada.</summary>
internal sealed class Contexto
{
    public Config Config { get; }
    public Dictionary<int, string> Processos { get; } = new();
    public List<ConexaoTcp> Conexoes { get; }
    public HashSet<int> PortasEscutando { get; }

    /// <summary>Preenchidos pela atualização de dispositivos (tabela ARP e adaptadores de rede).</summary>
    public List<EntradaArp> Arp { get; set; } = new();
    public List<Sentinela.Varredura.DescobertaRede.Interface> Interfaces { get; set; } = new();

    private readonly Dictionary<int, string?> _caminhos = new();
    private readonly Dictionary<string, bool> _assinados = new(StringComparer.OrdinalIgnoreCase);

    public Contexto(Config config)
    {
        Config = config;
        foreach (var p in Process.GetProcesses())
        {
            using (p) Processos[p.Id] = p.ProcessName;
        }

        try { Conexoes = Nativo.ListarConexoesTcp(); }
        catch { Conexoes = new List<ConexaoTcp>(); }

        PortasEscutando = Conexoes
            .Where(c => c.Estado == ConexaoTcp.Escutando && !IPAddress.IsLoopback(c.Local))
            .Select(c => c.PortaLocal)
            .ToHashSet();
    }

    public string NomeDe(int pid) => Processos.TryGetValue(pid, out var n) ? n : $"PID {pid}";

    public string? CaminhoDe(int pid)
    {
        if (!_caminhos.TryGetValue(pid, out var c))
            _caminhos[pid] = c = Nativo.CaminhoDoProcesso(pid);
        return c;
    }

    /// <summary>Verifica se o executável tem assinatura digital (Authenticode).</summary>
    public bool TemAssinatura(string caminho)
    {
        if (_assinados.TryGetValue(caminho, out bool ok)) return ok;
        try
        {
            using var cert = X509Certificate.CreateFromSignedFile(caminho);
            ok = true;
        }
        catch { ok = false; }
        _assinados[caminho] = ok;
        return ok;
    }

    public IEnumerable<ConexaoTcp> ExternasDe(int pid) =>
        Conexoes.Where(c => c.Pid == pid && c.Estado == ConexaoTcp.Estabelecida && !Rede.EhLocal(c.Remoto));
}
