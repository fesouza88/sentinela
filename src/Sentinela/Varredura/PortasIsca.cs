using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace Sentinela.Varredura;

/// <summary>
/// Portas-isca (honeypot): o Sentinela finge ter serviços que nenhum aparelho legítimo da casa usa.
/// Quem se conectar está varrendo a rede — aparelho infectado, câmera comprometida ou intruso no Wi-Fi.
/// </summary>
public sealed class PortasIsca : IDisposable
{
    public static readonly (int Porta, string Servico, string Saudacao)[] Candidatas =
    {
        (21, "FTP", "220 FTP Server ready.\r\n"),
        (23, "Telnet", "\r\nlogin: "),
        (2323, "Telnet alternativo (alvo de vírus de câmeras)", "\r\nlogin: "),
        (3389, "Área de Trabalho Remota", ""),
        (5900, "VNC", "RFB 003.008\n"),
        (1433, "SQL Server", ""),
        (8291, "MikroTik Winbox", ""),
        (9530, "DVR/câmera (porta de manutenção explorada)", ""),
    };

    public const string NomeRegra = "Sentinela - portas-isca (só rede local)";

    /// <summary>(IP de origem, porta, serviço, o que a pessoa digitou). Disparado fora da thread da interface.</summary>
    public event Action<IPAddress, int, string, string>? Tocada;

    private readonly List<TcpListener> _ouvintes = new();
    private readonly Dictionary<string, DateTime> _ultimo = new();
    private CancellationTokenSource? _parar;

    public List<(int Porta, string Servico)> Abertas { get; } = new();

    /// <summary>Abre as portas que estiverem livres (não atrapalha serviços seus, como SQL Server ou MySQL).</summary>
    public void Iniciar(bool criarRegraFirewall = true)
    {
        Parar();
        _parar = new CancellationTokenSource();
        var ocupadas = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Select(e => e.Port).ToHashSet();

        // Não "rouba" portas de serviços seus que estejam instalados mas parados agora
        try
        {
            if (Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1) is int rdp && rdp == 0)
                ocupadas.Add(3389);
            foreach (var svc in System.ServiceProcess.ServiceController.GetServices())
                using (svc)
                {
                    string n = (svc.ServiceName + " " + svc.DisplayName).ToLowerInvariant();
                    if (n.Contains("mssql") || n.Contains("sql server")) ocupadas.Add(1433);
                    if (n.Contains("vnc")) ocupadas.Add(5900);
                    if (n.Contains("ftp")) ocupadas.Add(21);
                    if (n.Contains("telnet")) ocupadas.Add(23);
                }
        }
        catch { }

        foreach (var (porta, servico, saudacao) in Candidatas)
        {
            if (ocupadas.Contains(porta)) continue;
            try
            {
                var l = new TcpListener(IPAddress.Any, porta) { ExclusiveAddressUse = true };
                l.Start(16);
                _ouvintes.Add(l);
                Abertas.Add((porta, servico));
                _ = AtenderAsync(l, porta, servico, saudacao, _parar.Token);
            }
            catch { /* porta em uso ou sem permissão */ }
        }

        if (criarRegraFirewall && Abertas.Count > 0)
        {
            try
            {
                Acoes.Executar("netsh.exe", "advfirewall", "firewall", "delete", "rule", $"name={NomeRegra}");
                Acoes.Executar("netsh.exe", "advfirewall", "firewall", "add", "rule", $"name={NomeRegra}", "dir=in", "action=allow",
                    "protocol=TCP", $"localport={string.Join(",", Abertas.Select(a => a.Porta))}", "remoteip=localsubnet",
                    $"program={Environment.ProcessPath}", "profile=private,domain", "enable=yes");
            }
            catch { }
        }
    }

    public void Parar()
    {
        _parar?.Cancel();
        foreach (var l in _ouvintes) { try { l.Stop(); } catch { } }
        _ouvintes.Clear();
        Abertas.Clear();
    }

    public static void RemoverRegra()
    {
        try { Acoes.Executar("netsh.exe", "advfirewall", "firewall", "delete", "rule", $"name={NomeRegra}"); } catch { }
    }

    private async Task AtenderAsync(TcpListener l, int porta, string servico, string saudacao, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient c;
            try { c = await l.AcceptTcpClientAsync(ct); }
            catch { return; }
            _ = Task.Run(async () =>
            {
                using (c)
                {
                    if (c.Client.RemoteEndPoint is not IPEndPoint origem) return;
                    var ip = Rede.Normalizar(origem.Address);
                    if (Rede.EhLocal(ip)) return; // este próprio PC (ex.: um programa seu testando portas)

                    // Conversa um pouco para ver o que tentam (usuário/senha, comandos) — no máximo 512 bytes / 5 s
                    string recebido = "";
                    try
                    {
                        var s = c.GetStream();
                        s.ReadTimeout = 5000;
                        if (saudacao.Length > 0) await s.WriteAsync(Encoding.ASCII.GetBytes(saudacao));
                        var buf = new byte[512];
                        using var cts = new CancellationTokenSource(5000);
                        int n = await s.ReadAsync(buf, cts.Token);
                        recebido = new string(Encoding.ASCII.GetString(buf, 0, n).Select(ch => ch is >= ' ' and <= '~' ? ch : '·').ToArray()).Trim('·', ' ');
                    }
                    catch { }

                    // Um aviso por aparelho a cada 10 minutos (varreduras tocam várias portas seguidas)
                    string chave = ip.ToString();
                    lock (_ultimo)
                    {
                        if (_ultimo.TryGetValue(chave, out var t) && DateTime.Now - t < TimeSpan.FromMinutes(10)) return;
                        _ultimo[chave] = DateTime.Now;
                    }
                    Tocada?.Invoke(ip, porta, servico, recebido.Length > 120 ? recebido[..120] : recebido);
                }
            }, ct);
        }
    }

    public void Dispose() => Parar();
}
