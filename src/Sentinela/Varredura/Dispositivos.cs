using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Sentinela.Varredura;

/// <summary>Fabricante a partir dos 3 primeiros bytes do MAC (base IEEE OUI embutida no .exe).</summary>
internal static class Fabricantes
{
    private static readonly Lazy<Dictionary<string, string>> Base = new(Carregar);

    private static Dictionary<string, string> Carregar()
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var s = typeof(Fabricantes).Assembly.GetManifestResourceStream("Sentinela.oui.txt.gz");
            if (s is null) return d;
            using var gz = new GZipStream(s, CompressionMode.Decompress);
            using var r = new StreamReader(gz);
            string? linha;
            while ((linha = r.ReadLine()) is not null)
            {
                int tab = linha.IndexOf('\t');
                if (tab == 6) d[linha[..6]] = Bonito(linha[7..]);
            }
        }
        catch { }
        return d;
    }

    public static bool MacAleatorio(string mac) =>
        mac.Length >= 2 && (Convert.ToByte(mac[..2], 16) & 0x02) != 0;

    public static string? Nome(string mac)
    {
        if (MacAleatorio(mac)) return "MAC privado (celular/tablet/notebook)";
        string prefixo = mac.Replace("-", "").Replace(":", "");
        if (prefixo.Length < 6) return null;
        return Base.Value.TryGetValue(prefixo[..6], out var n) ? n : null;
    }

    /// <summary>"SAMSUNG ELECTRONICS CO.,LTD" → "Samsung Electronics Co.,Ltd".</summary>
    private static string Bonito(string nome)
    {
        if (nome.Any(char.IsLower)) return nome;
        var partes = nome.ToLowerInvariant().Split(' ');
        for (int i = 0; i < partes.Length; i++)
            if (partes[i].Length > 0) partes[i] = char.ToUpperInvariant(partes[i][0]) + partes[i][1..];
        return string.Join(' ', partes);
    }
}

/// <summary>Encontra os aparelhos da rede local.</summary>
internal static class DescobertaRede
{
    public sealed record Interface(IPAddress Ip, IPAddress Mascara, IPAddress? Gateway, int Indice, string Nome);
    public sealed record Vizinho(IPAddress Ip, string Mac, Interface Interface);

    public static List<Interface> Interfaces()
    {
        var lista = new List<Interface>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up) continue;
            if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            IPInterfaceProperties props;
            int indice;
            try
            {
                props = ni.GetIPProperties();
                indice = props.GetIPv4Properties()?.Index ?? -1;
            }
            catch { continue; }

            var gw = props.GatewayAddresses.Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));
            if (gw is null) continue; // adaptadores virtuais sem saída (Hyper-V, VirtualBox host-only)

            foreach (var u in props.UnicastAddresses)
            {
                if (u.Address.AddressFamily != AddressFamily.InterNetwork || u.IPv4Mask is null) continue;
                lista.Add(new Interface(u.Address, u.IPv4Mask, gw, indice, ni.Name));
            }
        }
        return lista;
    }

    private static uint ParaUint(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    private static IPAddress ParaIp(uint v) =>
        new(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });

    /// <summary>Faixa de endereços da sub-rede (limitada a /22 = 1022 endereços).</summary>
    public static (uint Rede, uint Broadcast) Faixa(Interface i)
    {
        uint ip = ParaUint(i.Ip), mascara = ParaUint(i.Mascara);
        if (mascara < 0xFFFFFC00) mascara = 0xFFFFFF00; // rede muito grande: varre só a /24 do PC
        uint rede = ip & mascara;
        return (rede, rede | ~mascara);
    }

    public static bool NaMesmaRede(IPAddress ip, Interface i)
    {
        var (rede, bc) = Faixa(i);
        uint v = ParaUint(ip);
        return v > rede && v < bc;
    }

    /// <summary>Pinga a sub-rede inteira. Mesmo quem não responde ao ping entra na tabela ARP.</summary>
    public static async Task PingarRedeAsync(IEnumerable<Interface> interfaces)
    {
        using var limite = new SemaphoreSlim(64);
        var tarefas = new List<Task>();
        foreach (var i in interfaces)
        {
            var (rede, bc) = Faixa(i);
            for (uint v = rede + 1; v < bc; v++)
            {
                var alvo = ParaIp(v);
                if (alvo.Equals(i.Ip)) continue;
                await limite.WaitAsync();
                tarefas.Add(Task.Run(async () =>
                {
                    try
                    {
                        using var p = new Ping();
                        await p.SendPingAsync(alvo, 500);
                    }
                    catch { }
                    finally { limite.Release(); }
                }));
            }
        }
        await Task.WhenAll(tarefas);
    }

    public static List<Vizinho> LerVizinhos(List<Interface> interfaces)
    {
        var lista = new List<Vizinho>();
        foreach (var e in Nativo.ListarArp())
        {
            if (e.Tipo is not (3 or 4)) continue; // só dinâmico e estático
            if (e.Mac is "00-00-00-00-00-00" or "FF-FF-FF-FF-FF-FF") continue;
            if (e.Mac.StartsWith("01-00-5E") || e.Mac.StartsWith("33-33")) continue; // multicast
            var iface = interfaces.FirstOrDefault(i => i.Indice == e.Interface && NaMesmaRede(e.Ip, i))
                        ?? interfaces.FirstOrDefault(i => NaMesmaRede(e.Ip, i));
            if (iface is null) continue;
            lista.Add(new Vizinho(e.Ip, e.Mac, iface));
        }
        return lista.GroupBy(v => v.Mac).Select(g => g.First()).ToList();
    }

    public static async Task<string?> NomeAsync(IPAddress ip)
    {
        try
        {
            var t = Dns.GetHostEntryAsync(ip);
            if (await Task.WhenAny(t, Task.Delay(1500)) != t) return null;
            string nome = (await t).HostName;
            if (string.IsNullOrWhiteSpace(nome) || nome == ip.ToString()) return null;
            return nome;
        }
        catch { return null; }
    }
}

/// <summary>Mantém a lista de aparelhos da rede, os bloqueios por MAC e avisa sobre aparelhos novos.</summary>
internal static class GerenciadorDispositivos
{
    public static List<Pedido> Atualizar(Config cfg, Contexto ctx, bool varreduraCompleta)
    {
        var pedidos = new List<Pedido>();
        var interfaces = DescobertaRede.Interfaces();
        if (interfaces.Count == 0) return pedidos;

        if (varreduraCompleta)
        {
            try { DescobertaRede.PingarRedeAsync(interfaces).GetAwaiter().GetResult(); } catch { }
        }

        var vizinhos = DescobertaRede.LerVizinhos(interfaces);
        ctx.Interfaces = interfaces;
        try { ctx.Arp = Nativo.ListarArp(); } catch { }
        var gateways = interfaces.Select(i => i.Gateway?.ToString()).Where(g => g is not null).ToHashSet();
        var meusIps = interfaces.Select(i => i.Ip.ToString()).ToHashSet();

        // Nomes na rede (DNS reverso) — fora do lock, só na varredura completa ou para quem ainda não tem nome
        Dictionary<string, string?> nomes = new();
        List<DescobertaRede.Vizinho> semNome;
        lock (cfg)
            semNome = vizinhos.Where(v => varreduraCompleta || cfg.DispositivoPorMac(v.Mac)?.NomeRede is null).ToList();
        if (semNome.Count > 0)
        {
            var tarefas = semNome.Select(async v => (v.Mac, Nome: await DescobertaRede.NomeAsync(v.Ip))).ToList();
            try
            {
                Task.WhenAll(tarefas).Wait(TimeSpan.FromSeconds(5));
                foreach (var t in tarefas.Where(t => t.IsCompletedSuccessfully)) nomes[t.Result.Mac] = t.Result.Nome;
            }
            catch { }
        }

        lock (cfg)
        {
            bool primeiraVez = !cfg.DispositivosLinhaBaseFeita;
            foreach (var d in cfg.Dispositivos) { d.Online = false; d.ConexoesComEstePc = 0; d.EhRoteador = false; }

            foreach (var v in vizinhos)
            {
                string ip = v.Ip.ToString();
                if (meusIps.Contains(ip)) continue;

                var d = cfg.DispositivoPorMac(v.Mac);
                bool novo = d is null;
                if (d is null)
                {
                    d = new Dispositivo { Mac = v.Mac, PrimeiraVez = DateTime.Now, Conhecido = primeiraVez };
                    cfg.Dispositivos.Add(d);
                }

                d.Ip = ip;
                d.UltimaVez = DateTime.Now;
                d.Online = true;
                d.EhRoteador = gateways.Contains(ip);
                if (d.EhRoteador) d.Conhecido = true;
                d.Fabricante ??= Fabricantes.Nome(v.Mac);
                if (nomes.TryGetValue(v.Mac, out var nome) && nome is not null) d.NomeRede = nome;
                d.ConexoesComEstePc = ctx.Conexoes.Count(c => c.Estado == ConexaoTcp.Estabelecida
                                                              && Rede.Normalizar(c.Remoto).ToString() == ip);

                if (novo && !d.Conhecido)
                {
                    var achado = AchadoNovo(d);
                    if (cfg.BloquearDispositivoNovo && !d.EhRoteador && !cfg.IpPermitido(ip))
                    {
                        d.Bloqueado = true; // a regra é criada logo abaixo, em Sincronizar
                        pedidos.Add(new Pedido(TipoPedido.DispositivoBloqueado, achado));
                    }
                }
            }

            cfg.DispositivosLinhaBaseFeita = true;
            Sincronizar(cfg, vizinhos);
            cfg.Salvar();
        }
        return pedidos;
    }

    /// <summary>
    /// Garante que a regra de cada aparelho bloqueado aponte para o IP atual dele.
    /// Se o IP antigo passou para outro aparelho (DHCP), a regra é suspensa para não bloquear o inocente.
    /// </summary>
    public static void Sincronizar(Config cfg, List<DescobertaRede.Vizinho>? vizinhos = null)
    {
        foreach (var d in cfg.Dispositivos)
        {
            string? alvo = null;
            if (d.Bloqueado && !d.EhRoteador)
            {
                var agora = vizinhos?.FirstOrDefault(v => string.Equals(v.Mac, d.Mac, StringComparison.OrdinalIgnoreCase));
                if (agora is not null) alvo = agora.Ip.ToString();
                else
                {
                    bool ipComOutro = vizinhos?.Any(v => v.Ip.ToString() == d.Ip
                                                         && !string.Equals(v.Mac, d.Mac, StringComparison.OrdinalIgnoreCase)) ?? false;
                    alvo = ipComOutro || string.IsNullOrEmpty(d.Ip) ? null : d.Ip;
                }
            }

            if (alvo == d.RegraIp) continue;
            if (Acoes.RegraDispositivo(d.Mac, alvo) is null) d.RegraIp = alvo;
        }
    }

    public static Achado AchadoNovo(Dispositivo d) => new()
    {
        Gravidade = Gravidade.Atencao,
        Categoria = "Dispositivo na rede",
        Titulo = $"Dispositivo desconhecido na rede: {d.NomeExibicao} ({d.Ip})",
        Detalhe = $"MAC: {d.Mac}\nFabricante: {d.Fabricante ?? "desconhecido"}\nNome na rede: {d.NomeRede ?? "?"}\n" +
                  $"Visto pela primeira vez: {d.PrimeiraVez:dd/MM/yyyy HH:mm}\n" +
                  "Se é um aparelho seu (celular, TV, câmera...), marque como conhecido na aba Dispositivos.",
        Chave = $"dispositivo:{d.Mac}",
        Mac = d.Mac,
        Ip = d.Ip
    };
}

/// <summary>Coloca na lista de alertas os aparelhos desconhecidos vistos nas últimas 24 h.</summary>
internal static class VarreduraDispositivos
{
    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var cfg = ctx.Config;
        lock (cfg)
        {
            if (!cfg.AvisarDispositivoNovo) return Array.Empty<Achado>();
            return cfg.Dispositivos
                .Where(d => !d.Conhecido && DateTime.Now - d.UltimaVez < TimeSpan.FromHours(24))
                .Select(d =>
                {
                    var a = GerenciadorDispositivos.AchadoNovo(d);
                    if (d.Bloqueado) { a.Gravidade = Gravidade.Info; a.Titulo += " — acesso a este PC bloqueado"; }
                    return a;
                })
                .ToList();
        }
    }
}
