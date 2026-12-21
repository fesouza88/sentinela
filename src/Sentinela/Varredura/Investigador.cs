using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Sentinela.Varredura;

public sealed class ResultadoInvestigacao
{
    public bool? NaRede { get; set; }
    public int? Ttl { get; set; }
    public string? NomeDns { get; set; }
    public string? NomeNetbios { get; set; }
    public string? GrupoNetbios { get; set; }
    public string? NomeMdns { get; set; }
    public List<string> ServicosMdns { get; } = new();
    public string? Ssdp { get; set; }
    public string? ModeloUpnp { get; set; }
    public List<int> PortasAbertas { get; } = new();
    public int PortasFechadas { get; set; }
    public int PortasSemResposta { get; set; }
    public string? TituloWeb { get; set; }
    public string? ServidorWeb { get; set; }
    public string? Palpite { get; set; }
    public List<string> Riscos { get; } = new();

    /// <summary>Melhor nome encontrado para o aparelho.</summary>
    public string? MelhorNome =>
        new[] { NomeMdns, ModeloUpnp, NomeNetbios, NomeDns }.FirstOrDefault(n => !string.IsNullOrWhiteSpace(n));
}

/// <summary>
/// Investiga um aparelho da rede local: presença (ARP), sistema (TTL), nomes (DNS, NetBIOS, mDNS),
/// modelo (UPnP/SSDP), portas abertas e página web — e dá um palpite do que ele é.
/// </summary>
public static class Investigador
{
    // Portas que identificam o tipo do aparelho
    public static readonly (int Porta, string Uso)[] Portas =
    {
        (21, "FTP"), (22, "SSH"), (23, "Telnet"), (53, "DNS"), (80, "página web"), (139, "compartilhamento Windows"),
        (443, "página web segura"), (445, "compartilhamento Windows (SMB)"), (515, "impressora"), (554, "vídeo de câmera (RTSP)"),
        (631, "impressora (IPP)"), (1883, "automação (MQTT)"), (3389, "Área de Trabalho Remota"), (5000, "NAS / AirPlay"),
        (5001, "NAS (HTTPS)"), (5555, "Android com depuração (ADB)"), (7000, "AirPlay"), (8008, "Chromecast / Google TV"),
        (8009, "Chromecast / Google TV"), (8080, "página web"), (8443, "página web segura"), (8888, "página web"),
        (9100, "impressora"), (32400, "Plex"), (34567, "DVR/câmera (XMeye)"), (37777, "DVR/câmera (Dahua/Intelbras/Imou)"),
        (49152, "UPnP"), (62078, "iPhone/iPad (sincronização)")
    };

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destino, uint origem, byte[] mac, ref int tamanho);

    private static readonly HttpClient Http = new(new HttpClientHandler
    {
        // Aparelhos domésticos usam certificados próprios; aqui só lemos o título da página
        ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
        AllowAutoRedirect = true
    })
    { Timeout = TimeSpan.FromSeconds(4) };

    public static async Task<ResultadoInvestigacao> InvestigarAsync(string ipTexto, string? mac, string? fabricante,
        Action<string> log, int portaMdns = 5353, int portaNetbios = 137, int portaSsdp = 1900)
    {
        var r = new ResultadoInvestigacao();
        var ip = IPAddress.Parse(ipTexto);

        // 1. Presença (ARP direto: nenhum aparelho conectado pode deixar de responder)
        log("▶ Está na rede agora? (pergunta ARP direta)");
        try
        {
            var buf = new byte[6];
            int tam = 6;
            int res = await Task.Run(() => SendARP(BitConverter.ToUInt32(ip.GetAddressBytes(), 0), 0, buf, ref tam));
            r.NaRede = res == 0;
            string macResp = string.Join("-", buf.Take(tam).Select(b => b.ToString("X2")));
            log(r.NaRede == true
                ? $"   ✅ Sim — respondeu com o MAC {macResp}" +
                  (mac is not null && !string.Equals(mac, macResp, StringComparison.OrdinalIgnoreCase) ? $"  ⚠️ diferente do registrado ({mac})!" : "")
                : "   ❌ Não respondeu: o aparelho NÃO está na rede agora (saiu, desligou ou está em espera profunda).");
        }
        catch (Exception ex) { log("   (não foi possível fazer a pergunta ARP: " + ex.Message + ")"); }

        // 2. Ping / TTL
        log("▶ Ping");
        try
        {
            using var p = new Ping();
            var resp = await p.SendPingAsync(ip, 1000);
            if (resp.Status == IPStatus.Success)
            {
                r.Ttl = resp.Options?.Ttl;
                log($"   ✅ Respondeu em {resp.RoundtripTime} ms" + (r.Ttl is null ? "" : $", TTL={r.Ttl} → {SistemaPorTtl(r.Ttl)}"));
            }
            else log("   — Não respondeu ao ping (comum em celulares e PCs com firewall).");
        }
        catch { log("   — Ping indisponível."); }

        // 3. Nomes — em paralelo
        log("▶ Nomes na rede (DNS, NetBIOS, mDNS/Bonjour, UPnP)");
        var tDns = NomeDnsAsync(ip);
        var tNb = NetbiosAsync(ip, portaNetbios);
        var tMdns = MdnsAsync(ip, portaMdns);
        var tSsdp = SsdpAsync(ip, portaSsdp);
        await Task.WhenAll(tDns, tNb, tMdns, tSsdp);

        r.NomeDns = tDns.Result;
        (r.NomeNetbios, r.GrupoNetbios) = tNb.Result;
        r.NomeMdns = tMdns.Result.Nome;
        r.ServicosMdns.AddRange(tMdns.Result.Servicos);
        (r.Ssdp, r.ModeloUpnp) = tSsdp.Result;

        log($"   DNS:     {r.NomeDns ?? "—"}");
        log($"   NetBIOS: {(r.NomeNetbios is null ? "—" : $"{r.NomeNetbios} (grupo {r.GrupoNetbios ?? "?"}) → PC Windows ou aparelho com compartilhamento")}");
        log($"   mDNS:    {r.NomeMdns ?? "—"}" + (r.ServicosMdns.Count > 0 ? $"   serviços: {string.Join(", ", r.ServicosMdns)}" : ""));
        log($"   UPnP:    {r.ModeloUpnp ?? r.Ssdp ?? "—"}");

        // 4. Portas
        log($"▶ Portas ({Portas.Length} portas que revelam o tipo de aparelho)");
        var tarefas = Portas.Select(async x => (x.Porta, x.Uso, Estado: await TestarPortaAsync(ip, x.Porta))).ToList();
        foreach (var t in await Task.WhenAll(tarefas))
        {
            if (t.Estado == true) { r.PortasAbertas.Add(t.Porta); log($"   🔓 {t.Porta} aberta — {t.Uso}"); }
            else if (t.Estado == false) r.PortasFechadas++;
            else r.PortasSemResposta++;
        }
        if (r.PortasAbertas.Count == 0) log("   Nenhuma porta aberta.");
        log($"   ({r.PortasFechadas} fechadas com resposta, {r.PortasSemResposta} sem resposta" +
            (r.PortasFechadas > 0 ? " — respondeu, então está ligado" : r.PortasSemResposta == Portas.Length ? " — firewall bloqueando tudo ou fora da rede" : "") + ")");

        // 5. Página web
        foreach (var (porta, esquema) in new[] { (80, "http"), (8080, "http"), (443, "https"), (8443, "https"), (8888, "http") })
        {
            if (!r.PortasAbertas.Contains(porta)) continue;
            log($"▶ Página web em {esquema}://{ip}:{porta}");
            try
            {
                using var resp = await Http.GetAsync($"{esquema}://{ip}:{porta}/");
                r.ServidorWeb = resp.Headers.Server?.ToString();
                string html = await resp.Content.ReadAsStringAsync();
                if (html.Length > 65536) html = html[..65536];
                var m = Regex.Match(html, @"<title[^>]*>\s*(.*?)\s*</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
                r.TituloWeb = m.Success ? WebUtility.HtmlDecode(m.Groups[1].Value).Trim() : null;
                log($"   Título: {r.TituloWeb ?? "—"}   Servidor: {r.ServidorWeb ?? "—"}");
            }
            catch (Exception ex) { log("   (não abriu: " + ex.GetBaseException().Message + ")"); }
            break;
        }

        // 6. Conclusão
        r.Palpite = Palpitar(r, mac, fabricante);
        Riscos(r);
        log("");
        log($"🔎 PALPITE: {r.Palpite}");
        if (r.MelhorNome is not null) log($"🏷️ Nome encontrado: {r.MelhorNome}");
        foreach (var risco in r.Riscos) log($"⚠️ {risco}");
        return r;
    }

    // ------------------------------------------------------------------ sondas

    private static string SistemaPorTtl(int? ttl) => ttl switch
    {
        null => "?",
        <= 64 => "Linux, Android, iPhone/Mac, TV ou aparelho inteligente",
        <= 128 => "Windows",
        _ => "roteador, impressora ou equipamento de rede"
    };

    private static async Task<string?> NomeDnsAsync(IPAddress ip)
    {
        try
        {
            var t = Dns.GetHostEntryAsync(ip);
            if (await Task.WhenAny(t, Task.Delay(2000)) != t) return null;
            string n = (await t).HostName;
            return n == ip.ToString() ? null : n;
        }
        catch { return null; }
    }

    /// <summary>true = aberta, false = fechada (o aparelho respondeu "recusado"), null = sem resposta.</summary>
    private static async Task<bool?> TestarPortaAsync(IPAddress ip, int porta)
    {
        using var s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        using var cts = new CancellationTokenSource(800);
        try
        {
            await s.ConnectAsync(new IPEndPoint(ip, porta), cts.Token);
            return true;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused) { return false; }
        catch { return null; }
    }

    private static async Task<byte[]?> UdpAsync(IPAddress ip, int porta, byte[] pacote, int ms)
    {
        using var udp = new UdpClient(ip.AddressFamily);
        try
        {
            await udp.SendAsync(pacote, pacote.Length, new IPEndPoint(ip, porta));
            var receber = udp.ReceiveAsync();
            return await Task.WhenAny(receber, Task.Delay(ms)) == receber ? (await receber).Buffer : null;
        }
        catch { return null; }
    }

    /// <summary>Pergunta de status NetBIOS (a mesma do "nbtstat -A").</summary>
    private static async Task<(string? Nome, string? Grupo)> NetbiosAsync(IPAddress ip, int porta)
    {
        var q = new List<byte> { 0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20 };
        q.AddRange(Encoding.ASCII.GetBytes("CK" + new string('A', 30)));
        q.AddRange(new byte[] { 0, 0, 0x21, 0, 1 });
        var resp = await UdpAsync(ip, porta, q.ToArray(), 1500);
        if (resp is null || resp.Length < 57) return (null, null);
        try
        {
            int n = resp[56];
            string? nome = null, grupo = null;
            for (int i = 0; i < n && 57 + i * 18 + 18 <= resp.Length; i++)
            {
                int o = 57 + i * 18;
                string nm = Encoding.ASCII.GetString(resp, o, 15).Trim();
                byte sufixo = resp[o + 15];
                bool ehGrupo = (resp[o + 16] & 0x80) != 0;
                if (sufixo == 0x00 && !ehGrupo) nome ??= nm;
                if (sufixo == 0x00 && ehGrupo) grupo ??= nm;
            }
            return (nome, grupo);
        }
        catch { return (null, null); }
    }

    // ---- mDNS (Bonjour): pergunta direto ao aparelho na porta 5353

    private static byte[] ConsultaDns(string nome, ushort tipo)
    {
        var b = new List<byte> { 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var parte in nome.TrimEnd('.').Split('.'))
        {
            var bytes = Encoding.UTF8.GetBytes(parte);
            b.Add((byte)bytes.Length);
            b.AddRange(bytes);
        }
        b.Add(0);
        b.AddRange(new byte[] { (byte)(tipo >> 8), (byte)tipo, 0, 1 });
        return b.ToArray();
    }

    private static string LerNome(byte[] b, ref int pos)
    {
        var partes = new List<string>();
        int p = pos;
        bool pulou = false;
        for (int guarda = 0; guarda < 64 && p < b.Length; guarda++)
        {
            int len = b[p];
            if (len == 0) { p++; break; }
            if ((len & 0xC0) == 0xC0)
            {
                int destino = ((len & 0x3F) << 8) | b[p + 1];
                if (!pulou) pos = p + 2;
                pulou = true;
                p = destino;
                continue;
            }
            partes.Add(Encoding.UTF8.GetString(b, p + 1, len));
            p += len + 1;
        }
        if (!pulou) pos = p;
        return string.Join(".", partes);
    }

    /// <summary>Lê todos os registros PTR de uma resposta DNS.</summary>
    private static List<string> LerPtrs(byte[] b)
    {
        var lista = new List<string>();
        try
        {
            int qd = (b[4] << 8) | b[5];
            int total = ((b[6] << 8) | b[7]) + ((b[8] << 8) | b[9]) + ((b[10] << 8) | b[11]);
            int pos = 12;
            for (int i = 0; i < qd; i++) { LerNome(b, ref pos); pos += 4; }
            for (int i = 0; i < total && pos < b.Length; i++)
            {
                LerNome(b, ref pos);
                int tipo = (b[pos] << 8) | b[pos + 1];
                int rdlen = (b[pos + 8] << 8) | b[pos + 9];
                int inicio = pos + 10;
                if (tipo == 12) { int x = inicio; lista.Add(LerNome(b, ref x)); }
                pos = inicio + rdlen;
            }
        }
        catch { }
        return lista;
    }

    private static readonly Dictionary<string, string> NomesServicos = new(StringComparer.OrdinalIgnoreCase)
    {
        ["_airplay"] = "AirPlay", ["_raop"] = "AirPlay áudio", ["_googlecast"] = "Chromecast", ["_spotify-connect"] = "Spotify Connect",
        ["_ipp"] = "impressora", ["_ipps"] = "impressora", ["_printer"] = "impressora", ["_pdl-datastream"] = "impressora",
        ["_smb"] = "compartilhamento", ["_afpovertcp"] = "compartilhamento Mac", ["_ssh"] = "SSH", ["_sftp-ssh"] = "SSH",
        ["_companion-link"] = "Apple (iPhone/iPad/Mac)", ["_apple-mobdev2"] = "iPhone/iPad", ["_homekit"] = "HomeKit",
        ["_hap"] = "HomeKit", ["_amzn-wplay"] = "Amazon Fire TV", ["_androidtvremote2"] = "Android TV", ["_hue"] = "Philips Hue",
        ["_sonos"] = "Sonos", ["_http"] = "página web", ["_device-info"] = "informações do aparelho", ["_rdlink"] = "Apple",
        ["_sleep-proxy"] = "Apple TV/HomePod", ["_mediaremotetv"] = "Apple TV", ["_touch-able"] = "Apple TV", ["_nvstream"] = "NVIDIA Shield",
        ["_adb-tls-connect"] = "Android com depuração sem fio", ["_adb-tls-pairing"] = "Android com depuração sem fio",
    };

    private static async Task<(string? Nome, List<string> Servicos)> MdnsAsync(IPAddress ip, int porta)
    {
        var b = ip.GetAddressBytes();
        string reverso = $"{b[3]}.{b[2]}.{b[1]}.{b[0]}.in-addr.arpa";
        var tNome = UdpAsync(ip, porta, ConsultaDns(reverso, 12), 1500);
        var tServ = UdpAsync(ip, porta, ConsultaDns("_services._dns-sd._udp.local", 12), 1500);
        await Task.WhenAll(tNome, tServ);

        string? nome = tNome.Result is { } rn ? LerPtrs(rn).FirstOrDefault() : null;
        if (nome is not null && nome.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) nome = nome[..^6];

        var servicos = new List<string>();
        if (tServ.Result is { } rs)
            foreach (var s in LerPtrs(rs))
            {
                string chave = s.Split('.')[0];
                servicos.Add(NomesServicos.TryGetValue(chave, out var amigavel) ? amigavel : chave.TrimStart('_'));
            }
        return (nome, servicos.Distinct().ToList());
    }

    /// <summary>Pergunta UPnP direta (Smart TVs, Chromecast, roteadores, NAS informam o modelo).</summary>
    private static async Task<(string? Servidor, string? Modelo)> SsdpAsync(IPAddress ip, int porta)
    {
        byte[] msg = Encoding.ASCII.GetBytes(
            $"M-SEARCH * HTTP/1.1\r\nHOST: {ip}:{porta}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n");
        var resp = await UdpAsync(ip, porta, msg, 1500);
        if (resp is null) return (null, null);
        string texto = Encoding.ASCII.GetString(resp);
        string? Cab(string nome) => texto.Split("\r\n").FirstOrDefault(l => l.StartsWith(nome + ":", StringComparison.OrdinalIgnoreCase))?[(nome.Length + 1)..].Trim();

        string? servidor = Cab("SERVER");
        string? modelo = null;
        if (Cab("LOCATION") is { } local)
        {
            try
            {
                var xml = XDocument.Parse(await Http.GetStringAsync(local));
                string? V(string n) => xml.Descendants().FirstOrDefault(e => e.Name.LocalName == n)?.Value.Trim();
                modelo = string.Join(" — ", new[] { V("friendlyName"), string.Join(" ", new[] { V("manufacturer"), V("modelName") }.Where(x => !string.IsNullOrEmpty(x))) }
                    .Where(x => !string.IsNullOrWhiteSpace(x)).Distinct());
                if (string.IsNullOrWhiteSpace(modelo)) modelo = null;
            }
            catch { }
        }
        return (servidor, modelo);
    }

    // ------------------------------------------------------------------ conclusão

    /// <summary>
    /// Placar de evidências: o que o próprio aparelho diz (modelo UPnP, serviços mDNS, nomes) vale mais
    /// que uma porta aberta, que vale mais que o TTL ou o fabricante da placa de rede.
    /// </summary>
    private static string Palpitar(ResultadoInvestigacao r, string? mac, string? fabricante)
    {
        var abertas = r.PortasAbertas.ToHashSet();
        string identidade = string.Join(" | ", new[] { r.NomeMdns, r.NomeDns, r.NomeNetbios, r.ModeloUpnp, r.Ssdp, r.TituloWeb, r.ServidorWeb }
            .Concat(r.ServicosMdns).Where(x => x is not null)).ToLowerInvariant();
        string fab = (fabricante ?? "").ToLowerInvariant();
        bool Id(params string[] termos) => termos.Any(identidade.Contains);
        bool Fab(params string[] termos) => termos.Any(fab.Contains);
        bool macPrivado = mac is not null && Fabricantes.MacAleatorio(mac);

        if (r.NaRede == false && r.Ttl is null && r.PortasFechadas == 0 && abertas.Count == 0)
            return "Não está na rede agora — repita quando o aparelho aparecer como online.";

        var pontos = new Dictionary<string, int>();
        void P(bool condicao, string tipo, int peso) { if (condicao) pontos[tipo] = pontos.GetValueOrDefault(tipo) + peso; }

        // Identidade declarada pelo aparelho (peso alto)
        P(Id("iphone", "ipad", "apple-mobdev", "iphone/ipad"), "iPhone ou iPad", 6);
        P(Id("apple tv", "mediaremotetv", "homepod", "apple tv/homepod"), "Apple TV / HomePod", 6);
        P(Id("macbook", "imac", "mac mini", "compartilhamento mac"), "Computador Mac", 6);
        P(Id("samsung") && Id("tv", "tizen"), "Smart TV Samsung", 7);
        P(Id("webos", "lg tv", "lgwebostv") || (Id("lg ") && Id("tv")), "Smart TV LG", 7);
        P(Id("roku"), "Roku", 7);
        P(Id("fire tv", "amazon fire"), "Amazon Fire TV", 7);
        P(Id("android tv"), "TV ou TV box com Android TV", 5);
        P(Id("chromecast", "google tv", "googlecast"), "Chromecast / aparelho com Google Cast", 4);
        P(Id("echo", "alexa"), "Amazon Echo / Alexa", 6);
        P(Id("dahua", "intelbras", "imou", "hikvision", "ipcam", "ip camera", "dvr", "nvr"), "Câmera de segurança ou DVR", 6);
        P(Id("impressora", "printer", "epson", "laserjet", "deskjet", "brother", "canon"), "Impressora", 6);
        P(Id("synology", "qnap", "zimaos", "casaos", "truenas", "diskstation"), "NAS / servidor de arquivos", 6);
        P(Id("playstation", "xbox", "nintendo"), "Videogame", 7);
        P(Id("raspberry"), "Raspberry Pi", 6);
        P(Id("sonos"), "Caixa de som Sonos", 6);
        P(Id("philips hue", "hue bridge"), "Central Philips Hue", 6);
        P(Id("depuração sem fio", "adb"), "Android com depuração ligada", 5);
        P(Id("router", "roteador", "gateway", "tp-link", "archer", "mercusys", "huawei hg", "zte"), "Roteador / equipamento de rede", 4);

        // Portas (peso médio)
        P(abertas.Contains(62078), "iPhone ou iPad", 6);
        P(abertas.Contains(37777) || abertas.Contains(34567), "Câmera de segurança ou DVR", 3);
        P(abertas.Contains(554), "Câmera de segurança ou DVR", 3);
        P(abertas.Contains(9100) || abertas.Contains(631) || abertas.Contains(515), "Impressora", 4);
        P(abertas.Contains(8008) || abertas.Contains(8009), "Chromecast / aparelho com Google Cast", 3);
        P(abertas.Contains(5001), "NAS / servidor de arquivos", 3);
        P(abertas.Contains(5555), "Android com depuração ligada", 4);
        P(abertas.Contains(3389), "Computador Windows", 4);
        P(abertas.Contains(445) || abertas.Contains(139), "Computador Windows", 2);
        P(abertas.Contains(1883), "Aparelho de casa inteligente (lâmpada, tomada, sensor)", 3);
        P(abertas.Contains(22) && r.Ttl is <= 64, "Linux, Raspberry Pi ou NAS", 2);

        // Sinais fracos
        P(r.NomeNetbios is not null, "Computador Windows", 2);
        P(r.Ttl is > 64 and <= 128, "Computador Windows", 4);
        P(r.Ttl is > 128, "Roteador / equipamento de rede", 3);
        P(Fab("amazon"), "Amazon Echo / Alexa", 2);
        P(Fab("espressif", "tuya", "shelly", "sonoff"), "Aparelho de casa inteligente (lâmpada, tomada, sensor)", 4);
        P(Fab("raspberry"), "Raspberry Pi", 5);
        P(Fab("apple"), "iPhone ou iPad", 2);
        P(Fab("hikvision", "dahua", "intelbras"), "Câmera de segurança ou DVR", 4);
        P(Fab("hewlett", "epson", "brother", "canon", "xerox", "lexmark"), "Impressora", 3);
        P(macPrivado, "Celular, tablet ou notebook com \"MAC privado\" (iPhone e Android modernos fazem isso)", 2);
        P(Fab("universal global scientific", "hon hai", "azurewave", "liteon", "lite-on", "intel corporate", "realtek", "murata", "wistron"),
            "Notebook, TV ou outro aparelho com placa Wi-Fi desse fabricante", 1);
        P(r.Ttl is <= 64, "Celular, TV ou aparelho inteligente (sistema Linux/Android/iOS)", 1);

        if (pontos.Count == 0) return "Não deu para identificar — veja o nome do aparelho no painel do roteador";

        var ordem = pontos.OrderByDescending(p => p.Value).ToList();
        string palpite = ordem[0].Key;
        if (palpite == "Computador Windows" && r.NomeNetbios is not null) palpite += $" ({r.NomeNetbios})";
        if (abertas.Count == 0 && r.Ttl is null && ordem[0].Value <= 2)
            palpite += " — está bloqueando tudo (celular em espera, notebook com firewall ou TV desligada)";
        int confianca = ordem[0].Value >= 6 ? 3 : ordem[0].Value >= 3 ? 2 : 1;
        string barra = confianca switch { 3 => "alta", 2 => "média", _ => "baixa" };
        string alternativa = ordem.Count > 1 && ordem[1].Value >= ordem[0].Value - 1 ? $"  (ou: {ordem[1].Key})" : "";
        return $"{palpite}{alternativa}   [confiança {barra}]";
    }

    private static void Riscos(ResultadoInvestigacao r)
    {
        var a = r.PortasAbertas.ToHashSet();
        if (a.Contains(23)) r.Riscos.Add("Telnet aberto: acesso sem criptografia, muito explorado por vírus de câmeras e roteadores.");
        if (a.Contains(5555)) r.Riscos.Add("Android com depuração (ADB) aberta na rede: qualquer um na rede pode controlar o aparelho. Desligue em Opções do desenvolvedor.");
        if (a.Contains(21)) r.Riscos.Add("FTP aberto: senhas trafegam sem criptografia.");
        if (a.Contains(3389)) r.Riscos.Add("Área de Trabalho Remota aberta nesse aparelho.");
        if ((a.Contains(554) || a.Contains(37777) || a.Contains(34567)) && (r.Palpite?.Contains("Câmera") ?? false))
            r.Riscos.Add("Câmera/DVR: confira se a senha padrão de fábrica foi trocada e se o firmware está atualizado.");
        if (a.Contains(80) && r.TituloWeb is not null && Regex.IsMatch(r.TituloWeb, "login|admin", RegexOptions.IgnoreCase))
            r.Riscos.Add($"Tem painel de administração na web (\"{r.TituloWeb}\"): use senha forte.");
    }
}
