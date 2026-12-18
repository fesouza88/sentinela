using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;

namespace Sentinela.Varredura;

public sealed record MapeamentoUpnp(string Protocolo, int PortaExterna, string IpInterno, int PortaInterna,
    string Descricao, bool Ativo, string HostRemoto, int DuracaoSegundos);

public sealed class RoteadorUpnp
{
    public string ControlUrl { get; init; } = "";
    public string ServiceType { get; init; } = "";
    public string Nome { get; init; } = "";
    public string? IpExterno { get; set; }
}

public sealed record ResultadoUpnp(DateTime Quando, RoteadorUpnp? Roteador, List<MapeamentoUpnp> Mapeamentos, string? Erro);

/// <summary>
/// Conversa com o roteador por UPnP (SSDP + SOAP) para listar as portas que programas abriram
/// sozinhos para a internet — e fechá-las.
/// </summary>
public static class Upnp
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(6) };

    /// <summary>Último resultado (atualizado na varredura completa da rede, a cada 5 min).</summary>
    public static ResultadoUpnp? Ultimo { get; private set; }

    public static async Task<ResultadoUpnp> AtualizarAsync()
    {
        ResultadoUpnp r;
        try
        {
            var roteador = await DescobrirAsync();
            if (roteador is null)
                r = new ResultadoUpnp(DateTime.Now, null, new(), null);
            else
            {
                try { roteador.IpExterno = await IpExternoAsync(roteador); } catch { }
                r = new ResultadoUpnp(DateTime.Now, roteador, await ListarAsync(roteador), null);
            }
        }
        catch (Exception ex) { r = new ResultadoUpnp(DateTime.Now, null, new(), ex.Message); }
        Ultimo = r;
        return r;
    }

    public static async Task<RoteadorUpnp?> DescobrirAsync()
    {
        string[] alvos =
        {
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            "urn:schemas-upnp-org:service:WANIPConnection:2",
            "urn:schemas-upnp-org:service:WANPPPConnection:1",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
        };

        var locais = new HashSet<string>();
        using (var udp = new UdpClient(AddressFamily.InterNetwork))
        {
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
            var destino = new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900);
            foreach (var st in alvos)
            {
                byte[] msg = Encoding.ASCII.GetBytes(
                    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n" +
                    $"ST: {st}\r\n\r\n");
                await udp.SendAsync(msg, msg.Length, destino);
            }

            var fim = DateTime.Now.AddSeconds(3);
            while (DateTime.Now < fim)
            {
                var receber = udp.ReceiveAsync();
                if (await Task.WhenAny(receber, Task.Delay(fim - DateTime.Now)) != receber) break;
                string resp = Encoding.ASCII.GetString((await receber).Buffer);
                foreach (var linha in resp.Split("\r\n"))
                    if (linha.StartsWith("LOCATION:", StringComparison.OrdinalIgnoreCase))
                        locais.Add(linha[9..].Trim());
            }
        }

        foreach (var local in locais)
        {
            try
            {
                var xml = XDocument.Parse(await Http.GetStringAsync(local));
                string? baseUrl = xml.Descendants().FirstOrDefault(e => e.Name.LocalName == "URLBase")?.Value;
                var servico = xml.Descendants().Where(e => e.Name.LocalName == "service").FirstOrDefault(s =>
                {
                    string tipo = Filho(s, "serviceType");
                    return tipo.Contains("WANIPConnection") || tipo.Contains("WANPPPConnection");
                });
                if (servico is null) continue;

                var raiz = new Uri(string.IsNullOrWhiteSpace(baseUrl) ? local : baseUrl);
                string nome = xml.Descendants().FirstOrDefault(e => e.Name.LocalName == "friendlyName")?.Value
                              ?? xml.Descendants().FirstOrDefault(e => e.Name.LocalName == "modelName")?.Value ?? "Roteador";
                return new RoteadorUpnp
                {
                    ControlUrl = new Uri(raiz, Filho(servico, "controlURL")).ToString(),
                    ServiceType = Filho(servico, "serviceType"),
                    Nome = nome
                };
            }
            catch { /* tenta o próximo */ }
        }
        return null;
    }

    private static string Filho(XElement e, string nome) =>
        e.Elements().FirstOrDefault(x => x.Name.LocalName == nome)?.Value.Trim() ?? "";

    private static async Task<XElement> SoapAsync(RoteadorUpnp r, string acao, params (string Nome, string Valor)[] args)
    {
        string corpo =
            "<?xml version=\"1.0\"?>" +
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" +
            $"<s:Body><u:{acao} xmlns:u=\"{r.ServiceType}\">" +
            string.Concat(args.Select(a => $"<{a.Nome}>{System.Security.SecurityElement.Escape(a.Valor)}</{a.Nome}>")) +
            $"</u:{acao}></s:Body></s:Envelope>";

        using var req = new HttpRequestMessage(HttpMethod.Post, r.ControlUrl)
        {
            Content = new StringContent(corpo, Encoding.UTF8, "text/xml")
        };
        req.Headers.TryAddWithoutValidation("SOAPAction", $"\"{r.ServiceType}#{acao}\"");
        using var resp = await Http.SendAsync(req);
        string texto = await resp.Content.ReadAsStringAsync();
        var xml = XDocument.Parse(texto);
        if (!resp.IsSuccessStatusCode)
        {
            string codigo = xml.Descendants().FirstOrDefault(e => e.Name.LocalName == "errorCode")?.Value ?? ((int)resp.StatusCode).ToString();
            string desc = xml.Descendants().FirstOrDefault(e => e.Name.LocalName == "errorDescription")?.Value ?? "";
            throw new InvalidOperationException($"UPnP {acao}: erro {codigo} {desc}".Trim());
        }
        return xml.Descendants().First(e => e.Name.LocalName == acao + "Response");
    }

    public static async Task<string?> IpExternoAsync(RoteadorUpnp r) =>
        Filho(await SoapAsync(r, "GetExternalIPAddress"), "NewExternalIPAddress");

    public static async Task<List<MapeamentoUpnp>> ListarAsync(RoteadorUpnp r)
    {
        var lista = new List<MapeamentoUpnp>();
        for (int i = 0; i < 256; i++)
        {
            XElement e;
            try { e = await SoapAsync(r, "GetGenericPortMappingEntry", ("NewPortMappingIndex", i.ToString())); }
            catch { break; } // erro 713 = fim da lista
            int.TryParse(Filho(e, "NewExternalPort"), out int ext);
            int.TryParse(Filho(e, "NewInternalPort"), out int intp);
            int.TryParse(Filho(e, "NewLeaseDuration"), out int dur);
            lista.Add(new MapeamentoUpnp(
                Filho(e, "NewProtocol").ToUpperInvariant(), ext, Filho(e, "NewInternalClient"), intp,
                Filho(e, "NewPortMappingDescription"), Filho(e, "NewEnabled") is "1" or "true", Filho(e, "NewRemoteHost"), dur));
        }
        return lista;
    }

    public static async Task RemoverAsync(RoteadorUpnp r, MapeamentoUpnp m) =>
        await SoapAsync(r, "DeletePortMapping",
            ("NewRemoteHost", m.HostRemoto), ("NewExternalPort", m.PortaExterna.ToString()), ("NewProtocol", m.Protocolo));
}

/// <summary>Transforma as portas abertas no roteador em alertas.</summary>
internal static class VarreduraUpnp
{
    public static IEnumerable<Achado> Executar(Contexto ctx, bool atualizar)
    {
        var r = atualizar ? Upnp.AtualizarAsync().GetAwaiter().GetResult() : Upnp.Ultimo;
        if (r?.Roteador is null) return Array.Empty<Achado>();

        var meusIps = ctx.Interfaces.Select(i => i.Ip.ToString()).ToHashSet();
        var achados = new List<Achado>();
        foreach (var m in r.Mapeamentos.Where(m => m.Ativo))
        {
            bool esteePc = meusIps.Contains(m.IpInterno);
            bool remoto = Conhecidos.Portas.TryGetValue(m.PortaInterna, out var servico);
            string aparelho;
            lock (ctx.Config)
                aparelho = esteePc ? "este PC" : ctx.Config.Dispositivos.FirstOrDefault(d => d.Ip == m.IpInterno)?.NomeExibicao ?? m.IpInterno;

            if (!esteePc && !remoto) continue; // porta de outro aparelho, sem risco conhecido: aparece só na aba Blindagem

            achados.Add(new Achado
            {
                Gravidade = esteePc && remoto ? Gravidade.Alerta : Gravidade.Atencao,
                Categoria = "Exposto na internet",
                Titulo = remoto
                    ? $"O roteador está expondo {servico} de {aparelho} para a internet (porta {m.PortaExterna})"
                    : $"Porta {m.PortaExterna}/{m.Protocolo} aberta no roteador para este PC ({m.Descricao})",
                Detalhe = $"Roteador: {r.Roteador.Nome}" + (r.Roteador.IpExterno is null ? "" : $" — IP na internet: {r.Roteador.IpExterno}") +
                          $"\nInternet :{m.PortaExterna}/{m.Protocolo}  →  {m.IpInterno}:{m.PortaInterna} ({aparelho})" +
                          $"\nQuem abriu: \"{m.Descricao}\"" + (m.DuracaoSegundos > 0 ? $" (expira em {m.DuracaoSegundos / 60} min)" : " (permanente)") +
                          "\nQualquer pessoa na internet consegue tentar se conectar a essa porta. " +
                          "Feche na aba Blindagem e, se possível, desligue o UPnP no painel do roteador.",
                Chave = $"upnp:{m.Protocolo}:{m.PortaExterna}:{m.IpInterno}:{m.PortaInterna}",
                Ip = m.IpInterno
            });
        }
        return achados;
    }
}
