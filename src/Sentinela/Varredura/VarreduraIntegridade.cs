using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Win32;

namespace Sentinela.Varredura;

/// <summary>
/// Sinais clássicos de invasão no próprio Windows: antivírus desligado ou com exclusões novas,
/// contas/administradores novos, log de eventos apagado, hosts/DNS/proxy alterados e certificados raiz novos.
/// Compara com uma linha de base gravada na primeira execução.
/// </summary>
internal static class VarreduraIntegridade
{
    private sealed class Base
    {
        public DateTime Criada { get; set; } = DateTime.Now;
        public List<string> Exclusoes { get; set; } = new();
        public List<string> Usuarios { get; set; } = new();
        public List<string> Admins { get; set; } = new();
        public List<string> Hosts { get; set; } = new();
        public List<string> Dns { get; set; } = new();
        public List<string> Proxies { get; set; } = new();
        public List<string> Raizes { get; set; } = new();
    }

    /// <summary>Resultado da parte "pesada" (PowerShell), refeita a cada 5 min.</summary>
    internal sealed class Pesado
    {
        public DateTime Quando;
        public bool? DefenderTempoReal, DefenderAntiAdulteracao, DefenderAtivo;
        public List<(string Nome, bool Ativo)> Antivirus = new();
        public List<string> Exclusoes = new();
        public List<(string Nome, bool Ativo, string Sid)> Usuarios = new();
        public List<string> Admins = new();
        public bool Ok;
    }

    private static Pesado? _cache;
    private static string Arquivo => Path.Combine(Config.Pasta, "integridade.json");

    public static void RedefinirLinhaBase()
    {
        try { File.Delete(Arquivo); } catch { }
    }

    public static IEnumerable<Achado> Executar(Contexto ctx, bool completo)
    {
        var achados = new List<Achado>();
        if (completo || _cache is null || DateTime.Now - _cache.Quando > TimeSpan.FromMinutes(5))
            _cache = ColetarPesado();
        var p = _cache;

        var atual = new Base
        {
            Exclusoes = p.Exclusoes,
            Usuarios = p.Usuarios.Select(u => $"{u.Sid}|{u.Nome}").ToList(),
            Admins = p.Admins,
            Hosts = LerHosts(),
            Dns = LerDns(),
            Proxies = LerProxies(),
            Raizes = LerRaizes().Select(c => $"{c.Thumbprint}|{c.Subject}").ToList()
        };

        Base? b = null;
        try { if (File.Exists(Arquivo)) b = JsonSerializer.Deserialize<Base>(File.ReadAllText(Arquivo)); } catch { }
        if (b is null)
        {
            if (!p.Ok) return achados; // espera conseguir ler tudo antes de gravar a base
            try { File.WriteAllText(Arquivo, JsonSerializer.Serialize(atual)); } catch { }
            achados.Add(new Achado
            {
                Gravidade = Gravidade.Info,
                Categoria = "Integridade",
                Titulo = "Linha de base de integridade criada",
                Detalhe = $"Registrados: {atual.Usuarios.Count} contas, {atual.Admins.Count} administradores, {atual.Exclusoes.Count} exclusões do antivírus, " +
                          $"{atual.Hosts.Count} entradas no hosts, {atual.Dns.Count} servidores DNS, {atual.Proxies.Count} proxies e {atual.Raizes.Count} certificados raiz instalados por programas.",
                Chave = "integ:linha-base"
            });
            b = atual;
        }

        Antivirus(p, achados);

        // ---- Exclusões do antivírus
        if (p.Ok)
            foreach (var x in Novos(b.Exclusoes, atual.Exclusoes))
            {
                var partes = x.Split('|', 2);
                string tipo = partes[0] switch { "EXP" => "pasta/arquivo", "EXR" => "processo", "EXE" => "extensão", "EXI" => "IP", _ => partes[0] };
                achados.Add(new Achado
                {
                    Gravidade = Gravidade.Alerta,
                    Categoria = "Integridade",
                    Titulo = $"Nova exclusão no antivírus ({tipo}): {partes.ElementAtOrDefault(1)}",
                    Detalhe = "O Windows Defender foi configurado para NÃO verificar esse item. Vírus fazem isso para não serem detectados.\n" +
                              "Se não foi você (ou um programa que você confia, como um jogo ou ferramenta de desenvolvimento), remova em " +
                              "Segurança do Windows > Proteção contra vírus > Gerenciar configurações > Exclusões, e faça uma verificação completa.",
                    Chave = $"integ:exclusao:{x}"
                });
            }

        // ---- Contas
        if (p.Ok)
        {
            foreach (var u in Novos(b.Usuarios, atual.Usuarios))
            {
                var (sid, nome) = (u.Split('|')[0], u.Split('|').ElementAtOrDefault(1));
                achados.Add(new Achado
                {
                    Gravidade = Gravidade.Alerta,
                    Categoria = "Integridade",
                    Titulo = $"Nova conta de usuário criada no Windows: {nome}",
                    Detalhe = $"SID: {sid}\nInvasores criam contas próprias para voltar depois. Se não foi você, desative a conta em " +
                              "Configurações > Contas > Outros usuários (ou: net user \"" + nome + "\" /active:no).",
                    Chave = $"integ:usuario:{sid}"
                });
            }
            foreach (var a in Novos(b.Admins, atual.Admins))
            {
                string nome = a.Split('/').Last();
                achados.Add(new Achado
                {
                    Gravidade = Gravidade.Alerta,
                    Categoria = "Integridade",
                    Titulo = $"{nome} foi adicionado ao grupo Administradores",
                    Detalhe = $"Membro: {a}\nAdministrador controla tudo no PC. Se não foi você, remova em Gerenciamento do Computador > Usuários e Grupos Locais.",
                    Chave = $"integ:admin:{a}"
                });
            }
            foreach (var u in p.Usuarios.Where(u => u.Sid.EndsWith("-500") && u.Ativo))
                achados.Add(new Achado
                {
                    Gravidade = Gravidade.Atencao,
                    Categoria = "Integridade",
                    Titulo = $"A conta interna \"{u.Nome}\" (Administrador do Windows) está ativa",
                    Detalhe = "Essa conta vem desativada de fábrica e é alvo preferido de ataques de senha. Se não usa: net user \"" + u.Nome + "\" /active:no",
                    Chave = "integ:admin-interno"
                });
        }

        // ---- hosts
        foreach (var h in Novos(b.Hosts, atual.Hosts))
        {
            bool sensivel = new[] { "google", "microsoft", "windowsupdate", "bing", "facebook", "instagram", "whatsapp", "itau", "bradesco",
                    "santander", "caixa", "bb.com", "nubank", "inter.co", "c6bank", "mercadopago", "paypal", "gov.br", "receita",
                    "defender", "avast", "kaspersky", "eset", "norton", "mcafee", "avg", "bitdefender", "malwarebytes" }
                .Any(h.ToLowerInvariant().Contains);
            achados.Add(new Achado
            {
                Gravidade = sensivel ? Gravidade.Alerta : Gravidade.Atencao,
                Categoria = "Integridade",
                Titulo = $"Arquivo hosts alterado: {h}",
                Detalhe = "O arquivo C:\\Windows\\System32\\drivers\\etc\\hosts decide para onde o PC vai ao acessar um site. " +
                          (sensivel ? "Essa entrada desvia um site importante (banco, e-mail, antivírus) — típico de golpe.\n"
                                    : "Alguns programas (bloqueadores de anúncio, ferramentas de desenvolvimento) usam isso legitimamente.\n") +
                          "Para remover: abra o Bloco de Notas como administrador, edite o arquivo e apague a linha.",
                Chave = $"integ:hosts:{h}"
            });
        }

        // ---- DNS
        foreach (var d in Novos(b.Dns, atual.Dns))
        {
            var (grav, quem) = ClassificarDns(d);
            if (grav is null) continue;
            achados.Add(new Achado
            {
                Gravidade = grav.Value,
                Categoria = "Integridade",
                Titulo = $"Servidor DNS novo: {d} ({quem})",
                Detalhe = "O DNS traduz nomes de sites em endereços. Um DNS falso consegue mandar você para cópias de sites de banco e e-mail.\n" +
                          (grav == Gravidade.Alerta
                              ? "Esse servidor não é de um provedor conhecido. Se você não configurou, volte para \"Automático (DHCP)\" nas configurações de rede."
                              : "É um servidor conhecido/local — provavelmente uma troca legítima (roteador novo, VPN ou DNS público)."),
                Chave = $"integ:dns:{d}",
                Ip = d
            });
        }

        // ---- Proxy
        foreach (var x in Novos(b.Proxies, atual.Proxies))
        {
            bool local = x.Contains("127.0.0.1") || x.Contains("localhost", StringComparison.OrdinalIgnoreCase);
            achados.Add(new Achado
            {
                Gravidade = local ? Gravidade.Atencao : Gravidade.Alerta,
                Categoria = "Integridade",
                Titulo = $"Proxy configurado no Windows: {x.Split('|').Last()}",
                Detalhe = $"Configuração: {x}\nCom proxy, toda a navegação passa por outro computador, que pode ler e alterar páginas. " +
                          (local ? "Aponta para este próprio PC (comum em VPNs, antivírus e ferramentas como Fiddler)."
                                 : "Se não foi você, desligue em Configurações > Rede e Internet > Proxy.") ,
                Chave = $"integ:proxy:{x}"
            });
        }

        // ---- Certificados raiz
        foreach (var r in Novos(b.Raizes, atual.Raizes))
        {
            string assunto = r.Split('|', 2).ElementAtOrDefault(1) ?? r;
            bool conhecido = new[] { "kaspersky", "avast", "avg", "eset", "bitdefender", "norton", "fiddler", "charles", "mitmproxy", "burp",
                    "zscaler", "netskope", "fortinet", "sophos", "localhost", "iis express", "asp.net core" }
                .Any(assunto.ToLowerInvariant().Contains);
            achados.Add(new Achado
            {
                Gravidade = conhecido ? Gravidade.Atencao : Gravidade.Alerta,
                Categoria = "Integridade",
                Titulo = $"Certificado raiz novo instalado: {Cn(assunto)}",
                Detalhe = $"Assunto: {assunto}\nImpressão digital: {r.Split('|')[0]}\n" +
                          "Quem tem um certificado raiz no seu PC consegue se passar por QUALQUER site, inclusive com cadeado (HTTPS). " +
                          (conhecido ? "O nome indica antivírus com proteção web ou ferramenta de desenvolvimento — provavelmente legítimo."
                                     : "Se você não reconhece, remova em certmgr.msc > Autoridades de Certificação Raiz Confiáveis."),
                Chave = $"integ:raiz:{r.Split('|')[0]}"
            });
        }

        // ---- Eventos: log apagado, Defender desligado, conta criada/admin
        Eventos(ctx.Config.HorasEventos, achados);
        return achados;
    }

    private static IEnumerable<string> Novos(List<string> antes, List<string> agora)
    {
        var a = new HashSet<string>(antes, StringComparer.OrdinalIgnoreCase);
        return agora.Where(x => !a.Contains(x)).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    private static string Cn(string assunto)
    {
        var m = System.Text.RegularExpressions.Regex.Match(assunto, @"CN=([^,]+)");
        return m.Success ? m.Groups[1].Value : assunto;
    }

    // ------------------------------------------------------------------ coleta

    private static Pesado ColetarPesado()
    {
        var p = new Pesado { Quando = DateTime.Now };
        const string script = """
            $ErrorActionPreference='SilentlyContinue'
            $s = Get-MpComputerStatus
            if ($s) { "DEF|$($s.AMServiceEnabled)|$($s.AntivirusEnabled)|$($s.RealTimeProtectionEnabled)|$($s.IsTamperProtected)" }
            $m = Get-MpPreference
            foreach($x in $m.ExclusionPath){"EXP|$x"}; foreach($x in $m.ExclusionProcess){"EXR|$x"}
            foreach($x in $m.ExclusionExtension){"EXE|$x"}; foreach($x in $m.ExclusionIpAddress){"EXI|$x"}
            Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { "AV|$($_.displayName)|$($_.productState)" }
            Get-LocalUser | ForEach-Object { "USR|$($_.Name)|$($_.Enabled)|$($_.SID)" }
            $g = (Get-LocalGroup -SID 'S-1-5-32-544').Name
            ([ADSI]"WinNT://./$g,group").psbase.Invoke('Members') | ForEach-Object { "ADM|" + $_.GetType().InvokeMember('ADsPath','GetProperty',$null,$_,$null) }
            "FIM|ok"
            """;
        try { return Interpretar(Acoes.PowerShell(script).Saida); }
        catch { return p; }
    }

    internal static Pesado Interpretar(string saida)
    {
        var p = new Pesado { Quando = DateTime.Now };
        try
        {
            foreach (var linha in saida.Split('\n').Select(l => l.Trim()))
            {
                var c = linha.Split('|');
                switch (c[0])
                {
                    case "DEF" when c.Length >= 5:
                        p.DefenderAtivo = Bool(c[2]);
                        p.DefenderTempoReal = Bool(c[3]);
                        p.DefenderAntiAdulteracao = Bool(c[4]);
                        break;
                    case "EXP" or "EXR" or "EXE" or "EXI" when c.Length >= 2 && !linha.Contains("N/A:"):
                        p.Exclusoes.Add(linha);
                        break;
                    case "AV" when c.Length >= 3 && int.TryParse(c[2], out int estado):
                        p.Antivirus.Add((c[1], ((estado >> 12) & 0xF) == 1));
                        break;
                    case "USR" when c.Length >= 4:
                        p.Usuarios.Add((c[1], Bool(c[2]) == true, c[3]));
                        break;
                    case "ADM" when c.Length >= 2:
                        p.Admins.Add(c[1]);
                        break;
                    case "FIM":
                        p.Ok = true;
                        break;
                }
            }
        }
        catch { }
        return p;
    }

    private static bool? Bool(string s) => bool.TryParse(s, out var b) ? b : null;

    private static void Antivirus(Pesado p, List<Achado> achados)
    {
        if (!p.Ok) return;
        bool outroAtivo = p.Antivirus.Any(a => a.Ativo && !a.Nome.Contains("Defender", StringComparison.OrdinalIgnoreCase));
        bool defenderProtegendo = p.DefenderTempoReal == true && p.DefenderAtivo != false;

        if (!defenderProtegendo && !outroAtivo)
            achados.Add(new Achado
            {
                Gravidade = Gravidade.Alerta,
                Categoria = "Integridade",
                Titulo = "Nenhum antivírus está protegendo o PC agora",
                Detalhe = $"Proteção em tempo real do Defender: {(p.DefenderTempoReal == true ? "ligada" : "DESLIGADA")}. " +
                          $"Antivírus registrados: {(p.Antivirus.Count == 0 ? "nenhum" : string.Join(", ", p.Antivirus.Select(a => $"{a.Nome} ({(a.Ativo ? "ativo" : "inativo")})")))}.\n" +
                          "Vírus costumam desligar o antivírus primeiro. Ligue em Segurança do Windows > Proteção contra vírus e ameaças.",
                Chave = "integ:sem-antivirus",
                Versao = DateTime.Now.ToString("yyyyMMddHH")
            });
        else if (defenderProtegendo && p.DefenderAntiAdulteracao == false)
            achados.Add(new Achado
            {
                Gravidade = Gravidade.Info,
                Categoria = "Integridade",
                Titulo = "A \"Proteção contra adulterações\" do Defender está desligada",
                Detalhe = "Ela impede que programas desliguem o antivírus. Ligue em Segurança do Windows > Proteção contra vírus > Gerenciar configurações.",
                Chave = "integ:anti-adulteracao"
            });
    }

    private static List<string> LerHosts()
    {
        try
        {
            string arq = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
            return File.ReadAllLines(arq)
                .Select(l => { int i = l.IndexOf('#'); return (i >= 0 ? l[..i] : l).Trim(); })
                .Where(l => l.Length > 0)
                .Select(l => string.Join(' ', l.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)))
                .Distinct().ToList();
        }
        catch { return new(); }
    }

    private static List<string> LerDns()
    {
        var lista = new HashSet<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var d in ni.GetIPProperties().DnsAddresses)
                {
                    if (d.IsIPv6LinkLocal || d.IsIPv6SiteLocal) continue; // fec0::/fe80:: padrões do Windows
                    lista.Add(Rede.Normalizar(d).ToString());
                }
            }
        }
        catch { }
        return lista.ToList();
    }

    private static readonly Dictionary<string, string> DnsPublicos = new()
    {
        ["8.8.8.8"] = "Google", ["8.8.4.4"] = "Google", ["1.1.1.1"] = "Cloudflare", ["1.0.0.1"] = "Cloudflare",
        ["9.9.9.9"] = "Quad9", ["149.112.112.112"] = "Quad9", ["208.67.222.222"] = "OpenDNS", ["208.67.220.220"] = "OpenDNS",
        ["94.140.14.14"] = "AdGuard", ["94.140.15.15"] = "AdGuard", ["76.76.2.0"] = "Control D",
        ["2001:4860:4860::8888"] = "Google", ["2001:4860:4860::8844"] = "Google", ["2606:4700:4700::1111"] = "Cloudflare",
        ["2606:4700:4700::1001"] = "Cloudflare", ["2620:fe::fe"] = "Quad9",
    };

    private static (Gravidade? Grav, string Quem) ClassificarDns(string ip)
    {
        if (DnsPublicos.TryGetValue(ip, out var nome)) return (Gravidade.Info, $"DNS público {nome}");
        if (!IPAddress.TryParse(ip, out var a)) return (null, "");
        if (Rede.EhLocal(a)) return (Gravidade.Info, "este PC (VPN/antivírus/bloqueador)");
        if (Rede.EhRedeInterna(a)) return (Gravidade.Info, "rede local / roteador");
        if (a.AddressFamily == AddressFamily.InterNetworkV6 && a.GetAddressBytes()[0] is 0x20 or 0x28)
            return (Gravidade.Atencao, "IPv6 da operadora, provavelmente");
        return (Gravidade.Alerta, "servidor desconhecido na internet");
    }

    private static List<string> LerProxies()
    {
        var lista = new List<string>();
        foreach (var (raiz, usuario) in VarreduraCameraMicrofone.Usuarios())
        {
            using (raiz)
            {
                try
                {
                    using var k = raiz.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
                    if (k is null) continue;
                    if (k.GetValue("ProxyEnable") is int ativo && ativo == 1 && k.GetValue("ProxyServer") is string srv && srv.Length > 0)
                        lista.Add($"{usuario}|proxy={srv}");
                    if (k.GetValue("AutoConfigURL") is string pac && pac.Length > 0)
                        lista.Add($"{usuario}|script de configuração automática={pac}");
                }
                catch { }
            }
        }
        return lista;
    }

    /// <summary>
    /// Certificados raiz instalados por programas/pessoas. Os que o Windows baixa sozinho ficam na
    /// loja "AuthRoot" (raízes de terceiros confiáveis) e são ignorados.
    /// </summary>
    private static List<X509Certificate2> LerRaizes()
    {
        var oficiais = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lista = new List<X509Certificate2>();
        try
        {
            using var auth = new X509Store(StoreName.AuthRoot, StoreLocation.LocalMachine);
            auth.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var c in auth.Certificates) oficiais.Add(c.Thumbprint);
        }
        catch { }

        foreach (var local in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            try
            {
                using var st = new X509Store(StoreName.Root, local);
                st.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var c in st.Certificates)
                    if (!oficiais.Contains(c.Thumbprint) && lista.All(x => x.Thumbprint != c.Thumbprint)) lista.Add(c);
            }
            catch { }
        }
        return lista;
    }

    private static void Eventos(int horas, List<Achado> achados)
    {
        long ms = (long)TimeSpan.FromHours(horas).TotalMilliseconds;
        string janela = $"TimeCreated[timediff(@SystemTime) <= {ms}]";

        IEnumerable<EventRecord> Ler(string log, string xpath)
        {
            var lista = new List<EventRecord>();
            try
            {
                using var r = new EventLogReader(new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true });
                EventRecord? e;
                int n = 0;
                while (n++ < 200 && (e = r.ReadEvent()) is not null) lista.Add(e);
            }
            catch { }
            return lista;
        }
        string? P(EventRecord e, int i) { try { return i < e.Properties.Count ? e.Properties[i].Value?.ToString() : null; } catch { return null; } }

        foreach (var e in Ler("Security", $"*[System[(EventID=1102) and {janela}]]"))
            using (e) achados.Add(new Achado
            {
                Horario = e.TimeCreated ?? DateTime.Now,
                Gravidade = Gravidade.Alerta,
                Categoria = "Integridade",
                Titulo = $"O Log de Segurança do Windows foi APAGADO por {P(e, 2)}\\{P(e, 1)}",
                Detalhe = "Apagar o log de segurança é o jeito clássico de esconder rastros de uma invasão (tentativas de senha, logins, contas criadas). " +
                          "Se não foi você, trate o PC como comprometido: troque senhas a partir de outro aparelho e faça uma verificação completa.",
                Chave = $"integ:log-apagado:{e.TimeCreated:yyyyMMddHHmmss}"
            });

        foreach (var e in Ler("System", $"*[System[(EventID=104) and {janela}]]"))
            using (e) achados.Add(new Achado
            {
                Horario = e.TimeCreated ?? DateTime.Now,
                Gravidade = Gravidade.Atencao,
                Categoria = "Integridade",
                Titulo = $"Um log de eventos foi apagado: {P(e, 2) ?? "?"} (por {P(e, 1)}\\{P(e, 0)})",
                Detalhe = "Programas de \"limpeza\" às vezes fazem isso, mas também é técnica para esconder rastros.",
                Chave = $"integ:log104:{e.TimeCreated:yyyyMMddHHmmss}"
            });

        foreach (var e in Ler("Microsoft-Windows-Windows Defender/Operational", $"*[System[(EventID=5001) and {janela}]]"))
            using (e) achados.Add(new Achado
            {
                Horario = e.TimeCreated ?? DateTime.Now,
                Gravidade = Gravidade.Atencao,
                Categoria = "Integridade",
                Titulo = $"A proteção em tempo real do Defender foi desligada às {e.TimeCreated:dd/MM HH:mm}",
                Detalhe = "Se não foi você (nem a instalação de outro antivírus), verifique se ela voltou a ser ligada.",
                Chave = $"integ:defender5001:{e.TimeCreated:yyyyMMddHHmm}"
            });

        foreach (var e in Ler("Security", $"*[System[(EventID=4720) and {janela}]]"))
            using (e) achados.Add(new Achado
            {
                Horario = e.TimeCreated ?? DateTime.Now,
                Gravidade = Gravidade.Atencao,
                Categoria = "Integridade",
                Titulo = $"Conta \"{P(e, 0)}\" criada por {P(e, 4)} em {e.TimeCreated:dd/MM HH:mm}",
                Detalhe = "Registro do próprio Windows (evento 4720). Mesmo que a conta já tenha sido apagada, a criação fica registrada aqui.",
                Chave = $"integ:4720:{P(e, 2)}"
            });

        foreach (var e in Ler("Security", $"*[System[(EventID=4732) and {janela}] and EventData[Data[@Name='TargetSid']='S-1-5-32-544']]"))
            using (e) achados.Add(new Achado
            {
                Horario = e.TimeCreated ?? DateTime.Now,
                Gravidade = Gravidade.Atencao,
                Categoria = "Integridade",
                Titulo = $"Alguém foi colocado no grupo Administradores por {P(e, 6)} em {e.TimeCreated:dd/MM HH:mm}",
                Detalhe = $"Membro adicionado: {P(e, 0) ?? P(e, 1)}\nRegistro do próprio Windows (evento 4732).",
                Chave = $"integ:4732:{P(e, 1)}:{e.TimeCreated:yyyyMMddHHmm}"
            });
    }
}
