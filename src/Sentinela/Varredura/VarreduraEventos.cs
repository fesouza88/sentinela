using System.Diagnostics.Eventing.Reader;

namespace Sentinela.Varredura;

/// <summary>
/// Lê o Log de Segurança do Windows:
///  4625 = logon com falha (tentativas, força bruta)
///  4624 = logon bem-sucedido (tipo 10 = RDP, tipo 3 = pela rede)
///  1149 (RemoteConnectionManager) = autenticação RDP aceita
/// </summary>
internal static class VarreduraEventos
{
    private const int LimiteEventos = 20000;

    private sealed class Grupo
    {
        public static DateTime CorteRecente = DateTime.Now.AddMinutes(-10);
        public int Total, Recentes;
        public DateTime Primeiro = DateTime.MaxValue, Ultimo = DateTime.MinValue;
        public readonly HashSet<string> Usuarios = new(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> Estacoes = new(StringComparer.OrdinalIgnoreCase);

        public void Somar(DateTime quando, string? usuario, string? estacao)
        {
            Total++;
            if (quando >= CorteRecente) Recentes++;
            if (quando < Primeiro) Primeiro = quando;
            if (quando > Ultimo) Ultimo = quando;
            if (!string.IsNullOrWhiteSpace(usuario) && usuario != "-" && Usuarios.Count < 15) Usuarios.Add(usuario);
            if (!string.IsNullOrWhiteSpace(estacao) && estacao != "-" && Estacoes.Count < 5) Estacoes.Add(estacao);
        }

        public string Resumo() =>
            $"Ocorrências: {Total}\nPrimeira: {Primeiro:dd/MM HH:mm:ss}   Última: {Ultimo:dd/MM HH:mm:ss}\n" +
            $"Usuários usados: {(Usuarios.Count == 0 ? "?" : string.Join(", ", Usuarios))}" +
            (Estacoes.Count == 0 ? "" : $"\nNome do computador de origem: {string.Join(", ", Estacoes)}");
    }

    public static IEnumerable<Achado> Executar(Contexto ctx, int horas)
    {
        var cfg = ctx.Config;
        Grupo.CorteRecente = DateTime.Now.AddMinutes(-Math.Max(1, cfg.JanelaMinutos));
        var achados = new List<Achado>();
        long ms = (long)TimeSpan.FromHours(horas).TotalMilliseconds;
        string janela = $"TimeCreated[timediff(@SystemTime) <= {ms}]";

        // ------------------------------------------------------------ Falhas (4625)
        var falhasRede = new Dictionary<string, Grupo>();
        var falhasLocais = new Grupo();
        try
        {
            foreach (var e in Ler("Security", $"*[System[(EventID=4625) and {janela}]]"))
            {
                DateTime quando = e.TimeCreated ?? DateTime.Now;
                string? usuario = Prop(e, 5);
                string? tipo = Prop(e, 10);
                string? estacao = Prop(e, 13);
                var ip = Rede.IpDeEvento(Prop(e, 19));

                if (ip is null && tipo is "2" or "7" or "11")
                {
                    falhasLocais.Somar(quando, usuario, null); // senha errada digitada no próprio PC
                    continue;
                }

                string chave = ip?.ToString() ?? "desconhecido";
                if (!falhasRede.TryGetValue(chave, out var g)) falhasRede[chave] = g = new Grupo();
                g.Somar(quando, usuario, estacao);
            }
        }
        catch (UnauthorizedAccessException)
        {
            achados.Add(SemPermissao());
            return achados;
        }
        catch (EventLogException ex)
        {
            achados.Add(ErroLeitura("Log de Segurança", ex));
        }

        foreach (var (ip, g) in falhasRede)
        {
            bool desconhecido = ip == "desconhecido";
            bool forcaBruta = g.Total >= 10;
            string origem = desconhecido ? "origem não registrada" : $"{ip} ({Rede.Origem(System.Net.IPAddress.Parse(ip))})";
            achados.Add(new Achado
            {
                Horario = g.Ultimo,
                Gravidade = forcaBruta ? Gravidade.Alerta : Gravidade.Atencao,
                Categoria = "Tentativa de acesso",
                Titulo = forcaBruta
                    ? $"Possível ataque de força bruta: {g.Total} senhas erradas vindas de {origem}"
                    : $"{g.Total} tentativa(s) de login com senha errada vindas de {origem}",
                Detalhe = g.Resumo() + (forcaBruta
                    ? "\nMuitas tentativas seguidas indicam um robô testando senhas. Bloqueie o IP no firewall e, " +
                      "se não usa Área de Trabalho Remota, desative-a."
                    : ""),
                Chave = $"falha:{ip}",
                Versao = Faixa(g.Total),
                Ip = desconhecido ? null : ip,
                BloquearAuto = !desconhecido && g.Recentes >= Math.Max(1, cfg.TentativasParaBloquear)
                               && !Rede.EhRedeInterna(System.Net.IPAddress.Parse(ip))
            });
        }

        if (falhasLocais.Total > 0)
        {
            achados.Add(new Achado
            {
                Horario = falhasLocais.Ultimo,
                Gravidade = falhasLocais.Total >= 5 ? Gravidade.Atencao : Gravidade.Info,
                Categoria = "Tentativa de acesso",
                Titulo = $"{falhasLocais.Total} senha(s) errada(s) digitadas neste próprio computador",
                Detalhe = falhasLocais.Resumo() + "\nIsso é alguém na frente do PC (ou você mesmo errando a senha).",
                Chave = "falha-local",
                Versao = Faixa(falhasLocais.Total)
            });
        }

        // ------------------------------------------------------------ Logons bem-sucedidos (4624)
        var rdp = new Dictionary<string, Grupo>();
        var rede = new Dictionary<string, Grupo>();
        try
        {
            string filtro = $"*[System[(EventID=4624) and {janela}] and " +
                            "EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']]";
            foreach (var e in Ler("Security", filtro))
            {
                var ip = Rede.IpDeEvento(Prop(e, 18));
                if (ip is null) continue;
                string? usuario = Prop(e, 5);
                if (usuario is null || usuario.EndsWith('$')) continue; // contas de computador do domínio

                var destino = Prop(e, 8) == "10" ? rdp : rede;
                string chave = ip.ToString();
                if (!destino.TryGetValue(chave, out var g)) destino[chave] = g = new Grupo();
                g.Somar(e.TimeCreated ?? DateTime.Now, usuario, Prop(e, 11));
            }
        }
        catch (UnauthorizedAccessException) { /* já avisado acima */ }
        catch (EventLogException ex) { achados.Add(ErroLeitura("Log de Segurança", ex)); }

        // 1149: autenticação RDP aceita (log próprio do RDP, existe mesmo sem auditoria ligada)
        try
        {
            foreach (var e in Ler("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                         $"*[System[(EventID=1149) and {janela}]]"))
            {
                var ip = Rede.IpDeEvento(Prop(e, 2));
                if (ip is null) continue;
                string chave = ip.ToString();
                if (!rdp.TryGetValue(chave, out var g)) rdp[chave] = g = new Grupo();
                g.Somar(e.TimeCreated ?? DateTime.Now, Prop(e, 0), null);
            }
        }
        catch { /* log inexistente quando o RDP nunca foi usado */ }

        foreach (var (ip, g) in rdp)
        {
            bool recente = DateTime.Now - g.Ultimo < TimeSpan.FromHours(1);
            achados.Add(new Achado
            {
                Horario = g.Ultimo,
                Gravidade = recente || !Rede.EhRedeInterna(System.Net.IPAddress.Parse(ip)) ? Gravidade.Alerta : Gravidade.Atencao,
                Categoria = "Acesso realizado",
                Titulo = $"Login por Área de Trabalho Remota vindo de {ip} ({Rede.Origem(System.Net.IPAddress.Parse(ip))})",
                Detalhe = g.Resumo() + "\nAlguém entrou neste PC com usuário e senha válidos via RDP. " +
                          "Se não foi você, troque a senha imediatamente e desative a Área de Trabalho Remota.",
                Chave = $"rdp-login:{ip}",
                Versao = g.Ultimo.ToString("yyyyMMddHHmm"),
                Ip = ip,
                BloquearAuto = g.Recentes > 0 && !Rede.EhRedeInterna(System.Net.IPAddress.Parse(ip))
            });
        }

        foreach (var (ip, g) in rede)
        {
            bool externa = !Rede.EhRedeInterna(System.Net.IPAddress.Parse(ip));
            achados.Add(new Achado
            {
                Horario = g.Ultimo,
                Gravidade = externa ? Gravidade.Alerta : Gravidade.Info,
                Categoria = "Acesso realizado",
                Titulo = $"Acesso pela rede (pastas compartilhadas / SMB) vindo de {ip} ({Rede.Origem(System.Net.IPAddress.Parse(ip))})",
                Detalhe = g.Resumo() + (externa
                    ? "\nAcesso de rede vindo da internet é incomum para um PC doméstico."
                    : "\nNormal se outro aparelho da sua casa/empresa acessa pastas compartilhadas deste PC."),
                Chave = $"rede-login:{ip}",
                Versao = externa ? g.Ultimo.ToString("yyyyMMddHH") : "",
                Ip = ip,
                BloquearAuto = externa && g.Recentes > 0
            });
        }

        return achados;
    }

    private static IEnumerable<EventRecord> Ler(string log, string xpath)
    {
        var consulta = new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true };
        using var leitor = new EventLogReader(consulta);
        int n = 0;
        EventRecord? e;
        while (n++ < LimiteEventos && (e = leitor.ReadEvent()) is not null)
        {
            using (e) yield return e;
        }
    }

    private static string? Prop(EventRecord e, int indice)
    {
        try
        {
            var p = e.Properties;
            return indice < p.Count ? p[indice].Value?.ToString() : null;
        }
        catch { return null; }
    }

    private static string Faixa(int total) => total switch
    {
        < 5 => "1",
        < 10 => "5",
        < 50 => "10",
        < 200 => "50",
        < 1000 => "200",
        _ => "1000"
    };

    private static Achado SemPermissao() => new()
    {
        Gravidade = Gravidade.Atencao,
        Categoria = "Sistema",
        Titulo = "Sem permissão para ler o Log de Segurança",
        Detalhe = "Abra o Sentinela como administrador para ver tentativas de login e acessos realizados.",
        Chave = "sistema:sem-permissao"
    };

    private static Achado ErroLeitura(string onde, Exception ex) => new()
    {
        Gravidade = Gravidade.Info,
        Categoria = "Sistema",
        Titulo = $"Não foi possível ler {onde}",
        Detalhe = ex.Message,
        Chave = $"sistema:erro:{onde}"
    };
}
