using System.ServiceProcess;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Sentinela.Varredura;

public sealed class ItemBlindagem
{
    public string Id { get; init; } = "";
    public string Nome { get; init; } = "";
    /// <summary>true = seguro, false = vulnerável, null = não se aplica / não deu para verificar.</summary>
    public bool? Seguro { get; init; }
    public string Situacao { get; init; } = "";
    public string Explicacao { get; init; } = "";
    public string ComoDesfazer { get; init; } = "";
    /// <summary>Corrige e devolve null (ok) ou a mensagem de erro. null = só recomendação (não dá para corrigir daqui).</summary>
    public Func<string?>? Corrigir { get; init; }
}

/// <summary>Verificações de configuração que diminuem a superfície de ataque remoto do Windows.</summary>
public static class Blindagem
{
    private const string TS = @"SYSTEM\CurrentControlSet\Control\Terminal Server";

    public static List<ItemBlindagem> Verificar()
    {
        var itens = new List<ItemBlindagem>();
        void Tentar(Func<ItemBlindagem?> f)
        {
            try { if (f() is { } i) itens.Add(i); }
            catch (Exception ex) { itens.Add(new ItemBlindagem { Nome = "Erro em uma verificação", Situacao = ex.Message }); }
        }

        Tentar(Rdp);
        Tentar(Nla);
        Tentar(AssistenciaRemota);
        foreach (var (svc, nome, por) in new[]
                 {
                     ("RemoteRegistry", "Registro Remoto", "permite ler e alterar o registro do Windows pela rede"),
                     ("WinRM", "WinRM (PowerShell remoto)", "permite executar comandos neste PC pela rede"),
                     ("sshd", "Servidor SSH", "permite abrir um terminal neste PC pela rede"),
                     ("TlntSvr", "Servidor Telnet", "acesso remoto sem criptografia"),
                 })
            Tentar(() => Servico(svc, nome, por));
        Tentar(Smb1);
        Tentar(BloqueioDeConta);
        Tentar(Firewall);
        Tentar(Convidado);
        Tentar(UpnpRoteador);
        return itens;
    }

    // ------------------------------------------------------------------ itens

    private static ItemBlindagem Rdp()
    {
        bool ligado = Registry.GetValue(@"HKEY_LOCAL_MACHINE\" + TS, "fDenyTSConnections", 1) is int v && v == 0;
        return new ItemBlindagem
        {
            Id = "rdp",
            Nome = "Área de Trabalho Remota (RDP)",
            Seguro = !ligado,
            Situacao = ligado ? "Ligada — recebe tentativas de login pela rede" : "Desligada",
            Explicacao = "É o alvo nº 1 de ataques de força bruta. Desligue se você não acessa este PC remotamente pelo RDP.",
            ComoDesfazer = "Configurações > Sistema > Área de Trabalho Remota > Ativar.",
            Corrigir = () =>
            {
                Registry.SetValue(@"HKEY_LOCAL_MACHINE\" + TS, "fDenyTSConnections", 1, RegistryValueKind.DWord);
                return null;
            }
        };
    }

    private static ItemBlindagem? Nla()
    {
        bool rdpLigado = Registry.GetValue(@"HKEY_LOCAL_MACHINE\" + TS, "fDenyTSConnections", 1) is int v && v == 0;
        if (!rdpLigado) return null;
        string chave = @"HKEY_LOCAL_MACHINE\" + TS + @"\WinStations\RDP-Tcp";
        bool nla = Registry.GetValue(chave, "UserAuthentication", 0) is int n && n == 1;
        return new ItemBlindagem
        {
            Id = "nla",
            Nome = "RDP: autenticação no nível da rede (NLA)",
            Seguro = nla,
            Situacao = nla ? "Ativada" : "Desativada — a tela de login fica exposta antes da senha",
            Explicacao = "Se precisar manter o RDP, a NLA exige usuário e senha antes de abrir a sessão, bloqueando várias falhas conhecidas.",
            ComoDesfazer = "Configurações > Sistema > Área de Trabalho Remota > Configurações avançadas.",
            Corrigir = () => { Registry.SetValue(chave, "UserAuthentication", 1, RegistryValueKind.DWord); return null; }
        };
    }

    private static ItemBlindagem AssistenciaRemota()
    {
        string chave = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Remote Assistance";
        bool ligada = Registry.GetValue(chave, "fAllowToGetHelp", 0) is int v && v == 1;
        return new ItemBlindagem
        {
            Id = "assistencia",
            Nome = "Assistência Remota do Windows",
            Seguro = !ligada,
            Situacao = ligada ? "Permitida" : "Bloqueada",
            Explicacao = "Muito usada no golpe do \"falso suporte técnico\". A Assistência Rápida (Quick Assist) continua funcionando se você precisar.",
            ComoDesfazer = "Painel de Controle > Sistema > Configurações remotas > Permitir conexões de Assistência Remota.",
            Corrigir = () => { Registry.SetValue(chave, "fAllowToGetHelp", 0, RegistryValueKind.DWord); return null; }
        };
    }

    private static ItemBlindagem? Servico(string nomeSvc, string nome, string porque)
    {
        using var sc = new ServiceController(nomeSvc);
        ServiceControllerStatus status;
        try { status = sc.Status; }
        catch (InvalidOperationException) { return null; } // não instalado = seguro, nem lista

        string inicio = Registry.GetValue($@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\{nomeSvc}", "Start", 3) is int s
            ? s switch { 2 => "automático", 3 => "manual", 4 => "desativado", _ => s.ToString() } : "?";
        bool rodando = status == ServiceControllerStatus.Running;
        bool seguro = !rodando && inicio != "automático";
        return new ItemBlindagem
        {
            Id = "svc:" + nomeSvc,
            Nome = $"Serviço {nome}",
            Seguro = seguro,
            Situacao = $"{(rodando ? "Rodando" : "Parado")}, início {inicio}",
            Explicacao = $"O serviço {porque}. Desative se você não usa.",
            ComoDesfazer = $"services.msc > {nomeSvc} > Tipo de inicialização: Manual/Automático.",
            Corrigir = () =>
            {
                Acoes.Executar("sc.exe", "config", nomeSvc, "start=", "disabled");
                if (rodando) Acoes.Executar("sc.exe", "stop", nomeSvc);
                return null;
            }
        };
    }

    private static ItemBlindagem Smb1()
    {
        var r = Acoes.PowerShell("(Get-SmbServerConfiguration).EnableSMB1Protocol");
        bool? ligado = r.Saida.Contains("True", StringComparison.OrdinalIgnoreCase) ? true
                     : r.Saida.Contains("False", StringComparison.OrdinalIgnoreCase) ? false : null;
        return new ItemBlindagem
        {
            Id = "smb1",
            Nome = "Compartilhamento antigo SMBv1",
            Seguro = ligado is null ? null : !ligado,
            Situacao = ligado switch { true => "Ligado", false => "Desligado", _ => "Não foi possível verificar" },
            Explicacao = "Protocolo de 1984 explorado pelo WannaCry. Nenhum aparelho moderno precisa dele.",
            ComoDesfazer = "PowerShell (admin): Set-SmbServerConfiguration -EnableSMB1Protocol $true",
            Corrigir = ligado == true
                ? () =>
                {
                    var x = Acoes.PowerShell("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force");
                    return x.Codigo == 0 ? null : x.Saida;
                }
                : null
        };
    }

    private static ItemBlindagem BloqueioDeConta()
    {
        var r = Acoes.Executar("net.exe", "accounts");
        int? limite = null;
        bool nunca = false;
        foreach (var linha in r.Saida.Split('\n'))
        {
            string l = linha.ToLowerInvariant();
            bool ehLinha = (l.Contains("lockout") && l.Contains("threshold")) || (l.Contains("limite") && l.Contains("bloqueio"));
            if (!ehLinha) continue;
            var m = Regex.Match(l, @":\s*(\d+)");
            if (m.Success) limite = int.Parse(m.Groups[1].Value);
            else nunca = true;
        }
        bool seguro = limite is > 0 and <= 10;
        return new ItemBlindagem
        {
            Id = "bloqueio",
            Nome = "Bloquear a conta após várias senhas erradas",
            Seguro = limite is null && !nunca ? null : seguro,
            Situacao = limite is > 0 ? $"Bloqueia após {limite} tentativas" : nunca ? "Nunca bloqueia (tentativas ilimitadas)" : "Não foi possível verificar",
            Explicacao = "Sem limite, um robô pode testar milhões de senhas. Com o limite, a conta trava por 15 minutos após 5 erros.",
            ComoDesfazer = "Prompt (admin): net accounts /lockoutthreshold:0",
            Corrigir = () =>
            {
                var x = Acoes.Executar("net.exe", "accounts", "/lockoutthreshold:5", "/lockoutduration:15", "/lockoutwindow:15");
                return x.Codigo == 0 ? null : x.Saida;
            }
        };
    }

    private static ItemBlindagem Firewall()
    {
        var r = Acoes.PowerShell("Get-NetFirewallProfile | ForEach-Object { $_.Name + '=' + $_.Enabled }");
        var desligados = r.Saida.Split('\n').Select(l => l.Trim()).Where(l => l.EndsWith("=False", StringComparison.OrdinalIgnoreCase))
            .Select(l => l.Split('=')[0]).ToList();
        bool verificou = r.Saida.Contains('=');
        return new ItemBlindagem
        {
            Id = "firewall",
            Nome = "Firewall do Windows",
            Seguro = verificou ? desligados.Count == 0 : null,
            Situacao = !verificou ? "Não foi possível verificar" : desligados.Count == 0 ? "Ligado em todos os perfis" : $"Desligado em: {string.Join(", ", desligados)}",
            Explicacao = "Os bloqueios do Sentinela dependem do Firewall do Windows ligado.",
            ComoDesfazer = "Segurança do Windows > Firewall e proteção de rede.",
            Corrigir = () =>
            {
                var x = Acoes.PowerShell("Set-NetFirewallProfile -All -Enabled True");
                return x.Codigo == 0 ? null : x.Saida;
            }
        };
    }

    private static ItemBlindagem? Convidado()
    {
        var r = Acoes.PowerShell("Get-LocalUser | Where-Object { $_.SID -like '*-501' } | ForEach-Object { $_.Name + '=' + $_.Enabled }");
        var linha = r.Saida.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Contains('='));
        if (linha is null) return null;
        string nome = linha.Split('=')[0];
        bool ativa = linha.EndsWith("=True", StringComparison.OrdinalIgnoreCase);
        return new ItemBlindagem
        {
            Id = "convidado",
            Nome = $"Conta de convidado ({nome})",
            Seguro = !ativa,
            Situacao = ativa ? "Ativa" : "Desativada",
            Explicacao = "Conta sem senha que dá acesso ao PC e às pastas compartilhadas.",
            ComoDesfazer = $"PowerShell (admin): Enable-LocalUser -Name '{nome}'",
            Corrigir = () =>
            {
                var x = Acoes.PowerShell("Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser");
                return x.Codigo == 0 ? null : x.Saida;
            }
        };
    }

    private static ItemBlindagem? UpnpRoteador()
    {
        var u = Upnp.Ultimo;
        if (u is null) return null;
        bool ligado = u.Roteador is not null;
        return new ItemBlindagem
        {
            Id = "upnp",
            Nome = "UPnP no roteador",
            Seguro = !ligado,
            Situacao = ligado ? $"Ligado ({u.Roteador!.Nome}) — {u.Mapeamentos.Count} porta(s) aberta(s)" : "Desligado ou não responde",
            Explicacao = "Com UPnP, qualquer programa (ou malware) abre portas para a internet sem perguntar. " +
                         "Só dá para desligar no painel do roteador (geralmente 192.168.0.1 ou 192.168.1.1 > Avançado > UPnP).",
            ComoDesfazer = "Painel do roteador.",
            Corrigir = null
        };
    }
}
