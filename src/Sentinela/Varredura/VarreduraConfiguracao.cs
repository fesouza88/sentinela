using System.ServiceProcess;
using Microsoft.Win32;

namespace Sentinela.Varredura;

/// <summary>Recursos do Windows que deixam o PC aberto para acesso remoto.</summary>
internal static class VarreduraConfiguracao
{
    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var achados = new List<Achado>();

        using (var ts = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server"))
        {
            if (ts?.GetValue("fDenyTSConnections") is int negar && negar == 0)
            {
                achados.Add(new Achado
                {
                    Gravidade = Gravidade.Atencao,
                    Categoria = "Configuração",
                    Titulo = "A Área de Trabalho Remota (RDP) está habilitada",
                    Detalhe = "Qualquer pessoa que alcance este PC pela rede pode tentar entrar com usuário e senha.\n" +
                              "Se você não usa, desative em: Configurações > Sistema > Área de Trabalho Remota.",
                    Chave = "config:rdp"
                });
            }
        }

        using (var ra = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Remote Assistance"))
        {
            if (ra?.GetValue("fAllowToGetHelp") is int ajuda && ajuda == 1)
            {
                achados.Add(new Achado
                {
                    Gravidade = Gravidade.Info,
                    Categoria = "Configuração",
                    Titulo = "A Assistência Remota do Windows está permitida",
                    Detalhe = "Permite que alguém, com convite seu, veja e controle a tela. Vem ligada por padrão.\n" +
                              "Para desligar: Painel de Controle > Sistema > Configurações remotas.",
                    Chave = "config:assistencia"
                });
            }
        }

        var servicos = new (string Nome, string Descricao, Gravidade Grav)[]
        {
            ("sshd", "Servidor SSH (OpenSSH) — permite abrir um terminal neste PC pela rede", Gravidade.Atencao),
            ("WinRM", "WinRM — permite comandos PowerShell remotos", Gravidade.Atencao),
            ("RemoteRegistry", "Registro Remoto — permite ler/alterar o registro pela rede", Gravidade.Atencao),
            ("TlntSvr", "Servidor Telnet — acesso remoto sem criptografia", Gravidade.Alerta),
        };

        foreach (var (nome, descricao, grav) in servicos)
        {
            try
            {
                using var sc = new ServiceController(nome);
                if (sc.Status != ServiceControllerStatus.Running) continue;
                achados.Add(new Achado
                {
                    Gravidade = grav,
                    Categoria = "Configuração",
                    Titulo = $"Serviço {nome} está rodando",
                    Detalhe = descricao + "\nSe você não usa, pare e desative o serviço em services.msc.",
                    Chave = $"config:servico:{nome}"
                });
            }
            catch (InvalidOperationException) { /* serviço não instalado */ }
        }

        return achados;
    }
}
