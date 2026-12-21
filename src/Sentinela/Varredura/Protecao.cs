namespace Sentinela.Varredura;

public enum TipoPedido { IpBloqueado, FalhaAoBloquear, AcessoPorFerramenta, DispositivoBloqueado }

/// <summary>Algo que aconteceu sozinho e espera a decisão do usuário.</summary>
public sealed record Pedido(TipoPedido Tipo, Achado Achado, string? Erro = null);

/// <summary>Bloqueio automático de IPs no firewall do Windows.</summary>
internal static class Protecao
{
    public static List<Pedido> Aplicar(List<Achado> achados, Config cfg, Contexto ctx)
    {
        var pedidos = new List<Pedido>();
        lock (cfg)
        {
            bool mudou = RemoverExpirados(cfg);

            foreach (var a in achados)
            {
                if (a.Ip is not null && cfg.IpPermitido(a.Ip))
                {
                    // Você já disse que esse IP é de confiança: continua aparecendo, mas sem alarme
                    a.Gravidade = Gravidade.Info;
                    if (!a.Titulo.EndsWith(" (IP permitido por você)")) a.Titulo += " (IP permitido por você)";
                    continue;
                }

                if (a.PerguntarUsuario)
                {
                    pedidos.Add(new Pedido(TipoPedido.AcessoPorFerramenta, a));
                    continue;
                }

                if (!a.BloquearAuto || !cfg.BloqueioAutomatico || a.Ip is null) continue;
                if (!System.Net.IPAddress.TryParse(a.Ip, out var ip) || Rede.EhLocal(ip) || Rede.EhRedeInterna(ip)) continue;

                string ipTexto = Rede.Normalizar(ip).ToString();
                if (cfg.BloqueioDe(ipTexto) is null)
                {
                    string? erro = Acoes.BloquearIp(ipTexto);
                    if (erro is not null)
                    {
                        pedidos.Add(new Pedido(TipoPedido.FalhaAoBloquear, a, erro));
                        continue;
                    }
                    cfg.Bloqueios.Add(new Bloqueio
                    {
                        Ip = ipTexto,
                        Motivo = a.Titulo,
                        Desde = DateTime.Now,
                        Expira = cfg.DuracaoBloqueioHoras > 0 ? DateTime.Now.AddHours(cfg.DuracaoBloqueioHoras) : null,
                        Automatico = true
                    });
                    mudou = true;
                    pedidos.Add(new Pedido(TipoPedido.IpBloqueado, a));
                    try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Bloqueado automaticamente: {ipTexto} — {a.Titulo}{Environment.NewLine}"); } catch { }
                }

                // A regra do firewall só barra conexões novas: derruba também o que já está aberto
                Derrubar(ipTexto, a, ctx);
            }

            if (mudou) cfg.Salvar();
        }
        return pedidos;
    }

    public static void Derrubar(string ip, Achado a, Contexto ctx)
    {
        foreach (var c in ctx.Conexoes.Where(c => c.Estado == ConexaoTcp.Estabelecida
                                                  && Rede.Normalizar(c.Remoto).ToString() == ip))
        {
            try { Nativo.CortarConexao(c); } catch { }
        }
        if (a.SessaoId is int sessao)
        {
            try { Nativo.DesconectarSessao(sessao); } catch { }
        }
    }

    /// <summary>Tira do firewall os bloqueios temporários vencidos.</summary>
    public static bool RemoverExpirados(Config cfg)
    {
        var vencidos = cfg.Bloqueios.Where(b => b.Expira is DateTime e && e <= DateTime.Now).ToList();
        foreach (var b in vencidos)
        {
            if (Acoes.DesbloquearIp(b.Ip) is null) cfg.Bloqueios.Remove(b);
        }
        return vencidos.Count > 0;
    }
}
