namespace Sentinela.Varredura;

/// <summary>Executa todas as verificações e junta os resultados.</summary>
internal static class Varredor
{
    public static List<Achado> Executar(Config config) => Executar(config, out _, false);

    /// <summary>Varre e aplica a proteção automática. Devolve os bloqueios/acessos que pedem decisão.</summary>
    public static List<Achado> Executar(Config config, out List<Pedido> pedidos, bool varrerRede)
    {
        var ctx = new Contexto(config);
        var todos = new List<Achado>();
        var pedidosRede = new List<Pedido>();

        // Dispositivos da rede: lê a tabela ARP sempre (rápido); pinga a sub-rede só quando pedido
        Rodar(todos, "dispositivos da rede", () =>
        {
            pedidosRede = GerenciadorDispositivos.Atualizar(config, ctx, varrerRede);
            return VarreduraDispositivos.Executar(ctx);
        });

        Rodar(todos, "sessões remotas", () => VarreduraSessoes.Executar(ctx));
        Rodar(todos, "conexões de rede", () => VarreduraConexoes.Executar(ctx));
        Rodar(todos, "ferramentas de acesso remoto", () => VarreduraFerramentas.Executar(ctx));
        Rodar(todos, "eventos de login", () => VarreduraEventos.Executar(ctx, config.HorasEventos));
        Rodar(todos, "histórico do AnyDesk/TeamViewer", () => VarreduraHistoricoRemoto.Executar(ctx));
        Rodar(todos, "configurações do Windows", () => VarreduraConfiguracao.Executar(ctx));
        Rodar(todos, "câmera e microfone", () => VarreduraCameraMicrofone.Executar(ctx));
        Rodar(todos, "ataque homem no meio", () => VarreduraHomemNoMeio.Executar(ctx));
        Rodar(todos, "inicialização e serviços", () => VarreduraPersistencia.Executar(ctx));

        var visiveis = todos.Where(a => !config.EhConfiavel(a)).ToList();
        pedidos = Protecao.Aplicar(visiveis, config, ctx);
        pedidos.AddRange(pedidosRede);

        return visiveis
            .OrderByDescending(a => a.Gravidade)
            .ThenByDescending(a => a.Horario)
            .ToList();
    }

    private static void Rodar(List<Achado> destino, string nome, Func<IEnumerable<Achado>> varredura)
    {
        try { destino.AddRange(varredura().ToList()); }
        catch (Exception ex)
        {
            destino.Add(new Achado
            {
                Gravidade = Gravidade.Info,
                Categoria = "Sistema",
                Titulo = $"Falha ao verificar {nome}",
                Detalhe = ex.Message,
                Chave = $"sistema:falha:{nome}"
            });
        }
    }
}
