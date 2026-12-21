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
        Rodar(todos, "portas abertas no roteador", () => VarreduraUpnp.Executar(ctx, varrerRede));
        Rodar(todos, "sinais de invasão no Windows", () => VarreduraIntegridade.Executar(ctx, varrerRede));
        Rodar(todos, "atualizações pendentes", () => VarreduraAtualizacoes.Executar(ctx));
        Rodar(todos, "extensões do navegador", () => VarreduraExtensoes.Executar(ctx, varrerRede));
        Rodar(todos, "autoproteção", () => AutoProtecao(config));
        Rodar(todos, "inicialização e serviços", () => VarreduraPersistencia.Executar(ctx));

        var visiveis = todos.Where(a => !config.EhConfiavel(a)).ToList();
        pedidos = Protecao.Aplicar(visiveis, config, ctx);
        pedidos.AddRange(pedidosRede);

        return visiveis
            .OrderByDescending(a => a.Gravidade)
            .ThenByDescending(a => a.Horario)
            .ToList();
    }

    /// <summary>Se a proteção está ligada e a tarefa sumiu/foi alterada, recria e alerta.</summary>
    private static IEnumerable<Achado> AutoProtecao(Config cfg)
    {
        bool ativa;
        lock (cfg) ativa = cfg.ProtecaoAtiva;
        if (!ativa || Guarda.TarefaOk()) return Array.Empty<Achado>();

        string? erro = Guarda.CriarTarefa();
        return new[]
        {
            new Achado
            {
                Gravidade = Gravidade.Alerta,
                Categoria = "Autoproteção",
                Titulo = erro is null
                    ? "Alguém removeu ou alterou a inicialização automática do Sentinela — já foi recriada"
                    : "Alguém removeu a inicialização automática do Sentinela e não consegui recriar",
                Detalhe = "A tarefa agendada que inicia o Sentinela e o reabre se for fechado foi apagada ou modificada. " +
                          "Quem invade um PC costuma tentar desligar as proteções primeiro." + (erro is null ? "" : "\nErro: " + erro),
                Chave = "autoprotecao:tarefa",
                Versao = DateTime.Now.ToString("yyyyMMddHHmm")
            }
        };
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
