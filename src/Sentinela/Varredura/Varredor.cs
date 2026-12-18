namespace Sentinela.Varredura;

/// <summary>Executa todas as verificações e junta os resultados.</summary>
internal static class Varredor
{
    public static List<Achado> Executar(Config config)
    {
        var ctx = new Contexto();
        var todos = new List<Achado>();

        Rodar(todos, "sessões remotas", () => VarreduraSessoes.Executar(ctx));
        Rodar(todos, "conexões de rede", () => VarreduraConexoes.Executar(ctx));
        Rodar(todos, "ferramentas de acesso remoto", () => VarreduraFerramentas.Executar(ctx));
        Rodar(todos, "eventos de login", () => VarreduraEventos.Executar(ctx, config.HorasEventos));
        Rodar(todos, "configurações do Windows", () => VarreduraConfiguracao.Executar(ctx));
        Rodar(todos, "inicialização e serviços", () => VarreduraPersistencia.Executar(ctx));

        return todos
            .Where(a => !config.EhConfiavel(a))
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
