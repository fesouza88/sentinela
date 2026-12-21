using System.ServiceProcess;

namespace Sentinela.Varredura;

/// <summary>Programas de acesso remoto (AnyDesk, TeamViewer, RustDesk...) em execução ou instalados.</summary>
internal static class VarreduraFerramentas
{
    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var achados = new List<Achado>();
        var ferramentasRodando = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Processos
        var grupos = ctx.Processos
            .Where(p => Conhecidos.Processos.ContainsKey(p.Value))
            .GroupBy(p => Conhecidos.Processos[p.Value]);

        foreach (var g in grupos)
        {
            string ferramenta = g.Key;
            ferramentasRodando.Add(ferramenta);

            var pids = g.Select(p => p.Key).ToList();
            var nomes = g.Select(p => p.Value + ".exe").Distinct(StringComparer.OrdinalIgnoreCase);
            bool sessao = g.Any(p => Conhecidos.SoDuranteSessao.Contains(p.Value));
            var externas = pids.SelectMany(ctx.ExternasDe).ToList();
            string? caminho = pids.Select(ctx.CaminhoDe).FirstOrDefault(c => c is not null);

            string conexoes = externas.Count == 0
                ? "Sem conexões externas no momento."
                : $"Conectado a {externas.Select(c => Rede.Normalizar(c.Remoto).ToString()).Distinct().Count()} endereço(s): " +
                  string.Join(", ", externas.Select(c => $"{Rede.Normalizar(c.Remoto)}:{c.PortaRemota}").Distinct().Take(6)) +
                  "\nObservação: várias dessas ferramentas ficam sempre ligadas ao servidor delas, aguardando. " +
                  "Conexão aberta não prova que há alguém controlando o PC.";

            achados.Add(new Achado
            {
                Gravidade = sessao ? Gravidade.Alerta : Gravidade.Atencao,
                Categoria = "Ferramenta remota",
                Titulo = sessao
                    ? $"{ferramenta} em uso: há uma sessão de ajuda remota aberta agora"
                    : $"{ferramenta} está em execução" + (Conhecidos.Notas.TryGetValue(ferramenta, out var nota) ? $" — {nota}" : ""),
                Detalhe = $"Processos: {string.Join(", ", nomes)} (PID {string.Join(", ", pids)})\n" +
                          $"Caminho: {caminho ?? "?"}\n{conexoes}",
                Chave = $"ferramenta:{ferramenta}",
                Versao = sessao ? "sessao" : "",
                Pid = pids.First(),
                Ferramenta = ferramenta
            });
        }

        // Serviços instalados
        ServiceController[] servicos;
        try { servicos = ServiceController.GetServices(); }
        catch { servicos = Array.Empty<ServiceController>(); }

        foreach (var svc in servicos)
        {
            using (svc)
            {
                string texto = (svc.ServiceName + " " + svc.DisplayName).ToLowerInvariant();
                var achou = Conhecidos.Servicos.FirstOrDefault(s => texto.Contains(s.Trecho));
                if (achou.Ferramenta is null || ferramentasRodando.Contains(achou.Ferramenta)) continue;

                bool rodando;
                try { rodando = svc.Status == ServiceControllerStatus.Running; }
                catch { continue; }

                achados.Add(new Achado
                {
                    Gravidade = rodando ? Gravidade.Atencao : Gravidade.Info,
                    Categoria = "Ferramenta remota",
                    Titulo = (rodando
                        ? $"Serviço do {achou.Ferramenta} está rodando"
                        : $"{achou.Ferramenta} está instalado como serviço (parado)")
                        + (Conhecidos.Notas.TryGetValue(achou.Ferramenta, out var notaSvc) ? $" — {notaSvc}" : ""),
                    Detalhe = $"Serviço: {svc.DisplayName} ({svc.ServiceName})\n" +
                              "Se você não instalou essa ferramenta, desinstale-a pelo Painel de Controle.",
                    Chave = $"servico-ferramenta:{svc.ServiceName}",
                    Ferramenta = rodando ? achou.Ferramenta : null
                });
            }
        }

        return achados;
    }
}
