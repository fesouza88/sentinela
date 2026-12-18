namespace Sentinela.Varredura;

/// <summary>Portas de acesso remoto abertas, conexões de entrada e programas suspeitos conectados.</summary>
internal static class VarreduraConexoes
{
    private static readonly string[] PastasIncomuns =
    {
        @"\appdata\local\temp\", @"\windows\temp\", @"\downloads\", @"\users\public\",
        @"\appdata\roaming\", @"\programdata\", @"\$recycle.bin\", @"\perflogs\"
    };

    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        // 1) Portas esperando conexões
        foreach (int porta in ctx.PortasEscutando.Where(Conhecidos.Portas.ContainsKey).OrderBy(p => p))
        {
            var dono = ctx.Conexoes.FirstOrDefault(c => c.Estado == ConexaoTcp.Escutando && c.PortaLocal == porta);
            string processo = dono is null ? "?" : ctx.NomeDe(dono.Pid);
            yield return new Achado
            {
                Gravidade = Conhecidos.PortasSensiveis.Contains(porta) ? Gravidade.Atencao : Gravidade.Info,
                Categoria = "Porta aberta",
                Titulo = $"Porta {porta} ({Conhecidos.Portas[porta]}) aceitando conexões",
                Detalhe = $"Processo que abriu a porta: {processo}" + (dono is null ? "" : $" (PID {dono.Pid})") +
                          "\nIsso não significa que alguém entrou, mas o PC está pronto para receber esse tipo de acesso.",
                Chave = $"escuta:{porta}",
                Pid = dono?.Pid
            };
        }

        // 2) Conexões que chegaram de fora numa porta de acesso remoto
        var entradas = ctx.Conexoes
            .Where(c => c.Estado == ConexaoTcp.Estabelecida
                        && Conhecidos.Portas.ContainsKey(c.PortaLocal)
                        && ctx.PortasEscutando.Contains(c.PortaLocal)
                        && !Rede.EhLocal(c.Remoto))
            .GroupBy(c => (c.PortaLocal, Ip: Rede.Normalizar(c.Remoto).ToString()));

        foreach (var g in entradas)
        {
            var c = g.First();
            var ip = Rede.Normalizar(c.Remoto);
            bool interna = Rede.EhRedeInterna(ip);
            yield return new Achado
            {
                Gravidade = interna ? Gravidade.Atencao : Gravidade.Alerta,
                Categoria = "Conexão de entrada",
                Titulo = $"{Conhecidos.Portas[c.PortaLocal]}: conexão ativa vinda de {ip} ({Rede.Origem(ip)})",
                Detalhe = $"Porta local: {c.PortaLocal}\nOrigem: {ip}:{c.PortaRemota}\nProcesso: {ctx.NomeDe(c.Pid)} (PID {c.Pid})\n" +
                          $"Conexões simultâneas: {g.Count()}",
                Chave = $"entrada:{c.PortaLocal}:{ip}",
                Pid = c.Pid,
                Ip = ip.ToString(),
                BloquearAuto = !interna
            };
        }

        // 3) Programa sem assinatura digital, rodando de pasta incomum, conectado à internet
        //    (padrão típico de trojan de acesso remoto — RAT)
        var porProcesso = ctx.Conexoes
            .Where(c => c.Estado == ConexaoTcp.Estabelecida && c.Pid > 4
                        && !Rede.EhLocal(c.Remoto) && !Rede.EhRedeInterna(c.Remoto))
            .GroupBy(c => c.Pid);

        foreach (var g in porProcesso)
        {
            string nome = ctx.NomeDe(g.Key);
            if (Conhecidos.Processos.ContainsKey(nome)) continue; // já tratado em "Ferramentas"

            string? caminho = ctx.CaminhoDe(g.Key);
            if (caminho is null) continue;
            string min = caminho.ToLowerInvariant();
            if (!PastasIncomuns.Any(min.Contains)) continue;
            if (ctx.TemAssinatura(caminho)) continue;

            var destinos = g.Select(c => $"{Rede.Normalizar(c.Remoto)}:{c.PortaRemota}").Distinct().Take(5);
            yield return new Achado
            {
                Gravidade = Gravidade.Atencao,
                Categoria = "Programa suspeito",
                Titulo = $"{nome}.exe (sem assinatura digital) está conectado à internet",
                Detalhe = $"Caminho: {caminho}\nConectado a: {string.Join(", ", destinos)}\n" +
                          "Programas sem assinatura em pastas temporárias ou de usuário que mantêm conexão aberta " +
                          "merecem verificação. Se você reconhece o programa, marque como confiável.",
                Chave = $"suspeito:{min}",
                Pid = g.Key,
                Ip = Rede.Normalizar(g.First().Remoto).ToString()
            };
        }
    }
}
