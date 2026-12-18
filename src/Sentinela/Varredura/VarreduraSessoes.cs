namespace Sentinela.Varredura;

/// <summary>Sessões de usuário abertas por Área de Trabalho Remota.</summary>
internal static class VarreduraSessoes
{
    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        foreach (var s in Nativo.ListarSessoes())
        {
            // 0 = console (sentado na frente do PC), 1 = Citrix ICA, 2 = RDP
            if (s.Protocolo == 0 || s.Estado == "Escutando" || string.IsNullOrEmpty(s.Usuario)) continue;

            string protocolo = s.Protocolo == 2 ? "Área de Trabalho Remota (RDP)" : "Citrix (ICA)";
            string usuario = string.IsNullOrEmpty(s.Dominio) ? s.Usuario : $@"{s.Dominio}\{s.Usuario}";
            string origem = string.IsNullOrEmpty(s.Endereco) ? "endereço não informado" : s.Endereco;
            string detalhe = $"Usuário: {usuario}\nComputador de origem: {(string.IsNullOrEmpty(s.Cliente) ? "?" : s.Cliente)}\n" +
                             $"IP de origem: {origem}\nSessão nº {s.Id} ({s.Estacao}), estado: {s.Estado}";

            bool ativa = s.Estado is "Ativa" or "Conectada" or "Espelhada";
            bool deFora = System.Net.IPAddress.TryParse(s.Endereco, out var ipSessao)
                          && !Rede.EhLocal(ipSessao) && !Rede.EhRedeInterna(ipSessao);
            yield return new Achado
            {
                Gravidade = ativa ? Gravidade.Alerta : Gravidade.Atencao,
                Categoria = "Sessão remota",
                Titulo = ativa
                    ? $"Alguém está conectado agora por {protocolo} como {usuario}"
                    : $"Sessão {protocolo} de {usuario} desconectada, mas ainda aberta",
                Detalhe = detalhe,
                Chave = $"sessao:{s.Usuario}:{s.Endereco}",
                Versao = s.Estado,
                Ip = string.IsNullOrEmpty(s.Endereco) ? null : s.Endereco,
                SessaoId = s.Id,
                BloquearAuto = ativa && deFora
            };
        }
    }
}
