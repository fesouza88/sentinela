namespace Sentinela;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        bool Tem(string a) => args.Any(x => x.Equals(a, StringComparison.OrdinalIgnoreCase));

        // Usados pelo instalador (sem janela)
        if (Tem("--instalar-tarefa") || Tem("--remover-tarefa"))
        {
            bool ligar = Tem("--instalar-tarefa");
            string? erro = ligar ? Guarda.CriarTarefa() : Guarda.RemoverTarefa();
            // Registra a escolha feita no instalador, para a autoproteção não "recriar" o que você desligou
            var cfg = Config.Carregar();
            cfg.ProtecaoAtiva = ligar && erro is null;
            cfg.Salvar();
            return erro is null || !ligar ? 0 : 1;
        }

        // Usado pelo instalador: liga/desliga a consulta automática de atualizações
        if (args.FirstOrDefault(a => a.StartsWith("--atualizacoes=", StringComparison.OrdinalIgnoreCase)) is { } opc)
        {
            var c = Config.Carregar();
            c.VerificarAtualizacoes = opc.EndsWith("sim", StringComparison.OrdinalIgnoreCase);
            c.Salvar();
            return 0;
        }

        using var mutex = new Mutex(true, @"Local\Sentinela_InstanciaUnica", out bool primeira);
        bool iniciarNaBandeja = Tem("--bandeja");
        if (!primeira)
        {
            // A tarefa de proteção tenta abrir a cada minuto: se já está aberto, sai em silêncio
            if (!iniciarNaBandeja)
                MessageBox.Show("O Sentinela já está aberto. Procure o ícone do cão de guarda perto do relógio do Windows.",
                    "Sentinela", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm(iniciarNaBandeja));
        return 0;
    }
}
