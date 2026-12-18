namespace Sentinela;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        using var mutex = new Mutex(true, @"Local\Sentinela_InstanciaUnica", out bool primeira);
        if (!primeira)
        {
            MessageBox.Show("O Sentinela já está aberto. Procure o ícone do escudo perto do relógio do Windows.",
                "Sentinela", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        ApplicationConfiguration.Initialize();
        bool iniciarNaBandeja = args.Any(a => a.Equals("--bandeja", StringComparison.OrdinalIgnoreCase));
        Application.Run(new MainForm(iniciarNaBandeja));
    }
}
