namespace Sentinela;

/// <summary>Ícones do cão de guarda (embutidos no .exe). A cor do escudo mostra o status.</summary>
internal static class Icones
{
    private static Icon Carregar(string cor, Icon reserva)
    {
        try
        {
            using var s = typeof(Icones).Assembly.GetManifestResourceStream($"Sentinela.icone.{cor}");
            return s is null ? reserva : new Icon(s);
        }
        catch { return reserva; }
    }

    public static readonly Icon Principal = Carregar("vermelho", SystemIcons.Shield);
    public static readonly Icon Alerta = Principal;
    public static readonly Icon Atencao = Carregar("laranja", SystemIcons.Warning);
    public static readonly Icon TudoCerto = Carregar("verde", SystemIcons.Shield);
}
