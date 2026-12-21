using System.Security.Principal;
using Microsoft.Win32;

namespace Sentinela.Varredura;

/// <summary>
/// O Windows 10/11 registra qual programa usou a câmera e o microfone, e quando
/// (Configurações > Privacidade). Lemos esse registro de todos os usuários logados.
/// </summary>
internal static class VarreduraCameraMicrofone
{
    private const string Base = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\";

    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var achados = new List<Achado>();
        DateTime corte = DateTime.Now.AddHours(-ctx.Config.HorasEventos);

        foreach (var (raiz, usuario) in Usuarios())
        {
            using (raiz)
            {
                foreach (var (recurso, nome, feminino) in new[] { ("webcam", "Câmera", true), ("microphone", "Microfone", false) })
                {
                    using var chave = raiz.OpenSubKey(Base + recurso);
                    if (chave is null) continue;

                    // Apps da Loja (Câmera do Windows, Teams novo, WhatsApp...)
                    foreach (var app in chave.GetSubKeyNames().Where(n => n != "NonPackaged"))
                    {
                        using var k = chave.OpenSubKey(app);
                        var a = Avaliar(ctx, k, recurso, nome, feminino, usuario, corte, caminho: null,
                            nomeApp: app.Split('_')[0].Split('.').Last());
                        if (a is not null) achados.Add(a);
                    }

                    // Programas comuns (.exe): o nome da chave é o caminho com "#" no lugar de "\"
                    using var np = chave.OpenSubKey("NonPackaged");
                    if (np is null) continue;
                    foreach (var app in np.GetSubKeyNames())
                    {
                        using var k = np.OpenSubKey(app);
                        string caminho = app.Replace('#', '\\');
                        var a = Avaliar(ctx, k, recurso, nome, feminino, usuario, corte, caminho, Path.GetFileName(caminho));
                        if (a is not null) achados.Add(a);
                    }
                }
            }
        }
        return achados;
    }

    private static Achado? Avaliar(Contexto ctx, RegistryKey? k, string recurso, string nome, bool feminino,
        string usuario, DateTime corte, string? caminho, string nomeApp)
    {
        if (k is null) return null;
        long inicioFt = k.GetValue("LastUsedTimeStart") is long a ? a : 0;
        long fimFt = k.GetValue("LastUsedTimeStop") is long b ? b : 0;
        if (inicioFt <= 0) return null;
        if (caminho is not null && string.Equals(caminho, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) return null;

        DateTime inicio, fim;
        try
        {
            inicio = DateTime.FromFileTime(inicioFt);
            fim = fimFt > 0 ? DateTime.FromFileTime(fimFt) : DateTime.MinValue;
        }
        catch { return null; }

        bool emUso = fimFt == 0 || fimFt < inicioFt;
        if (!emUso && fim < corte) return null;

        // Suspeito: programa sem assinatura digital, em pasta incomum, ou ferramenta de acesso remoto
        var motivos = new List<string>();
        int? pid = null;
        if (caminho is not null)
        {
            string semExt = Path.GetFileNameWithoutExtension(caminho);
            if (Conhecidos.Processos.TryGetValue(semExt, out var ferramenta)) motivos.Add($"é uma ferramenta de acesso remoto ({ferramenta})");
            if (Rede.EmPastaIncomum(caminho)) motivos.Add("está numa pasta incomum para programas");
            if (File.Exists(caminho) && !ctx.TemAssinatura(caminho)) motivos.Add("não tem assinatura digital");
            if (!File.Exists(caminho)) motivos.Add("o arquivo não existe mais (foi apagado depois de usar)");
            pid = ctx.Processos.FirstOrDefault(p => string.Equals(p.Value, semExt, StringComparison.OrdinalIgnoreCase)).Key is int x && x > 0 ? x : null;
        }
        bool suspeito = motivos.Count > 0;

        string usada = feminino ? "usada" : "usado";
        string titulo = emUso
            ? $"{nome} em uso agora por {nomeApp}"
            : $"{nome} {usada} por {nomeApp} em {fim:dd/MM} às {fim:HH:mm}";
        if (suspeito) titulo += " — programa suspeito";

        return new Achado
        {
            Horario = emUso ? inicio : fim,
            Gravidade = emUso && suspeito ? Gravidade.Alerta : emUso || suspeito ? Gravidade.Atencao : Gravidade.Info,
            Categoria = feminino ? "Câmera" : "Microfone",
            Titulo = titulo,
            Detalhe = $"Programa: {caminho ?? nomeApp + " (app da Microsoft Store)"}\n" +
                      $"Usuário do Windows: {usuario}\n" +
                      $"Início: {inicio:dd/MM/yyyy HH:mm:ss}" + (emUso ? "   (ainda em uso)" : $"   Fim: {fim:dd/MM/yyyy HH:mm:ss}") +
                      (suspeito ? $"\nPor que é suspeito: {string.Join("; ", motivos)}." +
                                  "\nSe você não reconhece, encerre o programa, tape a câmera e verifique o PC com um antivírus."
                                : "\nSe é um programa que você usa (videochamada, gravador), marque como confiável."),
            Chave = $"{recurso}:{(caminho ?? nomeApp).ToLowerInvariant()}",
            Versao = inicioFt.ToString(),
            Pid = pid
        };
    }

    /// <summary>Registro (HKEY_USERS) de cada usuário logado — inclui quem entrou por RDP.</summary>
    internal static IEnumerable<(RegistryKey Raiz, string Usuario)> Usuarios()
    {
        string[] sids;
        try { sids = Registry.Users.GetSubKeyNames(); }
        catch { sids = Array.Empty<string>(); }

        int achou = 0;
        foreach (var sid in sids.Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
        {
            RegistryKey? k = null;
            try { k = Registry.Users.OpenSubKey(sid); } catch { }
            if (k is null) continue;
            string nome;
            try { nome = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
            catch { nome = sid; }
            achou++;
            yield return (k, nome);
        }
        if (achou == 0) yield return (Registry.CurrentUser.OpenSubKey("")!, Environment.UserName);
    }
}
