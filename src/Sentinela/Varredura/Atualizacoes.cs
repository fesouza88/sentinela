using System.Text;

namespace Sentinela.Varredura;

public sealed record ProgramaDesatualizado(string Nome, string Id, string Versao, string Disponivel, bool Arriscado);
public sealed record AtualizacaoWindows(string Titulo, string Gravidade, bool Seguranca);

public sealed class ResultadoAtualizacoes
{
    public DateTime Quando { get; init; } = DateTime.Now;
    public List<ProgramaDesatualizado> Programas { get; init; } = new();
    public List<AtualizacaoWindows> Windows { get; init; } = new();
    public DateTime? UltimaInstalacaoWindows { get; init; }
    public string? ErroWinget { get; init; }
    public string? ErroWindows { get; init; }
}

/// <summary>Atualizações pendentes do Windows (Windows Update) e de programas (winget).</summary>
public static class Atualizacoes
{
    public static ResultadoAtualizacoes? Ultimo { get; private set; }

    /// <summary>Programas que costumam ser porta de entrada quando desatualizados.</summary>
    private static readonly string[] Arriscados =
    {
        "chrome", "firefox", "edge", "brave", "opera", "vivaldi",
        "java", "jre", "jdk", "adobe.acrobat", "acrobat", "foxit", "sumatra",
        "7zip", "winrar", "peazip", "vlc", "zoom", "teams", "skype", "discord", "telegram", "whatsapp", "signal",
        "anydesk", "teamviewer", "rustdesk", "ultraviewer", "putty", "winscp", "filezilla", "openssh",
        "notepad++", "python", "nodejs", "git.git", "microsoft.office", "libreoffice", "thunderbird", "obs", "steam"
    };

    public static async Task<ResultadoAtualizacoes> VerificarAsync()
    {
        var tWinget = Task.Run(Winget);
        var tWu = Task.Run(WindowsUpdate);
        await Task.WhenAll(tWinget, tWu);
        var (programas, erroW) = tWinget.Result;
        var (wu, ultima, erroWu) = tWu.Result;
        Ultimo = new ResultadoAtualizacoes
        {
            Programas = programas, ErroWinget = erroW,
            Windows = wu, UltimaInstalacaoWindows = ultima, ErroWindows = erroWu
        };
        return Ultimo;
    }

    // ------------------------------------------------------------------ winget

    private static (List<ProgramaDesatualizado>, string?) Winget()
    {
        try
        {
            var r = Acoes.Executar("winget.exe", Encoding.UTF8, 180_000, "upgrade", "--include-unknown",
                "--accept-source-agreements", "--disable-interactivity");
            var lista = InterpretarWinget(r.Saida);
            if (lista.Count == 0 && r.Codigo != 0 && !r.Saida.Contains("---"))
                return (lista, r.Saida.Length > 200 ? r.Saida[..200] : r.Saida);
            return (lista, null);
        }
        catch (Exception ex)
        {
            return (new(), "winget não encontrado (instale o \"Instalador de Aplicativo\" pela Microsoft Store): " + ex.Message);
        }
    }

    /// <summary>
    /// Lê a tabela do "winget upgrade" (os títulos mudam com o idioma, a ordem não):
    /// Nome | Id | Versão | Disponível | Origem. As colunas são localizadas pela posição dos títulos.
    /// </summary>
    public static List<ProgramaDesatualizado> InterpretarWinget(string saida)
    {
        var lista = new List<ProgramaDesatualizado>();
        var linhas = saida.Replace("\r\n", "\n").Split('\n')
            .Select(l => { int cr = l.LastIndexOf('\r'); return cr >= 0 ? l[(cr + 1)..] : l; })
            .ToList();

        for (int i = 1; i < linhas.Count; i++)
        {
            string tracos = linhas[i].Trim();
            if (tracos.Length < 20 || tracos.Any(c => c != '-')) continue;

            string cab = linhas[i - 1].TrimEnd();
            var inicios = new List<int>();
            for (int c = 0; c < cab.Length; c++)
                if (cab[c] != ' ' && (c == 0 || cab[c - 1] == ' ')) inicios.Add(c);
            // Pode haver progresso/lixo antes do título: usa o início do 1º título real
            if (inicios.Count < 4) continue;
            if (inicios.Count > 5) inicios = inicios.Skip(inicios.Count - 5).ToList();

            for (int j = i + 1; j < linhas.Count; j++)
            {
                string l = linhas[j];
                if (string.IsNullOrWhiteSpace(l) || l.Length < inicios[^1] - 1) break;
                string Col(int k)
                {
                    int ini = inicios[k];
                    int fim = k + 1 < inicios.Count ? inicios[k + 1] : l.Length;
                    if (ini >= l.Length) return "";
                    return l[ini..Math.Min(fim, l.Length)].Trim();
                }
                string nome = Col(0), id = Col(1), versao = Col(2), disp = Col(3);
                if (id.Length == 0 || disp.Length == 0 || id.Contains(' ')) continue;
                string chave = (id + " " + nome).ToLowerInvariant();
                lista.Add(new ProgramaDesatualizado(nome, id, versao, disp, Arriscados.Any(chave.Contains)));
            }
        }
        return lista.GroupBy(p => p.Id).Select(g => g.First()).ToList();
    }

    public static (int Codigo, string Saida) AtualizarPrograma(string id) =>
        Acoes.Executar("winget.exe", Encoding.UTF8, 900_000, "upgrade", "--id", id, "--exact", "--silent",
            "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity");

    // ------------------------------------------------------------------ Windows Update

    private static (List<AtualizacaoWindows>, DateTime?, string?) WindowsUpdate()
    {
        const string script = """
            $ErrorActionPreference='Stop'
            try {
              $s = New-Object -ComObject Microsoft.Update.Session
              $b = $s.CreateUpdateSearcher()
              $n = $b.GetTotalHistoryCount()
              if ($n -gt 0) {
                $h = $b.QueryHistory(0, [Math]::Min($n, 50)) | Where-Object { $_.ResultCode -eq 2 } | Sort-Object Date -Descending | Select-Object -First 1
                if ($h) { "ULT|" + $h.Date.ToString('o') }
              }
              $r = $b.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
              foreach ($u in $r.Updates) {
                $cats = ($u.Categories | ForEach-Object { $_.Name }) -join ','
                "UPD|" + $u.Title + "|" + $u.MsrcSeverity + "|" + $cats
              }
              "FIM|ok"
            } catch { "ERRO|" + $_.Exception.Message }
            """;
        try
        {
            var r = Acoes.PowerShell(script, 240_000);
            var lista = new List<AtualizacaoWindows>();
            DateTime? ultima = null;
            string? erro = null;
            foreach (var linha in r.Saida.Split('\n').Select(x => x.Trim()))
            {
                var c = linha.Split('|');
                switch (c[0])
                {
                    case "ULT" when c.Length > 1 && DateTime.TryParse(c[1], null, System.Globalization.DateTimeStyles.RoundtripKind, out var d):
                        ultima = d.ToLocalTime();
                        break;
                    case "UPD" when c.Length >= 4:
                        bool seg = c[2] is "Critical" or "Important" || c[3].Contains("Security", StringComparison.OrdinalIgnoreCase)
                                   || c[3].Contains("Segurança", StringComparison.OrdinalIgnoreCase) || c[1].Contains("Segurança") || c[1].Contains("Security");
                        lista.Add(new AtualizacaoWindows(c[1], c[2], seg));
                        break;
                    case "ERRO":
                        erro = c.Length > 1 ? c[1] : "erro";
                        break;
                }
            }
            if (!r.Saida.Contains("FIM|ok") && erro is null) erro = "a consulta ao Windows Update não terminou";
            return (lista, ultima, erro);
        }
        catch (Exception ex) { return (new(), null, ex.Message); }
    }
}

/// <summary>Transforma o último resultado em alertas.</summary>
internal static class VarreduraAtualizacoes
{
    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var r = Atualizacoes.Ultimo;
        if (r is null) return Array.Empty<Achado>();
        var achados = new List<Achado>();

        var seg = r.Windows.Where(w => w.Seguranca).ToList();
        if (seg.Count > 0)
            achados.Add(new Achado
            {
                Horario = r.Quando,
                Gravidade = Gravidade.Alerta,
                Categoria = "Atualizações",
                Titulo = $"{seg.Count} atualização(ões) de SEGURANÇA do Windows pendente(s)",
                Detalhe = string.Join("\n", seg.Take(8).Select(w => "• " + w.Titulo)) +
                          "\nFalhas corrigidas por essas atualizações já são conhecidas e exploradas. Instale em Configurações > Windows Update.",
                Chave = "upd:windows-seguranca",
                Versao = seg.Count.ToString()
            });
        else if (r.Windows.Count > 0)
            achados.Add(new Achado
            {
                Horario = r.Quando,
                Gravidade = Gravidade.Info,
                Categoria = "Atualizações",
                Titulo = $"{r.Windows.Count} atualização(ões) do Windows disponível(is) (sem urgência de segurança)",
                Detalhe = string.Join("\n", r.Windows.Take(8).Select(w => "• " + w.Titulo)),
                Chave = "upd:windows-outras"
            });

        if (r.UltimaInstalacaoWindows is DateTime u && DateTime.Now - u > TimeSpan.FromDays(45))
            achados.Add(new Achado
            {
                Gravidade = Gravidade.Atencao,
                Categoria = "Atualizações",
                Titulo = $"O Windows não instala atualizações há {(DateTime.Now - u).Days} dias",
                Detalhe = $"Última atualização instalada: {u:dd/MM/yyyy}. A Microsoft corrige falhas de segurança todo mês.",
                Chave = "upd:windows-parado"
            });

        foreach (var p in r.Programas.Where(p => p.Arriscado))
            achados.Add(new Achado
            {
                Horario = r.Quando,
                Gravidade = Gravidade.Atencao,
                Categoria = "Atualizações",
                Titulo = $"{p.Nome} desatualizado ({p.Versao} → {p.Disponivel})",
                Detalhe = $"Id: {p.Id}\nProgramas que abrem arquivos, sites ou conexões da internet são a porta de entrada mais comum quando desatualizados. " +
                          "Atualize na aba Atualizações.",
                Chave = $"upd:{p.Id}",
                Versao = p.Disponivel
            });

        int outros = r.Programas.Count(p => !p.Arriscado);
        if (outros > 0)
            achados.Add(new Achado
            {
                Horario = r.Quando,
                Gravidade = Gravidade.Info,
                Categoria = "Atualizações",
                Titulo = $"{outros} outro(s) programa(s) com versão nova disponível",
                Detalhe = string.Join("\n", r.Programas.Where(p => !p.Arriscado).Take(15).Select(p => $"• {p.Nome} ({p.Versao} → {p.Disponivel})")),
                Chave = "upd:outros",
                Versao = outros.ToString()
            });
        return achados;
    }
}
