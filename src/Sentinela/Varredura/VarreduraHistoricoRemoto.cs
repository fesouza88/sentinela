using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Sentinela.Varredura;

/// <summary>
/// Lê o histórico de conexões recebidas que o AnyDesk e o TeamViewer gravam em disco.
/// Essas ferramentas passam pelo servidor delas, então o firewall não vê o IP de quem
/// entra — por isso, aqui a proteção é perguntar e, se for o caso, encerrar a ferramenta.
/// </summary>
internal static class VarreduraHistoricoRemoto
{
    private sealed record Entrada(string Ferramenta, string Id, string Nome, DateTime Quando, bool Aceita, string Tipo);

    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var cfg = ctx.Config;
        DateTime corte = DateTime.Now.AddHours(-cfg.HorasEventos);
        DateTime recente = DateTime.Now.AddMinutes(-Math.Max(1, cfg.JanelaMinutos));

        var entradas = new List<Entrada>();
        entradas.AddRange(LerAnyDesk());
        entradas.AddRange(LerTeamViewer());
        var ipsAnyDesk = IpsAnyDesk(corte);

        var achados = new List<Achado>();
        foreach (var g in entradas.Where(e => e.Quando >= corte).GroupBy(e => (e.Ferramenta, e.Id, e.Aceita)))
        {
            var ultimo = g.MaxBy(e => e.Quando)!;
            string id = FormatarId(g.Key.Id);
            string quem = string.IsNullOrWhiteSpace(ultimo.Nome) ? $"ID {id}" : $"ID {id} ({ultimo.Nome})";
            int? pid = ctx.Processos.FirstOrDefault(p =>
                Conhecidos.Processos.TryGetValue(p.Value, out var f) && f == g.Key.Ferramenta).Key is int k && k > 0 ? k : null;

            string ips = "";
            if (g.Key.Ferramenta == "AnyDesk")
            {
                var perto = ipsAnyDesk.Where(x => g.Any(e => Math.Abs((x.Quando - e.Quando).TotalMinutes) <= 3))
                                      .Select(x => x.Ip).Distinct().ToList();
                if (perto.Count > 0) ips = $"\nIP registrado pelo AnyDesk na hora: {string.Join(", ", perto)}";
            }

            string horarios = string.Join(", ", g.OrderByDescending(e => e.Quando).Take(5).Select(e => e.Quando.ToString("dd/MM HH:mm")));

            if (g.Key.Aceita)
            {
                bool agora = ultimo.Quando >= recente;
                achados.Add(new Achado
                {
                    Horario = ultimo.Quando,
                    Gravidade = agora || DateTime.Now - ultimo.Quando < TimeSpan.FromHours(1) ? Gravidade.Alerta : Gravidade.Atencao,
                    Categoria = "Acesso realizado",
                    Titulo = $"{g.Key.Ferramenta}: conexão recebida de {quem}",
                    Detalhe = $"Conexões aceitas: {g.Count()} — horários: {horarios}\nTipo: {ultimo.Tipo}{ips}\n" +
                              $"Alguém entrou neste PC pelo {g.Key.Ferramenta}. Se não foi alguém que você autorizou, " +
                              $"encerre o {g.Key.Ferramenta}, troque a senha de acesso dele e desinstale se não usa.",
                    Chave = $"{g.Key.Ferramenta.ToLowerInvariant()}-id:{g.Key.Id}",
                    Versao = ultimo.Quando.ToString("yyyyMMddHHmm"),
                    Pid = pid,
                    Ferramenta = g.Key.Ferramenta,
                    PerguntarUsuario = agora
                });
            }
            else
            {
                achados.Add(new Achado
                {
                    Horario = ultimo.Quando,
                    Gravidade = Gravidade.Atencao,
                    Categoria = "Tentativa de acesso",
                    Titulo = $"{g.Key.Ferramenta} recusou {g.Count()} tentativa(s) de conexão de {quem}",
                    Detalhe = $"Horários: {horarios}{ips}\nA conexão não foi aceita. Se você não conhece esse ID, " +
                              "alguém pode estar tentando entrar (golpe do falso suporte técnico é comum).",
                    Chave = $"{g.Key.Ferramenta.ToLowerInvariant()}-recusa:{g.Key.Id}",
                    Versao = ultimo.Quando.ToString("yyyyMMddHHmm"),
                    Pid = pid,
                    Ferramenta = g.Key.Ferramenta
                });
            }
        }
        return achados;
    }

    // ------------------------------------------------------------------ AnyDesk

    // Ex.: "Incoming    2026-12-18, 14:30    User    123456789    123456789"
    private static readonly Regex LinhaAnyDesk = new(
        @"^\s*Incoming\s+(\d{4}-\d{2}-\d{2}),\s*(\d{1,2}:\d{2})\s+(\S+)\s+(\d{6,12})",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Ex.: "info 2026-12-18 17:30:05.123 ... Logged in from 200.1.2.3:51234 on relay ..."
    private static readonly Regex IpAnyDesk = new(
        @"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?Logged in from (\d{1,3}(?:\.\d{1,3}){3}):\d+",
        RegexOptions.Compiled);

    private static IEnumerable<string> PastasAnyDesk()
    {
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AnyDesk");
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AnyDesk");
    }

    private static List<Entrada> LerAnyDesk()
    {
        var lista = new List<Entrada>();
        foreach (var pasta in PastasAnyDesk())
        {
            string arq = Path.Combine(pasta, "connection_trace.txt");
            foreach (var linha in LerFinal(arq, 512 * 1024))
            {
                var m = LinhaAnyDesk.Match(linha);
                if (!m.Success) continue;
                if (!DateTime.TryParseExact($"{m.Groups[1].Value} {m.Groups[2].Value}", "yyyy-MM-dd H:mm",
                        CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var quando)) continue;
                // O AnyDesk grava em UTC; AssumeUniversal + conversão automática deixa em horário local
                string tipo = m.Groups[3].Value;
                bool aceita = !tipo.Equals("REJECTED", StringComparison.OrdinalIgnoreCase);
                string descricao = tipo.ToLowerInvariant() switch
                {
                    "user" => "aceita manualmente na tela",
                    "passwd" => "entrou com a senha de acesso não supervisionado",
                    "token" => "entrou automaticamente (\"lembrar login\")",
                    "rejected" => "recusada",
                    _ => tipo
                };
                lista.Add(new Entrada("AnyDesk", m.Groups[4].Value, "", quando, aceita, descricao));
            }
        }
        return lista;
    }

    private static List<(DateTime Quando, string Ip)> IpsAnyDesk(DateTime corte)
    {
        var lista = new List<(DateTime, string)>();
        foreach (var pasta in PastasAnyDesk())
        {
            foreach (var nome in new[] { "ad_svc.trace", "ad.trace" })
            {
                foreach (var linha in LerFinal(Path.Combine(pasta, nome), 4 * 1024 * 1024))
                {
                    if (!linha.Contains("Logged in from", StringComparison.Ordinal)) continue;
                    var m = IpAnyDesk.Match(linha);
                    if (!m.Success) continue;
                    if (!DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                            DateTimeStyles.AssumeUniversal, out var q) || q < corte) continue;
                    lista.Add((q, m.Groups[2].Value));
                }
            }
        }
        return lista;
    }

    // ------------------------------------------------------------------ TeamViewer

    // Ex.: "123456789<TAB>Fulano<TAB>18-12-2026 14:30:12<TAB>18-12-2026 14:35:00<TAB>usuario<TAB>RemoteControl<TAB>{guid}"
    private static List<Entrada> LerTeamViewer()
    {
        var lista = new List<Entrada>();
        var pastas = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        }.Where(p => !string.IsNullOrEmpty(p)).Distinct();

        foreach (var pasta in pastas)
        {
            string arq = Path.Combine(pasta, "TeamViewer", "Connections_incoming.txt");
            foreach (var linha in LerFinal(arq, 512 * 1024))
            {
                var c = linha.Split('\t');
                if (c.Length < 4 || !c[0].Trim().All(char.IsDigit)) continue;
                string[] formatos = { "dd-MM-yyyy HH:mm:ss", "dd.MM.yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss" };
                bool temFim = DateTime.TryParseExact(c[3].Trim(), formatos, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var fim);
                if (!DateTime.TryParseExact(c[2].Trim(), formatos, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var inicio)) continue;
                string tipo = c.Length > 5 ? c[5].Trim() : "";
                lista.Add(new Entrada("TeamViewer", c[0].Trim(), c[1].Trim(), temFim ? fim : inicio, true,
                    $"{(tipo == "RemoteControl" ? "controle remoto" : tipo)}, de {inicio:dd/MM HH:mm} até {(temFim ? fim.ToString("HH:mm") : "?")}"));
            }
        }
        return lista;
    }

    // ------------------------------------------------------------------ util

    /// <summary>Lê só o final do arquivo (logs podem ter muitos MB) sem travar o arquivo do programa.</summary>
    private static IEnumerable<string> LerFinal(string caminho, int maxBytes)
    {
        if (!File.Exists(caminho)) return Array.Empty<string>();
        try
        {
            using var fs = new FileStream(caminho, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long inicio = Math.Max(0, fs.Length - maxBytes);
            fs.Seek(inicio, SeekOrigin.Begin);
            using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            var linhas = sr.ReadToEnd().Split('\n');
            return inicio > 0 ? linhas.Skip(1) : linhas; // a primeira linha pode estar cortada
        }
        catch { return Array.Empty<string>(); }
    }

    private static string FormatarId(string id) =>
        id.Length == 9 ? $"{id[..3]} {id[3..6]} {id[6..]}" :
        id.Length == 10 ? $"{id[..1]} {id[1..4]} {id[4..7]} {id[7..]}" : id;
}
