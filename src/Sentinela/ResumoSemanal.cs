using System.Globalization;
using System.Text;
using Sentinela.Varredura;

namespace Sentinela;

/// <summary>Resumo da semana para o Telegram (domingo às 19 h ou com /resumo).</summary>
internal static class ResumoSemanal
{
    /// <summary>O último domingo às 19 h que já passou.</summary>
    public static DateTime UltimoAgendado(DateTime agora)
    {
        var d = agora.Date.AddDays(-(int)agora.DayOfWeek).AddHours(19);
        return d > agora ? d.AddDays(-7) : d;
    }

    private sealed record Linha(DateTime Quando, string Texto);

    private static List<Linha> Historico(DateTime desde)
    {
        var lista = new List<Linha>();
        try
        {
            if (!File.Exists(Config.ArquivoHistorico)) return lista;
            foreach (var l in File.ReadLines(Config.ArquivoHistorico))
            {
                if (l.Length < 22 || l[0] != '[') continue;
                if (!DateTime.TryParseExact(l[1..20], "dd/MM/yyyy HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var q)) continue;
                if (q >= desde) lista.Add(new Linha(q, l[22..]));
            }
        }
        catch { }
        return lista;
    }

    public static string Montar(Config cfg, List<Achado> atuais, string status)
    {
        var desde = DateTime.Now.AddDays(-7);
        var h = Historico(desde);
        string H(string s) => TelegramBot.Html(s);

        var alertas = h.Where(l => l.Texto.StartsWith("ALERTA |")).ToList();
        var atencoes = h.Where(l => l.Texto.StartsWith("Atenção |")).ToList();
        int bloqueados = h.Count(l => l.Texto.StartsWith("Bloqueado automaticamente"));
        int fotos = h.Count(l => l.Texto.StartsWith("Foto do intruso"));
        int foraVezes = h.Count(l => l.Texto.StartsWith("Modo Estou fora LIGADO"));
        string Categoria(string t) => t.Split('|').ElementAtOrDefault(1)?.Trim() ?? "?";

        var sb = new StringBuilder();
        sb.Append($"🐕 <b>Resumo da semana — {H(Environment.MachineName)}</b>\n<i>{desde:dd/MM} a {DateTime.Now:dd/MM}</i>\n\n");
        sb.Append($"<b>Agora:</b> {H(status)}\n\n");

        sb.Append($"🚨 Alertas: <b>{alertas.Count}</b>   ⚠️ Atenção: <b>{atencoes.Count}</b>\n");
        foreach (var g in alertas.Concat(atencoes).GroupBy(l => Categoria(l.Texto)).OrderByDescending(g => g.Count()).Take(8))
            sb.Append($"   • {H(g.Key)}: {g.Count()}\n");

        sb.Append($"\n🔒 IPs bloqueados automaticamente: <b>{bloqueados}</b>\n");
        List<Bloqueio> bloqueiosAtivos;
        List<Dispositivo> novos;
        lock (cfg)
        {
            bloqueiosAtivos = cfg.Bloqueios.ToList();
            novos = cfg.Dispositivos.Where(d => d.PrimeiraVez >= desde).ToList();
        }
        if (bloqueiosAtivos.Count > 0)
            sb.Append($"   ainda bloqueados: {string.Join(", ", bloqueiosAtivos.Take(6).Select(b => b.Ip))}{(bloqueiosAtivos.Count > 6 ? "…" : "")}\n");

        sb.Append($"\n📶 Aparelhos novos na rede: <b>{novos.Count}</b>");
        int desconhecidos = novos.Count(d => !d.Conhecido);
        sb.Append(desconhecidos > 0 ? $" ({desconhecidos} ainda desconhecido(s))\n" : "\n");
        foreach (var d in novos.Where(d => !d.Conhecido).Take(5))
            sb.Append($"   • {H(d.NomeExibicao)} ({d.Ip})\n");

        if (foraVezes > 0 || fotos > 0) sb.Append($"\n🚪 Modo \"Estou fora\": usado {foraVezes}x · fotos de intruso: {fotos}\n");

        var upd = Atualizacoes.Ultimo;
        if (upd is not null)
        {
            int seg = upd.Windows.Count(w => w.Seguranca), risco = upd.Programas.Count(p => p.Arriscado);
            sb.Append($"\n⬆️ Atualizações: {(seg > 0 ? $"<b>{seg} de segurança do Windows</b>" : "Windows em dia")}, " +
                      $"{upd.Programas.Count} programa(s) desatualizado(s){(risco > 0 ? $" ({risco} de risco)" : "")}\n");
        }

        try
        {
            var vulneraveis = Blindagem.Verificar().Where(i => i.Seguro == false).ToList();
            sb.Append(vulneraveis.Count == 0 ? "\n🛡️ Blindagem: ✅ tudo em ordem\n"
                : $"\n🛡️ Blindagem: {vulneraveis.Count} ponto(s) a corrigir — {H(string.Join(", ", vulneraveis.Take(4).Select(v => v.Nome)))}\n");
        }
        catch { }

        var pendentes = atuais.Where(a => a.Gravidade == Gravidade.Alerta).Take(5).ToList();
        if (pendentes.Count > 0)
        {
            sb.Append("\n<b>Alertas que continuam abertos:</b>\n");
            foreach (var a in pendentes) sb.Append($"   🚨 {H(a.Titulo)}\n");
        }
        else sb.Append("\n✅ Nenhum alerta em aberto agora.\n");

        sb.Append("\n/status · /verificar · /bloqueios");
        return sb.ToString();
    }
}
