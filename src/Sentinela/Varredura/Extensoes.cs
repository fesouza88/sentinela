using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sentinela.Varredura;

public sealed record Extensao(string Navegador, string Perfil, string Id, string Nome, string Versao,
    List<string> Permissoes, bool ForaDaLoja, string Programa)
{
    public string Chave => $"{Navegador}|{Perfil}|{Id}";

    /// <summary>Permissões que dão poder de ler/alterar sites, sessões ou o próprio navegador.</summary>
    public List<string> Perigosas => Permissoes.Where(ExtensoesNavegador.EhPerigosa).Distinct().ToList();

    public bool TodosOsSites => Permissoes.Any(p => ExtensoesNavegador.TodosSites.Contains(p));
}

/// <summary>Extensões instaladas nos navegadores (Chromium e Firefox) de todos os perfis.</summary>
public static class ExtensoesNavegador
{
    public static readonly HashSet<string> TodosSites = new(StringComparer.OrdinalIgnoreCase)
        { "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "http://*/", "https://*/" };

    private static readonly Dictionary<string, string> Explicacoes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["<all_urls>"] = "ler e alterar TODOS os sites", ["*://*/*"] = "ler e alterar TODOS os sites",
        ["http://*/*"] = "ler e alterar todos os sites", ["https://*/*"] = "ler e alterar todos os sites",
        ["cookies"] = "ler cookies (sessões logadas)", ["webRequest"] = "ver e interceptar todo o tráfego",
        ["webRequestBlocking"] = "bloquear/alterar tráfego", ["declarativeNetRequest"] = "alterar requisições",
        ["debugger"] = "controlar páginas como um depurador", ["nativeMessaging"] = "conversar com programas do PC",
        ["proxy"] = "trocar o proxy (desviar a navegação)", ["management"] = "gerenciar outras extensões",
        ["clipboardRead"] = "ler a área de transferência", ["history"] = "ler o histórico", ["tabs"] = "ver as abas abertas",
        ["downloads"] = "baixar/abrir arquivos", ["privacy"] = "mudar configurações de privacidade",
        ["scripting"] = "injetar código nas páginas", ["desktopCapture"] = "capturar a tela", ["webNavigation"] = "acompanhar a navegação",
    };

    public static bool EhPerigosa(string p) =>
        TodosSites.Contains(p) || p is "cookies" or "webRequest" or "webRequestBlocking" or "debugger" or "nativeMessaging" or "proxy"
            or "management" or "clipboardRead" or "desktopCapture" or "privacy";

    public static string Explicar(string p) => Explicacoes.TryGetValue(p, out var e) ? e : p;

    public static List<Extensao> Listar()
    {
        var lista = new List<Extensao>();
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        var chromium = new (string Nome, string Pasta, string Programa)[]
        {
            ("Chrome", Path.Combine(local, @"Google\Chrome\User Data"), "chrome"),
            ("Edge", Path.Combine(local, @"Microsoft\Edge\User Data"), "msedge"),
            ("Brave", Path.Combine(local, @"BraveSoftware\Brave-Browser\User Data"), "brave"),
            ("Vivaldi", Path.Combine(local, @"Vivaldi\User Data"), "vivaldi"),
            ("Opera", Path.Combine(roaming, @"Opera Software\Opera Stable"), "opera"),
            ("Opera GX", Path.Combine(roaming, @"Opera Software\Opera GX Stable"), "opera"),
        };
        foreach (var (nome, pasta, prog) in chromium)
        {
            if (!Directory.Exists(pasta)) continue;
            // Perfis: "Default", "Profile 1"... (no Opera, a própria pasta é o perfil)
            var perfis = Directory.Exists(Path.Combine(pasta, "Extensions"))
                ? new[] { pasta }
                : Directory.GetDirectories(pasta).Where(d => Directory.Exists(Path.Combine(d, "Extensions"))).ToArray();
            foreach (var perfil in perfis)
                try { lista.AddRange(LerChromium(nome, perfil, prog)); } catch { }
        }

        string ff = Path.Combine(roaming, @"Mozilla\Firefox\Profiles");
        if (Directory.Exists(ff))
            foreach (var perfil in Directory.GetDirectories(ff))
                try { lista.AddRange(LerFirefox(perfil)); } catch { }

        return lista;
    }

    private static IEnumerable<Extensao> LerChromium(string navegador, string perfil, string programa)
    {
        string nomePerfil = Path.GetFileName(perfil);
        var origem = OrigemChromium(perfil);

        foreach (var dirId in Directory.GetDirectories(Path.Combine(perfil, "Extensions")))
        {
            string id = Path.GetFileName(dirId);
            if (id.Equals("Temp", StringComparison.OrdinalIgnoreCase)) continue;
            var dirVersao = Directory.GetDirectories(dirId).OrderByDescending(Directory.GetLastWriteTimeUtc).FirstOrDefault();
            if (dirVersao is null) continue;
            string manifesto = Path.Combine(dirVersao, "manifest.json");
            if (!File.Exists(manifesto)) continue;

            JsonNode? m;
            try { m = JsonNode.Parse(File.ReadAllText(manifesto), documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }); }
            catch { continue; }
            if (m is null) continue;

            string nome = Traduzir(m["name"]?.GetValue<string>() ?? id, dirVersao, m["default_locale"]?.GetValue<string>());
            if (nome.Contains("Chrome Web Store Payments") || nome.Equals("Web Store", StringComparison.OrdinalIgnoreCase)) continue;

            var perms = new List<string>();
            void Add(JsonNode? n)
            {
                if (n is JsonArray a) foreach (var x in a) if (x is JsonValue v && v.TryGetValue<string>(out var s)) perms.Add(s);
            }
            Add(m["permissions"]);
            Add(m["host_permissions"]);
            if (m["content_scripts"] is JsonArray cs)
                foreach (var c in cs) Add(c?["matches"]);

            bool foraDaLoja = origem.TryGetValue(id, out var o) && !o;
            yield return new Extensao(navegador, nomePerfil, id, nome, m["version"]?.GetValue<string>() ?? "?",
                perms.Distinct().ToList(), foraDaLoja, programa);
        }
    }

    /// <summary>id → veio da loja oficial? (lido de "Secure Preferences"/"Preferences")</summary>
    private static Dictionary<string, bool> OrigemChromium(string perfil)
    {
        var d = new Dictionary<string, bool>();
        foreach (var arq in new[] { "Secure Preferences", "Preferences" })
        {
            try
            {
                string c = Path.Combine(perfil, arq);
                if (!File.Exists(c)) continue;
                var raiz = JsonNode.Parse(File.ReadAllText(c));
                if (raiz?["extensions"]?["settings"] is not JsonObject settings) continue;
                foreach (var (id, s) in settings)
                {
                    if (s is null || d.ContainsKey(id)) continue;
                    int local = s["location"]?.GetValue<int>() ?? 0;
                    bool loja = s["from_webstore"]?.GetValue<bool>() ?? false;
                    // 1 = loja, 5/10 = componente do próprio navegador, 2/3/6/7/8/9 = instalada por política/programa externo, 4 = "sem pacote" (modo desenvolvedor)
                    d[id] = loja || local is 1 or 5 or 10 || (local is 2 or 3 or 6 or 7 or 8 or 9 && loja);
                }
            }
            catch { }
        }
        return d;
    }

    /// <summary>Resolve nomes "__MSG_nome__" pelo arquivo de idioma da extensão.</summary>
    private static string Traduzir(string texto, string dir, string? idioma)
    {
        if (!texto.StartsWith("__MSG_") || !texto.EndsWith("__")) return texto;
        string chave = texto[6..^2];
        foreach (var lang in new[] { "pt_BR", "pt_PT", "pt", idioma, "en", "en_US" }.Where(l => l is not null).Distinct())
        {
            try
            {
                string arq = Path.Combine(dir, "_locales", lang!, "messages.json");
                if (!File.Exists(arq)) continue;
                var msgs = JsonNode.Parse(File.ReadAllText(arq)) as JsonObject;
                var item = msgs?.FirstOrDefault(kv => kv.Key.Equals(chave, StringComparison.OrdinalIgnoreCase)).Value;
                if (item?["message"]?.GetValue<string>() is { Length: > 0 } msg) return msg;
            }
            catch { }
        }
        return texto;
    }

    private static IEnumerable<Extensao> LerFirefox(string perfil)
    {
        string arq = Path.Combine(perfil, "extensions.json");
        if (!File.Exists(arq)) yield break;
        var raiz = JsonNode.Parse(File.ReadAllText(arq));
        if (raiz?["addons"] is not JsonArray addons) yield break;
        foreach (var a in addons)
        {
            if (a is null) continue;
            if (a["type"]?.GetValue<string>() != "extension") continue;
            string localizacao = a["location"]?.GetValue<string>() ?? "";
            if (localizacao is "app-builtin" or "app-system-defaults" or "app-system-addons") continue;
            var perms = new List<string>();
            foreach (var chave in new[] { "permissions", "origins" })
                if (a["userPermissions"]?[chave] is JsonArray arr)
                    perms.AddRange(arr.Select(x => x?.GetValue<string>() ?? "").Where(x => x.Length > 0));
            bool assinado = a["signedState"]?.GetValue<int>() is int st && st > 0;
            yield return new Extensao("Firefox", Path.GetFileName(perfil), a["id"]?.GetValue<string>() ?? "?",
                a["defaultLocale"]?["name"]?.GetValue<string>() ?? a["id"]?.GetValue<string>() ?? "?",
                a["version"]?.GetValue<string>() ?? "?", perms, !assinado, "firefox");
        }
    }
}

/// <summary>Avisa sobre extensões novas, que ganharam permissões, ou instaladas fora da loja.</summary>
internal static class VarreduraExtensoes
{
    private sealed record Registro(string Chave, string Nome, List<string> Permissoes);

    private static string Arquivo => Path.Combine(Config.Pasta, "extensoes.json");
    private static List<Extensao>? _cache;
    private static DateTime _quando;

    public static void RedefinirLinhaBase() { try { File.Delete(Arquivo); } catch { } }

    public static IEnumerable<Achado> Executar(Contexto ctx, bool completo)
    {
        if (completo || _cache is null || DateTime.Now - _quando > TimeSpan.FromMinutes(5))
        {
            _cache = ExtensoesNavegador.Listar();
            _quando = DateTime.Now;
        }
        var atuais = _cache;
        var achados = new List<Achado>();

        Dictionary<string, Registro>? base_ = null;
        try
        {
            if (File.Exists(Arquivo))
                base_ = (JsonSerializer.Deserialize<List<Registro>>(File.ReadAllText(Arquivo)) ?? new()).ToDictionary(r => r.Chave);
        }
        catch { }

        if (base_ is null)
        {
            Salvar(atuais);
            var poderosas = atuais.Where(e => e.TodosOsSites && e.Perigosas.Count > 1).ToList();
            achados.Add(new Achado
            {
                Gravidade = Gravidade.Info,
                Categoria = "Navegador",
                Titulo = $"Linha de base de extensões criada: {atuais.Count} extensão(ões) em {atuais.Select(e => e.Navegador).Distinct().Count()} navegador(es)",
                Detalhe = (poderosas.Count == 0 ? "Nenhuma com acesso amplo." :
                              "Com acesso a todos os sites (revise se ainda usa):\n" +
                              string.Join("\n", poderosas.Select(e => $"• {e.Nome} ({e.Navegador})"))) +
                          "\nA partir de agora, extensões novas ou que ganharem permissões serão avisadas.",
                Chave = "ext:linha-base"
            });
            foreach (var e in atuais.Where(e => e.ForaDaLoja))
                achados.Add(Achar(e, Gravidade.Atencao, $"Extensão instalada FORA da loja oficial: {e.Nome} ({e.Navegador})",
                    "Ela não passou pela revisão da loja (foi carregada no modo desenvolvedor ou por um programa). Se você não instalou, remova."));
            return achados;
        }

        foreach (var e in atuais)
        {
            if (!base_.TryGetValue(e.Chave, out var antes))
            {
                bool grave = e.ForaDaLoja || (e.TodosOsSites && e.Perigosas.Count > 1) || e.Permissoes.Any(p => p is "debugger" or "nativeMessaging" or "proxy");
                achados.Add(Achar(e, grave ? Gravidade.Alerta : Gravidade.Atencao,
                    $"Extensão nova no {e.Navegador}: {e.Nome}" + (e.ForaDaLoja ? " — FORA da loja oficial" : ""),
                    "Se não foi você que instalou, remova: extensões maliciosas roubam sessões (WhatsApp Web, banco, e-mail) sem precisar da senha."));
                continue;
            }
            var novas = e.Permissoes.Except(antes.Permissoes, StringComparer.OrdinalIgnoreCase).Where(ExtensoesNavegador.EhPerigosa).ToList();
            if (novas.Count > 0)
                achados.Add(Achar(e, Gravidade.Alerta, $"A extensão {e.Nome} ({e.Navegador}) ganhou permissões novas: {string.Join(", ", novas.Select(ExtensoesNavegador.Explicar).Distinct())}",
                    "Extensões populares às vezes são compradas por golpistas, que publicam uma atualização pedindo mais poder. " +
                    "Se a extensão não precisa disso para o que você usa, remova.", sufixo: string.Join(",", novas)));
        }
        return achados;
    }

    private static Achado Achar(Extensao e, Gravidade g, string titulo, string conselho, string sufixo = "") => new()
    {
        Gravidade = g,
        Categoria = "Navegador",
        Titulo = titulo,
        Detalhe = $"Navegador: {e.Navegador} (perfil {e.Perfil})\nExtensão: {e.Nome} v{e.Versao}\nId: {e.Id}\n" +
                  (e.Perigosas.Count > 0 ? "Pode: " + string.Join("; ", e.Perigosas.Select(ExtensoesNavegador.Explicar).Distinct()) + "\n" : "Sem permissões perigosas.\n") +
                  conselho + "\n(Botão direito > \"Abrir as extensões no navegador\".)",
        Chave = $"ext:{e.Chave}:{sufixo}",
        Abrir = $"{e.Programa}|{e.Id}"
    };

    /// <summary>Aceita as extensões atuais como normais (depois de você revisar).</summary>
    public static void AceitarAtuais()
    {
        var atuais = ExtensoesNavegador.Listar();
        Salvar(atuais);
        _cache = atuais;
    }

    private static void Salvar(List<Extensao> atuais)
    {
        try
        {
            File.WriteAllText(Arquivo, JsonSerializer.Serialize(atuais.Select(e => new Registro(e.Chave, e.Nome, e.Permissoes)).ToList()));
        }
        catch { }
    }
}
