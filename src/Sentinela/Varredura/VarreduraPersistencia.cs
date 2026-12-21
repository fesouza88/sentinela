using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Sentinela.Varredura;

/// <summary>
/// Compara serviços, programas de inicialização e tarefas agendadas com uma "linha de base"
/// gravada na primeira execução. Itens novos são a forma mais comum de um invasor
/// garantir que vai voltar depois de reiniciar o PC.
/// </summary>
internal static class VarreduraPersistencia
{
    private sealed class LinhaBase
    {
        public DateTime Criada { get; set; } = DateTime.Now;
        public List<string> Servicos { get; set; } = new();
        public List<string> Inicializacao { get; set; } = new();
        public List<string> Tarefas { get; set; } = new();
    }

    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var atual = new LinhaBase
        {
            Servicos = ListarServicos(),
            Inicializacao = ListarInicializacao(),
            Tarefas = ListarTarefas()
        };

        LinhaBase? base_ = null;
        try
        {
            if (File.Exists(Config.ArquivoLinhaBase))
                base_ = JsonSerializer.Deserialize<LinhaBase>(File.ReadAllText(Config.ArquivoLinhaBase));
        }
        catch { /* arquivo corrompido: recria */ }

        if (base_ is null)
        {
            try { File.WriteAllText(Config.ArquivoLinhaBase, JsonSerializer.Serialize(atual)); } catch { }
            return new[]
            {
                new Achado
                {
                    Gravidade = Gravidade.Info,
                    Categoria = "Persistência",
                    Titulo = "Linha de base criada",
                    Detalhe = $"Registrados {atual.Servicos.Count} serviços, {atual.Inicializacao.Count} programas de inicialização " +
                              $"e {atual.Tarefas.Count} tarefas agendadas. A partir de agora, itens novos serão avisados.",
                    Chave = "persist:linha-base"
                }
            };
        }

        var achados = new List<Achado>();
        Comparar(achados, base_.Servicos, atual.Servicos, "svc", "Novo serviço instalado");
        Comparar(achados, base_.Inicializacao, atual.Inicializacao, "run", "Novo programa na inicialização do Windows");
        Comparar(achados, base_.Tarefas, atual.Tarefas, "tarefa", "Nova tarefa agendada");
        return achados;
    }

    /// <summary>Aceita o estado atual como normal (some com os avisos de itens novos).</summary>
    public static void RedefinirLinhaBase()
    {
        try { File.Delete(Config.ArquivoLinhaBase); } catch { }
    }

    /// <summary>
    /// Serviços "por usuário" do Windows ganham um sufixo aleatório a cada login (ex.: OneSyncSvc_9a081).
    /// Tiramos o sufixo para não confundir com serviço novo.
    /// </summary>
    private static readonly Regex SufixoPorUsuario = new(@"_[0-9a-f]{4,8}(?= => )", RegexOptions.Compiled);

    private static string Normalizar(string item) => SufixoPorUsuario.Replace(item, "");

    private static void Comparar(List<Achado> destino, List<string> antes, List<string> agora, string tipo, string titulo)
    {
        var conhecidos = new HashSet<string>(antes.Select(Normalizar), StringComparer.OrdinalIgnoreCase);
        foreach (var item in agora.Select(Normalizar).Distinct(StringComparer.OrdinalIgnoreCase).Where(i => !conhecidos.Contains(i)))
        {
            string min = item.ToLowerInvariant();
            // Nome de processo só conta como executável ("anydesk.exe"), não como palavra solta
            bool ferramenta = Conhecidos.Servicos.Any(s => min.Contains(s.Trecho))
                              || Conhecidos.Processos.Keys.Any(k => min.Contains(k.ToLowerInvariant() + ".exe"));

            // Quem é o executável? Do Windows ou assinado por empresa = baixo risco; sem assinatura = atenção
            int seta = item.IndexOf(" => ", StringComparison.Ordinal);
            string? exe = seta > 0 ? Assinatura.ExtrairExecutavel(item[(seta + 4)..]) : null;
            string origem;
            Gravidade grav;
            if (exe is null || !File.Exists(exe))
            {
                origem = exe is null ? "executável não identificado" : $"o arquivo {exe} não existe";
                grav = Gravidade.Atencao;
            }
            else if (Assinatura.DoWindows(exe))
            {
                origem = "componente do próprio Windows";
                grav = Gravidade.Info;
            }
            else if (Assinatura.Verificar(exe) is { Valida: true } a)
            {
                origem = $"assinado digitalmente por {a.Editor ?? "empresa verificada"}";
                grav = Gravidade.Info;
            }
            else
            {
                origem = Rede.EmPastaIncomum(exe) ? "SEM assinatura digital e em pasta incomum" : "sem assinatura digital válida";
                grav = Gravidade.Atencao;
            }
            if (ferramenta) grav = Gravidade.Alerta;

            destino.Add(new Achado
            {
                Gravidade = grav,
                Categoria = "Persistência",
                Titulo = $"{titulo}: {Resumir(item)}" + (ferramenta ? " (ferramenta de acesso remoto)" : $" — {origem}"),
                Detalhe = item + $"\nExecutável: {exe ?? "?"}\nOrigem: {origem}\n" +
                          (grav == Gravidade.Info
                              ? "Provavelmente instalado por uma atualização. Use \"Mais > Aceitar serviços/inicialização atuais\" para limpar a lista."
                              : "Se foi você que instalou, marque como confiável. Se não reconhece, pesquise o nome antes de remover."),
                Chave = $"persist:{tipo}:{item}"
            });
        }
    }

    private static string Resumir(string item)
    {
        int i = item.IndexOf(" => ", StringComparison.Ordinal);
        string nome = i > 0 ? item[..i] : item;
        return nome.Length > 80 ? nome[..77] + "..." : nome;
    }

    private static List<string> ListarServicos()
    {
        var lista = new List<string>();
        using var raiz = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (raiz is null) return lista;
        foreach (string nome in raiz.GetSubKeyNames())
        {
            try
            {
                using var k = raiz.OpenSubKey(nome);
                // Só serviços Win32 (tipo 0x10/0x20) — ignora drivers do kernel
                if (k?.GetValue("Type") is not int tipo || (tipo & 0x30) == 0) continue;
                string img = k.GetValue("ImagePath")?.ToString() ?? "";
                lista.Add($"{nome} => {img}");
            }
            catch { }
        }
        return lista;
    }

    private static List<string> ListarInicializacao()
    {
        var lista = new List<string>();
        var chaves = new (RegistryKey Raiz, string Caminho)[]
        {
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        };
        foreach (var (raiz, caminho) in chaves)
        {
            try
            {
                using var k = raiz.OpenSubKey(caminho);
                if (k is null) continue;
                foreach (string v in k.GetValueNames())
                    lista.Add($"{v} => {k.GetValue(v)}");
            }
            catch { }
        }

        foreach (var pasta in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
        {
            try
            {
                string p = Environment.GetFolderPath(pasta);
                if (Directory.Exists(p))
                    lista.AddRange(Directory.GetFiles(p)
                        .Where(f => !f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase))
                        .Select(f => $"{Path.GetFileName(f)} => {f}"));
            }
            catch { }
        }
        return lista;
    }

    private static List<string> ListarTarefas()
    {
        var lista = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var psi = new ProcessStartInfo("schtasks.exe")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (var a in new[] { "/query", "/fo", "csv", "/nh" }) psi.ArgumentList.Add(a);

            using var p = Process.Start(psi)!;
            string saida = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15000);

            foreach (var linha in saida.Split('\n'))
            {
                var l = linha.Trim();
                if (!l.StartsWith('"')) continue;
                int fim = l.IndexOf('"', 1);
                if (fim <= 1) continue;
                string nome = l[1..fim];
                if (nome.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)) continue; // tarefas do próprio Windows
                if (nome.TrimStart('\\').Equals(Acoes.NomeTarefa, StringComparison.OrdinalIgnoreCase)) continue; // a do próprio Sentinela
                lista.Add(nome);
            }
        }
        catch { }
        return lista.ToList();
    }
}
