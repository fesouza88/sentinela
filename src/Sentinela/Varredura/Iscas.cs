using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Sentinela.Varredura;

public sealed record Suspeito(int Pid, string Nome, string? Caminho, long BytesGravados, bool ComArquivoAberto, bool Confiavel)
{
    /// <summary>
    /// Evidência forte + programa sem assinatura válida e fora do Windows: dá para encerrar sozinho.
    /// Forte = estava com a isca aberta, ou gravando muito (> 2 MB em 1,5 s) a partir de pasta incomum.
    /// </summary>
    public bool EncerrarSozinho => !Confiavel &&
        (ComArquivoAberto || (BytesGravados > 2_000_000 && Caminho is not null && Rede.EmPastaIncomum(Caminho)));

    public string Descricao =>
        $"{Nome}.exe (PID {Pid}) — {(ComArquivoAberto ? "estava com a isca aberta" : $"gravou {BytesGravados / 1024.0 / 1024.0:0.0} MB em 1,5 s")}, " +
        $"{(Confiavel ? "assinado/do Windows" : "SEM assinatura válida")}\n    {Caminho ?? "?"}";
}

/// <summary>
/// Arquivos-isca contra ransomware: arquivos ocultos com nomes atraentes nas pastas que o ransomware
/// criptografa primeiro. Ninguém mexe neles — se um for alterado, renomeado ou apagado, quase certamente
/// há um programa criptografando seus arquivos.
/// </summary>
public sealed class GuardiaoIscas : IDisposable
{
    private sealed record Isca(string Caminho, string Hash, long Tamanho);

    /// <summary>(o que aconteceu, arquivo, suspeitos). Disparado fora da thread da interface.</summary>
    public event Action<string, string, List<Suspeito>>? Disparou;

    private readonly List<FileSystemWatcher> _vigias = new();
    private Dictionary<string, Isca> _iscas = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _ultimoDisparo = DateTime.MinValue;
    private DateTime _ignorarAte = DateTime.MinValue;
    private readonly object _trava = new();

    private static string Arquivo => Path.Combine(Config.Pasta, "iscas.json");

    private static readonly (Environment.SpecialFolder Pasta, string[] Nomes)[] Locais =
    {
        (Environment.SpecialFolder.MyDocuments, new[] { "!!! Contas e senhas.docx", "zzz Planilha financeira.xlsx" }),
        (Environment.SpecialFolder.DesktopDirectory, new[] { "!!! Documentos importantes.pdf" }),
        (Environment.SpecialFolder.MyPictures, new[] { "!!! Fotos da família.jpg", "zzz RG e CPF digitalizados.jpg" }),
    };

    public int Quantidade => _iscas.Count;
    public IEnumerable<string> Caminhos => _iscas.Keys;

    /// <summary>Cria as iscas que faltam e começa a vigiar.</summary>
    public void Iniciar()
    {
        lock (_trava)
        {
            Parar();
            _iscas = Carregar();
            foreach (var (pasta, nomes) in Locais)
            {
                string dir;
                try { dir = Environment.GetFolderPath(pasta); } catch { continue; }
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                foreach (var nome in nomes)
                {
                    string caminho = Path.Combine(dir, nome);
                    if (!_iscas.ContainsKey(caminho) || !File.Exists(caminho))
                        try { _iscas[caminho] = Criar(caminho); } catch { }
                }
                Vigiar(dir);
            }
            Salvar();
        }
    }

    public void Parar()
    {
        foreach (var v in _vigias) { try { v.EnableRaisingEvents = false; v.Dispose(); } catch { } }
        _vigias.Clear();
    }

    /// <summary>Apaga e recria todas as iscas (depois de um alarme, ou se você mexeu sem querer).</summary>
    public void Recriar()
    {
        lock (_trava)
        {
            _ignorarAte = DateTime.Now.AddSeconds(5);
            foreach (var c in _iscas.Keys.ToList()) { try { File.SetAttributes(c, FileAttributes.Normal); File.Delete(c); } catch { } }
            _iscas.Clear();
            Salvar();
        }
        Iniciar();
    }

    public void RemoverTodas()
    {
        lock (_trava)
        {
            Parar();
            _ignorarAte = DateTime.Now.AddSeconds(5);
            foreach (var c in _iscas.Keys) { try { File.SetAttributes(c, FileAttributes.Normal); File.Delete(c); } catch { } }
            _iscas.Clear();
            try { File.Delete(Arquivo); } catch { }
        }
    }

    private Isca Criar(string caminho)
    {
        _ignorarAte = DateTime.Now.AddSeconds(5);
        if (File.Exists(caminho)) File.SetAttributes(caminho, FileAttributes.Normal);
        // Conteúdo com "cara" de arquivo de verdade: cabeçalho do formato + dados
        byte[] cabecalho = Path.GetExtension(caminho).ToLowerInvariant() switch
        {
            ".docx" or ".xlsx" => new byte[] { 0x50, 0x4B, 0x03, 0x04 },
            ".pdf" => "%PDF-1.7\n"u8.ToArray(),
            ".jpg" => new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 },
            _ => Array.Empty<byte>()
        };
        var corpo = RandomNumberGenerator.GetBytes(48 * 1024 + RandomNumberGenerator.GetInt32(32 * 1024));
        byte[] dados = cabecalho.Concat(corpo).ToArray();
        File.WriteAllBytes(caminho, dados);
        File.SetAttributes(caminho, FileAttributes.Hidden);
        return new Isca(caminho, Convert.ToHexString(SHA256.HashData(dados)), dados.Length);
    }

    private void Vigiar(string dir)
    {
        var w = new FileSystemWatcher(dir)
        {
            IncludeSubdirectories = false,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            InternalBufferSize = 64 * 1024
        };
        w.Changed += (_, e) => Verificar(e.FullPath, "alterado");
        w.Deleted += (_, e) => Verificar(e.FullPath, "apagado");
        w.Renamed += (_, e) => Verificar(e.OldFullPath, $"renomeado para \"{Path.GetFileName(e.FullPath)}\"");
        w.Error += (_, _) => { try { w.EnableRaisingEvents = false; w.EnableRaisingEvents = true; } catch { } };
        w.EnableRaisingEvents = true;
        _vigias.Add(w);
    }

    /// <summary>Conferência periódica (caso o vigia perca algum evento).</summary>
    public void ConferirTodas()
    {
        foreach (var c in _iscas.Keys.ToList()) Verificar(c, File.Exists(c) ? "alterado" : "apagado");
    }

    private void Verificar(string caminho, string oQue)
    {
        Isca? isca;
        lock (_trava)
        {
            if (DateTime.Now < _ignorarAte || !_iscas.TryGetValue(caminho, out isca)) return;
        }

        // Ainda igual? (antivírus/OneDrive às vezes só mexem nos atributos)
        if (File.Exists(caminho) && oQue == "alterado")
        {
            try
            {
                Thread.Sleep(150);
                byte[] dados = File.ReadAllBytes(caminho);
                if (dados.Length == isca.Tamanho && Convert.ToHexString(SHA256.HashData(dados)) == isca.Hash) return;
            }
            catch (IOException) { /* travado por outro processo: suspeito, segue */ }
        }

        lock (_trava)
        {
            if (DateTime.Now - _ultimoDisparo < TimeSpan.FromSeconds(30)) return; // um alarme por ataque
            _ultimoDisparo = DateTime.Now;
        }

        var suspeitos = Suspeitos(caminho);
        Disparou?.Invoke($"Arquivo-isca {oQue}", caminho, suspeitos);
    }

    // ------------------------------------------------------------------ quem foi?

    private static List<Suspeito> Suspeitos(string caminho)
    {
        // 1) Quem está com a isca aberta agora (Restart Manager do Windows)
        List<int> comArquivo;
        try { comArquivo = QuemUsa(caminho); } catch { comArquivo = new(); }

        // 2) Quem está gravando mais no disco (duas medições com 1,5 s de intervalo)
        Dictionary<int, long> antes, depois;
        try
        {
            antes = GravacoesPorProcesso();
            Thread.Sleep(1500);
            depois = GravacoesPorProcesso();
        }
        catch { antes = depois = new(); }
        var gravando = depois
            .Select(d => (d.Key, Delta: antes.TryGetValue(d.Key, out var a) ? d.Value - a : 0))
            .Where(x => x.Delta > 256 * 1024)
            .OrderByDescending(x => x.Delta)
            .Take(5)
            .ToDictionary(x => x.Key, x => x.Delta);

        var pids = comArquivo.Concat(gravando.Keys).Distinct()
            .Where(p => p > 4 && p != Environment.ProcessId).ToList();

        var lista = new List<Suspeito>();
        foreach (var pid in pids)
        {
            string nome;
            try { using var pr = Process.GetProcessById(pid); nome = pr.ProcessName; } catch { continue; }
            if (Inofensivos.Contains(nome)) continue;
            string? exe = Nativo.CaminhoDoProcesso(pid);
            bool confiavel = exe is not null && (Assinatura.DoWindows(exe) || Assinatura.Verificar(exe).Valida);
            lista.Add(new Suspeito(pid, nome, exe, gravando.GetValueOrDefault(pid), comArquivo.Contains(pid), confiavel));
        }
        return lista.OrderByDescending(s => s.ComArquivoAberto).ThenByDescending(s => s.BytesGravados).ToList();
    }

    /// <summary>Processos do Windows/sincronização que gravam muito em disco o tempo todo.</summary>
    private static readonly HashSet<string> Inofensivos = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "MemCompression", "svchost", "MsMpEng", "NisSrv", "MsSense", "SearchIndexer", "SearchProtocolHost",
        "SearchFilterHost", "TiWorker", "TrustedInstaller", "OneDrive", "Dropbox", "GoogleDriveFS", "Sentinela", "csrss", "smss", "wininit",
        "services", "lsass", "dwm", "explorer"
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessIoCounters(IntPtr processo, out IO_COUNTERS io);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int acesso, bool herdar, int pid);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    private static Dictionary<int, long> GravacoesPorProcesso()
    {
        var d = new Dictionary<int, long>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                IntPtr h = OpenProcess(0x1000, false, p.Id); // PROCESS_QUERY_LIMITED_INFORMATION
                if (h == IntPtr.Zero) continue;
                try { if (GetProcessIoCounters(h, out var io)) d[p.Id] = (long)io.WriteTransferCount; }
                finally { CloseHandle(h); }
            }
        }
        return d;
    }

    // Restart Manager: "quem está usando este arquivo?"
    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS { public int dwProcessId; public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint sessao, int flags, string chave);
    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint sessao);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(uint sessao, uint nArquivos, string[] arquivos, uint nApps, IntPtr apps, uint nServicos, string[]? servicos);
    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(uint sessao, out uint necessario, ref uint qtd, [In, Out] RM_PROCESS_INFO[]? info, ref uint motivos);

    private static List<int> QuemUsa(string caminho)
    {
        var lista = new List<int>();
        if (!File.Exists(caminho)) return lista;
        try
        {
            if (RmStartSession(out uint s, 0, Guid.NewGuid().ToString("N")) != 0) return lista;
            try
            {
                if (RmRegisterResources(s, 1, new[] { caminho }, 0, IntPtr.Zero, 0, null) != 0) return lista;
                uint qtd = 0, motivos = 0;
                int r = RmGetList(s, out uint precisa, ref qtd, null, ref motivos);
                if (r == 234 && precisa > 0) // ERROR_MORE_DATA
                {
                    var info = new RM_PROCESS_INFO[precisa];
                    qtd = precisa;
                    if (RmGetList(s, out _, ref qtd, info, ref motivos) == 0)
                        lista.AddRange(info.Take((int)qtd).Select(i => i.Process.dwProcessId));
                }
            }
            finally { RmEndSession(s); }
        }
        catch { }
        return lista;
    }

    // ------------------------------------------------------------------ persistência

    private static Dictionary<string, Isca> Carregar()
    {
        try
        {
            if (File.Exists(Arquivo))
                return (JsonSerializer.Deserialize<List<Isca>>(File.ReadAllText(Arquivo)) ?? new())
                    .ToDictionary(i => i.Caminho, StringComparer.OrdinalIgnoreCase);
        }
        catch { }
        return new(StringComparer.OrdinalIgnoreCase);
    }

    private void Salvar()
    {
        try { File.WriteAllText(Arquivo, JsonSerializer.Serialize(_iscas.Values.ToList())); } catch { }
    }

    public void Dispose() => Parar();
}
