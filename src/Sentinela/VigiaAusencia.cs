using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Sentinela;

/// <summary>
/// Modo "Estou fora": enquanto ativo, qualquer sinal de alguém usando o PC vira alerta —
/// desbloqueio/login, senha errada, teclado/mouse em uso, aparelho USB conectado.
/// </summary>
public sealed class VigiaAusencia : IDisposable
{
    /// <summary>(título, detalhe, tirar foto). Disparado na thread da interface.</summary>
    public event Action<string, string, bool>? Evento;

    private readonly Control _ui;
    private EventLogWatcher? _logins;
    private readonly System.Windows.Forms.Timer _timerEntrada = new() { Interval = 3000 };
    private DateTime _armadoEm;
    private uint _ultimaEntrada;
    private readonly Dictionary<string, DateTime> _ultimoAviso = new();
    private readonly List<(Guid Classe, string Nome)> _usbPendentes = new();
    private readonly System.Windows.Forms.Timer _timerUsb = new() { Interval = 2500 };

    public bool Ativo { get; private set; }
    public DateTime AtivoDesde { get; private set; }

    public VigiaAusencia(Control ui)
    {
        _ui = ui;
        _timerEntrada.Tick += (_, _) => VerificarEntrada();
        _timerUsb.Tick += (_, _) => EmitirUsb();
        SystemEvents.SessionSwitch += SessaoMudou;
    }

    /// <summary>Liga a vigilância. carencia: tempo para você sair de perto sem disparar "teclado/mouse em uso".</summary>
    public void Ativar(TimeSpan carencia, DateTime? desde = null)
    {
        Ativo = true;
        AtivoDesde = desde ?? DateTime.Now;
        _armadoEm = DateTime.Now + carencia;
        _ultimaEntrada = UltimaEntrada();
        _ultimoAviso.Clear();
        _timerEntrada.Start();

        try
        {
            // Logins (local, desbloqueio, remoto, credencial em cache) e senhas erradas — em tempo real
            var q = new EventLogQuery("Security", PathType.LogName,
                "*[System[(EventID=4624 or EventID=4625)] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' " +
                "or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]");
            _logins = new EventLogWatcher(q);
            _logins.EventRecordWritten += (_, e) => { if (e.EventRecord is { } r) using (r) Login(r); };
            _logins.Enabled = true;
        }
        catch { /* sem permissão no Log de Segurança: fica com desbloqueio, teclado/mouse e USB */ }
    }

    public void Desativar()
    {
        Ativo = false;
        _timerEntrada.Stop();
        if (_logins is not null)
        {
            try { _logins.Enabled = false; _logins.Dispose(); } catch { }
            _logins = null;
        }
    }

    private bool Armado => Ativo && DateTime.Now >= _armadoEm;

    /// <summary>Evita enxurrada: no máximo 1 aviso do mesmo tipo por minuto.</summary>
    private void Disparar(string tipo, string titulo, string detalhe, bool foto)
    {
        if (_ultimoAviso.TryGetValue(tipo, out var ultimo) && DateTime.Now - ultimo < TimeSpan.FromMinutes(1)) return;
        _ultimoAviso[tipo] = DateTime.Now;
        Evento?.Invoke(titulo, detalhe, foto);
    }

    private void NaUi(Action a)
    {
        try { if (_ui.InvokeRequired) _ui.BeginInvoke(a); else a(); } catch { }
    }

    // ---------------------------------------------------------------- desbloqueio / login desta sessão

    private void SessaoMudou(object? s, SessionSwitchEventArgs e)
    {
        if (!Armado) return;
        string? oQue = e.Reason switch
        {
            SessionSwitchReason.SessionUnlock => "A tela do PC foi DESBLOQUEADA",
            SessionSwitchReason.SessionLogon => "Alguém fez login no PC",
            SessionSwitchReason.RemoteConnect => "Alguém se conectou remotamente a esta sessão",
            SessionSwitchReason.ConsoleConnect => "Alguém voltou a usar o PC na frente dele",
            _ => null
        };
        if (oQue is null) return;
        NaUi(() => Disparar("sessao", $"{oQue} às {DateTime.Now:HH:mm:ss}",
            $"Você está no modo \"Estou fora\" desde {AtivoDesde:dd/MM HH:mm}. Se não foi você, alguém está usando o seu computador.", foto: true));
    }

    // ---------------------------------------------------------------- logins e senhas erradas (Log de Segurança)

    private void Login(EventRecord r)
    {
        if (!Armado) return;
        string? P(int i) { try { return i < r.Properties.Count ? r.Properties[i].Value?.ToString() : null; } catch { return null; } }

        bool falha = r.Id == 4625;
        string? usuario = P(5);
        string? tipo = falha ? P(10) : P(8);
        string? ip = falha ? P(19) : P(18);
        if (usuario is null || usuario.EndsWith('$') || Regex.IsMatch(usuario, "^(DWM|UMFD)-\\d+$")) return;
        if (!falha && tipo == "7") return; // desbloqueio desta sessão já é avisado pelo SessionSwitch

        string como = tipo switch
        {
            "2" => "no teclado do PC",
            "7" => "na tela de bloqueio",
            "10" => "pela Área de Trabalho Remota",
            "11" => "no teclado do PC (credencial em cache)",
            _ => "tipo " + tipo
        };
        string origem = string.IsNullOrEmpty(ip) || ip == "-" || ip == "127.0.0.1" || ip == "::1" ? "" : $" vindo de {ip}";
        string titulo = falha
            ? $"Senha ERRADA {como} para \"{usuario}\"{origem} às {r.TimeCreated:HH:mm:ss}"
            : $"Login de \"{usuario}\" {como}{origem} às {r.TimeCreated:HH:mm:ss}";
        NaUi(() => Disparar(falha ? "falha" : "login:" + usuario, titulo,
            $"Você está no modo \"Estou fora\" desde {AtivoDesde:dd/MM HH:mm}.", foto: tipo is "2" or "7" or "11"));
    }

    // ---------------------------------------------------------------- teclado/mouse em uso

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO info);

    private static uint UltimaEntrada()
    {
        var i = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        return GetLastInputInfo(ref i) ? i.dwTime : 0;
    }

    private void VerificarEntrada()
    {
        if (!Ativo) return;
        uint agora = UltimaEntrada();
        if (!Armado) { _ultimaEntrada = agora; return; }
        if (agora == _ultimaEntrada) return;
        _ultimaEntrada = agora;
        Disparar("entrada", $"Alguém está mexendo no teclado/mouse do PC às {DateTime.Now:HH:mm:ss}",
            $"O PC estava sem uso e o modo \"Estou fora\" está ativo desde {AtivoDesde:dd/MM HH:mm}. " +
            "Se a tela estava desbloqueada, a pessoa tem acesso aos seus programas abertos.", foto: true);
    }

    // ---------------------------------------------------------------- USB

    public static readonly Guid UsbDispositivo = new("A5DCBF10-6530-11D2-901F-00C04FB951ED");
    public static readonly Guid Teclado = new("884B96C3-56EF-11D1-BC8C-00A0C91405DD");
    public static readonly Guid Disco = new("53F56307-B6BF-11D0-94F2-00A0C91E6B8B");
    public static readonly Guid Hid = new("4D1E55B2-F16F-11CF-88CB-001111000030");

    /// <summary>Chamado pelo WndProc da janela principal a cada aparelho conectado.</summary>
    public void DispositivoConectado(Guid classe, string nome)
    {
        if (!Armado) return;
        if (classe != UsbDispositivo && classe != Teclado && classe != Disco && classe != Hid) return;
        _usbPendentes.Add((classe, nome));
        _timerUsb.Stop();
        _timerUsb.Start(); // agrupa: um pendrive gera vários avisos do Windows em sequência
    }

    private void EmitirUsb()
    {
        _timerUsb.Stop();
        if (_usbPendentes.Count == 0) return;
        bool teclado = _usbPendentes.Any(p => p.Classe == Teclado);
        bool disco = _usbPendentes.Any(p => p.Classe == Disco);
        var ids = _usbPendentes.Select(p => Regex.Match(p.Nome, @"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", RegexOptions.IgnoreCase))
            .Where(m => m.Success).Select(m => $"VID {m.Groups[1].Value.ToUpper()} / PID {m.Groups[2].Value.ToUpper()}").Distinct().ToList();
        _usbPendentes.Clear();

        string tipo = teclado && disco ? "pendrive que também se apresenta como TECLADO (suspeito de BadUSB)"
                    : teclado ? "TECLADO"
                    : disco ? "pendrive / disco"
                    : "aparelho USB";
        Disparar("usb:" + string.Join(",", ids), $"Conectaram um {tipo} no PC às {DateTime.Now:HH:mm:ss}",
            $"Identificação: {(ids.Count == 0 ? "?" : string.Join(", ", ids))}\n" +
            (teclado ? "Um \"teclado\" que aparece do nada pode ser um pendrive que digita comandos sozinho em segundos. " : "") +
            $"Modo \"Estou fora\" ativo desde {AtivoDesde:dd/MM HH:mm}.", foto: true);
    }

    public void Dispose()
    {
        Desativar();
        SystemEvents.SessionSwitch -= SessaoMudou;
        _timerEntrada.Dispose();
        _timerUsb.Dispose();
    }
}
