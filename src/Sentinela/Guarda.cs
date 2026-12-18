using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Sentinela;

/// <summary>
/// Autoproteção: tarefa agendada que inicia no logon e reabre o Sentinela se ele for fechado,
/// detecção de encerramento forçado e senha para desativar a proteção.
/// </summary>
internal static class Guarda
{
    public const string NomeTarefa = Acoes.NomeTarefa;

    // ------------------------------------------------------------------ Tarefa agendada

    /// <summary>
    /// Cria a tarefa por XML porque o schtasks "simples" encerra o programa após 72 h
    /// e não roda com o notebook na bateria.
    /// Gatilhos: ao fazer logon + a cada 1 minuto (se o Sentinela foi fechado, reabre).
    /// IgnoreNew: enquanto o Sentinela estiver rodando, a tarefa não abre outro.
    /// </summary>
    public static string? CriarTarefa(string? exe = null)
    {
        exe ??= Environment.ProcessPath ?? "";
        string usuario = WindowsIdentity.GetCurrent().Name;
        string Esc(string s) => System.Security.SecurityElement.Escape(s) ?? s;

        string xml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Description>Sentinela: detector de acesso remoto. Inicia no logon e reabre o programa se ele for fechado.</Description>
              </RegistrationInfo>
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
                  <UserId>{Esc(usuario)}</UserId>
                </LogonTrigger>
                <TimeTrigger>
                  <Repetition>
                    <Interval>PT1M</Interval>
                    <StopAtDurationEnd>false</StopAtDurationEnd>
                  </Repetition>
                  <StartBoundary>2020-01-01T00:00:00</StartBoundary>
                  <Enabled>true</Enabled>
                </TimeTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
                  <UserId>{Esc(usuario)}</UserId>
                  <LogonType>InteractiveToken</LogonType>
                  <RunLevel>HighestAvailable</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>true</AllowHardTerminate>
                <StartWhenAvailable>true</StartWhenAvailable>
                <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                <IdleSettings>
                  <StopOnIdleEnd>false</StopOnIdleEnd>
                  <RestartOnIdle>false</RestartOnIdle>
                </IdleSettings>
                <AllowStartOnDemand>true</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <RunOnlyIfIdle>false</RunOnlyIfIdle>
                <WakeToRun>false</WakeToRun>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Priority>7</Priority>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>{Esc(exe)}</Command>
                  <Arguments>--bandeja</Arguments>
                </Exec>
              </Actions>
            </Task>
            """;

        string arq = Path.Combine(Path.GetTempPath(), $"sentinela-tarefa-{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(arq, xml, Encoding.Unicode);
            var r = Acoes.Executar("schtasks.exe", "/Create", "/F", "/TN", NomeTarefa, "/XML", arq);
            return r.Codigo == 0 ? null : r.Saida;
        }
        catch (Exception ex) { return ex.Message; }
        finally { try { File.Delete(arq); } catch { } }
    }

    public static string? RemoverTarefa()
    {
        try
        {
            var r = Acoes.Executar("schtasks.exe", "/Delete", "/F", "/TN", NomeTarefa);
            return r.Codigo == 0 ? null : r.Saida;
        }
        catch (Exception ex) { return ex.Message; }
    }

    /// <summary>A tarefa existe e aponta para este executável?</summary>
    public static bool TarefaOk()
    {
        try
        {
            var r = Acoes.Executar("schtasks.exe", "/Query", "/TN", NomeTarefa, "/XML");
            if (r.Codigo != 0) return false;
            string exe = Environment.ProcessPath ?? "";
            return r.Saida.Contains(System.Security.SecurityElement.Escape(exe) ?? exe, StringComparison.OrdinalIgnoreCase)
                   && r.Saida.Contains("PT1M", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    // ------------------------------------------------------------------ Encerramento forçado

    private sealed record Sessao(int Pid, DateTime Inicio, DateTime UltimoSinal);

    private static string ArquivoSessao => Path.Combine(Config.Pasta, "sessao.json");

    /// <summary>
    /// Se a sessão anterior não terminou normalmente, devolve quando foi o último sinal de vida.
    /// ForaDoBoot = true quando o PC foi desligado/reiniciado (queda de energia, travamento): menos grave.
    /// </summary>
    public static (DateTime UltimoSinal, bool ForaDoBoot)? EncerramentoAnormal()
    {
        try
        {
            if (!File.Exists(ArquivoSessao)) return null;
            var s = JsonSerializer.Deserialize<Sessao>(File.ReadAllText(ArquivoSessao));
            if (s is null || s.Pid == Environment.ProcessId) return null;
            DateTime boot = DateTime.Now - TimeSpan.FromMilliseconds(Environment.TickCount64);
            return (s.UltimoSinal, s.UltimoSinal < boot);
        }
        catch { return null; }
    }

    public static void SinalDeVida(DateTime inicio)
    {
        try { File.WriteAllText(ArquivoSessao, JsonSerializer.Serialize(new Sessao(Environment.ProcessId, inicio, DateTime.Now))); }
        catch { }
    }

    public static void EncerramentoLimpo()
    {
        try { File.Delete(ArquivoSessao); } catch { }
    }

    // ------------------------------------------------------------------ Senha

    public static string GerarHash(string senha)
    {
        byte[] sal = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(senha, sal, 150_000, HashAlgorithmName.SHA256, 32);
        return $"pbkdf2${Convert.ToBase64String(sal)}${Convert.ToBase64String(hash)}";
    }

    public static bool Conferir(string senha, string? guardado)
    {
        if (string.IsNullOrEmpty(guardado)) return true;
        try
        {
            var p = guardado.Split('$');
            byte[] sal = Convert.FromBase64String(p[1]);
            byte[] esperado = Convert.FromBase64String(p[2]);
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(senha, sal, 150_000, HashAlgorithmName.SHA256, 32);
            return CryptographicOperations.FixedTimeEquals(hash, esperado);
        }
        catch { return false; }
    }
}
