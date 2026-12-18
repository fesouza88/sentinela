using System.Diagnostics;
using System.Net;

namespace Sentinela;

/// <summary>Ações que o usuário pode tomar a partir de um achado.</summary>
internal static class Acoes
{
    private const string NomeTarefa = "Sentinela - monitor de acesso remoto";

    public static (int Codigo, string Saida) Executar(string exe, params string[] args)
    {
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        string saida = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit(20000);
        return (p.ExitCode, saida.Trim());
    }

    // ---------------------------------------------------- Iniciar com o Windows
    // Tarefa agendada "ao fazer logon" com privilégio máximo: abre já como administrador, sem pedir confirmação.

    public static bool IniciaComWindows()
    {
        try { return Executar("schtasks.exe", "/Query", "/TN", NomeTarefa).Codigo == 0; }
        catch { return false; }
    }

    public static string? DefinirInicioComWindows(bool ligar)
    {
        try
        {
            var r = ligar
                ? Executar("schtasks.exe", "/Create", "/F", "/TN", NomeTarefa, "/SC", "ONLOGON", "/RL", "HIGHEST",
                    "/TR", $"\"{Environment.ProcessPath}\" --bandeja")
                : Executar("schtasks.exe", "/Delete", "/F", "/TN", NomeTarefa);
            return r.Codigo == 0 ? null : r.Saida;
        }
        catch (Exception ex) { return ex.Message; }
    }

    // ---------------------------------------------------- Firewall

    public static string? BloquearIp(string ipTexto)
    {
        if (!IPAddress.TryParse(ipTexto, out var ip)) return "Endereço IP inválido.";
        try
        {
            var r = Executar("netsh.exe", "advfirewall", "firewall", "add", "rule",
                $"name=Sentinela - bloqueio {ip}", "dir=in", "action=block", $"remoteip={ip}", "enable=yes");
            return r.Codigo == 0 ? null : r.Saida;
        }
        catch (Exception ex) { return ex.Message; }
    }

    // ---------------------------------------------------- Processo

    public static string? EncerrarProcesso(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: true);
            return null;
        }
        catch (ArgumentException) { return null; } // já terminou
        catch (Exception ex) { return ex.Message; }
    }
}
