using System.Diagnostics;
using System.Net;

namespace Sentinela;

/// <summary>Ações que o usuário pode tomar a partir de um achado.</summary>
internal static class Acoes
{
    public const string NomeTarefa = "Sentinela - monitor de acesso remoto";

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

    public static string NomeRegra(string ip) => $"Sentinela - bloqueio {ip}";

    public static string? BloquearIp(string ipTexto)
    {
        if (!IPAddress.TryParse(ipTexto, out var ip)) return "Endereço IP inválido.";
        try
        {
            Executar("netsh.exe", "advfirewall", "firewall", "delete", "rule", $"name={NomeRegra(ip.ToString())}");
            var r = Executar("netsh.exe", "advfirewall", "firewall", "add", "rule",
                $"name={NomeRegra(ip.ToString())}", "dir=in", "action=block", $"remoteip={ip}", "enable=yes");
            return r.Codigo == 0 ? null : r.Saida;
        }
        catch (Exception ex) { return ex.Message; }
    }

    public static string? DesbloquearIp(string ipTexto)
    {
        if (!IPAddress.TryParse(ipTexto, out var ip)) return "Endereço IP inválido.";
        try
        {
            var r = Executar("netsh.exe", "advfirewall", "firewall", "delete", "rule", $"name={NomeRegra(ip.ToString())}");
            return r.Codigo == 0 || r.Saida.Contains("No rules", StringComparison.OrdinalIgnoreCase) ? null : r.Saida;
        }
        catch (Exception ex) { return ex.Message; }
    }

    public static string NomeRegraDispositivo(string mac) => $"Sentinela - dispositivo {mac}";

    /// <summary>Bloqueia (ou atualiza o IP do bloqueio de) um aparelho da rede. ip null = só remove a regra.</summary>
    public static string? RegraDispositivo(string mac, string? ipTexto)
    {
        try
        {
            Executar("netsh.exe", "advfirewall", "firewall", "delete", "rule", $"name={NomeRegraDispositivo(mac)}");
            if (ipTexto is null) return null;
            if (!IPAddress.TryParse(ipTexto, out var ip)) return "Endereço IP inválido.";
            var r = Executar("netsh.exe", "advfirewall", "firewall", "add", "rule",
                $"name={NomeRegraDispositivo(mac)}", "dir=in", "action=block", $"remoteip={ip}", "enable=yes");
            return r.Codigo == 0 ? null : r.Saida;
        }
        catch (Exception ex) { return ex.Message; }
    }

    /// <summary>
    /// Grava o MAC verdadeiro do roteador como entrada fixa (até reiniciar o PC):
    /// o ARP spoofing deixa de funcionar contra este computador.
    /// </summary>
    public static string? FixarArp(string interfaceNome, string ip, string mac)
    {
        try
        {
            Executar("netsh.exe", "interface", "ipv4", "delete", "neighbors", interfaceNome, ip);
            var r = Executar("netsh.exe", "interface", "ipv4", "add", "neighbors", interfaceNome, ip, mac, "store=active");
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

    /// <summary>Encerra todos os processos de uma ferramenta remota e para os serviços dela.</summary>
    public static string? EncerrarFerramenta(string ferramenta)
    {
        var erros = new List<string>();
        var trechos = Conhecidos.Servicos.Where(s => s.Ferramenta == ferramenta).Select(s => s.Trecho).ToList();
        try
        {
            foreach (var svc in System.ServiceProcess.ServiceController.GetServices())
            {
                using (svc)
                {
                    string t = (svc.ServiceName + " " + svc.DisplayName).ToLowerInvariant();
                    if (!trechos.Any(t.Contains)) continue;
                    try
                    {
                        if (svc.Status == System.ServiceProcess.ServiceControllerStatus.Running) svc.Stop();
                    }
                    catch (Exception ex) { erros.Add($"serviço {svc.ServiceName}: {ex.Message}"); }
                }
            }
        }
        catch (Exception ex) { erros.Add(ex.Message); }

        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (!Conhecidos.Processos.TryGetValue(p.ProcessName, out var f) || f != ferramenta) continue;
                try { p.Kill(entireProcessTree: true); }
                catch (Exception ex) { erros.Add($"{p.ProcessName}: {ex.Message}"); }
            }
        }
        return erros.Count == 0 ? null : string.Join("\n", erros);
    }
}
