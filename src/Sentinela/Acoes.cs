using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Net;

namespace Sentinela;

/// <summary>Ações que o usuário pode tomar a partir de um achado.</summary>
internal static class Acoes
{
    public const string NomeTarefa = "Sentinela - monitor de acesso remoto";

    public static (int Codigo, string Saida) Executar(string exe, params string[] args) => Executar(exe, null, 60_000, args);

    public static (int Codigo, string Saida) Executar(string exe, System.Text.Encoding? codificacao, params string[] args) =>
        Executar(exe, codificacao, 60_000, args);

    /// <summary>Roda um programa e devolve código de saída + texto. Encerra o processo se passar do tempo.</summary>
    public static (int Codigo, string Saida) Executar(string exe, System.Text.Encoding? codificacao, int esperaMs, params string[] args)
    {
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        if (codificacao is not null) psi.StandardOutputEncoding = psi.StandardErrorEncoding = codificacao;
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var saida = p.StandardOutput.ReadToEndAsync();
        var erros = p.StandardError.ReadToEndAsync();
        bool terminou = p.WaitForExit(esperaMs);
        if (!terminou) { try { p.Kill(entireProcessTree: true); } catch { } }
        string texto = (saida.Wait(3000) ? saida.Result : "") + (erros.Wait(1000) ? erros.Result : "");
        return (terminou ? p.ExitCode : -1, (terminou ? "" : "[tempo esgotado] ") + texto.Trim());
    }

    /// <summary>Roda um comando PowerShell com saída em UTF-8 (nomes com acento chegam certos).</summary>
    public static (int Codigo, string Saida) PowerShell(string comando, int esperaMs = 60_000) =>
        Executar("powershell.exe", System.Text.Encoding.UTF8, esperaMs, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + comando);

    // ---------------------------------------------------- Iniciar com o Windows
    // Tarefa agendada "ao fazer logon" com privilégio máximo: abre já como administrador, sem pedir confirmação.

    public static bool IniciaComWindows()
    {
        try { return Executar("schtasks.exe", "/Query", "/TN", NomeTarefa).Codigo == 0; }
        catch { return false; }
    }

    /// <summary>Liga/desliga a tarefa que inicia no logon e reabre o Sentinela se for fechado.</summary>
    public static string? DefinirInicioComWindows(bool ligar) =>
        ligar ? Guarda.CriarTarefa() : Guarda.RemoverTarefa();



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

    // ---------------------------------------------------- Controle do PC (comandos do celular)

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool LockWorkStation();

    /// <summary>Bloqueia a tela (o mesmo que Win+L). Para voltar, só com a senha/PIN do Windows.</summary>
    public static string? BloquearPc() =>
        LockWorkStation() ? null : $"o Windows recusou (erro {Marshal.GetLastWin32Error()})";

    /// <summary>Desliga ou reinicia em 30 s (dá tempo de cancelar com /cancelar).</summary>
    public static string? Desligar(bool reiniciar)
    {
        var r = Executar("shutdown.exe", reiniciar ? "/r" : "/s", "/t", "30",
            "/c", $"{(reiniciar ? "Reiniciando" : "Desligando")} a pedido do celular (Sentinela).");
        return r.Codigo == 0 ? null : r.Saida;
    }

    public static string? CancelarDesligamento()
    {
        var r = Executar("shutdown.exe", "/a");
        return r.Codigo == 0 ? null : "não havia desligamento agendado";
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
