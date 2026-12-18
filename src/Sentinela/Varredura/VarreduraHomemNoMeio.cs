namespace Sentinela.Varredura;

/// <summary>
/// Detecta ataque "homem no meio" por ARP spoofing: um aparelho da rede passa a responder
/// pelo IP do roteador para que todo o tráfego deste PC passe por ele.
/// Sinais: o MAC do roteador muda de repente, ou o mesmo MAC aparece em outro IP.
/// </summary>
internal static class VarreduraHomemNoMeio
{
    public static IEnumerable<Achado> Executar(Contexto ctx)
    {
        var cfg = ctx.Config;
        var achados = new List<Achado>();
        if (ctx.Interfaces.Count == 0 || ctx.Arp.Count == 0) return achados;

        var arp = ctx.Arp
            .Where(e => e.Tipo is 3 or 4
                        && e.Mac is not ("00-00-00-00-00-00" or "FF-FF-FF-FF-FF-FF")
                        && !e.Mac.StartsWith("01-00-5E") && !e.Mac.StartsWith("33-33"))
            .ToList();

        lock (cfg)
        {
            bool mudou = false;
            foreach (var iface in ctx.Interfaces.Where(i => i.Gateway is not null))
            {
                string gw = iface.Gateway!.ToString();
                var atual = arp.FirstOrDefault(e => e.Ip.ToString() == gw);
                if (atual is null) continue;

                var memorizado = cfg.Roteadores.FirstOrDefault(r => r.Ip == gw && r.Interface == iface.Nome);
                if (memorizado is null)
                {
                    cfg.Roteadores.Add(new RoteadorConhecido { Ip = gw, Mac = atual.Mac, Interface = iface.Nome });
                    mudou = true;
                    continue;
                }

                // Outros IPs da mesma rede respondendo com o MAC que o roteador está usando agora
                var mesmoMac = arp.Where(e => e.Mac == atual.Mac && e.Ip.ToString() != gw
                                              && DescobertaRede.NaMesmaRede(e.Ip, iface)).ToList();
                string impostores = string.Join(", ", mesmoMac.Select(e =>
                {
                    var d = cfg.DispositivoPorMac(e.Mac);
                    var dono = cfg.Dispositivos.FirstOrDefault(x => x.Ip == e.Ip.ToString());
                    return $"{e.Ip} ({(dono ?? d)?.NomeExibicao ?? "aparelho desconhecido"})";
                }));

                if (!string.Equals(memorizado.Mac, atual.Mac, StringComparison.OrdinalIgnoreCase))
                {
                    achados.Add(new Achado
                    {
                        Gravidade = Gravidade.Alerta,
                        Categoria = "Ataque na rede",
                        Titulo = mesmoMac.Count > 0
                            ? $"Possível ataque \"homem no meio\": {impostores} está se passando pelo roteador"
                            : $"O MAC do roteador ({gw}) mudou",
                        Detalhe = $"Rede: {iface.Nome}\nRoteador: {gw}\n" +
                                  $"MAC conhecido: {memorizado.Mac} (desde {memorizado.Desde:dd/MM/yyyy})\nMAC agora: {atual.Mac}\n" +
                                  (mesmoMac.Count > 0
                                      ? $"Esse novo MAC também pertence a: {impostores}.\n" +
                                        "Isso é a assinatura de ARP spoofing: o seu tráfego (sites, senhas não criptografadas) pode estar passando por esse aparelho.\n"
                                      : "Pode ser um roteador novo ou trocado pela operadora — ou um ataque.\n") +
                                  "O que fazer: se não trocou o roteador, desconecte este PC da rede, use \"Fixar o MAC original do roteador\" " +
                                  "(botão direito) e verifique o aparelho suspeito. Se trocou o roteador, marque como confiável para aceitar o novo MAC.",
                        Chave = $"mitm:roteador:{gw}:{atual.Mac}",
                        Ip = gw,
                        Mac = atual.Mac,
                        MacOriginal = memorizado.Mac,
                        Interface = iface.Nome
                    });
                }
                else if (mesmoMac.Count > 0)
                {
                    achados.Add(new Achado
                    {
                        Gravidade = Gravidade.Atencao,
                        Categoria = "Ataque na rede",
                        Titulo = $"Outro IP está usando o mesmo MAC do roteador: {impostores}",
                        Detalhe = $"Roteador: {gw} ({atual.Mac})\n" +
                                  "Pode ser normal (alguns roteadores têm mais de um IP) ou o início de um ARP spoofing. " +
                                  "Se o MAC do roteador mudar, o Sentinela vai alertar em vermelho.",
                        Chave = $"mitm:duplicado:{gw}:{string.Join(",", mesmoMac.Select(e => e.Ip))}",
                        Ip = gw
                    });
                }
            }
            if (mudou) cfg.Salvar();
        }
        return achados;
    }

    /// <summary>Aceita o MAC atual como o verdadeiro (roteador trocado).</summary>
    public static void AceitarMacAtual(Config cfg, Achado a)
    {
        lock (cfg)
        {
            var r = cfg.Roteadores.FirstOrDefault(x => x.Ip == a.Ip && x.Interface == a.Interface);
            if (r is not null && a.Mac is not null) { r.Mac = a.Mac; r.Desde = DateTime.Now; }
            cfg.Salvar();
        }
    }
}
