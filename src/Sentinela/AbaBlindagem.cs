using Sentinela.Varredura;

namespace Sentinela;

/// <summary>Aba "Blindagem": portas abertas no roteador (UPnP) e correções de segurança do Windows.</summary>
public sealed class AbaBlindagem : UserControl
{
    private readonly Config _cfg;
    private readonly ListView _portas = new();
    private readonly Label _infoRoteador = new();
    private readonly ListView _itens = new();
    private readonly Button _btnPortas = new() { Text = "Procurar no roteador", AutoSize = true };
    private readonly Button _btnFechar = new() { Text = "Fechar porta selecionada no roteador", AutoSize = true };
    private readonly Button _btnVerificar = new() { Text = "Verificar", AutoSize = true };
    private readonly Button _btnCorrigir = new() { Text = "Corrigir os marcados", AutoSize = true };
    private bool _carregou;

    public AbaBlindagem(Config cfg)
    {
        _cfg = cfg;
        Dock = DockStyle.Fill;

        var divisor = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 230 };

        // ------------------------------------------------ Roteador
        var grpRot = new GroupBox { Text = "Portas que o roteador abriu para a internet (UPnP)", Dock = DockStyle.Fill, Padding = new Padding(8) };
        _infoRoteador.Dock = DockStyle.Top;
        _infoRoteador.Height = 24;
        _infoRoteador.Text = "Clique em \"Procurar no roteador\".";
        _portas.Dock = DockStyle.Fill;
        _portas.View = View.Details;
        _portas.FullRowSelect = true;
        _portas.Columns.Add("Risco", 80);
        _portas.Columns.Add("Porta na internet", 120);
        _portas.Columns.Add("Vai para", 220);
        _portas.Columns.Add("Porta interna", 95);
        _portas.Columns.Add("Serviço", 190);
        _portas.Columns.Add("Quem abriu", 260);
        var barraRot = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, Padding = new Padding(0, 6, 0, 0) };
        barraRot.Controls.AddRange(new Control[] { _btnPortas, _btnFechar });
        grpRot.Controls.Add(_portas);
        grpRot.Controls.Add(_infoRoteador);
        grpRot.Controls.Add(barraRot);
        divisor.Panel1.Controls.Add(grpRot);

        // ------------------------------------------------ Windows
        var grpWin = new GroupBox { Text = "Blindar o Windows", Dock = DockStyle.Fill, Padding = new Padding(8) };
        var dica = new Label
        {
            Dock = DockStyle.Top, Height = 24, ForeColor = SystemColors.GrayText,
            Text = "Marque o que quer corrigir. Passe o mouse sobre cada item para ver por que importa e como desfazer."
        };
        _itens.Dock = DockStyle.Fill;
        _itens.View = View.Details;
        _itens.CheckBoxes = true;
        _itens.FullRowSelect = true;
        _itens.ShowItemToolTips = true;
        _itens.Columns.Add("Situação", 110);
        _itens.Columns.Add("Item", 290);
        _itens.Columns.Add("Detalhe", 560);
        var barraWin = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, Padding = new Padding(0, 6, 0, 0) };
        barraWin.Controls.AddRange(new Control[] { _btnVerificar, _btnCorrigir });
        grpWin.Controls.Add(_itens);
        grpWin.Controls.Add(dica);
        grpWin.Controls.Add(barraWin);
        divisor.Panel2.Controls.Add(grpWin);

        Controls.Add(divisor);

        _btnPortas.Click += async (_, _) => await ProcurarPortasAsync();
        _btnFechar.Click += async (_, _) => await FecharPortaAsync();
        _btnVerificar.Click += async (_, _) => await VerificarAsync();
        _btnCorrigir.Click += async (_, _) => await CorrigirAsync();
        VisibleChanged += async (_, _) =>
        {
            if (!Visible || _carregou) return;
            _carregou = true;
            if (Upnp.Ultimo is null) await ProcurarPortasAsync(); else MostrarPortas(Upnp.Ultimo);
            await VerificarAsync();
        };
    }

    // ------------------------------------------------ Roteador

    private async Task ProcurarPortasAsync()
    {
        _btnPortas.Enabled = false;
        _infoRoteador.Text = "Procurando o roteador na rede...";
        try { MostrarPortas(await Task.Run(() => Upnp.AtualizarAsync())); }
        finally { _btnPortas.Enabled = true; }
    }

    private void MostrarPortas(ResultadoUpnp r)
    {
        _portas.BeginUpdate();
        _portas.Items.Clear();
        if (r.Roteador is null)
        {
            _infoRoteador.Text = r.Erro is null
                ? "✅ O roteador não respondeu ao UPnP — programas não conseguem abrir portas sozinhos. Ótimo."
                : "Não foi possível consultar o roteador: " + r.Erro;
        }
        else
        {
            _infoRoteador.Text = $"Roteador: {r.Roteador.Nome}" + (r.Roteador.IpExterno is null ? "" : $"   ·   Seu IP na internet: {r.Roteador.IpExterno}") +
                                 $"   ·   {r.Mapeamentos.Count} porta(s) aberta(s)";
            var meusIps = Varredura.DescobertaRede.Interfaces().Select(i => i.Ip.ToString()).ToHashSet();
            foreach (var m in r.Mapeamentos.OrderBy(m => m.PortaExterna))
            {
                bool esteePc = meusIps.Contains(m.IpInterno);
                bool remoto = Conhecidos.Portas.TryGetValue(m.PortaInterna, out var servico);
                string aparelho;
                lock (_cfg) aparelho = esteePc ? "este PC" : _cfg.Dispositivos.FirstOrDefault(d => d.Ip == m.IpInterno)?.NomeExibicao ?? "?";
                var item = new ListViewItem(new[]
                {
                    remoto ? "🔴 Alto" : esteePc ? "🟠 Médio" : "Baixo",
                    $"{m.PortaExterna}/{m.Protocolo}",
                    $"{m.IpInterno} ({aparelho})",
                    m.PortaInterna.ToString(),
                    servico ?? "",
                    (m.Descricao + (m.Ativo ? "" : " (desativada)")).Trim()
                })
                {
                    Tag = m,
                    BackColor = remoto ? Color.FromArgb(255, 221, 221) : esteePc ? Color.FromArgb(255, 245, 204) : SystemColors.Window
                };
                _portas.Items.Add(item);
            }
        }
        _btnFechar.Enabled = r.Roteador is not null;
        _portas.EndUpdate();
    }

    private async Task FecharPortaAsync()
    {
        var r = Upnp.Ultimo;
        if (r?.Roteador is null || _portas.SelectedItems.Count == 0) return;
        var m = (MapeamentoUpnp)_portas.SelectedItems[0].Tag!;
        if (MessageBox.Show(this, $"Fechar no roteador a porta {m.PortaExterna}/{m.Protocolo} → {m.IpInterno}:{m.PortaInterna} (\"{m.Descricao}\")?\n\n" +
                                  "O programa que abriu pode abrir de novo enquanto o UPnP estiver ligado no roteador. " +
                                  "Se isso acontecer, o Sentinela avisa.",
                "Fechar porta", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        try
        {
            await Upnp.RemoverAsync(r.Roteador, m);
            await ProcurarPortasAsync();
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "O roteador recusou", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    // ------------------------------------------------ Windows

    private async Task VerificarAsync()
    {
        _btnVerificar.Enabled = _btnCorrigir.Enabled = false;
        _itens.Items.Clear();
        _itens.Items.Add(new ListViewItem(new[] { "", "Verificando...", "" }));
        try
        {
            var lista = await Task.Run(() => Blindagem.Verificar());
            _itens.BeginUpdate();
            _itens.Items.Clear();
            foreach (var i in lista.OrderBy(i => i.Seguro == false ? 0 : i.Seguro is null ? 1 : 2))
            {
                var item = new ListViewItem(new[]
                {
                    i.Seguro switch { true => "✅ Seguro", false => "⚠️ Vulnerável", _ => "– ?" },
                    i.Nome, i.Situacao
                })
                {
                    Tag = i,
                    Checked = i.Seguro == false && i.Corrigir is not null,
                    ToolTipText = $"{i.Explicacao}\n\nComo desfazer: {i.ComoDesfazer}" + (i.Corrigir is null && i.Seguro == false ? "\n\n(Não dá para corrigir daqui.)" : ""),
                    BackColor = i.Seguro == false ? Color.FromArgb(255, 245, 204) : SystemColors.Window,
                    ForeColor = i.Seguro == true ? SystemColors.GrayText : SystemColors.WindowText
                };
                _itens.Items.Add(item);
            }
            _itens.EndUpdate();
        }
        finally { _btnVerificar.Enabled = _btnCorrigir.Enabled = true; }
    }

    private async Task CorrigirAsync()
    {
        var marcados = _itens.CheckedItems.Cast<ListViewItem>().Select(i => i.Tag as ItemBlindagem)
            .Where(i => i is { Corrigir: not null, Seguro: false }).Select(i => i!).ToList();
        if (marcados.Count == 0)
        {
            MessageBox.Show(this, "Nada marcado para corrigir (itens seguros ou que só dá para mudar no roteador são ignorados).", "Blindagem");
            return;
        }

        string lista = string.Join("\n", marcados.Select(i => $"• {i.Nome}\n    desfazer: {i.ComoDesfazer}"));
        if (MessageBox.Show(this, $"Aplicar estas mudanças?\n\n{lista}\n\n" +
                                  (marcados.Any(i => i.Id == "rdp") ? "Atenção: desligar o RDP derruba quem estiver conectado por ele (inclusive você, se estiver acessando remotamente).\n\n" : "") +
                                  "Algumas mudanças só valem totalmente após reiniciar o PC.",
                "Blindar o Windows", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

        _btnCorrigir.Enabled = false;
        var erros = await Task.Run(() =>
        {
            var e = new List<string>();
            foreach (var i in marcados)
            {
                try { if (i.Corrigir!() is { } erro) e.Add($"{i.Nome}: {erro}"); }
                catch (Exception ex) { e.Add($"{i.Nome}: {ex.Message}"); }
            }
            return e;
        });
        try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Blindagem aplicada: {string.Join(", ", marcados.Select(m => m.Nome))}{Environment.NewLine}"); }
        catch { }

        if (erros.Count > 0) MessageBox.Show(this, string.Join("\n\n", erros), "Algumas correções falharam", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        await VerificarAsync();
    }
}
