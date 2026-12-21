using Sentinela.Varredura;

namespace Sentinela;

/// <summary>Aba "Atualizações": Windows Update pendente e programas desatualizados (winget).</summary>
public sealed class AbaAtualizacoes : UserControl
{
    private readonly Func<Task> _verificar;
    private readonly Label _resumo = new() { Dock = DockStyle.Top, Height = 44, Padding = new Padding(10, 6, 10, 0) };
    private readonly ListView _programas = new();
    private readonly ListView _windows = new();
    private readonly Button _btnVerificar = new() { Text = "Verificar agora", AutoSize = true };
    private readonly Button _btnAtualizar = new() { Text = "Atualizar os marcados", AutoSize = true };
    private readonly Button _btnWu = new() { Text = "Abrir o Windows Update", AutoSize = true };
    private bool _ocupado;

    public AbaAtualizacoes(Func<Task> verificar)
    {
        _verificar = verificar;
        Dock = DockStyle.Fill;

        var div = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 300 };

        var grpProg = new GroupBox { Text = "Programas com versão nova (winget)", Dock = DockStyle.Fill, Padding = new Padding(8) };
        _programas.Dock = DockStyle.Fill;
        _programas.View = View.Details;
        _programas.CheckBoxes = true;
        _programas.FullRowSelect = true;
        _programas.Columns.Add("Risco", 80);
        _programas.Columns.Add("Programa", 320);
        _programas.Columns.Add("Versão atual", 140);
        _programas.Columns.Add("Versão nova", 140);
        _programas.Columns.Add("Id", 260);
        grpProg.Controls.Add(_programas);
        div.Panel1.Controls.Add(grpProg);

        var grpWin = new GroupBox { Text = "Windows Update", Dock = DockStyle.Fill, Padding = new Padding(8) };
        _windows.Dock = DockStyle.Fill;
        _windows.View = View.Details;
        _windows.FullRowSelect = true;
        _windows.Columns.Add("Tipo", 110);
        _windows.Columns.Add("Atualização", 760);
        grpWin.Controls.Add(_windows);
        div.Panel2.Controls.Add(grpWin);

        var barra = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, Padding = new Padding(6) };
        barra.Controls.AddRange(new Control[] { _btnVerificar, _btnAtualizar, _btnWu });

        Controls.Add(div);
        Controls.Add(_resumo);
        Controls.Add(barra);

        _btnVerificar.Click += async (_, _) => await VerificarAsync();
        _btnAtualizar.Click += async (_, _) => await AtualizarMarcadosAsync();
        _btnWu.Click += (_, _) =>
        {
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ms-settings:windowsupdate") { UseShellExecute = true }); } catch { }
        };
        Mostrar();
    }

    public async Task VerificarAsync()
    {
        if (_ocupado) return;
        _ocupado = true;
        _btnVerificar.Enabled = _btnAtualizar.Enabled = false;
        _resumo.Text = "Consultando o Windows Update e o winget... (pode levar 1 a 2 minutos)";
        try { await _verificar(); }
        finally { _ocupado = false; _btnVerificar.Enabled = _btnAtualizar.Enabled = true; Mostrar(); }
    }

    public void Mostrar()
    {
        if (_ocupado) return;
        var r = Atualizacoes.Ultimo;
        _programas.BeginUpdate();
        _windows.BeginUpdate();
        _programas.Items.Clear();
        _windows.Items.Clear();
        if (r is null)
        {
            _resumo.Text = "Ainda não verificado. Clique em \"Verificar agora\" (a verificação automática roda a cada 12 h).";
        }
        else
        {
            foreach (var p in r.Programas.OrderByDescending(p => p.Arriscado).ThenBy(p => p.Nome))
                _programas.Items.Add(new ListViewItem(new[] { p.Arriscado ? "⚠️ Alto" : "Normal", p.Nome, p.Versao, p.Disponivel, p.Id })
                {
                    Tag = p, Checked = p.Arriscado,
                    BackColor = p.Arriscado ? Color.FromArgb(255, 245, 204) : SystemColors.Window
                });
            foreach (var w in r.Windows.OrderByDescending(w => w.Seguranca))
                _windows.Items.Add(new ListViewItem(new[] { w.Seguranca ? "🔴 Segurança" : "Outra", w.Titulo })
                {
                    BackColor = w.Seguranca ? Color.FromArgb(255, 221, 221) : SystemColors.Window
                });

            string win = r.ErroWindows is not null ? $"Windows Update: não consegui consultar ({r.ErroWindows})"
                       : r.Windows.Count == 0 ? "Windows Update: ✅ em dia"
                       : $"Windows Update: {r.Windows.Count(w => w.Seguranca)} de segurança, {r.Windows.Count(w => !w.Seguranca)} outras";
            if (r.UltimaInstalacaoWindows is DateTime u) win += $" (última instalação em {u:dd/MM/yyyy})";
            string prog = r.ErroWinget is not null ? $"Programas: {r.ErroWinget}"
                        : r.Programas.Count == 0 ? "Programas: ✅ todos atualizados"
                        : $"Programas: {r.Programas.Count} desatualizado(s), {r.Programas.Count(p => p.Arriscado)} de risco alto (já marcados)";
            _resumo.Text = $"{win}\n{prog}   ·   verificado em {r.Quando:dd/MM HH:mm}";
        }
        _programas.EndUpdate();
        _windows.EndUpdate();
    }

    private async Task AtualizarMarcadosAsync()
    {
        var marcados = _programas.CheckedItems.Cast<ListViewItem>().Select(i => (ProgramaDesatualizado)i.Tag!).ToList();
        if (marcados.Count == 0) { MessageBox.Show(this, "Marque os programas que quer atualizar.", "Atualizações"); return; }
        if (MessageBox.Show(this, $"Atualizar {marcados.Count} programa(s)?\n\n{string.Join("\n", marcados.Select(m => "• " + m.Nome))}\n\n" +
                                  "Feche esses programas antes (navegadores reabrem sozinhos). A atualização roda em silêncio, um de cada vez.",
                "Atualizar", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

        _ocupado = true;
        _btnVerificar.Enabled = _btnAtualizar.Enabled = false;
        var falhas = new List<string>();
        int i = 0;
        foreach (var m in marcados)
        {
            i++;
            _resumo.Text = $"Atualizando {i}/{marcados.Count}: {m.Nome}...";
            var r = await Task.Run(() => Atualizacoes.AtualizarPrograma(m.Id));
            if (r.Codigo != 0) falhas.Add($"{m.Nome}: {Ultima(r.Saida)}");
        }
        _ocupado = false;
        _btnVerificar.Enabled = _btnAtualizar.Enabled = true;
        try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Programas atualizados: {string.Join(", ", marcados.Select(m => m.Nome))}{Environment.NewLine}"); } catch { }
        MessageBox.Show(this, falhas.Count == 0 ? "Tudo atualizado." : "Alguns não atualizaram:\n\n" + string.Join("\n", falhas),
            "Atualizações", MessageBoxButtons.OK, falhas.Count == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        await VerificarAsync();
    }

    private static string Ultima(string s)
    {
        var l = s.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 3).ToList();
        return l.Count == 0 ? "erro desconhecido" : l[^1];
    }
}
