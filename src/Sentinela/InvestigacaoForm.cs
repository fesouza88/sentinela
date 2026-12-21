using Sentinela.Varredura;

namespace Sentinela;

/// <summary>Janela que investiga um aparelho da rede e mostra os resultados conforme chegam.</summary>
public sealed class InvestigacaoForm : Form
{
    private readonly TextBox _saida = new();
    private readonly Button _usarNome = new() { Text = "Usar como nome do aparelho", AutoSize = true, Enabled = false };
    private readonly Button _denovo = new() { Text = "Investigar de novo", AutoSize = true, Enabled = false };
    private readonly Config _cfg;
    private readonly Dispositivo _d;
    private ResultadoInvestigacao? _r;

    public InvestigacaoForm(Config cfg, Dispositivo d)
    {
        _cfg = cfg;
        _d = d;
        Text = $"Investigar {d.NomeExibicao} ({d.Ip}) — Sentinela";
        Icon = Icones.Principal;
        Font = new Font("Segoe UI", 9.5f);
        Size = new Size(820, 620);
        MinimumSize = new Size(600, 400);
        StartPosition = FormStartPosition.CenterParent;

        _saida.Dock = DockStyle.Fill;
        _saida.Multiline = true;
        _saida.ReadOnly = true;
        _saida.ScrollBars = ScrollBars.Vertical;
        _saida.Font = new Font("Consolas", 10f);
        _saida.BackColor = Color.FromArgb(24, 24, 24);
        _saida.ForeColor = Color.Gainsboro;

        var barra = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(8), FlowDirection = FlowDirection.RightToLeft };
        var fechar = new Button { Text = "Fechar", AutoSize = true, DialogResult = DialogResult.Cancel };
        var copiar = new Button { Text = "Copiar", AutoSize = true };
        copiar.Click += (_, _) => { if (_saida.TextLength > 0) Clipboard.SetText(_saida.Text); };
        _usarNome.Click += (_, _) => UsarNome();
        _denovo.Click += async (_, _) => await RodarAsync();
        barra.Controls.AddRange(new Control[] { fechar, copiar, _usarNome, _denovo });

        Controls.Add(_saida);
        Controls.Add(barra);
        CancelButton = fechar;
        Shown += async (_, _) => await RodarAsync();
    }

    private void Log(string linha)
    {
        if (IsDisposed) return;
        if (InvokeRequired) { BeginInvoke(new Action(() => Log(linha))); return; }
        _saida.AppendText(linha + Environment.NewLine);
    }

    private async Task RodarAsync()
    {
        _denovo.Enabled = _usarNome.Enabled = false;
        _saida.Clear();
        Log($"Aparelho: {_d.NomeExibicao}");
        Log($"IP {_d.Ip}   MAC {_d.Mac}   Fabricante: {_d.Fabricante ?? "?"}");
        Log($"Visto pela 1ª vez: {_d.PrimeiraVez:dd/MM/yyyy HH:mm}   Última vez: {_d.UltimaVez:dd/MM/yyyy HH:mm}");
        Log("");
        try
        {
            _r = await Task.Run(() => Investigador.InvestigarAsync(_d.Ip, _d.Mac, _d.Fabricante, Log));
            lock (_cfg)
            {
                // Guarda o nome descoberto (ajuda nas próximas vezes)
                var nome = _r.NomeMdns ?? _r.NomeNetbios ?? _r.NomeDns;
                if (nome is not null) _d.NomeRede = nome;
                _cfg.Salvar();
            }
            _usarNome.Enabled = _r.MelhorNome is not null || _r.Palpite is not null;
        }
        catch (Exception ex) { Log("Erro: " + ex.Message); }
        finally { _denovo.Enabled = true; }
    }

    private void UsarNome()
    {
        if (_r is null) return;
        string sugestao = _r.MelhorNome ?? _r.Palpite ?? "";
        if (sugestao.Length > 60) sugestao = sugestao[..60];
        lock (_cfg)
        {
            _d.Apelido = sugestao;
            _d.Conhecido = true;
            _cfg.Salvar();
        }
        MessageBox.Show(this, $"Nome definido: {sugestao}\nO aparelho foi marcado como conhecido. Dá para mudar depois com duplo clique.",
            "Sentinela", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }
}
