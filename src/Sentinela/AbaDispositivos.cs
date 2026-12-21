using Sentinela.Varredura;

namespace Sentinela;

/// <summary>Aba "Dispositivos na rede": lista os aparelhos e permite bloquear o acesso deles a este PC.</summary>
public sealed class AbaDispositivos : UserControl
{
    private readonly Config _cfg;
    private readonly Func<Task> _procurar;
    private readonly ListView _lista = new();
    private readonly Label _resumo = new();
    private readonly ToolStripButton _btnProcurar = new("Procurar dispositivos agora");
    private readonly ToolStripButton _btnAvisar = new("Avisar sobre dispositivos novos") { CheckOnClick = true };
    private readonly ToolStripButton _btnBloquearNovos = new("Bloquear dispositivos novos automaticamente") { CheckOnClick = true };
    private readonly ToolStripButton _btnMostrarOffline = new("Mostrar offline") { CheckOnClick = true, Checked = true };

    public AbaDispositivos(Config cfg, Func<Task> procurar)
    {
        _cfg = cfg;
        _procurar = procurar;
        Dock = DockStyle.Fill;

        var barra = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Padding = new Padding(6, 3, 6, 3) };
        _btnProcurar.Font = new Font(Font, FontStyle.Bold);
        _btnProcurar.Click += async (_, _) =>
        {
            _btnProcurar.Enabled = false;
            _resumo.Text = "Procurando aparelhos na rede (leva alguns segundos)...";
            try { await _procurar(); }
            finally { _btnProcurar.Enabled = true; }
        };
        lock (_cfg)
        {
            _btnAvisar.Checked = _cfg.AvisarDispositivoNovo;
            _btnBloquearNovos.Checked = _cfg.BloquearDispositivoNovo;
        }
        _btnAvisar.Click += (_, _) => { lock (_cfg) { _cfg.AvisarDispositivoNovo = _btnAvisar.Checked; _cfg.Salvar(); } };
        _btnBloquearNovos.Click += (_, _) =>
        {
            if (_btnBloquearNovos.Checked && MessageBox.Show(this,
                    "Todo aparelho que aparecer pela primeira vez na rede ficará sem acesso a este PC até você liberar.\n\n" +
                    "Isso não tira o aparelho da rede nem corta a internet dele — só impede que ele se conecte a este computador " +
                    "(pastas compartilhadas, Área de Trabalho Remota, etc.).\n\nLigar?",
                    "Bloquear dispositivos novos", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            {
                _btnBloquearNovos.Checked = false;
                return;
            }
            lock (_cfg) { _cfg.BloquearDispositivoNovo = _btnBloquearNovos.Checked; _cfg.Salvar(); }
        };
        _btnMostrarOffline.Click += (_, _) => Recarregar();
        barra.Items.AddRange(new ToolStripItem[]
        {
            _btnProcurar, new ToolStripSeparator(), _btnAvisar, _btnBloquearNovos, new ToolStripSeparator(), _btnMostrarOffline
        });

        _resumo.Dock = DockStyle.Top;
        _resumo.Height = 28;
        _resumo.Padding = new Padding(10, 6, 10, 0);
        _resumo.ForeColor = SystemColors.GrayText;

        _lista.Dock = DockStyle.Fill;
        _lista.View = View.Details;
        _lista.FullRowSelect = true;
        _lista.HideSelection = false;
        _lista.ShowItemToolTips = true;
        _lista.Columns.Add("Status", 80);
        _lista.Columns.Add("Nome", 210);
        _lista.Columns.Add("IP", 110);
        _lista.Columns.Add("MAC", 135);
        _lista.Columns.Add("Fabricante", 220);
        _lista.Columns.Add("Acesso a este PC", 150);
        _lista.Columns.Add("Conexões agora", 105);
        _lista.Columns.Add("Visto 1ª vez", 105);
        _lista.Columns.Add("Último visto", 105);
        _lista.ContextMenuStrip = MontarMenu();
        _lista.DoubleClick += (_, _) => Renomear();

        Controls.Add(_lista);
        Controls.Add(_resumo);
        Controls.Add(barra);
    }

    private ContextMenuStrip MontarMenu()
    {
        var menu = new ContextMenuStrip();
        var investigar = menu.Items.Add("🔎 Investigar este dispositivo...", null, (_, _) => Investigar());
        investigar.Font = new Font(menu.Font, FontStyle.Bold);
        menu.Items.Add(new ToolStripSeparator());
        var bloquear = menu.Items.Add("Bloquear acesso deste dispositivo a este PC", null, (_, _) => Bloquear(true));
        var liberar = menu.Items.Add("Liberar acesso", null, (_, _) => Bloquear(false));
        menu.Items.Add(new ToolStripSeparator());
        var conhecer = menu.Items.Add("Marcar como conhecido (é meu)", null, (_, _) => Conhecer(true));
        var desconhecer = menu.Items.Add("Marcar como desconhecido", null, (_, _) => Conhecer(false));
        menu.Items.Add("Dar um nome...", null, (_, _) => Renomear());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Copiar IP / MAC", null, (_, _) =>
        {
            var ds = Selecionados();
            if (ds.Count > 0) Clipboard.SetText(string.Join(Environment.NewLine, ds.Select(d => $"{d.NomeExibicao}\t{d.Ip}\t{d.Mac}")));
        });
        menu.Items.Add("Esquecer dispositivo", null, (_, _) => Esquecer());

        menu.Opening += (_, e) =>
        {
            var ds = Selecionados();
            if (ds.Count == 0) { e.Cancel = true; return; }
            investigar.Enabled = ds.Count == 1;
            bloquear.Visible = ds.Any(d => !d.Bloqueado);
            bloquear.Enabled = ds.Any(d => !d.Bloqueado && !d.EhRoteador);
            liberar.Visible = ds.Any(d => d.Bloqueado);
            conhecer.Visible = ds.Any(d => !d.Conhecido);
            desconhecer.Visible = ds.Any(d => d.Conhecido && !d.EhRoteador);
        };
        return menu;
    }

    private List<Dispositivo> Selecionados() =>
        _lista.SelectedItems.Cast<ListViewItem>().Select(i => (Dispositivo)i.Tag!).ToList();

    public void Recarregar()
    {
        var selecionados = Selecionados().Select(d => d.Mac).ToHashSet();
        _lista.BeginUpdate();
        _lista.Items.Clear();
        int online = 0, desconhecidos = 0, bloqueados = 0;
        lock (_cfg)
        {
            var ordem = _cfg.Dispositivos
                .OrderByDescending(d => d.Online)
                .ThenBy(d => System.Net.IPAddress.TryParse(d.Ip, out var ip) ? BitConverter.ToUInt32(ip.GetAddressBytes().Reverse().ToArray()) : uint.MaxValue);

            foreach (var d in ordem)
            {
                if (d.Online) online++;
                if (!d.Conhecido) desconhecidos++;
                if (d.Bloqueado) bloqueados++;
                if (!_btnMostrarOffline.Checked && !d.Online) continue;

                string nome = d.NomeExibicao + (d.EhRoteador ? " (roteador)" : "");
                string acesso = d.Bloqueado
                    ? (d.RegraIp is null ? "🔒 Bloqueado (aguardando)" : "🔒 Bloqueado")
                    : "Liberado";
                var item = new ListViewItem(new[]
                {
                    d.Online ? "● Online" : "○ Offline",
                    nome, d.Ip, d.Mac, d.Fabricante ?? "?", acesso,
                    d.Online ? d.ConexoesComEstePc.ToString() : "",
                    d.PrimeiraVez.ToString("dd/MM HH:mm"),
                    d.Online ? "agora" : d.UltimaVez.ToString("dd/MM HH:mm")
                })
                {
                    Tag = d,
                    ToolTipText = $"Nome na rede: {d.NomeRede ?? "?"}\nApelido: {d.Apelido ?? "-"}" +
                                  (d.Conhecido ? "" : "\nDESCONHECIDO: marque como conhecido se for seu."),
                    ForeColor = d.Online ? SystemColors.WindowText : SystemColors.GrayText,
                    BackColor = d.Bloqueado ? Color.FromArgb(255, 221, 221)
                              : !d.Conhecido ? Color.FromArgb(255, 245, 204)
                              : SystemColors.Window,
                    Selected = selecionados.Contains(d.Mac)
                };
                if (!d.Conhecido) item.Font = new Font(_lista.Font, FontStyle.Bold);
                _lista.Items.Add(item);
            }
        }
        _lista.EndUpdate();
        _resumo.Text = $"{online} dispositivo(s) online agora · {desconhecidos} desconhecido(s) · {bloqueados} bloqueado(s)" +
                       "   —   Bloquear impede o aparelho de acessar ESTE PC (não tira ele da rede).";
    }

    private void Bloquear(bool bloquear)
    {
        var ds = Selecionados().Where(d => !d.EhRoteador).ToList();
        if (ds.Count == 0) return;
        if (bloquear && MessageBox.Show(this,
                $"Bloquear o acesso a este PC de:\n\n{string.Join("\n", ds.Select(d => $"• {d.NomeExibicao} ({d.Ip})"))}\n\n" +
                "O aparelho continua na rede e com internet, mas não consegue mais se conectar a este computador. " +
                "O bloqueio acompanha o aparelho mesmo se o IP dele mudar.",
                "Bloquear dispositivo", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

        Aplicar(ds, bloquear);
        Recarregar();
    }

    /// <summary>Usado também pela janela de decisão.</summary>
    public static void Aplicar(Config cfg, IEnumerable<Dispositivo> ds, bool bloquear)
    {
        lock (cfg)
        {
            foreach (var d in ds)
            {
                d.Bloqueado = bloquear;
                if (bloquear) d.Conhecido = true; // já foi avaliado por você
            }
            GerenciadorDispositivos.Sincronizar(cfg);
            cfg.Salvar();
        }
    }

    private void Aplicar(List<Dispositivo> ds, bool bloquear) => Aplicar(_cfg, ds, bloquear);

    private void Conhecer(bool conhecido)
    {
        lock (_cfg)
        {
            foreach (var d in Selecionados()) d.Conhecido = conhecido || d.EhRoteador;
            _cfg.Salvar();
        }
        Recarregar();
    }

    private void Esquecer()
    {
        var ds = Selecionados();
        if (ds.Count == 0) return;
        if (MessageBox.Show(this, "Remover da lista? Se o aparelho voltar a aparecer, será tratado como novo." +
                                  (ds.Any(d => d.Bloqueado) ? "\nOs bloqueios dos selecionados serão removidos." : ""),
                "Esquecer", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        lock (_cfg)
        {
            foreach (var d in ds)
            {
                if (d.RegraIp is not null || d.Bloqueado) Acoes.RegraDispositivo(d.Mac, null);
                _cfg.Dispositivos.Remove(d);
            }
            _cfg.Salvar();
        }
        Recarregar();
    }

    private void Investigar()
    {
        var ds = Selecionados();
        if (ds.Count != 1) return;
        using (var f = new InvestigacaoForm(_cfg, ds[0])) f.ShowDialog(this);
        Recarregar();
    }

    private void Renomear()
    {
        var ds = Selecionados();
        if (ds.Count != 1) return;
        var d = ds[0];
        using var f = new Form
        {
            Text = "Nome do dispositivo", FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(380, 110), Font = Font
        };
        var lbl = new Label { Text = $"{d.Mac} — {d.Fabricante ?? "?"}", Left = 12, Top = 12, Width = 356 };
        var txt = new TextBox { Left = 12, Top = 36, Width = 356, Text = d.Apelido ?? "", PlaceholderText = "Ex.: Celular da Maria, TV da sala" };
        var ok = new Button { Text = "Salvar", Left = 196, Top = 70, Width = 84, DialogResult = DialogResult.OK };
        var cancelar = new Button { Text = "Cancelar", Left = 284, Top = 70, Width = 84, DialogResult = DialogResult.Cancel };
        f.Controls.AddRange(new Control[] { lbl, txt, ok, cancelar });
        f.AcceptButton = ok;
        f.CancelButton = cancelar;
        if (f.ShowDialog(this) != DialogResult.OK) return;
        lock (_cfg)
        {
            d.Apelido = string.IsNullOrWhiteSpace(txt.Text) ? null : txt.Text.Trim();
            if (d.Apelido is not null) d.Conhecido = true;
            _cfg.Salvar();
        }
        Recarregar();
    }
}
