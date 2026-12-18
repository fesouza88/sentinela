using System.Net;

namespace Sentinela;

/// <summary>Lista de IPs bloqueados, ajustes do bloqueio automático e IPs sempre permitidos.</summary>
public sealed class BloqueiosForm : Form
{
    private readonly Config _cfg;
    private readonly ListView _lista = new();
    private readonly ListBox _permitidos = new();

    public BloqueiosForm(Config cfg)
    {
        _cfg = cfg;
        Text = "Bloqueios — Sentinela";
        Icon = SystemIcons.Shield;
        Font = new Font("Segoe UI", 9.5f);
        Size = new Size(900, 600);
        MinimumSize = new Size(700, 480);
        StartPosition = FormStartPosition.CenterParent;

        // ---------------------------------------------------- Ajustes
        var ajustes = new GroupBox { Text = "Bloqueio automático", Dock = DockStyle.Top, Height = 92, Padding = new Padding(10) };
        var fluxo = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = true };

        var chkAuto = new CheckBox { Text = "Bloquear sozinho e me perguntar depois", AutoSize = true, Checked = cfg.BloqueioAutomatico, Margin = new Padding(3, 6, 20, 3) };
        var numTent = new NumericUpDown { Minimum = 1, Maximum = 100, Value = Math.Clamp(cfg.TentativasParaBloquear, 1, 100), Width = 55 };
        var numMin = new NumericUpDown { Minimum = 1, Maximum = 1440, Value = Math.Clamp(cfg.JanelaMinutos, 1, 1440), Width = 60 };
        var cmbDur = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
        var duracoes = new (string Texto, int Horas)[] { ("1 hora", 1), ("24 horas", 24), ("7 dias", 168), ("30 dias", 720), ("Permanente", 0) };
        foreach (var d in duracoes) cmbDur.Items.Add(d.Texto);
        int idx = Array.FindIndex(duracoes, d => d.Horas == cfg.DuracaoBloqueioHoras);
        cmbDur.SelectedIndex = idx >= 0 ? idx : 1;

        Label L(string t) => new() { Text = t, AutoSize = true, Margin = new Padding(3, 7, 3, 3) };
        fluxo.Controls.AddRange(new Control[]
        {
            chkAuto, L("Bloquear após"), numTent, L("senhas erradas em"), numMin, L("minutos.   Duração do bloqueio:"), cmbDur
        });
        fluxo.Controls.Add(new Label
        {
            Text = "IPs da rede local nunca são bloqueados automaticamente. Logins e conexões ativas vindos da internet " +
                   "por RDP/SSH/VNC/SMB são bloqueados na primeira ocorrência.",
            AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new Padding(3, 6, 3, 3)
        });
        ajustes.Controls.Add(fluxo);

        void SalvarAjustes()
        {
            lock (_cfg)
            {
                _cfg.BloqueioAutomatico = chkAuto.Checked;
                _cfg.TentativasParaBloquear = (int)numTent.Value;
                _cfg.JanelaMinutos = (int)numMin.Value;
                _cfg.DuracaoBloqueioHoras = duracoes[Math.Max(0, cmbDur.SelectedIndex)].Horas;
                _cfg.Salvar();
            }
        }
        chkAuto.CheckedChanged += (_, _) => SalvarAjustes();
        numTent.ValueChanged += (_, _) => SalvarAjustes();
        numMin.ValueChanged += (_, _) => SalvarAjustes();
        cmbDur.SelectedIndexChanged += (_, _) => SalvarAjustes();

        // ---------------------------------------------------- IPs bloqueados
        var grpBloq = new GroupBox { Text = "IPs bloqueados agora", Dock = DockStyle.Fill, Padding = new Padding(10) };
        _lista.Dock = DockStyle.Fill;
        _lista.View = View.Details;
        _lista.FullRowSelect = true;
        _lista.Columns.Add("IP", 140);
        _lista.Columns.Add("Desde", 120);
        _lista.Columns.Add("Expira", 140);
        _lista.Columns.Add("Motivo", 440);
        var barraBloq = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, Padding = new Padding(0, 6, 0, 0) };
        var btnDesbloq = new Button { Text = "Desbloquear", AutoSize = true };
        var btnPerm = new Button { Text = "Tornar permanente", AutoSize = true };
        var btnPermitir = new Button { Text = "Desbloquear e sempre permitir", AutoSize = true };
        var txtIp = new TextBox { Width = 140, PlaceholderText = "IP para bloquear" };
        var btnAdd = new Button { Text = "Bloquear IP", AutoSize = true };
        barraBloq.Controls.AddRange(new Control[] { btnDesbloq, btnPerm, btnPermitir, new Label { Width = 30 }, txtIp, btnAdd });
        btnDesbloq.Click += (_, _) => Desbloquear(sempre: false);
        btnPermitir.Click += (_, _) => Desbloquear(sempre: true);
        btnPerm.Click += (_, _) =>
        {
            lock (_cfg)
            {
                foreach (var b in Selecionados()) b.Expira = null;
                _cfg.Salvar();
            }
            Recarregar();
        };
        btnAdd.Click += (_, _) =>
        {
            if (!IPAddress.TryParse(txtIp.Text.Trim(), out var ip)) { MessageBox.Show(this, "IP inválido."); return; }
            var erro = Acoes.BloquearIp(ip.ToString());
            if (erro is not null) { MessageBox.Show(this, erro, "Erro"); return; }
            lock (_cfg)
            {
                _cfg.Bloqueios.RemoveAll(b => b.Ip == ip.ToString());
                _cfg.IpsPermitidos.Remove(ip.ToString());
                _cfg.Bloqueios.Add(new Bloqueio { Ip = ip.ToString(), Motivo = "Bloqueio manual", Expira = null });
                _cfg.Salvar();
            }
            txtIp.Clear();
            Recarregar();
        };
        grpBloq.Controls.Add(_lista);
        grpBloq.Controls.Add(barraBloq);

        // ---------------------------------------------------- IPs permitidos
        var grpPerm = new GroupBox { Text = "IPs sempre permitidos (nunca bloquear)", Dock = DockStyle.Bottom, Height = 160, Padding = new Padding(10) };
        _permitidos.Dock = DockStyle.Fill;
        _permitidos.IntegralHeight = false;
        var barraPerm = new FlowLayoutPanel { Dock = DockStyle.Right, Width = 200, FlowDirection = FlowDirection.TopDown, Padding = new Padding(6, 0, 0, 0) };
        var txtPerm = new TextBox { Width = 180, PlaceholderText = "IP (ex.: do seu trabalho)" };
        var btnPermAdd = new Button { Text = "Adicionar", AutoSize = true };
        var btnPermDel = new Button { Text = "Remover selecionado", AutoSize = true };
        barraPerm.Controls.AddRange(new Control[] { txtPerm, btnPermAdd, btnPermDel });
        btnPermAdd.Click += (_, _) =>
        {
            if (!IPAddress.TryParse(txtPerm.Text.Trim(), out var ip)) { MessageBox.Show(this, "IP inválido."); return; }
            lock (_cfg)
            {
                if (!_cfg.IpPermitido(ip.ToString())) _cfg.IpsPermitidos.Add(ip.ToString());
                _cfg.Salvar();
            }
            txtPerm.Clear();
            Recarregar();
        };
        btnPermDel.Click += (_, _) =>
        {
            if (_permitidos.SelectedItem is not string ip) return;
            lock (_cfg) { _cfg.IpsPermitidos.Remove(ip); _cfg.Salvar(); }
            Recarregar();
        };
        grpPerm.Controls.Add(_permitidos);
        grpPerm.Controls.Add(barraPerm);

        Controls.Add(grpBloq);
        Controls.Add(grpPerm);
        Controls.Add(ajustes);
        Recarregar();
    }

    private List<Bloqueio> Selecionados() =>
        _lista.SelectedItems.Cast<ListViewItem>().Select(i => (Bloqueio)i.Tag!).ToList();

    private void Desbloquear(bool sempre)
    {
        var erros = new List<string>();
        lock (_cfg)
        {
            foreach (var b in Selecionados())
            {
                var erro = Acoes.DesbloquearIp(b.Ip);
                if (erro is not null) { erros.Add($"{b.Ip}: {erro}"); continue; }
                _cfg.Bloqueios.Remove(b);
                if (sempre && !_cfg.IpPermitido(b.Ip)) _cfg.IpsPermitidos.Add(b.Ip);
            }
            _cfg.Salvar();
        }
        if (erros.Count > 0) MessageBox.Show(this, string.Join("\n", erros), "Erro ao desbloquear");
        Recarregar();
    }

    private void Recarregar()
    {
        _lista.BeginUpdate();
        _lista.Items.Clear();
        lock (_cfg)
        {
            foreach (var b in _cfg.Bloqueios.OrderByDescending(b => b.Desde))
                _lista.Items.Add(new ListViewItem(new[] { b.Ip, b.Desde.ToString("dd/MM HH:mm"), b.ExpiraTexto, b.Motivo }) { Tag = b });
            _permitidos.Items.Clear();
            _permitidos.Items.AddRange(_cfg.IpsPermitidos.Cast<object>().ToArray());
        }
        _lista.EndUpdate();
    }
}
