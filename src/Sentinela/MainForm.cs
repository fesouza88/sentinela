using System.Text;
using Sentinela.Varredura;

namespace Sentinela;

public sealed class MainForm : Form
{
    private readonly Config _config = Config.Carregar();

    private readonly Label _status = new();
    private readonly Label _subStatus = new();
    private readonly Panel _painelStatus = new();
    private readonly ListView _lista = new();
    private readonly ToolStripButton _btnVerificar = new("Verificar agora");
    private readonly ToolStripButton _btnMonitorar = new("Monitorar em segundo plano") { CheckOnClick = true };
    private readonly ToolStripButton _btnIniciar = new("Iniciar com o Windows") { CheckOnClick = true };
    private readonly ToolStripButton _btnBloqueioAuto = new("Bloqueio automático") { CheckOnClick = true };
    private readonly ToolStripButton _btnMostrarInfo = new("Mostrar itens informativos") { CheckOnClick = true, Checked = true };
    private readonly ToolStripStatusLabel _rodape = new() { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    private readonly NotifyIcon _bandeja = new();
    private readonly System.Windows.Forms.Timer _timer = new();

    private readonly AbaDispositivos _abaDispositivos;
    private DateTime _ultimaVarreduraRede = DateTime.MinValue;
    private List<Achado> _achados = new();
    private readonly HashSet<string> _jaAvisados = new();
    private readonly HashSet<string> _jaPerguntados = new();
    private readonly Queue<Pedido> _fila = new();
    private DecisaoForm? _decisaoAberta;
    private bool _primeiraVarredura = true;
    private bool _varrendo;
    private bool _podeMostrar;
    private bool _saindo;

    public MainForm(bool iniciarNaBandeja)
    {
        _podeMostrar = !iniciarNaBandeja;

        Text = "Sentinela — detector de acesso remoto";
        Icon = SystemIcons.Shield;
        Size = new Size(1100, 650);
        MinimumSize = new Size(800, 450);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9.5f);

        _abaDispositivos = new AbaDispositivos(_config, () => VerificarAsync(manual: true, varrerRede: true));
        MontarTela();
        MontarBandeja();

        _btnMonitorar.Checked = _config.Monitorar;
        _btnIniciar.Checked = Acoes.IniciaComWindows();
        _btnBloqueioAuto.Checked = _config.BloqueioAutomatico;

        _timer.Interval = Math.Max(10, _config.IntervaloSegundos) * 1000;
        _timer.Tick += async (_, _) => await VerificarAsync(manual: false);
        _timer.Enabled = _config.Monitorar;

        _ = Handle; // cria a janela mesmo começando escondido na bandeja
        BeginInvoke(new Action(async () => await VerificarAsync(manual: true)));
    }

    // ================================================================ Tela

    private void MontarTela()
    {
        var barra = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Padding = new Padding(6, 4, 6, 4) };
        _btnVerificar.Font = new Font(Font, FontStyle.Bold);
        _btnVerificar.Click += async (_, _) => await VerificarAsync(manual: true);
        _btnMonitorar.Click += (_, _) => AlternarMonitoramento(_btnMonitorar.Checked);
        _btnIniciar.Click += (_, _) => AlternarInicio();
        _btnMostrarInfo.Click += (_, _) => PreencherLista();
        _btnBloqueioAuto.Click += (_, _) =>
        {
            lock (_config) { _config.BloqueioAutomatico = _btnBloqueioAuto.Checked; _config.Salvar(); }
            _rodape.Text = _btnBloqueioAuto.Checked
                ? "Bloqueio automático ligado: IPs atacando serão bloqueados e você decide depois."
                : "Bloqueio automático desligado: o Sentinela só avisa.";
        };
        var btnBloqueios = new ToolStripButton("Bloqueios...");
        btnBloqueios.Click += (_, _) => AbrirBloqueios();

        var btnExportar = new ToolStripButton("Exportar relatório");
        btnExportar.Click += (_, _) => Exportar();

        var mais = new ToolStripDropDownButton("Mais");
        mais.DropDownItems.Add("Gerenciar itens confiáveis...", null, (_, _) => GerenciarConfiaveis());
        mais.DropDownItems.Add("Aceitar serviços/inicialização atuais como normais", null, (_, _) => AceitarLinhaBase());
        mais.DropDownItems.Add("Abrir histórico de alertas", null, (_, _) => AbrirArquivo(Config.ArquivoHistorico));
        mais.DropDownItems.Add("Abrir pasta de dados", null, (_, _) => AbrirArquivo(Config.Pasta));
        mais.DropDownItems.Add(new ToolStripSeparator());
        mais.DropDownItems.Add("Sair do Sentinela", null, (_, _) => Sair());

        barra.Items.AddRange(new ToolStripItem[]
        {
            _btnVerificar, new ToolStripSeparator(), _btnMonitorar, _btnIniciar, _btnBloqueioAuto, btnBloqueios,
            new ToolStripSeparator(), _btnMostrarInfo, btnExportar, mais
        });

        _painelStatus.Dock = DockStyle.Top;
        _painelStatus.Height = 78;
        _painelStatus.Padding = new Padding(16, 10, 16, 8);

        _status.Dock = DockStyle.Top;
        _status.Height = 34;
        _status.Font = new Font("Segoe UI Semibold", 15f);
        _status.Text = "Verificando...";

        _subStatus.Dock = DockStyle.Top;
        _subStatus.Height = 24;
        _subStatus.Font = new Font("Segoe UI", 9.5f);

        _painelStatus.Controls.Add(_subStatus);
        _painelStatus.Controls.Add(_status);

        _lista.Dock = DockStyle.Fill;
        _lista.View = View.Details;
        _lista.FullRowSelect = true;
        _lista.MultiSelect = false;
        _lista.HideSelection = false;
        _lista.ShowItemToolTips = true;
        _lista.Columns.Add("Gravidade", 85);
        _lista.Columns.Add("Quando", 120);
        _lista.Columns.Add("Tipo", 140);
        _lista.Columns.Add("O que foi encontrado", 520);
        _lista.Columns.Add("IP", 220);
        _lista.DoubleClick += (_, _) => MostrarDetalhe();
        _lista.ContextMenuStrip = MontarMenuLista();
        _lista.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) MostrarDetalhe(); };

        var status = new StatusStrip();
        status.Items.Add(_rodape);

        var abas = new TabControl { Dock = DockStyle.Fill, Padding = new Point(14, 5) };
        var abaAlertas = new TabPage("Alertas");
        abaAlertas.Controls.Add(_lista);
        var abaRede = new TabPage("Dispositivos na rede");
        abaRede.Controls.Add(_abaDispositivos);
        abas.TabPages.Add(abaAlertas);
        abas.TabPages.Add(abaRede);

        Controls.Add(abas);
        Controls.Add(_painelStatus);
        Controls.Add(barra);
        Controls.Add(status);
    }

    private ContextMenuStrip MontarMenuLista()
    {
        var menu = new ContextMenuStrip();
        var detalhes = menu.Items.Add("Ver detalhes", null, (_, _) => MostrarDetalhe());
        detalhes.Font = new Font(menu.Font, FontStyle.Bold);
        menu.Items.Add(new ToolStripSeparator());
        var encerrar = menu.Items.Add("Encerrar o processo", null, (_, _) => EncerrarSelecionado());
        var bloquear = menu.Items.Add("Bloquear este IP no Firewall do Windows", null, (_, _) => BloquearSelecionado());
        var desbloquear = menu.Items.Add("Desbloquear este IP", null, (_, _) => DesbloquearSelecionado());
        var encerrarFerr = menu.Items.Add("Encerrar a ferramenta e parar o serviço dela", null, (_, _) =>
        {
            if (Selecionado() is { Ferramenta: not null } sel) AplicarEscolha(Escolha.EncerrarFerramenta, new Pedido(TipoPedido.AcessoPorFerramenta, sel));
        });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Marcar como confiável (não mostrar mais)", null, (_, _) => ConfiarSelecionado());
        menu.Items.Add("Copiar", null, (_, _) => { if (Selecionado() is { } a) Clipboard.SetText(a.ToString()); });

        menu.Opening += (_, e) =>
        {
            var a = Selecionado();
            if (a is null) { e.Cancel = true; return; }
            encerrar.Enabled = a.Pid is > 4;
            bool bloqueado;
            lock (_config) bloqueado = _config.BloqueioDe(a.Ip) is not null;
            bloquear.Visible = a.Ip is not null && !bloqueado;
            desbloquear.Visible = a.Ip is not null && bloqueado;
            encerrarFerr.Visible = a.Ferramenta is not null;
        };
        return menu;
    }

    private void MontarBandeja()
    {
        _bandeja.Icon = SystemIcons.Shield;
        _bandeja.Text = "Sentinela";
        _bandeja.Visible = true;
        _bandeja.DoubleClick += (_, _) => Restaurar();
        _bandeja.BalloonTipClicked += (_, _) => Restaurar();

        var menu = new ContextMenuStrip();
        menu.Items.Add("Abrir Sentinela", null, (_, _) => Restaurar()).Font = new Font(menu.Font, FontStyle.Bold);
        menu.Items.Add("Verificar agora", null, async (_, _) => await VerificarAsync(manual: true));
        var pausar = new ToolStripMenuItem("Monitorar em segundo plano") { CheckOnClick = true };
        pausar.Click += (_, _) => AlternarMonitoramento(pausar.Checked);
        menu.Items.Add(pausar);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Sair", null, (_, _) => Sair());
        menu.Opening += (_, _) => pausar.Checked = _config.Monitorar;
        _bandeja.ContextMenuStrip = menu;
    }

    // ================================================================ Varredura

    private async Task VerificarAsync(bool manual, bool? varrerRede = null)
    {
        if (_varrendo) return;
        // Pingar a rede inteira é mais pesado: na verificação manual ou a cada 5 minutos no monitor
        bool rede = varrerRede ?? (manual || DateTime.Now - _ultimaVarreduraRede > TimeSpan.FromMinutes(5));
        if (rede) _ultimaVarreduraRede = DateTime.Now;
        _varrendo = true;
        _btnVerificar.Enabled = false;
        if (manual) _rodape.Text = "Verificando sessões, conexões, ferramentas remotas, eventos de login e dispositivos da rede...";

        try
        {
            var inicio = DateTime.Now;
            var (lista, pedidos) = await Task.Run(() =>
            {
                var l = Varredor.Executar(_config, out var p, rede);
                return (l, p);
            });
            _achados = lista;
            PreencherLista();
            _abaDispositivos.Recarregar();
            AtualizarStatus();
            Avisar();
            Enfileirar(pedidos);
            _rodape.Text = $"Última verificação: {DateTime.Now:HH:mm:ss} ({(DateTime.Now - inicio).TotalSeconds:0.0}s)" +
                           (_config.Monitorar ? $" — monitorando a cada {_config.IntervaloSegundos}s" : " — monitoramento pausado") +
                           $" — eventos das últimas {_config.HorasEventos}h";
        }
        catch (Exception ex)
        {
            _rodape.Text = "Erro na verificação: " + ex.Message;
        }
        finally
        {
            _varrendo = false;
            _btnVerificar.Enabled = true;
        }
    }

    private void PreencherLista()
    {
        _lista.BeginUpdate();
        _lista.Items.Clear();
        foreach (var a in _achados)
        {
            if (!_btnMostrarInfo.Checked && a.Gravidade == Gravidade.Info) continue;
            var item = new ListViewItem(new[]
            {
                a.GravidadeTexto, a.Horario.ToString("dd/MM HH:mm:ss"), a.Categoria, a.Titulo, TextoIp(a.Ip)
            })
            {
                Tag = a,
                ToolTipText = a.Detalhe,
                BackColor = a.Gravidade switch
                {
                    Gravidade.Alerta => Color.FromArgb(255, 221, 221),
                    Gravidade.Atencao => Color.FromArgb(255, 245, 204),
                    _ => SystemColors.Window
                }
            };
            if (a.Gravidade == Gravidade.Alerta) item.Font = new Font(_lista.Font, FontStyle.Bold);
            _lista.Items.Add(item);
        }
        _lista.EndUpdate();
    }

    private string TextoIp(string? ip)
    {
        if (ip is null) return "";
        lock (_config) return _config.BloqueioDe(ip) is not null ? "🔒 " + ip + " (bloqueado)" : ip;
    }

    private void AtualizarStatus()
    {
        int alertas = _achados.Count(a => a.Gravidade == Gravidade.Alerta);
        int atencoes = _achados.Count(a => a.Gravidade == Gravidade.Atencao);

        if (alertas > 0)
        {
            _painelStatus.BackColor = Color.FromArgb(198, 40, 40);
            _status.Text = alertas == 1 ? "1 sinal forte de acesso remoto encontrado" : $"{alertas} sinais fortes de acesso remoto encontrados";
            _subStatus.Text = "Veja os itens em vermelho. Clique com o botão direito para bloquear o IP ou encerrar o processo.";
        }
        else if (atencoes > 0)
        {
            _painelStatus.BackColor = Color.FromArgb(230, 145, 0);
            _status.Text = "Nenhum acesso remoto em andamento, mas há pontos de atenção";
            _subStatus.Text = $"{atencoes} item(ns) para revisar: portas abertas, ferramentas instaladas ou tentativas de login.";
        }
        else
        {
            _painelStatus.BackColor = Color.FromArgb(46, 125, 50);
            _status.Text = "Nenhum sinal de acesso remoto";
            _subStatus.Text = "Sem sessões remotas, conexões de entrada, ferramentas remotas ativas ou tentativas de login.";
        }
        _status.ForeColor = _subStatus.ForeColor = Color.White;
        _bandeja.Text = alertas > 0 ? $"Sentinela — {alertas} alerta(s)!" : "Sentinela — tudo certo";
        _bandeja.Icon = alertas > 0 ? SystemIcons.Error : atencoes > 0 ? SystemIcons.Warning : SystemIcons.Shield;
    }

    /// <summary>Mostra balão e grava no histórico os achados que ainda não tinham sido avisados.</summary>
    private void Avisar()
    {
        var novos = _achados
            .Where(a => a.Gravidade >= Gravidade.Atencao && !_jaAvisados.Contains(a.ChaveAviso))
            .ToList();
        foreach (var a in novos) _jaAvisados.Add(a.ChaveAviso);
        if (novos.Count == 0) { _primeiraVarredura = false; return; }

        try
        {
            File.AppendAllLines(Config.ArquivoHistorico, novos.Select(a => a.ToString()), Encoding.UTF8);
        }
        catch { }

        // Na primeira verificação só incomoda com o que é grave; depois, avisa tudo que for novo.
        var paraBalao = _primeiraVarredura ? novos.Where(a => a.Gravidade == Gravidade.Alerta).ToList() : novos;
        _primeiraVarredura = false;
        if (paraBalao.Count == 0) return;

        bool grave = paraBalao.Any(a => a.Gravidade == Gravidade.Alerta);
        string titulo = grave ? "⚠ Sentinela: possível acesso remoto!" : "Sentinela: algo novo para revisar";
        string texto = paraBalao.Count == 1
            ? paraBalao[0].Titulo
            : string.Join("\n", paraBalao.Take(3).Select(a => "• " + a.Titulo)) +
              (paraBalao.Count > 3 ? $"\n...e mais {paraBalao.Count - 3}" : "");
        _bandeja.ShowBalloonTip(10000, titulo, texto, grave ? ToolTipIcon.Error : ToolTipIcon.Warning);
    }

    // ================================================================ Ações

    private Achado? Selecionado() => _lista.SelectedItems.Count == 1 ? _lista.SelectedItems[0].Tag as Achado : null;

    private void MostrarDetalhe()
    {
        if (Selecionado() is not { } a) return;
        MessageBox.Show(this, $"{a.Titulo}\n\n{a.Detalhe}\n\nIdentificação: {a.Chave}",
            $"{a.GravidadeTexto} — {a.Categoria}", MessageBoxButtons.OK,
            a.Gravidade == Gravidade.Alerta ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
    }

    private void EncerrarSelecionado()
    {
        if (Selecionado() is not { Pid: int pid } a) return;
        if (MessageBox.Show(this, $"Encerrar o processo PID {pid}?\n\n{a.Titulo}\n\nIsso derruba a conexão na hora, " +
                                  "mas o programa pode voltar a abrir sozinho se estiver instalado como serviço.",
                "Encerrar processo", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

        var erro = Acoes.EncerrarProcesso(pid);
        if (erro is not null) MessageBox.Show(this, erro, "Não foi possível encerrar", MessageBoxButtons.OK, MessageBoxIcon.Error);
        _ = VerificarAsync(manual: true, varrerRede: false);
    }

    private void BloquearSelecionado()
    {
        if (Selecionado() is not { Ip: string ip }) return;
        if (MessageBox.Show(this, $"Criar regra no Firewall do Windows bloqueando todas as conexões de entrada vindas de {ip}?\n\n" +
                                  "Para desfazer depois: Firewall do Windows > Configurações avançadas > Regras de Entrada > " +
                                  $"\"Sentinela - bloqueio {ip}\".",
                "Bloquear IP", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

        var erro = Acoes.BloquearIp(ip);
        if (erro is null)
        {
            lock (_config)
            {
                _config.Bloqueios.RemoveAll(b => b.Ip == ip);
                _config.IpsPermitidos.Remove(ip);
                _config.Bloqueios.Add(new Bloqueio { Ip = ip, Motivo = "Bloqueio manual: " + Selecionado()?.Titulo, Expira = null });
                _config.Salvar();
            }
            PreencherLista();
        }
        MessageBox.Show(this, erro ?? $"{ip} bloqueado no firewall.", erro is null ? "Pronto" : "Erro",
            MessageBoxButtons.OK, erro is null ? MessageBoxIcon.Information : MessageBoxIcon.Error);
    }

    private void DesbloquearSelecionado()
    {
        if (Selecionado() is not { Ip: string ip }) return;
        var erro = Acoes.DesbloquearIp(ip);
        if (erro is not null) { MessageBox.Show(this, erro, "Erro", MessageBoxButtons.OK, MessageBoxIcon.Error); return; }
        lock (_config) { _config.Bloqueios.RemoveAll(b => b.Ip == ip); _config.Salvar(); }
        PreencherLista();
    }

    private void AbrirBloqueios()
    {
        using (var f = new BloqueiosForm(_config)) f.ShowDialog(this);
        lock (_config) _btnBloqueioAuto.Checked = _config.BloqueioAutomatico;
        PreencherLista();
    }

    // ================================================================ Decisões (bloqueou -> pergunta)

    private void Enfileirar(List<Pedido> pedidos)
    {
        foreach (var p in pedidos)
        {
            string chave = p.Tipo + "|" + p.Achado.ChaveAviso;
            if (_jaPerguntados.Add(chave)) _fila.Enqueue(p);
        }
        ProximaDecisao();
    }

    private void ProximaDecisao()
    {
        if (_decisaoAberta is not null || _fila.Count == 0) return;
        var pedido = _fila.Dequeue();
        int duracao;
        lock (_config) duracao = _config.DuracaoBloqueioHoras;

        // Pode já ter sido resolvido enquanto esperava na fila
        if (pedido.Tipo == TipoPedido.IpBloqueado)
        {
            bool aindaBloqueado;
            lock (_config) aindaBloqueado = _config.BloqueioDe(pedido.Achado.Ip) is not null;
            if (!aindaBloqueado) { ProximaDecisao(); return; }
        }

        int bloqueiosNaFila = _fila.Count(p => p.Tipo == TipoPedido.IpBloqueado);
        var f = new DecisaoForm(pedido, bloqueiosNaFila, duracao);
        _decisaoAberta = f;
        f.FormClosed += (_, _) =>
        {
            _decisaoAberta = null;
            AplicarEscolha(f.Escolha, pedido);
            f.Dispose();
            BeginInvoke(new Action(ProximaDecisao));
        };
        f.Show();
        f.Activate();
    }

    private void AplicarEscolha(Escolha escolha, Pedido pedido)
    {
        var a = pedido.Achado;
        string? erro = null;
        switch (escolha)
        {
            case Escolha.ManterTodos:
                // tira da fila os outros avisos de bloqueio (continuam bloqueados)
                var resto = _fila.Where(p => p.Tipo != TipoPedido.IpBloqueado).ToList();
                _fila.Clear();
                foreach (var p in resto) _fila.Enqueue(p);
                break;

            case Escolha.BloquearSempre:
                lock (_config)
                {
                    if (_config.BloqueioDe(a.Ip) is { } b) b.Expira = null;
                    _config.Salvar();
                }
                break;

            case Escolha.Permitir when a.Ip is not null:
                erro = Acoes.DesbloquearIp(a.Ip);
                lock (_config)
                {
                    _config.Bloqueios.RemoveAll(b => b.Ip == a.Ip);
                    if (!_config.IpPermitido(a.Ip)) _config.IpsPermitidos.Add(a.Ip);
                    _config.Salvar();
                }
                break;

            case Escolha.TentarDeNovo when a.Ip is not null:
                erro = Acoes.BloquearIp(a.Ip);
                if (erro is null)
                    lock (_config)
                    {
                        _config.Bloqueios.Add(new Bloqueio
                        {
                            Ip = a.Ip, Motivo = a.Titulo, Automatico = true,
                            Expira = _config.DuracaoBloqueioHoras > 0 ? DateTime.Now.AddHours(_config.DuracaoBloqueioHoras) : null
                        });
                        _config.Salvar();
                    }
                break;

            case Escolha.EncerrarFerramenta when a.Ferramenta is not null:
                if (MessageBox.Show(this, $"Encerrar todos os processos do {a.Ferramenta} e parar o serviço dele?\n\n" +
                                          "Quem estiver conectado cai na hora. O serviço pode voltar ao reiniciar o PC; " +
                                          "se você não usa, desinstale-o pelo Painel de Controle.",
                        "Encerrar " + a.Ferramenta, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                    erro = Acoes.EncerrarFerramenta(a.Ferramenta);
                break;

            case Escolha.LiberarDispositivo or Escolha.ManterBloqueado when a.Mac is not null:
                Dispositivo? disp;
                lock (_config) disp = _config.DispositivoPorMac(a.Mac);
                if (disp is not null)
                {
                    if (escolha == Escolha.LiberarDispositivo) AbaDispositivos.Aplicar(_config, new[] { disp }, bloquear: false);
                    lock (_config) { disp.Conhecido = true; _config.Salvar(); }
                }
                break;

            case Escolha.ConfiarId:
                lock (_config)
                {
                    if (!_config.Confiaveis.Contains(a.Chave, StringComparer.OrdinalIgnoreCase)) _config.Confiaveis.Add(a.Chave);
                    _config.Salvar();
                }
                break;
        }

        try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Decisão: {escolha} — {a.Titulo}{Environment.NewLine}"); }
        catch { }

        if (erro is not null) MessageBox.Show(this, erro, "Algo não deu certo", MessageBoxButtons.OK, MessageBoxIcon.Error);
        if (escolha is not (Escolha.Depois or Escolha.ManterBloqueado)) _ = VerificarAsync(manual: true, varrerRede: false);
        else { PreencherLista(); _abaDispositivos.Recarregar(); }
    }

    private void ConfiarSelecionado()
    {
        if (Selecionado() is not { } a) return;
        if (a.Mac is not null)
        {
            lock (_config)
            {
                if (_config.DispositivoPorMac(a.Mac) is { } d) d.Conhecido = true;
                _config.Salvar();
            }
            _achados.Remove(a);
            PreencherLista();
            _abaDispositivos.Recarregar();
            AtualizarStatus();
            return;
        }
        lock (_config)
        {
            if (!_config.Confiaveis.Contains(a.Chave, StringComparer.OrdinalIgnoreCase))
                _config.Confiaveis.Add(a.Chave);
            _config.Salvar();
        }
        _achados.Remove(a);
        PreencherLista();
        AtualizarStatus();
    }

    private void GerenciarConfiaveis()
    {
        using var f = new Form
        {
            Text = "Itens confiáveis (ignorados)",
            Size = new Size(700, 420),
            StartPosition = FormStartPosition.CenterParent,
            Font = Font,
            MinimizeBox = false,
            MaximizeBox = false
        };
        var lb = new ListBox { Dock = DockStyle.Fill, SelectionMode = SelectionMode.MultiExtended, IntegralHeight = false };
        lb.Items.AddRange(_config.Confiaveis.Cast<object>().ToArray());
        var rodape = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(6) };
        var fechar = new Button { Text = "Fechar", AutoSize = true, DialogResult = DialogResult.OK };
        var remover = new Button { Text = "Voltar a vigiar os selecionados", AutoSize = true };
        remover.Click += (_, _) =>
        {
            foreach (var s in lb.SelectedItems.Cast<string>().ToList())
            {
                _config.Confiaveis.Remove(s);
                lb.Items.Remove(s);
            }
            _config.Salvar();
        };
        rodape.Controls.Add(fechar);
        rodape.Controls.Add(remover);
        f.Controls.Add(lb);
        f.Controls.Add(rodape);
        f.AcceptButton = fechar;
        f.ShowDialog(this);
        _ = VerificarAsync(manual: true, varrerRede: false);
    }

    private void AceitarLinhaBase()
    {
        if (MessageBox.Show(this, "Considerar todos os serviços, programas de inicialização e tarefas agendadas atuais como normais?\n\n" +
                                  "Faça isso só se você reconhece os itens novos que aparecem na lista.",
                "Aceitar estado atual", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        VarreduraPersistencia.RedefinirLinhaBase();
        _ = VerificarAsync(manual: true, varrerRede: false);
    }

    private void Exportar()
    {
        using var dlg = new SaveFileDialog
        {
            Filter = "Texto (*.txt)|*.txt",
            FileName = $"Sentinela {Environment.MachineName} {DateTime.Now:yyyy-MM-dd HHmm}.txt"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var sb = new StringBuilder();
        sb.AppendLine("Relatório do Sentinela — detector de acesso remoto");
        sb.AppendLine($"Computador: {Environment.MachineName}   Usuário: {Environment.UserName}   Data: {DateTime.Now:dd/MM/yyyy HH:mm:ss}");
        sb.AppendLine($"Resumo: {_status.Text}");
        sb.AppendLine(new string('=', 90));
        foreach (var a in _achados) sb.AppendLine(a.ToString()).AppendLine();
        File.WriteAllText(dlg.FileName, sb.ToString(), Encoding.UTF8);
        _rodape.Text = "Relatório salvo em " + dlg.FileName;
    }

    private void AlternarMonitoramento(bool ligar)
    {
        _config.Monitorar = ligar;
        _config.Salvar();
        _btnMonitorar.Checked = ligar;
        _timer.Enabled = ligar;
        _rodape.Text = ligar ? $"Monitorando a cada {_config.IntervaloSegundos}s." : "Monitoramento pausado.";
    }

    private void AlternarInicio()
    {
        var erro = Acoes.DefinirInicioComWindows(_btnIniciar.Checked);
        if (erro is not null)
        {
            MessageBox.Show(this, erro, "Não foi possível alterar", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _btnIniciar.Checked = Acoes.IniciaComWindows();
        _btnBloqueioAuto.Checked = _config.BloqueioAutomatico;
        }
        else if (_btnIniciar.Checked && !_config.Monitorar)
        {
            AlternarMonitoramento(true);
        }
    }

    private static void AbrirArquivo(string caminho)
    {
        try
        {
            if (!File.Exists(caminho) && !Directory.Exists(caminho)) File.WriteAllText(caminho, "");
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(caminho) { UseShellExecute = true });
        }
        catch { }
    }

    // ================================================================ Janela x bandeja

    protected override void SetVisibleCore(bool value)
    {
        if (!_podeMostrar)
        {
            value = false;
            if (!IsHandleCreated) CreateHandle();
        }
        base.SetVisibleCore(value);
    }

    private void Restaurar()
    {
        _podeMostrar = true;
        Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        Activate();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_saindo && _config.Monitorar && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            _bandeja.ShowBalloonTip(4000, "Sentinela continua vigiando",
                "O monitoramento segue ativo aqui na bandeja. Para fechar de vez, clique com o botão direito > Sair.",
                ToolTipIcon.Info);
            return;
        }
        base.OnFormClosing(e);
    }

    private void Sair()
    {
        _saindo = true;
        _bandeja.Visible = false;
        Application.Exit();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer.Dispose();
            _bandeja.Dispose();
        }
        base.Dispose(disposing);
    }
}
