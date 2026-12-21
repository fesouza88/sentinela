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
    private readonly AbaBlindagem _abaBlindagem;
    private VigiaAusencia? _vigia;
    private readonly GuardiaoIscas _iscas = new();
    private readonly PortasIsca _portasIsca = new();
    private readonly System.Windows.Forms.Timer _timerResumo = new() { Interval = 3 * 60_000 };
    private readonly List<Achado> _achadosEventos = new();
    private readonly AbaAtualizacoes _abaAtualizacoes;
    private readonly System.Windows.Forms.Timer _timerAtualizacoesProgramas = new() { Interval = 2 * 60_000 };
    private readonly List<Achado> _achadosFora = new();
    private readonly ToolStripButton _btnFora = new("🚪 Estou fora") { CheckOnClick = true };
    private readonly DateTime _inicio = DateTime.Now;
    private Achado? _achadoEncerramento;
    private DateTime _senhaLiberadaAte = DateTime.MinValue;
    private Atualizador.Novidade? _novidade;
    private bool _atualizando;
    private readonly ToolStripStatusLabel _lblAtualizacao = new() { IsLink = true, Visible = false, ForeColor = Color.DarkGreen };
    private readonly System.Windows.Forms.Timer _timerAtualizacao = new() { Interval = 60_000 };
    private TelegramBot? _telegram;
    private readonly Dictionary<string, (Pedido Pedido, long? Mensagem)> _pedidosTelegram = new();
    private readonly Dictionary<Pedido, string> _idTelegram = new();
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

        Text = $"Sentinela {Atualizador.Atual} — detector de acesso remoto";
        Icon = Icones.Principal;
        Size = new Size(1100, 650);
        MinimumSize = new Size(800, 450);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9.5f);

        _abaBlindagem = new AbaBlindagem(_config);
        _abaAtualizacoes = new AbaAtualizacoes(async () =>
        {
            await Atualizacoes.VerificarAsync();
            await VerificarAsync(manual: false, varrerRede: false);
        });
        _abaDispositivos = new AbaDispositivos(_config, () => VerificarAsync(manual: true, varrerRede: true));
        MontarTela();
        MontarBandeja();

        _btnMonitorar.Checked = _config.Monitorar;
        _btnIniciar.Checked = Acoes.IniciaComWindows();
        if (_btnIniciar.Checked)
        {
            // Versões antigas criavam a tarefa sem "reabrir se fechado" (e com limite de 72 h): atualiza em silêncio
            if (!Guarda.TarefaOk()) Guarda.CriarTarefa();
            lock (_config) { _config.ProtecaoAtiva = true; _config.Salvar(); }
        }
        _btnIniciar.ToolTipText = "Inicia com o Windows e reabre o Sentinela em até 1 minuto se alguém fechá-lo";
        _btnBloqueioAuto.Checked = _config.BloqueioAutomatico;

        if (Guarda.EncerramentoAnormal() is { } anormal)
        {
            _achadoEncerramento = new Achado
            {
                Horario = anormal.UltimoSinal,
                Gravidade = anormal.ForaDoBoot ? Gravidade.Info : Gravidade.Alerta,
                Categoria = "Autoproteção",
                Titulo = anormal.ForaDoBoot
                    ? $"O Sentinela parou junto com o PC (desligamento ou queda de energia) por volta de {anormal.UltimoSinal:dd/MM HH:mm}"
                    : $"O Sentinela foi encerrado à força por volta de {anormal.UltimoSinal:dd/MM HH:mm} e foi reaberto",
                Detalhe = anormal.ForaDoBoot
                    ? "Não é sinal de ataque: o PC foi desligado ou reiniciado sem fechar o Sentinela normalmente."
                    : $"Último sinal de vida: {anormal.UltimoSinal:dd/MM/yyyy HH:mm:ss}. Reaberto: {DateTime.Now:dd/MM/yyyy HH:mm:ss}.\n" +
                      "Alguém (ou algum programa) matou o processo do Sentinela pelo Gerenciador de Tarefas ou por comando. " +
                      "Quem invade um PC costuma tentar desligar as proteções primeiro.",
                Chave = $"autoprotecao:encerrado:{anormal.UltimoSinal:yyyyMMddHHmmss}"
            };
        }
        Guarda.SinalDeVida(_inicio);

        _timerAtualizacao.Tick += async (_, _) =>
        {
            _timerAtualizacao.Interval = 6 * 60 * 60_000; // depois da 1ª, a cada 6 horas
            bool verificar;
            lock (_config) verificar = _config.VerificarAtualizacoes;
            if (verificar) await VerificarAtualizacaoAsync(manual: false);
        };
        _timerAtualizacao.Start();

        _timer.Interval = Math.Max(10, _config.IntervaloSegundos) * 1000;
        _timer.Tick += async (_, _) => await VerificarAsync(manual: false);
        _timer.Enabled = _config.Monitorar;

        _ = Handle; // cria a janela mesmo começando escondido na bandeja
        IniciarTelegram();

        _iscas.Disparou += (oQue, arq, suspeitos) => { try { BeginInvoke(new Action(() => Ransomware(oQue, arq, suspeitos))); } catch { } };
        if (_config.IscasAtivas) _ = Task.Run(() => { try { _iscas.Iniciar(); } catch { } });

        // Atualizações: 1ª consulta 2 min depois de abrir, depois a cada 12 h
        _timerAtualizacoesProgramas.Tick += async (_, _) =>
        {
            _timerAtualizacoesProgramas.Interval = 12 * 60 * 60_000;
            await _abaAtualizacoes.VerificarAsync();
        };
        _timerAtualizacoesProgramas.Start();

        _portasIsca.Tocada += (ip, porta, servico, recebido) =>
        {
            try { BeginInvoke(new Action(() => PortaIscaTocada(ip, porta, servico, recebido))); } catch { }
        };
        if (_config.PortasIscaAtivas) _ = Task.Run(() => { try { _portasIsca.Iniciar(); } catch { } });

        _timerResumo.Tick += async (_, _) =>
        {
            _timerResumo.Interval = 60 * 60_000; // confere a cada hora
            await TalvezEnviarResumoAsync();
        };
        _timerResumo.Start();

        _vigia = new VigiaAusencia(this);
        _vigia.Evento += EventoFora;
        _btnFora.ToolTipText = "Ligue quando sair de perto do PC: qualquer uso (desbloqueio, senha errada, teclado/mouse, USB) vira alerta com foto";
        _btnFora.Click += (_, _) =>
        {
            if (_btnFora.Checked) LigarFora(TimeSpan.FromSeconds(60), remoto: false);
            else if (!DesligarFora(remoto: false)) _btnFora.Checked = true;
        };
        if (_config.ModoFora)
        {
            // Continua de onde parou (PC reiniciado ou Sentinela reaberto): 1 min de carência para o login
            _vigia.Ativar(TimeSpan.FromSeconds(60), _config.ModoForaDesde);
            _btnFora.Checked = true;
        }
        BeginInvoke(new Action(async () => await VerificarAsync(manual: true)));
    }

    // ================================================================ Tela

    private void MontarTela()
    {
        var barra = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Padding = new Padding(6, 4, 6, 4) };
        _btnVerificar.Font = new Font(Font, FontStyle.Bold);
        _btnVerificar.Click += async (_, _) => await VerificarAsync(manual: true);
        _btnMonitorar.Click += (_, _) =>
        {
            if (!_btnMonitorar.Checked && !ExigirSenha("pausar o monitoramento")) { _btnMonitorar.Checked = true; return; }
            AlternarMonitoramento(_btnMonitorar.Checked);
        };
        _btnIniciar.Click += (_, _) => AlternarInicio();
        _btnMostrarInfo.Click += (_, _) => PreencherLista();
        _btnBloqueioAuto.Click += (_, _) =>
        {
            if (!_btnBloqueioAuto.Checked && !ExigirSenha("desligar o bloqueio automático"))
            {
                _btnBloqueioAuto.Checked = true;
                return;
            }
            lock (_config) { _config.BloqueioAutomatico = _btnBloqueioAuto.Checked; _config.Salvar(); }
            _rodape.Text = _btnBloqueioAuto.Checked
                ? "Bloqueio automático ligado: IPs atacando serão bloqueados e você decide depois."
                : "Bloqueio automático desligado: o Sentinela só avisa.";
        };
        var btnCelular = new ToolStripButton("📱 Celular...");
        btnCelular.ToolTipText = "Receber alertas e decidir pelo celular (Telegram)";
        btnCelular.Click += (_, _) =>
        {
            if (!ExigirSenha("alterar os alertas do celular")) return;
            using (var f = new TelegramForm(_config))
                if (f.ShowDialog(this) == DialogResult.OK) IniciarTelegram();
        };
        var btnBloqueios = new ToolStripButton("Bloqueios...");
        btnBloqueios.Click += (_, _) => AbrirBloqueios();

        var btnExportar = new ToolStripButton("Exportar relatório");
        btnExportar.Click += (_, _) => Exportar();

        var mais = new ToolStripDropDownButton("Mais");
        mais.DropDownItems.Add("Gerenciar itens confiáveis...", null, (_, _) => GerenciarConfiaveis());
        mais.DropDownItems.Add("Aceitar o estado atual como normal (serviços, contas, antivírus, DNS...)", null, (_, _) => AceitarLinhaBase());
        var foto = new ToolStripMenuItem("Tirar foto do intruso pela webcam (modo Estou fora)") { CheckOnClick = true, Checked = _config.FotoDoIntruso };
        foto.Click += (_, _) => { lock (_config) { _config.FotoDoIntruso = foto.Checked; _config.Salvar(); } };
        mais.DropDownItems.Add(foto);
        var autoBloq = new ToolStripMenuItem("Bloquear o PC sozinho ao detectar uso (modo Estou fora)") { CheckOnClick = true, Checked = _config.BloquearAoDetectar };
        autoBloq.Click += (_, _) =>
        {
            if (!autoBloq.Checked && !ExigirSenha("desligar o bloqueio automático do PC")) { autoBloq.Checked = true; return; }
            lock (_config) { _config.BloquearAoDetectar = autoBloq.Checked; _config.Salvar(); }
        };
        mais.DropDownItems.Add(autoBloq);
        mais.DropDownItems.Add(new ToolStripSeparator());
        var iscas = new ToolStripMenuItem("Arquivos-isca contra ransomware") { CheckOnClick = true, Checked = _config.IscasAtivas };
        iscas.Click += (_, _) =>
        {
            if (!iscas.Checked && !ExigirSenha("desligar os arquivos-isca")) { iscas.Checked = true; return; }
            lock (_config) { _config.IscasAtivas = iscas.Checked; _config.Salvar(); }
            if (iscas.Checked) _ = Task.Run(_iscas.Iniciar); else _iscas.RemoverTodas();
        };
        mais.DropDownItems.Add(iscas);
        var matar = new ToolStripMenuItem("Encerrar sozinho o programa suspeito de ransomware") { CheckOnClick = true, Checked = _config.EncerrarRansomwareSozinho };
        matar.Click += (_, _) =>
        {
            if (!matar.Checked && !ExigirSenha("desligar o encerramento automático")) { matar.Checked = true; return; }
            lock (_config) { _config.EncerrarRansomwareSozinho = matar.Checked; _config.Salvar(); }
        };
        mais.DropDownItems.Add(matar);
        var portas = new ToolStripMenuItem("Portas-isca na rede (pega aparelhos varrendo a rede)") { CheckOnClick = true, Checked = _config.PortasIscaAtivas };
        portas.Click += (_, _) =>
        {
            if (!portas.Checked && !ExigirSenha("desligar as portas-isca")) { portas.Checked = true; return; }
            lock (_config) { _config.PortasIscaAtivas = portas.Checked; _config.Salvar(); }
            if (portas.Checked) _ = Task.Run(() => _portasIsca.Iniciar());
            else { _portasIsca.Parar(); _ = Task.Run(PortasIsca.RemoverRegra); }
        };
        mais.DropDownItems.Add(portas);
        var bloqIsca = new ToolStripMenuItem("Bloquear sozinho quem tocar nas portas-isca") { CheckOnClick = true, Checked = _config.BloquearQuemTocarIsca };
        bloqIsca.Click += (_, _) => { lock (_config) { _config.BloquearQuemTocarIsca = bloqIsca.Checked; _config.Salvar(); } };
        mais.DropDownItems.Add(bloqIsca);
        mais.DropDownItems.Add("Ver portas-isca abertas", null, (_, _) =>
            MessageBox.Show(this, _portasIsca.Abertas.Count == 0 ? "Nenhuma porta-isca aberta (desligado ou todas as portas já estão em uso por programas seus)." :
                "Portas falsas abertas só para a rede local:\n\n" + string.Join("\n", _portasIsca.Abertas.Select(a => $"• {a.Porta} — {a.Servico}")) +
                "\n\nNenhum aparelho legítimo usa essas portas. Quem tocar nelas está varrendo a sua rede.", "Portas-isca"));
        var resumo = new ToolStripMenuItem("Resumo semanal no celular (domingo, 19 h)") { CheckOnClick = true, Checked = _config.ResumoSemanal };
        resumo.Click += (_, _) => { lock (_config) { _config.ResumoSemanal = resumo.Checked; _config.Salvar(); } };
        mais.DropDownItems.Add(resumo);
        mais.DropDownItems.Add("Ver onde estão os arquivos-isca", null, (_, _) =>
            MessageBox.Show(this, _iscas.Quantidade == 0 ? "Nenhuma isca criada." :
                "Arquivos ocultos (não abra, não apague, não mova):\n\n" + string.Join("\n", _iscas.Caminhos) +
                "\n\nSe algum programa mexer neles, o Sentinela trata como ransomware.", "Arquivos-isca"));
        mais.DropDownItems.Add("Abrir pasta de fotos do intruso", null, (_, _) => AbrirArquivo(PastaFotos));
        mais.DropDownItems.Add("Abrir histórico de alertas", null, (_, _) => AbrirArquivo(Config.ArquivoHistorico));
        mais.DropDownItems.Add("Abrir pasta de dados", null, (_, _) => AbrirArquivo(Config.Pasta));
        mais.DropDownItems.Add(new ToolStripSeparator());
        mais.DropDownItems.Add("Senha de proteção...", null, (_, _) => DefinirSenha());
        mais.DropDownItems.Add("Verificar atualizações agora", null, async (_, _) => await VerificarAtualizacaoAsync(manual: true));
        var verificarAtu = new ToolStripMenuItem("Verificar atualizações automaticamente (consulta o GitHub)") { CheckOnClick = true, Checked = _config.VerificarAtualizacoes };
        verificarAtu.Click += (_, _) => { lock (_config) { _config.VerificarAtualizacoes = verificarAtu.Checked; _config.Salvar(); } };
        mais.DropDownItems.Add(verificarAtu);
        var autoAtualizar = new ToolStripMenuItem("Instalar atualizações automaticamente") { CheckOnClick = true, Checked = _config.AtualizarAutomaticamente };
        autoAtualizar.Click += (_, _) => { lock (_config) { _config.AtualizarAutomaticamente = autoAtualizar.Checked; _config.Salvar(); } };
        mais.DropDownItems.Add(autoAtualizar);
        mais.DropDownItems.Add(new ToolStripSeparator());
        mais.DropDownItems.Add("Sair do Sentinela", null, (_, _) => Sair());

        barra.Items.AddRange(new ToolStripItem[]
        {
            _btnVerificar, new ToolStripSeparator(), _btnFora, new ToolStripSeparator(), _btnMonitorar, _btnIniciar, _btnBloqueioAuto, btnBloqueios, btnCelular,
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
        _lista.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter) MostrarDetalhe();
            if (e.KeyCode == Keys.Delete && Selecionado() is { } x && EhDispensavel(x)) Dispensar(new[] { x });
        };

        var status = new StatusStrip();
        status.Items.Add(_rodape);
        _lblAtualizacao.Click += async (_, _) => await AtualizarAgoraAsync(confirmar: true);
        status.Items.Add(_lblAtualizacao);

        var abas = new TabControl { Dock = DockStyle.Fill, Padding = new Point(14, 5) };
        var abaAlertas = new TabPage("Alertas");
        abaAlertas.Controls.Add(_lista);
        var abaRede = new TabPage("Dispositivos na rede");
        abaRede.Controls.Add(_abaDispositivos);
        var abaBlind = new TabPage("Blindagem");
        abaBlind.Controls.Add(_abaBlindagem);
        abas.TabPages.Add(abaAlertas);
        abas.TabPages.Add(abaRede);
        abas.TabPages.Add(abaBlind);
        var abaAtu = new TabPage("Atualizações");
        abaAtu.Controls.Add(_abaAtualizacoes);
        abas.TabPages.Add(abaAtu);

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
        var abrirExt = menu.Items.Add("Abrir as extensões no navegador", null, (_, _) => AbrirExtensao());
        var fixarArp = menu.Items.Add("Fixar o MAC original do roteador neste PC", null, (_, _) => FixarArpSelecionado());
        menu.Items.Add(new ToolStripSeparator());
        var dispensar = menu.Items.Add("✔ Já vi — dispensar este alerta", null, (_, _) => { if (Selecionado() is { } x) Dispensar(new[] { x }); });
        var dispensarTodos = menu.Items.Add("✔ Dispensar todos os alertas do modo \"Estou fora\"", null, (_, _) => Dispensar(_achadosFora.ToList()));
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
            fixarArp.Visible = a.MacOriginal is not null && a.Interface is not null;
            abrirExt.Visible = a.Abrir is not null;
            dispensar.Visible = EhDispensavel(a);
            dispensarTodos.Visible = _achadosFora.Count > 1 && _achadosFora.Contains(a);
        };
        return menu;
    }

    private void MontarBandeja()
    {
        _bandeja.Icon = Icones.Principal;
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
            if (_achadoEncerramento is not null)
            {
                bool confiavel;
                lock (_config) confiavel = _config.EhConfiavel(_achadoEncerramento);
                if (!confiavel) _achados.Insert(0, _achadoEncerramento);
            }
            _achados.InsertRange(0, _achadosFora);
            _achados.InsertRange(0, _achadosEventos);
            if (_config.IscasAtivas) _ = Task.Run(() => { try { _iscas.ConferirTodas(); } catch { } });
            Guarda.SinalDeVida(_inicio);
            PreencherLista();
            _abaDispositivos.Recarregar();
            AtualizarStatus();
            Avisar(pedidos.Select(p => p.Achado).ToHashSet());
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
        if (_vigia?.Ativo == true)
            _subStatus.Text = $"🚪 Modo \"Estou fora\" ativo desde {_vigia.AtivoDesde:dd/MM HH:mm}  ·  " + _subStatus.Text;
        _status.ForeColor = _subStatus.ForeColor = Color.White;
        _bandeja.Text = alertas > 0 ? $"Sentinela — {alertas} alerta(s)!" : "Sentinela — tudo certo";
        _bandeja.Icon = alertas > 0 ? Icones.Alerta : atencoes > 0 ? Icones.Atencao : Icones.TudoCerto;
    }

    /// <summary>Mostra balão e grava no histórico os achados que ainda não tinham sido avisados.</summary>
    private void Avisar(HashSet<Achado> comDecisao)
    {
        var novos = _achados
            .Where(a => a.Gravidade >= Gravidade.Atencao && !_jaAvisados.Contains(a.ChaveAviso))
            .ToList();
        foreach (var a in novos) _jaAvisados.Add(a.ChaveAviso);
        if (novos.Count == 0) { _primeiraVarredura = false; return; }

        // Celular: alertas sempre; itens de atenção se você pediu (na 1ª verificação, só alertas)
        bool atencaoNoCelular;
        lock (_config) atencaoNoCelular = _config.TelegramAtencao;
        foreach (var a in novos.Where(a => !comDecisao.Contains(a)
                                           && (a.Gravidade == Gravidade.Alerta || (atencaoNoCelular && !_primeiraVarredura))))
            EnviarTelegram(a);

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
        if (!ExigirSenha("mexer nos bloqueios")) return;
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
            if (!_jaPerguntados.Add(chave)) continue;
            _fila.Enqueue(p);
            EnviarPedidoTelegram(p);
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
            var escolha = f.Escolha;
            if (!f.DecididoRemotamente && escolha is Escolha.Permitir or Escolha.LiberarDispositivo or Escolha.ConfiarId
                && !ExigirSenha("liberar esse acesso"))
                escolha = pedido.Tipo == TipoPedido.AcessoPorFerramenta ? Escolha.Depois : Escolha.ManterBloqueado;
            if (!f.DecididoRemotamente && escolha != Escolha.Depois)
                FinalizarTelegram(pedido, "✅ Decidido no PC: " + TextoEscolha(escolha));
            AplicarEscolha(escolha, pedido, confirmar: !f.DecididoRemotamente);
            f.Dispose();
            BeginInvoke(new Action(ProximaDecisao));
        };
        f.Show();
        f.Activate();
    }

    private void AplicarEscolha(Escolha escolha, Pedido pedido, bool confirmar = true)
    {
        var a = pedido.Achado;
        string? erro = null;
        switch (escolha)
        {
            case Escolha.ManterTodos:
                // tira da fila os outros avisos de bloqueio (continuam bloqueados)
                var resto = _fila.Where(p => p.Tipo != TipoPedido.IpBloqueado).ToList();
                foreach (var p in _fila.Where(p => p.Tipo == TipoPedido.IpBloqueado))
                    FinalizarTelegram(p, "✅ Mantido bloqueado (decidido no PC)");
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
                if (!confirmar || MessageBox.Show(this, $"Encerrar todos os processos do {a.Ferramenta} e parar o serviço dele?\n\n" +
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
        if (!ExigirSenha("marcar como confiável")) return;
        if (Selecionado() is not { } a) return;
        if (a.Chave.StartsWith("mitm:roteador:"))
        {
            if (MessageBox.Show(this, $"Aceitar {a.Mac} como o MAC verdadeiro do roteador?\n\nFaça isso só se você trocou o roteador " +
                                      "(ou a operadora trocou). Se não trocou, isso pode ser um ataque.",
                    "Roteador novo?", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            VarreduraHomemNoMeio.AceitarMacAtual(_config, a);
            _achados.Remove(a);
            PreencherLista();
            AtualizarStatus();
            return;
        }
        if (a.Mac is not null && a.Chave.StartsWith("dispositivo:"))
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
        _achadosFora.Remove(a);
        PreencherLista();
        AtualizarStatus();
    }

    private void GerenciarConfiaveis()
    {
        if (!ExigirSenha("mexer nos itens confiáveis")) return;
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
        if (MessageBox.Show(this, "Considerar como normais os serviços, programas de inicialização, tarefas agendadas, contas, " +
                                  "exclusões do antivírus, hosts, DNS, proxy e certificados que existem agora?\n\n" +
                                  "Faça isso só se você reconhece os itens novos que aparecem na lista.",
                "Aceitar estado atual", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        VarreduraPersistencia.RedefinirLinhaBase();
        VarreduraIntegridade.RedefinirLinhaBase();
        VarreduraExtensoes.AceitarAtuais();
        _ = VerificarAsync(manual: true, varrerRede: true);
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
        if (!_btnIniciar.Checked && !ExigirSenha("desligar a inicialização automática e a autoproteção"))
        {
            _btnIniciar.Checked = true;
            return;
        }
        lock (_config) { _config.ProtecaoAtiva = _btnIniciar.Checked; _config.Salvar(); }
        var erro = Acoes.DefinirInicioComWindows(_btnIniciar.Checked);
        if (erro is not null)
        {
            MessageBox.Show(this, erro, "Não foi possível alterar", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _btnIniciar.Checked = Acoes.IniciaComWindows();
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

    // ================================================================ Celular (Telegram)

    private void IniciarTelegram()
    {
        _telegram?.Dispose();
        _telegram = null;
        string? token;
        long chat;
        bool ativo;
        lock (_config)
        {
            token = _config.TelegramToken;
            chat = _config.TelegramChatId;
            ativo = _config.TelegramAtivo;
        }
        if (!ativo || string.IsNullOrWhiteSpace(token) || chat == 0) return;

        _telegram = new TelegramBot(token, chat);
        _telegram.IniciarEscuta(
            u => { try { BeginInvoke(new Action(() => _ = TratarTelegramAsync(u))); } catch { } },
            erro => { try { BeginInvoke(new Action(() => _rodape.Text = "Telegram: " + erro)); } catch { } });
    }

    private static string Emoji(Achado a) => a.Gravidade switch
    {
        Gravidade.Alerta => "🚨",
        Gravidade.Atencao => "⚠️",
        _ => "ℹ️"
    };

    private static string MensagemDe(Achado a, string? cabecalho = null)
    {
        string detalhe = a.Detalhe.Length > 900 ? a.Detalhe[..900] + "…" : a.Detalhe;
        return $"{Emoji(a)} <b>{TelegramBot.Html(cabecalho ?? "Sentinela")}</b> — {TelegramBot.Html(Environment.MachineName)}\n" +
               $"<b>{TelegramBot.Html(a.Titulo)}</b>\n\n{TelegramBot.Html(detalhe)}\n\n<i>{a.Horario:dd/MM HH:mm:ss}</i>";
    }

    private void EnviarTelegram(Achado a)
    {
        var bot = _telegram;
        if (bot is null) return;
        _ = Task.Run(async () =>
        {
            try { await bot.EnviarAsync(MensagemDe(a)); } catch { }
        });
    }

    private static readonly Dictionary<Escolha, string> TextosEscolha = new()
    {
        [Escolha.ManterBloqueado] = "manter bloqueado",
        [Escolha.ManterTodos] = "manter todos bloqueados",
        [Escolha.BloquearSempre] = "bloquear para sempre",
        [Escolha.Permitir] = "permitir este IP",
        [Escolha.EncerrarFerramenta] = "encerrar a ferramenta",
        [Escolha.ConfiarId] = "confiar neste ID",
        [Escolha.TentarDeNovo] = "tentar bloquear de novo",
        [Escolha.LiberarDispositivo] = "liberar o dispositivo",
        [Escolha.Depois] = "decidir depois"
    };

    private static string TextoEscolha(Escolha e) => TextosEscolha.TryGetValue(e, out var t) ? t : e.ToString();

    private static List<(string, Escolha)[]> BotoesPara(Pedido p) => p.Tipo switch
    {
        TipoPedido.IpBloqueado => new()
        {
            new[] { ("🔒 Manter bloqueado", Escolha.ManterBloqueado), ("⛔ Para sempre", Escolha.BloquearSempre) },
            new[] { ("✅ Permitir este IP", Escolha.Permitir) }
        },
        TipoPedido.FalhaAoBloquear => new()
        {
            new[] { ("🔁 Tentar de novo", Escolha.TentarDeNovo), ("✅ Permitir", Escolha.Permitir) }
        },
        TipoPedido.DispositivoBloqueado => new()
        {
            new[] { ("🔒 Manter bloqueado", Escolha.ManterBloqueado), ("✅ Liberar (é meu)", Escolha.LiberarDispositivo) }
        },
        _ => new()
        {
            new[] { ($"🛑 Encerrar {p.Achado.Ferramenta} agora", Escolha.EncerrarFerramenta) },
            new[] { ("👍 Fui eu / confio neste ID", Escolha.ConfiarId) }
        }
    };

    private void EnviarPedidoTelegram(Pedido p)
    {
        var bot = _telegram;
        if (bot is null) return;
        string id = Guid.NewGuid().ToString("N")[..8];
        _idTelegram[p] = id;
        _pedidosTelegram[id] = (p, null);

        string cabecalho = p.Tipo switch
        {
            TipoPedido.IpBloqueado => "Acesso bloqueado",
            TipoPedido.DispositivoBloqueado => "Dispositivo novo bloqueado",
            TipoPedido.FalhaAoBloquear => "Não consegui bloquear",
            _ => $"Alguém entrou pelo {p.Achado.Ferramenta}"
        };
        var botoes = BotoesPara(p).Select(l => l.Select(b => (b.Item1, $"p:{id}:{(int)b.Item2}"))).ToList();
        string texto = MensagemDe(p.Achado, cabecalho);

        _ = Task.Run(async () =>
        {
            try
            {
                long? msg = await bot.EnviarAsync(texto, botoes);
                BeginInvoke(new Action(() =>
                {
                    if (_pedidosTelegram.ContainsKey(id)) _pedidosTelegram[id] = (p, msg);
                }));
            }
            catch { }
        });
    }

    /// <summary>Atualiza a mensagem do celular quando a decisão foi tomada (no PC ou lá).</summary>
    private void FinalizarTelegram(Pedido p, string resultado)
    {
        if (!_idTelegram.Remove(p, out var id)) return;
        if (!_pedidosTelegram.Remove(id, out var info) || info.Mensagem is not long msg || _telegram is null) return;
        var bot = _telegram;
        string texto = MensagemDe(p.Achado) + $"\n\n<b>{TelegramBot.Html(resultado)}</b>";
        _ = Task.Run(() => bot.EditarAsync(msg, texto));
    }

    private async Task TratarTelegramAsync(AtualizacaoTelegram u)
    {
        var bot = _telegram;
        if (bot is null) return;

        // ---- botões
        if (u.CallbackId is not null)
        {
            if (u.Dados == "teste") { await bot.ResponderBotaoAsync(u.CallbackId, "Funcionando! 🐕"); return; }
            if (u.Dados?.StartsWith("acao:") == true)
            {
                string resposta = u.Dados switch
                {
                    "acao:bloquear" => Acoes.BloquearPc() is { } e1 ? "Não consegui bloquear: " + e1 : "🔒 PC bloqueado",
                    "acao:desligar" => Acoes.Desligar(reiniciar: false) is { } e2 ? "Erro: " + e2 : "⏻ Desligando em 30 s (/cancelar para desistir)",
                    "acao:reiniciar" => Acoes.Desligar(reiniciar: true) is { } e3 ? "Erro: " + e3 : "🔄 Reiniciando em 30 s (/cancelar para desistir)",
                    "acao:voltei" => DesligarFora(remoto: true) ? "🏠 Modo \"Estou fora\" desligado" : "",
                    "acao:nao" => "Cancelado",
                    var d when d.StartsWith("acao:matar:") && int.TryParse(d[11..], out int pidMatar) =>
                        Acoes.EncerrarProcesso(pidMatar) is { } e5 ? "Não consegui encerrar: " + e5 : $"🛑 Processo {pidMatar} encerrado",
                    _ => "?"
                };
                await bot.ResponderBotaoAsync(u.CallbackId, resposta);
                if (u.MensagemId is long m && u.Dados is "acao:desligar" or "acao:reiniciar" or "acao:nao")
                    await bot.EditarAsync(m, TelegramBot.Html(resposta));
                else await bot.EnviarAsync(TelegramBot.Html(resposta) + $" — {TelegramBot.Html(Environment.MachineName)} às {DateTime.Now:HH:mm:ss}");
                try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Celular: {u.Dados} → {resposta}{Environment.NewLine}"); } catch { }
                return;
            }
            var partes = (u.Dados ?? "").Split(':');
            if (partes.Length != 3 || partes[0] != "p" || !int.TryParse(partes[2], out int n)
                || !_pedidosTelegram.TryGetValue(partes[1], out var info))
            {
                await bot.ResponderBotaoAsync(u.CallbackId, "Isso já foi decidido.");
                if (u.MensagemId is long m) await bot.EditarAsync(m, "✅ <i>Já decidido.</i>");
                return;
            }

            var escolha = (Escolha)n;
            var pedido = info.Pedido;
            _pedidosTelegram.Remove(partes[1]);
            _idTelegram.Remove(pedido);

            if (_decisaoAberta?.Pedido == pedido)
                _decisaoAberta.Decidir(escolha); // fecha a janela no PC e aplica
            else
            {
                if (_fila.Contains(pedido))
                {
                    var resto = _fila.Where(p => p != pedido).ToList();
                    _fila.Clear();
                    foreach (var p in resto) _fila.Enqueue(p);
                }
                AplicarEscolha(escolha, pedido, confirmar: false);
            }

            await bot.ResponderBotaoAsync(u.CallbackId, "Feito: " + TextoEscolha(escolha));
            if (info.Mensagem is long msg)
                await bot.EditarAsync(msg, MensagemDe(pedido.Achado) + $"\n\n<b>✅ Decidido pelo celular: {TextoEscolha(escolha)}</b>");
            return;
        }

        // ---- comandos
        string cmd = (u.Texto ?? "").Trim().Split(' ', '@')[0].ToLowerInvariant();
        switch (cmd)
        {
            case "/status":
                await bot.EnviarAsync(ResumoTelegram());
                break;

            case "/verificar":
                await bot.EnviarAsync("🔎 Verificando...");
                await VerificarAsync(manual: true, varrerRede: false);
                await bot.EnviarAsync(ResumoTelegram());
                break;

            case "/resumo":
                await bot.EnviarAsync("📊 Montando o resumo...");
                await bot.EnviarAsync(await Task.Run(() => ResumoSemanal.Montar(_config, _achados.ToList(), _status.Text)));
                break;

            case "/bloquear":
            {
                string? erro = Acoes.BloquearPc();
                await bot.EnviarAsync(erro is null ? $"🔒 PC {TelegramBot.Html(Environment.MachineName)} bloqueado às {DateTime.Now:HH:mm:ss}."
                                                   : "Não consegui bloquear: " + TelegramBot.Html(erro));
                try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] PC bloqueado pelo celular{Environment.NewLine}"); } catch { }
                break;
            }

            case "/desligar":
            case "/reiniciar":
            {
                bool rein = cmd == "/reiniciar";
                await bot.EnviarAsync($"{(rein ? "🔄 Reiniciar" : "⏻ Desligar")} o PC <b>{TelegramBot.Html(Environment.MachineName)}</b>?\n" +
                                      "Programas abertos serão fechados (o que não foi salvo se perde).",
                    new[] { new[] { (rein ? "🔄 Sim, reiniciar" : "⏻ Sim, desligar", rein ? "acao:reiniciar" : "acao:desligar"), ("Não", "acao:nao") } });
                break;
            }

            case "/cancelar":
                await bot.EnviarAsync(Acoes.CancelarDesligamento() is { } e4 ? "Nada para cancelar: " + TelegramBot.Html(e4) : "✅ Desligamento/reinício cancelado.");
                break;

            case "/fora":
                LigarFora(TimeSpan.Zero, remoto: true);
                await bot.EnviarAsync("🚪 <b>Modo \"Estou fora\" ligado</b> em " + TelegramBot.Html(Environment.MachineName) +
                                      ".\nVou avisar aqui qualquer uso do PC: desbloqueio, senha errada, teclado/mouse, pendrive." +
                                      (_config.FotoDoIntruso ? " Com foto pela webcam." : "") + "\nMande /voltei para desligar.");
                break;

            case "/voltei":
                DesligarFora(remoto: true);
                await bot.EnviarAsync("🏠 Modo \"Estou fora\" desligado. Bem-vindo de volta!" +
                    (_achadosFora.Count > 0
                        ? $"\nEnquanto você estava fora: {_achadosFora.Count} alerta(s). Eles continuam na lista do PC — mande /limpar para dispensar."
                        : "\nNada aconteceu enquanto você estava fora. 👍"));
                break;

            case "/limpar":
                int qtd = _achadosFora.Count;
                Dispensar(_achadosFora.ToList(), pedirSenha: false);
                await bot.EnviarAsync(qtd == 0 ? "Não há alertas do modo \"Estou fora\" para limpar."
                                               : $"✔ {qtd} alerta(s) do modo \"Estou fora\" dispensado(s). Continuam no histórico e aqui no chat.");
                break;

            case "/atualizar":
                await VerificarAtualizacaoAsync(manual: false);
                if (_novidade is null) await bot.EnviarAsync($"✅ Já está na versão mais recente ({Atualizador.Atual}).");
                else await AtualizarAgoraAsync(confirmar: false);
                break;

            case "/bloqueios":
                string lista;
                lock (_config)
                {
                    var ips = _config.Bloqueios.Select(b => $"• {b.Ip} — até {b.ExpiraTexto}\n  <i>{TelegramBot.Html(b.Motivo)}</i>");
                    var disps = _config.Dispositivos.Where(d => d.Bloqueado).Select(d => $"• {TelegramBot.Html(d.NomeExibicao)} ({d.Ip}, {d.Mac})");
                    lista = "🔒 <b>IPs bloqueados</b>\n" + (ips.Any() ? string.Join("\n", ips) : "nenhum") +
                            "\n\n📵 <b>Dispositivos bloqueados</b>\n" + (disps.Any() ? string.Join("\n", disps) : "nenhum");
                }
                await bot.EnviarAsync(lista);
                break;

            default:
                await bot.EnviarAsync("🐕 <b>Sentinela</b> — " + TelegramBot.Html(Environment.MachineName) + "\n\n" +
                                      "/status — situação agora\n/verificar — fazer uma verificação\n/fora — saí de perto do PC (vigiar)\n/voltei — desligar o modo fora\n/limpar — dispensar os alertas do modo fora\n/bloquear — bloquear a tela do PC agora\n/resumo — resumo dos últimos 7 dias\n/desligar · /reiniciar — com confirmação (/cancelar desiste)\n/bloqueios — IPs e dispositivos bloqueados\n/atualizar — instalar a versão mais nova");
                break;
        }
    }

    private string ResumoTelegram()
    {
        var alertas = _achados.Where(a => a.Gravidade == Gravidade.Alerta).ToList();
        var atencoes = _achados.Where(a => a.Gravidade == Gravidade.Atencao).ToList();
        int online;
        lock (_config) online = _config.Dispositivos.Count(d => d.Online);
        string icone = alertas.Count > 0 ? "🔴" : atencoes.Count > 0 ? "🟠" : "🟢";
        var sb = new System.Text.StringBuilder();
        sb.Append($"{icone} <b>{TelegramBot.Html(_status.Text)}</b>\n{TelegramBot.Html(Environment.MachineName)} · {DateTime.Now:dd/MM HH:mm}\n");
        sb.Append($"Alertas: {alertas.Count} · Atenção: {atencoes.Count} · Dispositivos online: {online}\n");
        if (_vigia?.Ativo == true) sb.Append($"🚪 Modo \"Estou fora\" ativo desde {_vigia.AtivoDesde:dd/MM HH:mm}\n");
        foreach (var a in alertas.Concat(atencoes).Take(8))
            sb.Append($"\n{Emoji(a)} {TelegramBot.Html(a.Titulo)}");
        return sb.ToString();
    }

    // ================================================================ Extensões, portas-isca e resumo

    private void AbrirExtensao()
    {
        if (Selecionado() is not { Abrir: string abrir }) return;
        var p = abrir.Split('|');
        string url = p[0] switch
        {
            "msedge" => $"edge://extensions/?id={p[1]}",
            "brave" => $"brave://extensions/?id={p[1]}",
            "opera" => "opera://extensions",
            "vivaldi" => $"vivaldi://extensions/?id={p[1]}",
            "firefox" => "about:addons",
            _ => $"chrome://extensions/?id={p[1]}"
        };
        // Não abre o navegador daqui: ele herdaria o modo administrador do Sentinela (inseguro)
        try { Clipboard.SetText(url); } catch { }
        MessageBox.Show(this, $"Endereço copiado:\n\n{url}\n\nAbra o navegador, cole na barra de endereço (Ctrl+V) e aperte Enter. " +
                              "Lá dá para ver as permissões e remover a extensão.", "Extensão", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void PortaIscaTocada(System.Net.IPAddress ip, int porta, string servico, string recebido)
    {
        string ipTexto = ip.ToString();
        string? mac = null;
        try { mac = Nativo.ListarArp().FirstOrDefault(e => e.Ip.Equals(ip))?.Mac; } catch { }

        Dispositivo? d;
        bool permitido, roteador;
        lock (_config)
        {
            d = mac is null ? _config.Dispositivos.FirstOrDefault(x => x.Ip == ipTexto) : _config.DispositivoPorMac(mac);
            if (d is null && mac is not null)
            {
                d = new Dispositivo { Mac = mac, Ip = ipTexto, Fabricante = Fabricantes.Nome(mac), Conhecido = false };
                _config.Dispositivos.Add(d);
            }
            permitido = _config.IpPermitido(ipTexto);
            roteador = d?.EhRoteador == true || Varredura.DescobertaRede.Interfaces().Any(i => i.Gateway?.Equals(ip) == true);
        }
        string nome = d?.NomeExibicao ?? "Aparelho desconhecido";

        var a = new Achado
        {
            Gravidade = permitido || roteador ? Gravidade.Atencao : Gravidade.Alerta,
            Categoria = "Porta-isca",
            Titulo = $"{nome} ({ipTexto}) tentou entrar na porta-isca {porta} ({servico})",
            Detalhe = $"Aparelho: {nome}\nIP: {ipTexto}   MAC: {mac ?? "?"}   Fabricante: {d?.Fabricante ?? "?"}\n" +
                      (recebido.Length > 0 ? $"O que ele mandou: \"{recebido}\"\n" : "") +
                      "Nenhum aparelho legítimo usa essa porta: quem tocou nela estava varrendo a rede em busca de algo para invadir.\n" +
                      "Possíveis causas: aparelho infectado (câmera, TV box, celular), alguém estranho no seu Wi-Fi — " +
                      "ou você mesmo usando um app de varredura (Fing, Advanced IP Scanner). Nesse caso, libere.\n" +
                      "Se não reconhece: troque a senha do Wi-Fi e restaure/atualize o aparelho.",
            Chave = $"isca:{mac ?? ipTexto}",
            Versao = DateTime.Now.ToString("yyyyMMddHHmm"),
            Ip = ipTexto,
            Mac = mac
        };
        lock (_config) if (_config.EhConfiavel(a)) return;

        _jaAvisados.Add(a.ChaveAviso);
        _achadosEventos.Insert(0, a);
        _achados.Insert(0, a);
        try { File.AppendAllText(Config.ArquivoHistorico, a + Environment.NewLine); } catch { }

        bool bloquear;
        lock (_config) bloquear = _config.BloquearQuemTocarIsca && !permitido && !roteador;
        if (bloquear && d is not null)
        {
            AbaDispositivos.Aplicar(_config, new[] { d }, bloquear: true);
            lock (_config) { d.Conhecido = false; _config.Salvar(); } // continua "desconhecido" até você decidir
            Enfileirar(new List<Pedido> { new(TipoPedido.DispositivoBloqueado, a) });
        }
        else if (bloquear && Acoes.BloquearIp(ipTexto) is null)
        {
            lock (_config)
            {
                _config.Bloqueios.Add(new Bloqueio { Ip = ipTexto, Motivo = a.Titulo, Automatico = true,
                    Expira = _config.DuracaoBloqueioHoras > 0 ? DateTime.Now.AddHours(_config.DuracaoBloqueioHoras) : null });
                _config.Salvar();
            }
            Enfileirar(new List<Pedido> { new(TipoPedido.IpBloqueado, a) });
        }
        else EnviarTelegram(a);

        PreencherLista();
        _abaDispositivos.Recarregar();
        AtualizarStatus();
        _bandeja.ShowBalloonTip(8000, "Sentinela: porta-isca", a.Titulo, ToolTipIcon.Warning);
    }

    private async Task TalvezEnviarResumoAsync()
    {
        var bot = _telegram;
        bool ativo;
        DateTime? ultimo;
        lock (_config) { ativo = _config.ResumoSemanal; ultimo = _config.UltimoResumo; }
        if (bot is null || !ativo) return;
        var agendado = ResumoSemanal.UltimoAgendado(DateTime.Now);
        if (ultimo is DateTime u && u >= agendado) return;
        if (ultimo is null && DateTime.Now - agendado > TimeSpan.FromDays(1))
        {
            // 1ª vez: não manda um resumo "atrasado" logo ao instalar; marca e espera o próximo domingo
            lock (_config) { _config.UltimoResumo = DateTime.Now; _config.Salvar(); }
            return;
        }
        try
        {
            string texto = await Task.Run(() => ResumoSemanal.Montar(_config, _achados.ToList(), _status.Text));
            await bot.EnviarAsync(texto);
            lock (_config) { _config.UltimoResumo = DateTime.Now; _config.Salvar(); }
        }
        catch { }
    }

    // ================================================================ Ransomware (arquivos-isca)

    private void Ransomware(string oQue, string arquivo, List<Suspeito> suspeitos)
    {
        bool auto;
        lock (_config) auto = _config.EncerrarRansomwareSozinho;

        var encerrados = new List<string>();
        if (auto)
            foreach (var s in suspeitos.Where(s => s.EncerrarSozinho))
                if (Acoes.EncerrarProcesso(s.Pid) is null) encerrados.Add(s.Descricao);
        var restantes = suspeitos.Where(s => !encerrados.Contains(s.Descricao)).ToList();

        var a = new Achado
        {
            Gravidade = Gravidade.Alerta,
            Categoria = "Ransomware",
            Titulo = $"🚨 POSSÍVEL RANSOMWARE: {oQue.ToLowerInvariant()} ({Path.GetFileName(arquivo)})" +
                     (encerrados.Count > 0 ? $" — {encerrados.Count} programa(s) encerrado(s)" : ""),
            Detalhe = $"Arquivo: {arquivo}\n" +
                      (encerrados.Count > 0 ? "Encerrado(s) automaticamente:\n  " + string.Join("\n  ", encerrados) + "\n" : "") +
                      (restantes.Count > 0 ? "Suspeitos:\n  " + string.Join("\n  ", restantes.Select(r => r.Descricao)) + "\n" : "Responsável não identificado.\n") +
                      "Desconecte da internet e, se arquivos continuarem mudando, desligue o PC.",
            Chave = $"ransom:{DateTime.Now:yyyyMMddHHmmss}",
            Pid = restantes.FirstOrDefault()?.Pid
        };
        _jaAvisados.Add(a.ChaveAviso);
        _achadosEventos.Insert(0, a);
        _achados.Insert(0, a);
        PreencherLista();
        AtualizarStatus();
        try { File.AppendAllText(Config.ArquivoHistorico, a + Environment.NewLine); } catch { }
        _bandeja.ShowBalloonTip(15000, "🚨 Possível ransomware!", a.Titulo, ToolTipIcon.Error);

        var bot = _telegram;
        if (bot is not null)
        {
            var botoes = restantes.Where(r => !r.Confiavel).Take(3)
                .Select(r => new[] { ($"🛑 Encerrar {r.Nome}", $"acao:matar:{r.Pid}") })
                .Append(new[] { ("🔒 Bloquear o PC", "acao:bloquear"), ("⏻ Desligar o PC", "acao:desligar") })
                .ToArray();
            string texto = MensagemDe(a, "POSSÍVEL RANSOMWARE");
            _ = Task.Run(async () => { try { await bot.EnviarAsync(texto, botoes); } catch { } });
        }

        var f = new RansomwareForm(oQue, arquivo, restantes, encerrados,
            s => { var e = Acoes.EncerrarProcesso(s.Pid); if (e is not null) MessageBox.Show(this, e, "Não consegui encerrar"); },
            () => Acoes.BloquearPc(),
            () => { Dispensar(new[] { a }, pedirSenha: false); _ = Task.Run(_iscas.Recriar); });
        f.Show();
    }

    // ================================================================ Modo "Estou fora"

    private static string PastaFotos
    {
        get
        {
            string p = Path.Combine(Config.Pasta, "fotos");
            Directory.CreateDirectory(p);
            return p;
        }
    }

    private void LigarFora(TimeSpan carencia, bool remoto)
    {
        if (_vigia is null || _vigia.Ativo) return;
        _vigia.Ativar(carencia);
        lock (_config) { _config.ModoFora = true; _config.ModoForaDesde = _vigia.AtivoDesde; _config.Salvar(); }
        _btnFora.Checked = true;
        _achadosFora.Clear();
        _rodape.Text = remoto
            ? "Modo \"Estou fora\" ligado pelo celular."
            : $"Modo \"Estou fora\" ligado. Você tem {carencia.TotalSeconds:0} s para sair de perto — depois disso, qualquer uso do PC vira alerta.";
        AtualizarStatus();
        try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Modo Estou fora LIGADO{(remoto ? " (celular)" : "")}{Environment.NewLine}"); } catch { }
        if (!remoto && _telegram is { } bot)
            _ = Task.Run(() => bot.EnviarAsync($"🚪 Modo \"Estou fora\" ligado no PC {TelegramBot.Html(Environment.MachineName)}. Mande /voltei para desligar."));
    }

    /// <summary>Desliga o modo. No PC exige a senha (quem está mexendo pode ser o intruso).</summary>
    private bool DesligarFora(bool remoto)
    {
        if (_vigia is null || !_vigia.Ativo) return true;
        if (!remoto && !ExigirSenha("desligar o modo \"Estou fora\"")) return false;
        _vigia.Desativar();
        lock (_config) { _config.ModoFora = false; _config.ModoForaDesde = null; _config.Salvar(); }
        _btnFora.Checked = false;
        _rodape.Text = "Modo \"Estou fora\" desligado.";
        AtualizarStatus();
        try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Modo Estou fora desligado{(remoto ? " (celular)" : "")}{Environment.NewLine}"); } catch { }
        if (!remoto && _telegram is { } bot)
            _ = Task.Run(() => bot.EnviarAsync($"🏠 Modo \"Estou fora\" desligado no PC {TelegramBot.Html(Environment.MachineName)} (com a senha/no próprio PC)."));
        if (!remoto && _achadosFora.Count > 0 &&
            MessageBox.Show(this, $"Enquanto você estava fora houve {_achadosFora.Count} alerta(s).\n\n" +
                                  "Já viu tudo? Clique em Sim para tirar da lista (continuam no histórico, nas fotos e no Telegram).",
                "Bem-vindo de volta", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
            Dispensar(_achadosFora.ToList(), pedirSenha: false);
        return true;
    }

    private bool EhDispensavel(Achado a) =>
        _achadosFora.Contains(a) || _achadosEventos.Contains(a) || ReferenceEquals(a, _achadoEncerramento);

    /// <summary>Tira da lista alertas de eventos que já aconteceram e você já viu (ficam no histórico).</summary>
    private void Dispensar(IList<Achado> itens, bool pedirSenha = true)
    {
        var alvo = itens.Where(EhDispensavel).ToList();
        if (alvo.Count == 0) return;
        if (pedirSenha && !ExigirSenha("dispensar alertas")) return;
        foreach (var a in alvo)
        {
            _achadosFora.Remove(a);
            _achadosEventos.Remove(a);
            _achados.Remove(a);
            if (ReferenceEquals(a, _achadoEncerramento)) _achadoEncerramento = null;
        }
        try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] {alvo.Count} alerta(s) dispensado(s){Environment.NewLine}"); } catch { }
        PreencherLista();
        AtualizarStatus();
    }

    private void EventoFora(string titulo, string detalhe, bool foto)
    {
        var a = new Achado
        {
            Gravidade = Gravidade.Alerta,
            Categoria = "Estou fora",
            Titulo = titulo,
            Detalhe = detalhe,
            Chave = $"fora:{DateTime.Now:yyyyMMddHHmmssfff}"
        };
        _jaAvisados.Add(a.ChaveAviso); // avisado aqui mesmo, sem balão (não alerta o intruso)
        _achadosFora.Insert(0, a);
        _achados.Insert(0, a);
        PreencherLista();
        AtualizarStatus();
        try { File.AppendAllText(Config.ArquivoHistorico, a + Environment.NewLine); } catch { }

        bool tirar, bloquear;
        lock (_config) { tirar = _config.FotoDoIntruso; bloquear = _config.BloquearAoDetectar; }

        // Foto primeiro (a tela ainda mostra o que a pessoa estava fazendo), depois tranca
        var fotoTarefa = foto && tirar ? FotografarAsync(titulo) : Task.CompletedTask;
        bool trancou = false;
        if (bloquear && foto)
        {
            _ = fotoTarefa.ContinueWith(_ => BeginInvoke(new Action(() => Acoes.BloquearPc())));
            trancou = true;
        }

        var bot = _telegram;
        if (bot is not null)
        {
            string texto = MensagemDe(a) + (trancou ? "\n\n🔒 <b>O PC foi bloqueado automaticamente.</b>" : "");
            var botoes = trancou
                ? new[] { new[] { ("🏠 Fui eu — /voltei", "acao:voltei") } }
                : new[] { new[] { ("🔒 Bloquear o PC agora", "acao:bloquear") }, new[] { ("🏠 Fui eu — /voltei", "acao:voltei") } };
            _ = Task.Run(async () => { try { await bot.EnviarAsync(texto, botoes); } catch { } });
        }
    }

    private async Task FotografarAsync(string motivo)
    {
        var bot = _telegram;
        try
        {
            byte[] jpeg = await Camera.TirarFotoAsync();
            string arq = Path.Combine(PastaFotos, $"intruso-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.jpg");
            await File.WriteAllBytesAsync(arq, jpeg);
            _rodape.Text = "📸 Foto salva: " + arq;
            try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Foto do intruso: {arq}{Environment.NewLine}"); } catch { }
            if (bot is not null)
                await bot.EnviarFotoAsync(jpeg, $"📸 <b>{TelegramBot.Html(motivo)}</b>\n{TelegramBot.Html(Environment.MachineName)} · {DateTime.Now:dd/MM HH:mm:ss}");
        }
        catch (Exception ex)
        {
            string msg = ex.InnerException?.Message ?? ex.Message;
            _rodape.Text = "Não foi possível tirar a foto: " + msg;
            if (bot is not null)
                try { await bot.EnviarAsync("📸 Não consegui tirar a foto: " + TelegramBot.Html(msg)); } catch { }
        }
    }

    // ---- aparelhos conectados (USB) — o Windows avisa a janela

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr RegisterDeviceNotification(IntPtr destinatario, IntPtr filtro, int flags);

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        // DEV_BROADCAST_DEVICEINTERFACE vazio + DEVICE_NOTIFY_ALL_INTERFACE_CLASSES: recebe todo aparelho conectado
        const int tam = 32;
        IntPtr filtro = System.Runtime.InteropServices.Marshal.AllocHGlobal(tam);
        try
        {
            for (int i = 0; i < tam; i += 4) System.Runtime.InteropServices.Marshal.WriteInt32(filtro, i, 0);
            System.Runtime.InteropServices.Marshal.WriteInt32(filtro, 0, tam);
            System.Runtime.InteropServices.Marshal.WriteInt32(filtro, 4, 5); // DBT_DEVTYP_DEVICEINTERFACE
            RegisterDeviceNotification(Handle, filtro, 0x4);
        }
        catch { }
        finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(filtro); }
    }

    protected override void WndProc(ref Message m)
    {
        const int WM_DEVICECHANGE = 0x0219, DBT_DEVICEARRIVAL = 0x8000;
        if (m.Msg == WM_DEVICECHANGE && (int)m.WParam == DBT_DEVICEARRIVAL && m.LParam != IntPtr.Zero)
        {
            try
            {
                if (System.Runtime.InteropServices.Marshal.ReadInt32(m.LParam, 4) == 5)
                {
                    var classe = System.Runtime.InteropServices.Marshal.PtrToStructure<Guid>(m.LParam + 12);
                    string nome = System.Runtime.InteropServices.Marshal.PtrToStringUni(m.LParam + 28) ?? "";
                    _vigia?.DispositivoConectado(classe, nome);
                }
            }
            catch { }
        }
        base.WndProc(ref m);
    }

    // ================================================================ Senha de proteção

    /// <summary>Pede a senha (se houver) antes de desativar proteções. Vale por 5 minutos.</summary>
    private bool ExigirSenha(string acao)
    {
        string? hash;
        lock (_config) hash = _config.SenhaHash;
        if (hash is null || DateTime.Now < _senhaLiberadaAte) return true;

        string? digitada = PedirTexto("Senha do Sentinela", $"Digite a senha de proteção para {acao}:", senha: true);
        if (digitada is null) return false;
        if (Guarda.Conferir(digitada, hash))
        {
            _senhaLiberadaAte = DateTime.Now.AddMinutes(5);
            return true;
        }

        MessageBox.Show(this, "Senha incorreta.", "Sentinela", MessageBoxButtons.OK, MessageBoxIcon.Error);
        var bot = _telegram;
        if (bot is not null)
            _ = Task.Run(() => bot.EnviarAsync($"🔐 <b>Senha errada no Sentinela</b> — {TelegramBot.Html(Environment.MachineName)}\n" +
                                               $"Alguém tentou {TelegramBot.Html(acao)} às {DateTime.Now:HH:mm}."));
        try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Senha errada ao tentar {acao}{Environment.NewLine}"); } catch { }
        return false;
    }

    private void DefinirSenha()
    {
        if (!ExigirSenha("alterar a senha")) return;
        string? nova = PedirTexto("Senha de proteção",
            "Nova senha para encerrar o Sentinela, pausar o monitoramento, liberar acessos e mudar configurações.\n" +
            "Deixe em branco para remover a senha.", senha: true);
        if (nova is null) return;
        if (nova.Length > 0)
        {
            string? conf = PedirTexto("Senha de proteção", "Digite a senha de novo para confirmar:", senha: true);
            if (conf != nova) { MessageBox.Show(this, "As senhas não conferem.", "Sentinela"); return; }
        }
        lock (_config)
        {
            _config.SenhaHash = nova.Length == 0 ? null : Guarda.GerarHash(nova);
            _config.Salvar();
        }
        MessageBox.Show(this, nova.Length == 0 ? "Senha removida." : "Senha definida. Não esqueça: sem ela não dá para desligar o Sentinela pela janela.",
            "Sentinela", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private string? PedirTexto(string titulo, string pergunta, bool senha)
    {
        using var f = new Form
        {
            Text = titulo, Icon = Icones.Principal, FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterScreen,
            ClientSize = new Size(420, 150), Font = Font, TopMost = true, ShowInTaskbar = true
        };
        var lbl = new Label { Text = pergunta, Left = 14, Top = 12, Width = 392, Height = 50 };
        var txt = new TextBox { Left = 14, Top = 68, Width = 392, UseSystemPasswordChar = senha };
        var ok = new Button { Text = "OK", Left = 236, Top = 106, Width = 82, DialogResult = DialogResult.OK };
        var cancelar = new Button { Text = "Cancelar", Left = 324, Top = 106, Width = 82, DialogResult = DialogResult.Cancel };
        f.Controls.AddRange(new Control[] { lbl, txt, ok, cancelar });
        f.AcceptButton = ok;
        f.CancelButton = cancelar;
        return f.ShowDialog(Visible ? this : null) == DialogResult.OK ? txt.Text : null;
    }

    // ================================================================ Atualização

    private async Task VerificarAtualizacaoAsync(bool manual)
    {
        try
        {
            _novidade = await Atualizador.VerificarAsync();
        }
        catch (Exception ex)
        {
            if (manual) MessageBox.Show(this, "Não foi possível verificar atualizações: " + ex.Message, "Sentinela",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (_novidade is null)
        {
            _lblAtualizacao.Visible = false;
            if (manual) MessageBox.Show(this, $"Você já está na versão mais recente ({Atualizador.Atual}).", "Sentinela",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _lblAtualizacao.Text = $"⬆ Atualizar para {_novidade.Versao}";
        _lblAtualizacao.Visible = true;

        bool auto;
        string? avisada;
        lock (_config) { auto = _config.AtualizarAutomaticamente; avisada = _config.VersaoJaAvisada; }

        if (avisada != _novidade.Versao.ToString())
        {
            lock (_config) { _config.VersaoJaAvisada = _novidade.Versao.ToString(); _config.Salvar(); }
            if (!auto)
            {
                _bandeja.ShowBalloonTip(8000, "Nova versão do Sentinela", $"A versão {_novidade.Versao} está disponível. Clique para abrir.", ToolTipIcon.Info);
                var bot = _telegram;
                if (bot is not null)
                    _ = Task.Run(() => bot.EnviarAsync($"⬆️ <b>Sentinela {_novidade.Versao}</b> disponível em {TelegramBot.Html(Environment.MachineName)} " +
                                                       $"(atual: {Atualizador.Atual}).\nMande /atualizar para instalar."));
            }
        }

        if (manual) await AtualizarAgoraAsync(confirmar: true);
        else if (auto) await AtualizarAgoraAsync(confirmar: false);
    }

    private async Task AtualizarAgoraAsync(bool confirmar)
    {
        var n = _novidade;
        if (n is null || _atualizando) return;
        if (confirmar && MessageBox.Show(this, $"Instalar o Sentinela {n.Versao} agora? (atual: {Atualizador.Atual})\n\n" +
                                               "O Sentinela fecha por alguns segundos, atualiza e reabre sozinho. Suas configurações são mantidas.",
                "Atualizar", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

        _atualizando = true;
        try
        {
            var progresso = new Progress<int>(p => _rodape.Text = $"Baixando a versão {n.Versao}... {p}%");
            string instalador = await Atualizador.BaixarAsync(n, progresso);
            var bot = _telegram;
            if (bot is not null)
                await bot.EnviarAsync($"⬆️ Atualizando o Sentinela para {n.Versao} em {TelegramBot.Html(Environment.MachineName)}. Volta em instantes.");
            try { File.AppendAllText(Config.ArquivoHistorico, $"[{DateTime.Now:dd/MM/yyyy HH:mm:ss}] Atualizando para {n.Versao}{Environment.NewLine}"); } catch { }
            Atualizador.Instalar(instalador);
            Sair();
        }
        catch (Exception ex)
        {
            _atualizando = false;
            _rodape.Text = "Falha na atualização: " + ex.Message;
            if (confirmar) MessageBox.Show(this, ex.Message, "Não foi possível atualizar", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    // ================================================================ Roteador (homem no meio)

    private void FixarArpSelecionado()
    {
        if (Selecionado() is not { MacOriginal: string mac, Interface: string iface, Ip: string ip }) return;
        if (MessageBox.Show(this, $"Gravar {mac} como MAC fixo do roteador {ip} na rede \"{iface}\"?\n\n" +
                                  "Enquanto o PC estiver ligado, ele vai ignorar qualquer aparelho que tente se passar pelo roteador. " +
                                  "Ao reiniciar o PC, volta ao normal (por segurança, caso o roteador seja trocado).",
                "Fixar MAC do roteador", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        var erro = Acoes.FixarArp(iface, ip, mac);
        MessageBox.Show(this, erro ?? "Pronto. O MAC do roteador está fixado até o próximo reinício.",
            erro is null ? "Feito" : "Erro", MessageBoxButtons.OK, erro is null ? MessageBoxIcon.Information : MessageBoxIcon.Error);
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
        if (e.CloseReason == CloseReason.WindowsShutDown) Guarda.EncerramentoLimpo();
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
        if (!_atualizando && !ExigirSenha("encerrar o Sentinela")) return;
        Guarda.EncerramentoLimpo();
        if (_telegram is not null && !_atualizando)
        {
            try
            {
                _telegram.EnviarAsync($"⚠️ <b>O Sentinela foi encerrado</b> em {TelegramBot.Html(Environment.MachineName)} " +
                                      $"às {DateTime.Now:HH:mm}.\nSe não foi você, alguém pode estar desligando a proteção.")
                    .Wait(TimeSpan.FromSeconds(4));
            }
            catch { }
        }
        _telegram?.Dispose();
        _saindo = true;
        _bandeja.Visible = false;
        Application.Exit();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer.Dispose();
            _vigia?.Dispose();
            _iscas.Dispose();
            _portasIsca.Dispose();
            _bandeja.Dispose();
        }
        base.Dispose(disposing);
    }
}
