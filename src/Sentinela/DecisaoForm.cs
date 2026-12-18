using Sentinela.Varredura;

namespace Sentinela;

public enum Escolha
{
    Depois,
    ManterBloqueado,
    ManterTodos,
    BloquearSempre,
    Permitir,
    EncerrarFerramenta,
    ConfiarId,
    TentarDeNovo,
    LiberarDispositivo
}

/// <summary>Janela que aparece sozinha (por cima de tudo) quando o Sentinela bloqueia algo.</summary>
public sealed class DecisaoForm : Form
{
    public Escolha Escolha { get; private set; } = Escolha.Depois;
    public Pedido Pedido { get; }
    public bool DecididoRemotamente { get; private set; }

    /// <summary>Fecha a janela com a decisão tomada pelo celular.</summary>
    public void Decidir(Escolha escolha)
    {
        Escolha = escolha;
        DecididoRemotamente = true;
        Close();
    }

    public DecisaoForm(Pedido pedido, int naFila, int duracaoHoras)
    {
        Pedido = pedido;
        var a = pedido.Achado;
        Text = "Sentinela";
        Icon = Icones.Principal;
        Font = new Font("Segoe UI", 10f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        ShowInTaskbar = true;
        ClientSize = new Size(620, 400);

        var (cor, titulo, explicacao) = pedido.Tipo switch
        {
            TipoPedido.IpBloqueado => (Color.FromArgb(198, 40, 40),
                $"Acesso bloqueado: {a.Ip}",
                "O Sentinela bloqueou este IP no Firewall do Windows e derrubou as conexões abertas. " +
                (duracaoHoras > 0 ? $"O bloqueio vale por {duracaoHoras} h, a menos que você decida outra coisa." : "O bloqueio é permanente.") +
                "\nVocê quer manter o bloqueio ou permitir esse acesso?"),
            TipoPedido.DispositivoBloqueado => (Color.FromArgb(198, 40, 40),
                "Dispositivo novo bloqueado",
                "Um aparelho que nunca tinha aparecido entrou na sua rede. O Sentinela impediu que ele acesse este PC " +
                "(ele continua na rede e com internet). Se for seu ou de alguém de confiança, libere."),
            TipoPedido.FalhaAoBloquear => (Color.FromArgb(198, 40, 40),
                $"Não consegui bloquear {a.Ip}",
                $"Erro do firewall: {pedido.Erro}"),
            _ => (Color.FromArgb(198, 40, 40),
                $"Alguém entrou pelo {a.Ferramenta}",
                $"O {a.Ferramenta} passa pelo servidor dele, então o firewall não consegue barrar pelo IP. " +
                $"Se você não autorizou este acesso, encerre o {a.Ferramenta} agora.")
        };

        var topo = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = cor, Padding = new Padding(16, 10, 16, 6) };
        var lblTitulo = new Label
        {
            Dock = DockStyle.Fill, ForeColor = Color.White, Text = titulo,
            Font = new Font("Segoe UI Semibold", 14f), TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true
        };
        topo.Controls.Add(lblTitulo);

        var lblExpl = new Label
        {
            Dock = DockStyle.Top, Height = 66, Padding = new Padding(16, 10, 16, 0), Text = explicacao
        };

        var txt = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
            BackColor = SystemColors.Window, BorderStyle = BorderStyle.None,
            Text = $"{a.Titulo}\r\n\r\n{a.Detalhe.Replace("\n", "\r\n")}"
        };
        var moldura = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 6, 16, 6) };
        moldura.Controls.Add(txt);

        var botoes = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom, Height = 58, FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(12, 10, 12, 10)
        };

        Button Botao(string texto, Escolha e, bool principal = false)
        {
            var b = new Button { Text = texto, AutoSize = true, Height = 34, Padding = new Padding(8, 0, 8, 0), Margin = new Padding(6, 0, 0, 0) };
            if (principal) b.Font = new Font(Font, FontStyle.Bold);
            b.Click += (_, _) => { Escolha = e; Close(); };
            botoes.Controls.Add(b);
            return b;
        }

        Button padrao;
        switch (pedido.Tipo)
        {
            case TipoPedido.IpBloqueado:
                padrao = Botao("Manter bloqueado", Escolha.ManterBloqueado, true);
                if (duracaoHoras > 0) Botao("Bloquear para sempre", Escolha.BloquearSempre);
                Botao("Permitir este IP", Escolha.Permitir);
                if (naFila > 0) Botao($"Manter todos bloqueados (+{naFila})", Escolha.ManterTodos);
                break;
            case TipoPedido.DispositivoBloqueado:
                padrao = Botao("Manter bloqueado", Escolha.ManterBloqueado, true);
                Botao("Liberar (é meu / conheço)", Escolha.LiberarDispositivo);
                break;
            case TipoPedido.FalhaAoBloquear:
                padrao = Botao("Tentar de novo", Escolha.TentarDeNovo, true);
                Botao("Permitir este IP", Escolha.Permitir);
                Botao("Ignorar", Escolha.Depois);
                break;
            default:
                padrao = Botao($"Encerrar o {a.Ferramenta} agora", Escolha.EncerrarFerramenta, true);
                Botao("Fui eu / confio neste ID", Escolha.ConfiarId);
                Botao("Decidir depois", Escolha.Depois);
                break;
        }

        Controls.Add(moldura);
        Controls.Add(lblExpl);
        Controls.Add(topo);
        Controls.Add(botoes);
        AcceptButton = padrao;
        Shown += (_, _) => { Activate(); padrao.Focus(); };
    }
}
