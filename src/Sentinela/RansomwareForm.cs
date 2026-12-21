using Sentinela.Varredura;

namespace Sentinela;

/// <summary>Janela de emergência quando um arquivo-isca é mexido.</summary>
public sealed class RansomwareForm : Form
{
    public RansomwareForm(string oQue, string arquivo, List<Suspeito> restantes, List<string> encerrados,
        Action<Suspeito> encerrar, Action bloquearPc, Action recriarIscas)
    {
        Text = "Sentinela — POSSÍVEL RANSOMWARE";
        Icon = Icones.Principal;
        Font = new Font("Segoe UI", 10f);
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        Size = new Size(760, 520);
        MinimumSize = new Size(600, 400);

        var topo = new Panel { Dock = DockStyle.Top, Height = 70, BackColor = Color.FromArgb(183, 28, 28), Padding = new Padding(16, 10, 16, 6) };
        topo.Controls.Add(new Label
        {
            Dock = DockStyle.Fill, ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 15f),
            Text = "🚨 Possível RANSOMWARE criptografando seus arquivos", TextAlign = ContentAlignment.MiddleLeft
        });

        var txt = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
            BackColor = SystemColors.Window, BorderStyle = BorderStyle.None, Font = new Font("Segoe UI", 10f),
            Text = $"{oQue}: {arquivo}\r\n\r\n" +
                   (encerrados.Count > 0 ? "✅ Encerrado automaticamente:\r\n" + string.Join("\r\n", encerrados.Select(e => "  • " + e)) + "\r\n\r\n" : "") +
                   (restantes.Count > 0 ? "Outros suspeitos:\r\n" + string.Join("\r\n", restantes.Select(r => "  • " + r.Descricao.Replace("\n", "\r\n"))) + "\r\n\r\n"
                                        : encerrados.Count == 0 ? "Não consegui identificar o programa responsável.\r\n\r\n" : "") +
                   "O QUE FAZER AGORA:\r\n" +
                   "1. Se você não reconhece o programa, encerre-o abaixo.\r\n" +
                   "2. Desconecte o PC da internet (tire o cabo / desligue o Wi-Fi) para o vírus não se espalhar nem enviar seus dados.\r\n" +
                   "3. Se arquivos continuarem sendo alterados, DESLIGUE o PC no botão — isso interrompe a criptografia.\r\n" +
                   "4. Depois, faça uma verificação completa com o antivírus e restaure arquivos de um backup.\r\n\r\n" +
                   "Se foi você que abriu/apagou o arquivo-isca sem querer, clique em \"Foi alarme falso\"."
        };
        var meio = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 12, 16, 8) };
        meio.Controls.Add(txt);

        var botoes = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 56, Padding = new Padding(12, 10, 12, 10), FlowDirection = FlowDirection.LeftToRight };
        foreach (var s in restantes.Where(r => !r.Confiavel).Take(3).Concat(restantes.Where(r => r.Confiavel).Take(1)))
        {
            var b = new Button { Text = $"🛑 Encerrar {s.Nome}", AutoSize = true, Height = 34, BackColor = Color.FromArgb(255, 221, 221) };
            b.Click += (_, _) => { encerrar(s); b.Enabled = false; b.Text = $"{s.Nome} encerrado"; };
            botoes.Controls.Add(b);
        }
        var bloq = new Button { Text = "🔒 Bloquear o PC", AutoSize = true, Height = 34 };
        bloq.Click += (_, _) => bloquearPc();
        var falso = new Button { Text = "Foi alarme falso", AutoSize = true, Height = 34 };
        falso.Click += (_, _) => { recriarIscas(); Close(); };
        var fechar = new Button { Text = "Fechar", AutoSize = true, Height = 34 };
        fechar.Click += (_, _) => Close();
        botoes.Controls.AddRange(new Control[] { bloq, falso, fechar });

        Controls.Add(meio);
        Controls.Add(topo);
        Controls.Add(botoes);
        Shown += (_, _) => { Activate(); System.Media.SystemSounds.Hand.Play(); };
    }
}
