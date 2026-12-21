using System.Net.Http;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace Sentinela;

/// <summary>Uma mensagem ou toque de botão recebido do Telegram.</summary>
public sealed record AtualizacaoTelegram(long ChatId, string? Texto, string? CallbackId, string? Dados, long? MensagemId);

/// <summary>
/// Cliente mínimo da API de bots do Telegram. Usa "long polling" (o próprio PC pergunta ao Telegram
/// se há novidades), então não precisa de servidor, porta aberta nem domínio.
/// </summary>
public sealed class TelegramBot : IDisposable
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(45) };
    private readonly string _token;
    private readonly CancellationTokenSource _parar = new();
    private Task? _escuta;

    public long ChatId { get; set; }

    public TelegramBot(string token, long chatId)
    {
        _token = token.Trim();
        ChatId = chatId;
    }

    public static string Html(string? texto) => WebUtility.HtmlEncode(texto ?? "");

    private async Task<JsonElement?> ChamarAsync(string metodo, object? corpo, CancellationToken ct = default)
    {
        using var resp = await Http.PostAsJsonAsync($"https://api.telegram.org/bot{_token}/{metodo}", corpo ?? new { }, ct);
        string json = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(json);
        var raiz = doc.RootElement;
        if (raiz.TryGetProperty("ok", out var ok) && ok.GetBoolean() && raiz.TryGetProperty("result", out var r))
            return r.Clone();
        string desc = raiz.TryGetProperty("description", out var d) ? d.GetString() ?? "" : json;
        throw new InvalidOperationException($"Telegram ({metodo}): {desc}");
    }

    /// <summary>Confere o token e devolve o @usuario do bot.</summary>
    public async Task<string> TestarTokenAsync()
    {
        var r = await ChamarAsync("getMe", null);
        return "@" + r!.Value.GetProperty("username").GetString();
    }

    /// <summary>Procura a última conversa que mandou mensagem para o bot (o usuário manda /start).</summary>
    public async Task<(long Chat, string Nome)?> DescobrirChatAsync()
    {
        var r = await ChamarAsync("getUpdates", new { timeout = 0, allowed_updates = new[] { "message" } });
        foreach (var u in r!.Value.EnumerateArray().Reverse())
        {
            if (!u.TryGetProperty("message", out var m)) continue;
            var chat = m.GetProperty("chat");
            string nome = chat.TryGetProperty("first_name", out var fn) ? fn.GetString() ?? "" :
                          chat.TryGetProperty("title", out var t) ? t.GetString() ?? "" : "";
            return (chat.GetProperty("id").GetInt64(), nome);
        }
        return null;
    }

    /// <summary>Envia mensagem (HTML). botoes: cada linha é uma lista de (texto, dados).</summary>
    public async Task<long?> EnviarAsync(string html, IEnumerable<IEnumerable<(string Texto, string Dados)>>? botoes = null)
    {
        object corpo = botoes is null
            ? new { chat_id = ChatId, text = html, parse_mode = "HTML", disable_web_page_preview = true }
            : new
            {
                chat_id = ChatId, text = html, parse_mode = "HTML", disable_web_page_preview = true,
                reply_markup = new
                {
                    inline_keyboard = botoes.Select(l => l.Select(b => new { text = b.Texto, callback_data = b.Dados }).ToArray()).ToArray()
                }
            };
        var r = await ChamarAsync("sendMessage", corpo);
        return r?.GetProperty("message_id").GetInt64();
    }

    /// <summary>Envia uma foto (JPEG) com legenda.</summary>
    public async Task EnviarFotoAsync(byte[] jpeg, string legendaHtml)
    {
        using var form = new MultipartFormDataContent
        {
            { new StringContent(ChatId.ToString()), "chat_id" },
            { new StringContent(legendaHtml.Length > 1000 ? legendaHtml[..1000] : legendaHtml), "caption" },
            { new StringContent("HTML"), "parse_mode" }
        };
        var arq = new ByteArrayContent(jpeg);
        arq.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("image/jpeg");
        form.Add(arq, "photo", $"intruso-{DateTime.Now:yyyyMMdd-HHmmss}.jpg");
        using var resp = await Http.PostAsync($"https://api.telegram.org/bot{_token}/sendPhoto", form);
        if (!resp.IsSuccessStatusCode) throw new InvalidOperationException("Telegram (sendPhoto): " + await resp.Content.ReadAsStringAsync());
    }

    /// <summary>Troca o texto de uma mensagem e remove os botões (ex.: "Decidido: manter bloqueado").</summary>
    public async Task EditarAsync(long mensagemId, string html)
    {
        try
        {
            await ChamarAsync("editMessageText", new
            {
                chat_id = ChatId, message_id = mensagemId, text = html, parse_mode = "HTML",
                reply_markup = new { inline_keyboard = Array.Empty<object>() }
            });
        }
        catch { /* mensagem antiga demais ou já editada */ }
    }

    public async Task ResponderBotaoAsync(string callbackId, string texto)
    {
        try { await ChamarAsync("answerCallbackQuery", new { callback_query_id = callbackId, text = texto }); }
        catch { }
    }

    /// <summary>Começa a ouvir mensagens e botões. Só aceita o chat configurado.</summary>
    public void IniciarEscuta(Action<AtualizacaoTelegram> aoReceber, Action<string>? aoErro = null)
    {
        if (_escuta is not null) return;
        var ct = _parar.Token;
        _escuta = Task.Run(async () =>
        {
            long offset = 0;
            // Ignora o que ficou acumulado enquanto o Sentinela estava fechado
            try
            {
                var velhos = await ChamarAsync("getUpdates", new { offset = -1, timeout = 0 }, ct);
                foreach (var u in velhos!.Value.EnumerateArray()) offset = u.GetProperty("update_id").GetInt64() + 1;
            }
            catch { }

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var r = await ChamarAsync("getUpdates", new
                    {
                        offset, timeout = 25, allowed_updates = new[] { "message", "callback_query" }
                    }, ct);

                    foreach (var u in r!.Value.EnumerateArray())
                    {
                        offset = u.GetProperty("update_id").GetInt64() + 1;
                        AtualizacaoTelegram? a = null;
                        if (u.TryGetProperty("callback_query", out var cb))
                        {
                            long chat = cb.GetProperty("message").GetProperty("chat").GetProperty("id").GetInt64();
                            a = new AtualizacaoTelegram(chat, null, cb.GetProperty("id").GetString(),
                                cb.TryGetProperty("data", out var d) ? d.GetString() : null,
                                cb.GetProperty("message").GetProperty("message_id").GetInt64());
                        }
                        else if (u.TryGetProperty("message", out var m))
                        {
                            long chat = m.GetProperty("chat").GetProperty("id").GetInt64();
                            a = new AtualizacaoTelegram(chat, m.TryGetProperty("text", out var t) ? t.GetString() : null, null, null,
                                m.GetProperty("message_id").GetInt64());
                        }

                        if (a is null || a.ChatId != ChatId) continue; // estranhos são ignorados
                        try { aoReceber(a); } catch { }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    aoErro?.Invoke(ex.Message);
                    try { await Task.Delay(TimeSpan.FromSeconds(15), ct); } catch { break; }
                }
            }
        }, ct);
    }

    public void Dispose()
    {
        _parar.Cancel();
        _parar.Dispose();
    }
}

/// <summary>Tela de configuração do Telegram, com passo a passo.</summary>
public sealed class TelegramForm : Form
{
    private readonly Config _cfg;
    private readonly TextBox _token = new() { Width = 430, UseSystemPasswordChar = true };
    private readonly Label _chat = new() { AutoSize = true, ForeColor = SystemColors.GrayText };
    private readonly CheckBox _ativo = new() { Text = "Enviar alertas para o celular", AutoSize = true };
    private readonly CheckBox _atencao = new() { Text = "Enviar também itens de atenção (amarelos), não só alertas", AutoSize = true };
    private long _chatId;

    public TelegramForm(Config cfg)
    {
        _cfg = cfg;
        Text = "Alertas no celular (Telegram) — Sentinela";
        Icon = Icones.Principal;
        Font = new Font("Segoe UI", 9.5f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(560, 470);

        lock (cfg)
        {
            _token.Text = cfg.TelegramToken ?? "";
            _chatId = cfg.TelegramChatId;
            _ativo.Checked = cfg.TelegramAtivo;
            _atencao.Checked = cfg.TelegramAtencao;
        }

        var passos = new Label
        {
            Left = 16, Top = 12, Width = 528, Height = 150,
            Text = "Como configurar (uma vez só, leva 2 minutos):\n\n" +
                   "1. No Telegram, abra uma conversa com @BotFather e mande /newbot.\n" +
                   "2. Escolha um nome (ex.: Sentinela do Felipe) e um usuário terminado em \"bot\".\n" +
                   "3. O BotFather responde com um token (ex.: 123456:ABC-xyz...). Cole abaixo.\n" +
                   "4. Abra a conversa com o seu bot novo e mande /start.\n" +
                   "5. Clique em \"Conectar\". Pronto: chega uma mensagem de teste no celular.\n\n" +
                   "Use um bot só para este PC. O token fica guardado criptografado com a sua conta do Windows."
        };

        var lblToken = new Label { Text = "Token do bot:", Left = 16, Top = 172, AutoSize = true };
        _token.Left = 16; _token.Top = 194;
        var mostrar = new CheckBox { Text = "mostrar", Left = 456, Top = 196, AutoSize = true };
        mostrar.CheckedChanged += (_, _) => _token.UseSystemPasswordChar = !mostrar.Checked;

        var conectar = new Button { Text = "Conectar", Left = 16, Top = 232, Width = 120, Height = 32 };
        var testar = new Button { Text = "Enviar teste", Left = 144, Top = 232, Width = 120, Height = 32 };
        _chat.Left = 276; _chat.Top = 240;
        AtualizarChat();

        _ativo.Left = 16; _ativo.Top = 284;
        _atencao.Left = 16; _atencao.Top = 310;

        var comandos = new Label
        {
            Left = 16, Top = 342, Width = 528, Height = 70, ForeColor = SystemColors.GrayText,
            Text = "No celular você recebe os alertas com botões (Manter bloqueado, Permitir, Encerrar AnyDesk...).\n" +
                   "Comandos que você pode mandar para o bot: /status  /verificar  /bloqueios"
        };

        var salvar = new Button { Text = "Salvar", Left = 352, Top = 424, Width = 92, Height = 32, DialogResult = DialogResult.OK };
        var cancelar = new Button { Text = "Cancelar", Left = 452, Top = 424, Width = 92, Height = 32, DialogResult = DialogResult.Cancel };

        conectar.Click += async (_, _) =>
        {
            conectar.Enabled = false;
            try
            {
                using var bot = new TelegramBot(_token.Text, 0);
                string usuario = await bot.TestarTokenAsync();
                var chat = await bot.DescobrirChatAsync();
                if (chat is null)
                {
                    MessageBox.Show(this, $"Token OK ({usuario}), mas o bot ainda não recebeu nenhuma mensagem.\n\n" +
                                          $"Abra o {usuario} no Telegram, mande /start e clique em Conectar de novo.",
                        "Quase lá", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                _chatId = chat.Value.Chat;
                bot.ChatId = _chatId;
                await bot.EnviarAsync($"🐕 <b>Sentinela conectado</b>\nComputador: <b>{TelegramBot.Html(Environment.MachineName)}</b>\n" +
                                      "Você vai receber aqui os alertas de acesso remoto.");
                _ativo.Checked = true;
                AtualizarChat($" ({chat.Value.Nome})");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Não foi possível conectar", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { conectar.Enabled = true; }
        };

        testar.Click += async (_, _) =>
        {
            if (_chatId == 0) { MessageBox.Show(this, "Clique em Conectar primeiro."); return; }
            try
            {
                using var bot = new TelegramBot(_token.Text, _chatId);
                await bot.EnviarAsync("🧪 <b>Teste do Sentinela</b>\nSe você está lendo isto, os alertas vão chegar.",
                    new[] { new[] { ("👍 Recebi", "teste") } });
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "Erro", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        };

        salvar.Click += (_, _) =>
        {
            lock (_cfg)
            {
                _cfg.TelegramToken = _token.Text;
                _cfg.TelegramChatId = _chatId;
                _cfg.TelegramAtivo = _ativo.Checked && _chatId != 0 && !string.IsNullOrWhiteSpace(_token.Text);
                _cfg.TelegramAtencao = _atencao.Checked;
                _cfg.Salvar();
            }
        };

        Controls.AddRange(new Control[] { passos, lblToken, _token, mostrar, conectar, testar, _chat, _ativo, _atencao, comandos, salvar, cancelar });
        AcceptButton = salvar;
        CancelButton = cancelar;
    }

    private void AtualizarChat(string extra = "") =>
        _chat.Text = _chatId == 0 ? "Não conectado" : $"Conectado ao chat {_chatId}{extra}";
}
