using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace Sentinela;

public sealed record SessaoInfo(int Id, string Estacao, string Estado, string Usuario, string Dominio,
    string Cliente, string Endereco, int Protocolo);

public sealed record ConexaoTcp(IPAddress Local, int PortaLocal, IPAddress Remoto, int PortaRemota, int Estado, int Pid)
{
    public const int Escutando = 2;
    public const int Estabelecida = 5;
}

public sealed record EntradaArp(IPAddress Ip, string Mac, int Tipo, int Interface);

/// <summary>Chamadas diretas à API do Windows.</summary>
internal static class Nativo
{
    // ---------------------------------------------------------------- Sessões (WTS)

    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)]
    private static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version,
        out IntPtr ppSessionInfo, out int count);

    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, int infoClass,
        out IntPtr buffer, out int bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public int State;
    }

    private const int WTSUserName = 5, WTSDomainName = 7, WTSClientName = 10,
        WTSClientAddress = 14, WTSClientProtocolType = 16;

    private static readonly string[] EstadosSessao =
        { "Ativa", "Conectada", "Conectando", "Espelhada", "Desconectada", "Ociosa", "Escutando", "Reiniciando", "Inativa", "Iniciando" };

    public static List<SessaoInfo> ListarSessoes()
    {
        var lista = new List<SessaoInfo>();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out IntPtr ptr, out int qtd))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());

        try
        {
            int tam = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (int i = 0; i < qtd; i++)
            {
                var s = Marshal.PtrToStructure<WTS_SESSION_INFO>(ptr + i * tam);
                string estacao = Marshal.PtrToStringUni(s.pWinStationName) ?? "";
                string estado = s.State >= 0 && s.State < EstadosSessao.Length ? EstadosSessao[s.State] : s.State.ToString();

                lista.Add(new SessaoInfo(
                    s.SessionId, estacao, estado,
                    ConsultarTexto(s.SessionId, WTSUserName),
                    ConsultarTexto(s.SessionId, WTSDomainName),
                    ConsultarTexto(s.SessionId, WTSClientName),
                    ConsultarEndereco(s.SessionId),
                    ConsultarProtocolo(s.SessionId)));
            }
        }
        finally { WTSFreeMemory(ptr); }

        return lista;
    }

    private static string ConsultarTexto(int sessao, int classe)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessao, classe, out IntPtr buf, out _)) return "";
        try { return Marshal.PtrToStringUni(buf) ?? ""; }
        finally { WTSFreeMemory(buf); }
    }

    private static int ConsultarProtocolo(int sessao)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessao, WTSClientProtocolType, out IntPtr buf, out _)) return 0;
        try { return (ushort)Marshal.ReadInt16(buf); }
        finally { WTSFreeMemory(buf); }
    }

    private static string ConsultarEndereco(int sessao)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessao, WTSClientAddress, out IntPtr buf, out int bytes)) return "";
        try
        {
            if (bytes < 8) return "";
            int familia = Marshal.ReadInt32(buf);
            if (familia == 2) // AF_INET: o IP fica nos bytes 2..5 do campo Address
            {
                var b = new byte[4];
                Marshal.Copy(buf + 4 + 2, b, 0, 4);
                return new IPAddress(b).ToString();
            }
            if (familia == 23 && bytes >= 4 + 18) // AF_INET6
            {
                var b = new byte[16];
                Marshal.Copy(buf + 4 + 2, b, 0, 16);
                return new IPAddress(b).ToString();
            }
            return "";
        }
        finally { WTSFreeMemory(buf); }
    }

    // ---------------------------------------------------------------- Conexões TCP

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder,
        int ulAf, int tableClass, uint reserved);

    private const int AF_INET = 2, AF_INET6 = 23, TCP_TABLE_OWNER_PID_ALL = 5;

    public static List<ConexaoTcp> ListarConexoesTcp()
    {
        var lista = new List<ConexaoTcp>();
        LerTabela(AF_INET, lista);
        try { LerTabela(AF_INET6, lista); } catch { /* IPv6 desativado */ }
        return lista;
    }

    private static void LerTabela(int familia, List<ConexaoTcp> destino)
    {
        int tam = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref tam, false, familia, TCP_TABLE_OWNER_PID_ALL, 0);

        for (int tentativa = 0; tentativa < 5; tentativa++)
        {
            tam += 4096; // a tabela pode crescer entre as chamadas
            IntPtr buf = Marshal.AllocHGlobal(tam);
            try
            {
                uint r = GetExtendedTcpTable(buf, ref tam, false, familia, TCP_TABLE_OWNER_PID_ALL, 0);
                if (r == 122) continue; // ERROR_INSUFFICIENT_BUFFER
                if (r != 0) throw new System.ComponentModel.Win32Exception((int)r);

                int qtd = Marshal.ReadInt32(buf);
                IntPtr linha = buf + 4;

                for (int i = 0; i < qtd; i++)
                {
                    if (familia == AF_INET)
                    {
                        // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (24 bytes)
                        int estado = Marshal.ReadInt32(linha);
                        var local = new IPAddress(Ler(linha + 4, 4));
                        int pLocal = Porta(Marshal.ReadInt32(linha + 8));
                        var remoto = new IPAddress(Ler(linha + 12, 4));
                        int pRemota = Porta(Marshal.ReadInt32(linha + 16));
                        int pid = Marshal.ReadInt32(linha + 20);
                        destino.Add(new ConexaoTcp(local, pLocal, remoto, pRemota, estado, pid));
                        linha += 24;
                    }
                    else
                    {
                        // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16],
                        // remoteScope, remotePort, state, pid (56 bytes)
                        var local = new IPAddress(Ler(linha, 16), (uint)Marshal.ReadInt32(linha + 16));
                        int pLocal = Porta(Marshal.ReadInt32(linha + 20));
                        var remoto = new IPAddress(Ler(linha + 24, 16), (uint)Marshal.ReadInt32(linha + 40));
                        int pRemota = Porta(Marshal.ReadInt32(linha + 44));
                        int estado = Marshal.ReadInt32(linha + 48);
                        int pid = Marshal.ReadInt32(linha + 52);
                        destino.Add(new ConexaoTcp(local, pLocal, remoto, pRemota, estado, pid));
                        linha += 56;
                    }
                }
                return;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    private static byte[] Ler(IntPtr p, int n)
    {
        var b = new byte[n];
        Marshal.Copy(p, b, 0, n);
        return b;
    }

    /// <summary>A porta vem em ordem de rede nos 16 bits baixos.</summary>
    private static int Porta(int valor) => ((valor & 0xFF) << 8) | ((valor >> 8) & 0xFF);

    // ---------------------------------------------------------------- Tabela ARP (vizinhos na rede)

    [DllImport("iphlpapi.dll")]
    private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

    /// <summary>Lê a tabela ARP do Windows: IP ↔ MAC dos aparelhos com quem o PC falou recentemente.</summary>
    public static List<EntradaArp> ListarArp()
    {
        var lista = new List<EntradaArp>();
        int tam = 0;
        GetIpNetTable(IntPtr.Zero, ref tam, false);
        for (int tentativa = 0; tentativa < 5; tentativa++)
        {
            tam += 4096;
            IntPtr buf = Marshal.AllocHGlobal(tam);
            try
            {
                int r = GetIpNetTable(buf, ref tam, false);
                if (r == 122) continue;      // buffer pequeno
                if (r == 232) return lista;  // tabela vazia
                if (r != 0) throw new System.ComponentModel.Win32Exception(r);

                int qtd = Marshal.ReadInt32(buf);
                IntPtr linha = buf + 4;
                for (int i = 0; i < qtd; i++, linha += 24)
                {
                    // MIB_IPNETROW: index, physAddrLen, physAddr[8], addr, type
                    int indice = Marshal.ReadInt32(linha);
                    int lenMac = Math.Min(8, Marshal.ReadInt32(linha + 4));
                    if (lenMac != 6) continue;
                    var mac = Ler(linha + 8, 6);
                    var ip = new IPAddress(Ler(linha + 16, 4));
                    int tipo = Marshal.ReadInt32(linha + 20);
                    lista.Add(new EntradaArp(ip, string.Join("-", mac.Select(b => b.ToString("X2"))), tipo, indice));
                }
                return lista;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return lista;
    }

    // ---------------------------------------------------------------- Cortar conexão / sessão

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW
    {
        public int dwState;
        public uint dwLocalAddr;
        public int dwLocalPort;
        public uint dwRemoteAddr;
        public int dwRemotePort;
    }

    [DllImport("iphlpapi.dll")]
    private static extern int SetTcpEntry(ref MIB_TCPROW row);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSDisconnectSession(IntPtr hServer, int sessionId, bool wait);

    /// <summary>Derruba uma conexão TCP IPv4 já estabelecida (exige administrador).</summary>
    public static bool CortarConexao(ConexaoTcp c)
    {
        if (c.Local.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        var linha = new MIB_TCPROW
        {
            dwState = 12, // MIB_TCP_STATE_DELETE_TCB
            dwLocalAddr = BitConverter.ToUInt32(c.Local.GetAddressBytes(), 0),
            dwLocalPort = Porta(c.PortaLocal),
            dwRemoteAddr = BitConverter.ToUInt32(c.Remoto.GetAddressBytes(), 0),
            dwRemotePort = Porta(c.PortaRemota)
        };
        return SetTcpEntry(ref linha) == 0;
    }

    /// <summary>Desconecta a sessão (sem fazer logoff: os programas abertos continuam lá).</summary>
    public static bool DesconectarSessao(int sessao) => WTSDisconnectSession(IntPtr.Zero, sessao, false);

    // ---------------------------------------------------------------- Assinatura digital (Authenticode)

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid acao, ref WINTRUST_DATA dados);

    private static readonly Guid VerificacaoGenerica = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    /// <summary>true se o arquivo tem assinatura digital válida (cadeia confiável, arquivo não alterado).</summary>
    public static bool AssinaturaValida(string caminho)
    {
        var info = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = caminho
        };
        IntPtr pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(info, pInfo, false);
            var dados = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,           // sem interface
                fdwRevocationChecks = 0,
                dwUnionChoice = 1,        // arquivo
                pFile = pInfo,
                dwProvFlags = 0x10 | 0x1000 // sem consulta de revogação na internet
            };
            return WinVerifyTrust(new IntPtr(-1), VerificacaoGenerica, ref dados) == 0;
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pInfo);
            Marshal.FreeHGlobal(pInfo);
        }
    }

    // ---------------------------------------------------------------- Caminho do executável

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder nome, ref int tam);

    private const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    public static string? CaminhoDoProcesso(int pid)
    {
        if (pid <= 4) return null;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int tam = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref tam) ? sb.ToString() : null;
        }
        finally { CloseHandle(h); }
    }
}
