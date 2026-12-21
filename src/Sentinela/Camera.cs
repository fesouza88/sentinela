using Windows.Media.Capture;
using Windows.Media.MediaProperties;
using Windows.Storage.Streams;

namespace Sentinela;

/// <summary>Tira uma foto pela webcam (API de câmera do Windows 10/11).</summary>
internal static class Camera
{
    private static readonly SemaphoreSlim Uma = new(1, 1);

    /// <summary>Devolve o JPEG ou lança exceção com o motivo (sem câmera, câmera em uso, privacidade bloqueando...).</summary>
    public static async Task<byte[]> TirarFotoAsync()
    {
        if (!await Uma.WaitAsync(0)) throw new InvalidOperationException("já existe uma foto sendo tirada");
        try
        {
            using var mc = new MediaCapture();
            await mc.InitializeAsync(new MediaCaptureInitializationSettings
            {
                StreamingCaptureMode = StreamingCaptureMode.Video,
                MemoryPreference = MediaCaptureMemoryPreference.Cpu
            });

            // As primeiras imagens saem escuras até a câmera ajustar a exposição: descarta 2 e fica com a 3ª
            byte[] foto = Array.Empty<byte>();
            for (int i = 0; i < 3; i++)
            {
                using var s = new InMemoryRandomAccessStream();
                await mc.CapturePhotoToStreamAsync(ImageEncodingProperties.CreateJpeg(), s);
                s.Seek(0);
                using var leitor = new DataReader(s.GetInputStreamAt(0));
                uint tam = (uint)s.Size;
                await leitor.LoadAsync(tam);
                foto = new byte[tam];
                leitor.ReadBytes(foto);
                if (i < 2) await Task.Delay(600);
            }
            return foto;
        }
        catch (UnauthorizedAccessException)
        {
            throw new InvalidOperationException(
                "o Windows bloqueou o acesso à câmera. Libere em Configurações > Privacidade > Câmera > \"Permitir que aplicativos da área de trabalho acessem a câmera\".");
        }
        finally { Uma.Release(); }
    }
}
