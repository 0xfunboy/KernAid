using System;
using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace KernAid
{
    // Test processes only. A disconnected interactive session can have no
    // active display. In that case WPF can hand back an empty bitmap without
    // throwing. Keep rendering enabled for the lifetime of this short test.
    internal static class RenderTests
    {
        public static void Initialize()
        {
            AppContext.SetSwitch("Switch.System.Windows.Media.ShouldRenderEvenWhenNoDisplayDevicesAreAvailable",true);
            System.Windows.Media.RenderOptions.ProcessRenderMode=System.Windows.Interop.RenderMode.SoftwareOnly;
        }

        static bool HasContent(BitmapSource image)
        {
            if(image.Format!=PixelFormats.Pbgra32)return false;
            int stride=checked(image.PixelWidth*4);
            byte[] data=new byte[checked(stride*image.PixelHeight)];
            image.CopyPixels(data,stride,0);
            int light=0,dark=0;
            for(int i=0;i<data.Length;i+=4) {
                if(data[i+3]<220)continue;
                if(data[i+1]<110)dark++;
                if(data[i+1]>230)light++;
                if(light>=1000 && dark>=200)return true;
            }
            return false;
        }

        public static void RejectEmptyFrames()
        {
            byte[] pixels=new byte[128*128*4];
            foreach(byte fill in new byte[]{0,255,124}) {
                for(int i=0;i<pixels.Length;i++)pixels[i]=fill;
                if(HasContent(BitmapSource.Create(128,128,96,96,PixelFormats.Pbgra32,null,pixels,128*4)))
                    throw new InvalidOperationException("Accepted an empty test frame.");
            }
        }

        public static void Capture(RenderTargetBitmap image,Visual target)
        {
            image.Render(target);
            if(!HasContent(image))throw new InvalidDataException("Missing visible content in the offscreen test frame.");
        }
    }
}
